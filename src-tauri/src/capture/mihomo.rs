//! External Mihomo (TUN) synergy helpers:
//! - Generates bracket-balanced Merge YAML with a dedicated `mengdeck-return` listener
//!   and a fail-open `MengDeck-Switch` `select` group (normal exit listed first).
//! - Optional loopback-only External Controller API probe/switch using OS Keychain secrets.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DesktopHostError;
use crate::keyring::KeyringVault;

/// OS Keychain scope holding the optional Mihomo External Controller Bearer secret.
pub const MIHOMO_CONTROLLER_SECRET_SCOPE: &str = "capture/mihomo-controller";
/// OS Keychain key name inside [`MIHOMO_CONTROLLER_SECRET_SCOPE`].
pub const MIHOMO_CONTROLLER_SECRET_KEY: &str = "secret";
/// Default Mihomo listener name carrying MengDeck's return traffic without looping back.
pub const MIHOMO_RETURN_LISTENER_NAME: &str = "mengdeck-return";
/// Default Mihomo proxy entry pointing to MengDeck's local HTTP capture port.
pub const MIHOMO_CAPTURE_PROXY_NAME: &str = "MengDeck-Capture";
/// Default Mihomo `select` group name for instant fail-open switching.
pub const MIHOMO_SWITCH_GROUP_NAME: &str = "MengDeck-Switch";
/// Regex hint for excluding MengDeck from automatic Mihomo proxy groups.
pub const MIHOMO_EXCLUDE_FILTER_HINT: &str = "^MengDeck-Capture$";

const MAX_MIHOMO_RULES_INPUT: usize = 64;
const MAX_MIHOMO_PORTS: usize = 16;
const MAX_TOKEN_LEN: usize = 128;

fn default_mihomo_ports() -> Vec<u16> {
    vec![443, 8443]
}

fn default_mihomo_return_port() -> u16 {
    17891
}

fn default_mihomo_fallback_proxy() -> String {
    "DIRECT".to_string()
}

fn default_mihomo_switch_group() -> String {
    MIHOMO_SWITCH_GROUP_NAME.to_string()
}

fn default_true() -> bool {
    true
}

/// Request payload for generating an external Mihomo TUN Merge YAML snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoMergeRequest {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default = "default_mihomo_ports")]
    pub ports: Vec<u16>,
    #[serde(default = "default_mihomo_return_port")]
    pub return_listener_port: u16,
    #[serde(default = "default_mihomo_fallback_proxy")]
    pub fallback_proxy_name: String,
    #[serde(default = "default_mihomo_switch_group")]
    pub switch_group_name: String,
    #[serde(default = "default_true")]
    pub block_quic_udp_443: bool,
}

impl Default for MihomoMergeRequest {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            process_names: Vec::new(),
            ports: default_mihomo_ports(),
            return_listener_port: default_mihomo_return_port(),
            fallback_proxy_name: default_mihomo_fallback_proxy(),
            switch_group_name: default_mihomo_switch_group(),
            block_quic_udp_443: true,
        }
    }
}

/// Generated Mihomo Merge YAML plus companion MengDeck configuration hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoMergeResult {
    pub yaml: String,
    pub return_upstream_url: String,
    pub switch_group_name: String,
    pub capture_proxy_name: String,
    pub exclude_filter_hint: String,
}

/// Result of probing a loopback Mihomo External Controller API for a switch group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoControllerProbeResult {
    pub reachable: bool,
    pub group_found: bool,
    pub current_proxy: Option<String>,
    pub available_proxies: Vec<String>,
    pub error: Option<String>,
}

/// Validates a Mihomo External Controller base URL (HTTP/HTTPS, loopback host only, no credentials).
pub fn validate_controller_url(raw: &str) -> Result<Url, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "Mihomo Controller 地址不能为空",
            "Mihomo controller URL must not be empty",
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            format!("Mihomo Controller 地址格式无效：{err}"),
            format!("Invalid Mihomo controller URL: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "Mihomo Controller 仅支持 http:// 或 https:// 地址",
            "Mihomo controller URL must use http:// or https://",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "Mihomo Controller 地址禁止嵌入账号或 Secret，请存入系统钥匙串",
            "Mihomo controller URL must not embed credentials or secrets; store them in OS Keychain",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "Mihomo Controller 地址不能包含查询参数（?）或锚点（#）",
            "Mihomo controller URL must not contain query parameters (?) or fragments (#)",
        ));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "Mihomo Controller 地址缺少主机名",
            "Mihomo controller URL is missing host",
        ));
    };
    let host = host_raw.trim_matches(|c| c == '[' || c == ']');
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_controller",
            "出于安全考虑，Mihomo Controller 仅允许访问本机回环地址（127.0.0.1 / localhost / ::1）",
            "For security, Mihomo controller URL must target a loopback host (127.0.0.1 / localhost / ::1)",
        ));
    }
    Ok(parsed)
}

/// Validates a plain Mihomo identifier (group name, proxy name, or process name).
pub fn validate_mihomo_token(raw: &str, label_zh: &str, label_en: &str) -> Result<String, DesktopHostError> {
    if raw.chars().any(char::is_control) {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("{label_zh}不能包含控制字符或换行"),
            format!("{label_en} must not contain control characters or newlines"),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TOKEN_LEN {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("{label_zh}长度必须在 1–{MAX_TOKEN_LEN} 之间"),
            format!("{label_en} length must be between 1 and {MAX_TOKEN_LEN}"),
        ));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('?') {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("{label_zh}不能以 '-' 或 '?' 开头：{trimmed}"),
            format!("{label_en} must not start with '-' or '?': {trimmed}"),
        ));
    }
    let bad = trimmed
        .chars()
        .any(|c| matches!(c, ',' | '(' | ')' | '\'' | '"' | '\\' | ':' | '#' | '\r' | '\n'));
    if bad {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("{label_zh}包含不安全字符：{trimmed}"),
            format!("{label_en} contains unsafe characters: {trimmed}"),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_mihomo_domain_selector(raw: &str) -> Result<String, DesktopHostError> {
    let token = validate_mihomo_token(raw, "域名规则", "Domain rule")?.to_ascii_lowercase();
    let (is_wildcard, host_part) = if let Some(rest) = token.strip_prefix("*.") {
        (true, rest)
    } else if token.contains('*') {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("域名仅支持精确匹配或 *.example.com 通配格式：{raw}"),
            format!("Domain only supports exact host or *.example.com wildcard format: {raw}"),
        ));
    } else {
        (false, token.as_str())
    };
    if host_part.is_empty()
        || host_part.starts_with('.')
        || host_part.ends_with('.')
        || host_part.contains("..")
        || host_part.chars().any(|c| {
            !(c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
    {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("域名格式无效：{raw}"),
            format!("Invalid domain pattern: {raw}"),
        ));
    }
    if is_wildcard {
        Ok(format!("DOMAIN-SUFFIX,{host_part}"))
    } else {
        Ok(format!("DOMAIN,{host_part}"))
    }
}

/// Checks that parentheses are strictly balanced (`depth >= 0` throughout, ending at `0`).
#[must_use]
pub fn has_balanced_parens(input: &str) -> bool {
    let mut depth: i32 = 0;
    for ch in input.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn build_and_rule(conditions: &[String], target: &str) -> String {
    let joined = conditions
        .iter()
        .map(|c| format!("({c})"))
        .collect::<Vec<_>>()
        .join(",");
    format!("AND,({joined}),{target}")
}

/// Generates a bracket-balanced Mihomo Merge YAML profile snippet with fail-open switching.
pub fn generate_mihomo_merge_yaml(
    req: &MihomoMergeRequest,
    capture_port: u16,
) -> Result<MihomoMergeResult, DesktopHostError> {
    if capture_port < 1024 {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            "抓包主端口必须在 1024–65535 之间",
            "Capture port must be between 1024 and 65535",
        ));
    }
    if req.return_listener_port < 1024 {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            "回程监听端口必须在 1024–65535 之间",
            "Return listener port must be between 1024 and 65535",
        ));
    }
    if req.return_listener_port == capture_port {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("回程监听端口 :{capture_port} 不能与抓包主端口相同"),
            format!("Return listener port :{capture_port} must differ from the main capture port"),
        ));
    }
    if req.ports.is_empty() || req.ports.len() > MAX_MIHOMO_PORTS || req.ports.contains(&0) {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("捕获端口列表需包含 1–{MAX_MIHOMO_PORTS} 个有效端口（1–65535）"),
            format!("Ports list must contain 1–{MAX_MIHOMO_PORTS} valid ports (1–65535)"),
        ));
    }

    let switch_group = validate_mihomo_token(&req.switch_group_name, "切换组名称", "Switch group name")?;
    let fallback_proxy = validate_mihomo_token(&req.fallback_proxy_name, "默认出口名称", "Fallback proxy name")?;
    if fallback_proxy == MIHOMO_CAPTURE_PROXY_NAME {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            format!("默认出口名称不能为 {MIHOMO_CAPTURE_PROXY_NAME}，否则退出抓包时会断网"),
            format!("Fallback proxy name must not be {MIHOMO_CAPTURE_PROXY_NAME} to prevent traffic loss when MengDeck stops"),
        ));
    }

    let mut selectors = Vec::new();
    for raw_domain in req.domains.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if selectors.len() >= MAX_MIHOMO_RULES_INPUT {
            return Err(DesktopHostError::new(
                "capture.invalid_mihomo_config",
                format!("域名与进程规则合计最多 {MAX_MIHOMO_RULES_INPUT} 条"),
                format!("At most {MAX_MIHOMO_RULES_INPUT} domain/process selectors are supported"),
            ));
        }
        let sel = validate_mihomo_domain_selector(raw_domain)?;
        if !selectors.contains(&sel) {
            selectors.push(sel);
        }
    }
    for raw_proc in req.process_names.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if selectors.len() >= MAX_MIHOMO_RULES_INPUT {
            return Err(DesktopHostError::new(
                "capture.invalid_mihomo_config",
                format!("域名与进程规则合计最多 {MAX_MIHOMO_RULES_INPUT} 条"),
                format!("At most {MAX_MIHOMO_RULES_INPUT} domain/process selectors are supported"),
            ));
        }
        let proc_name = validate_mihomo_token(raw_proc, "进程名称", "Process name")?;
        let sel = format!("PROCESS-NAME,{proc_name}");
        if !selectors.contains(&sel) {
            selectors.push(sel);
        }
    }
    if selectors.is_empty() {
        return Err(DesktopHostError::new(
            "capture.invalid_mihomo_config",
            "请至少填写一个目标域名或进程名",
            "Please provide at least one target domain or process name",
        ));
    }

    let mut unique_ports = Vec::new();
    for &p in &req.ports {
        if !unique_ports.contains(&p) {
            unique_ports.push(p);
        }
    }

    let return_guard = format!("NOT,((IN-NAME,{MIHOMO_RETURN_LISTENER_NAME}))");
    let mut rules = Vec::new();
    if req.block_quic_udp_443 {
        for sel in &selectors {
            let rule = build_and_rule(
                &[
                    return_guard.clone(),
                    "NETWORK,udp".to_string(),
                    "DST-PORT,443".to_string(),
                    sel.clone(),
                ],
                "REJECT",
            );
            debug_assert!(has_balanced_parens(&rule), "unbalanced UDP rule: {rule}");
            rules.push(rule);
        }
    }
    for port in &unique_ports {
        for sel in &selectors {
            let rule = build_and_rule(
                &[
                    return_guard.clone(),
                    "NETWORK,tcp".to_string(),
                    format!("DST-PORT,{port}"),
                    sel.clone(),
                ],
                &switch_group,
            );
            debug_assert!(has_balanced_parens(&rule), "unbalanced TCP rule: {rule}");
            rules.push(rule);
        }
    }

    let return_upstream_url = format!("http://127.0.0.1:{}", req.return_listener_port);
    let mut yaml = String::new();
    yaml.push_str("# MengDeck + Mihomo (TUN) Merge YAML\n");
    yaml.push_str("# Important: If any url-test / fallback / load-balance group uses include-all,\n");
    yaml.push_str(&format!(
        "# add `exclude-filter: '{MIHOMO_EXCLUDE_FILTER_HINT}'` to avoid routing probes through MengDeck.\n"
    ));
    yaml.push_str(&format!(
        "# Set MengDeck manual upstream proxy to: {return_upstream_url}\n\n"
    ));
    yaml.push_str("listeners:\n");
    yaml.push_str(&format!("  - name: '{MIHOMO_RETURN_LISTENER_NAME}'\n"));
    yaml.push_str("    type: http\n");
    yaml.push_str("    listen: 127.0.0.1\n");
    yaml.push_str(&format!("    port: {}\n\n", req.return_listener_port));
    yaml.push_str("prepend-proxies:\n");
    yaml.push_str(&format!("  - name: '{MIHOMO_CAPTURE_PROXY_NAME}'\n"));
    yaml.push_str("    type: http\n");
    yaml.push_str("    server: 127.0.0.1\n");
    yaml.push_str(&format!("    port: {capture_port}\n\n"));
    yaml.push_str("prepend-proxy-groups:\n");
    yaml.push_str(&format!("  - name: '{switch_group}'\n"));
    yaml.push_str("    type: select\n");
    yaml.push_str("    proxies:\n");
    // Normal exit is intentionally first so closing MengDeck fails open without breaking traffic.
    yaml.push_str(&format!("      - '{fallback_proxy}'\n"));
    yaml.push_str(&format!("      - '{MIHOMO_CAPTURE_PROXY_NAME}'\n\n"));
    yaml.push_str("prepend-rules:\n");
    for rule in rules {
        yaml.push_str(&format!("  - '{rule}'\n"));
    }

    Ok(MihomoMergeResult {
        yaml,
        return_upstream_url,
        switch_group_name: switch_group,
        capture_proxy_name: MIHOMO_CAPTURE_PROXY_NAME.to_string(),
        exclude_filter_hint: MIHOMO_EXCLUDE_FILTER_HINT.to_string(),
    })
}

fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn controller_secret(vault: &KeyringVault) -> Option<String> {
    vault
        .resolve_secret_ref(&format!(
            "{MIHOMO_CONTROLLER_SECRET_SCOPE}/{MIHOMO_CONTROLLER_SECRET_KEY}"
        ))
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn build_controller_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|err| format!("Failed to build HTTP client: {err}"))
}

fn build_group_endpoint(base: &Url, group_name: &str) -> String {
    let base_trimmed = base.as_str().trim_end_matches('/');
    format!("{base_trimmed}/proxies/{}", encode_path_segment(group_name))
}

/// Probes a loopback Mihomo External Controller API for `group_name`.
pub async fn probe_controller(
    controller_url: &str,
    group_name: &str,
    vault: &KeyringVault,
) -> MihomoControllerProbeResult {
    let base = match validate_controller_url(controller_url) {
        Ok(u) => u,
        Err(err) => {
            return MihomoControllerProbeResult {
                reachable: false,
                group_found: false,
                current_proxy: None,
                available_proxies: Vec::new(),
                error: Some(err.message_en),
            };
        }
    };
    let safe_group = match validate_mihomo_token(group_name, "切换组名称", "Switch group name") {
        Ok(g) => g,
        Err(err) => {
            return MihomoControllerProbeResult {
                reachable: false,
                group_found: false,
                current_proxy: None,
                available_proxies: Vec::new(),
                error: Some(err.message_en),
            };
        }
    };
    let client = match build_controller_client() {
        Ok(c) => c,
        Err(err) => {
            return MihomoControllerProbeResult {
                reachable: false,
                group_found: false,
                current_proxy: None,
                available_proxies: Vec::new(),
                error: Some(err),
            };
        }
    };
    let url = build_group_endpoint(&base, &safe_group);
    let mut req = client.get(&url);
    if let Some(secret) = controller_secret(vault) {
        req = req.bearer_auth(secret);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            return MihomoControllerProbeResult {
                reachable: false,
                group_found: false,
                current_proxy: None,
                available_proxies: Vec::new(),
                error: Some(format!("Controller request failed: {err}")),
            };
        }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return MihomoControllerProbeResult {
            reachable: true,
            group_found: false,
            current_proxy: None,
            available_proxies: Vec::new(),
            error: Some(format!("Proxy group '{safe_group}' was not found")),
        };
    }
    if !status.is_success() {
        return MihomoControllerProbeResult {
            reachable: true,
            group_found: false,
            current_proxy: None,
            available_proxies: Vec::new(),
            error: Some(format!("Controller returned HTTP {}", status.as_u16())),
        };
    }
    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(err) => {
            return MihomoControllerProbeResult {
                reachable: true,
                group_found: true,
                current_proxy: None,
                available_proxies: Vec::new(),
                error: Some(format!("Invalid controller JSON response: {err}")),
            };
        }
    };
    let current_proxy = body
        .get("now")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let available_proxies = body
        .get("all")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    MihomoControllerProbeResult {
        reachable: true,
        group_found: true,
        current_proxy,
        available_proxies,
        error: None,
    }
}

/// Switches a loopback Mihomo `select` proxy group to `target_proxy`.
/// Never includes Keychain secrets in returned error messages.
pub async fn switch_controller_group(
    controller_url: &str,
    group_name: &str,
    target_proxy: &str,
    vault: &KeyringVault,
) -> Result<(), String> {
    let base = validate_controller_url(controller_url).map_err(|e| e.message_en)?;
    let safe_group = validate_mihomo_token(group_name, "切换组名称", "Switch group name")
        .map_err(|e| e.message_en)?;
    let safe_target = validate_mihomo_token(target_proxy, "目标代理名称", "Target proxy name")
        .map_err(|e| e.message_en)?;
    let client = build_controller_client()?;
    let url = build_group_endpoint(&base, &safe_group);
    let mut req = client
        .put(&url)
        .json(&serde_json::json!({ "name": safe_target }));
    if let Some(secret) = controller_secret(vault) {
        req = req.bearer_auth(secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|err| format!("Controller switch failed: {err}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Controller switch returned HTTP {}", status.as_u16()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::KeyringBackendMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn generate_mihomo_merge_yaml_produces_balanced_rules_and_switch_group() {
        let req = MihomoMergeRequest {
            domains: vec!["api.example.com".to_string(), "*.corp.dev".to_string()],
            process_names: vec!["curl".to_string()],
            ports: vec![443, 8443],
            return_listener_port: 17891,
            fallback_proxy_name: "DIRECT".to_string(),
            switch_group_name: "MengDeck-Switch".to_string(),
            block_quic_udp_443: true,
        };
        let res = generate_mihomo_merge_yaml(&req, 8888).expect("valid merge yaml");
        assert_eq!(res.return_upstream_url, "http://127.0.0.1:17891");
        assert_eq!(res.exclude_filter_hint, "^MengDeck-Capture$");
        assert!(res.yaml.contains("name: 'mengdeck-return'"));
        assert!(res.yaml.contains("port: 17891"));
        assert!(res.yaml.contains("name: 'MengDeck-Capture'"));
        assert!(res.yaml.contains("port: 8888"));
        assert!(res.yaml.contains("type: select"));
        assert!(res.yaml.contains("exclude-filter: '^MengDeck-Capture$'"));

        // Normal exit must appear before MengDeck-Capture (fail-open default).
        let fallback_idx = res.yaml.find("- 'DIRECT'").expect("fallback proxy present");
        let capture_idx = res
            .yaml
            .find("- 'MengDeck-Capture'")
            .expect("capture proxy present");
        assert!(fallback_idx < capture_idx);

        assert!(res.yaml.contains(
            "AND,((NOT,((IN-NAME,mengdeck-return))),(NETWORK,udp),(DST-PORT,443),(DOMAIN,api.example.com)),REJECT"
        ));
        assert!(res.yaml.contains(
            "AND,((NOT,((IN-NAME,mengdeck-return))),(NETWORK,udp),(DST-PORT,443),(DOMAIN-SUFFIX,corp.dev)),REJECT"
        ));
        assert!(res.yaml.contains(
            "AND,((NOT,((IN-NAME,mengdeck-return))),(NETWORK,tcp),(DST-PORT,8443),(PROCESS-NAME,curl)),MengDeck-Switch"
        ));

        for line in res.yaml.lines() {
            if line.trim_start().starts_with("- 'AND,") {
                assert!(has_balanced_parens(line), "unbalanced rule line: {line}");
            }
        }
    }

    #[test]
    fn generate_mihomo_merge_yaml_rejects_invalid_tokens_and_port_conflicts() {
        let base = MihomoMergeRequest {
            domains: vec!["api.example.com".to_string()],
            ..Default::default()
        };
        assert!(generate_mihomo_merge_yaml(&base, 17891).is_err());

        let self_fallback = MihomoMergeRequest {
            fallback_proxy_name: MIHOMO_CAPTURE_PROXY_NAME.to_string(),
            ..base.clone()
        };
        assert!(generate_mihomo_merge_yaml(&self_fallback, 8888).is_err());

        let injected_domain = MihomoMergeRequest {
            domains: vec!["api.example.com),DIRECT\n- MATCH,DIRECT".to_string()],
            ..base.clone()
        };
        assert!(generate_mihomo_merge_yaml(&injected_domain, 8888).is_err());

        let empty_selectors = MihomoMergeRequest::default();
        assert!(generate_mihomo_merge_yaml(&empty_selectors, 8888).is_err());

        let yaml_break_group = MihomoMergeRequest {
            switch_group_name: "Bad:Group".to_string(),
            ..base
        };
        assert!(generate_mihomo_merge_yaml(&yaml_break_group, 8888).is_err());
    }

    #[test]
    fn controller_url_validation_enforces_loopback_and_no_embedded_secret() {
        assert!(validate_controller_url("http://127.0.0.1:9097").is_ok());
        assert!(validate_controller_url("http://localhost:9097").is_ok());
        assert!(validate_controller_url("http://[::1]:9097").is_ok());
        assert!(validate_controller_url("https://127.0.0.1:9443").is_ok());

        assert!(validate_controller_url("http://example.com:9097").is_err());
        assert!(validate_controller_url("http://192.168.1.2:9097").is_err());
        assert!(validate_controller_url("http://user:secret@127.0.0.1:9097").is_err());
        assert!(validate_controller_url("ftp://127.0.0.1:9097").is_err());
    }

    #[tokio::test]
    async fn mihomo_controller_probe_and_switch_e2e_with_keychain_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = KeyringVault::new(dir.path().to_path_buf(), KeyringBackendMode::EncryptedFileOnly);
        vault
            .set_secret(
                MIHOMO_CONTROLLER_SECRET_SCOPE,
                MIHOMO_CONTROLLER_SECRET_KEY,
                "ctrl-super-secret",
            )
            .expect("store controller secret");

        let current = std::sync::Arc::new(std::sync::Mutex::new("DIRECT".to_string()));
        let auth_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock controller");
        let port = listener.local_addr().unwrap().port();
        let current_srv = std::sync::Arc::clone(&current);
        let auth_srv = std::sync::Arc::clone(&auth_seen);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let current_req = std::sync::Arc::clone(&current_srv);
                let auth_req = std::sync::Arc::clone(&auth_srv);
                tokio::spawn(async move {
                    let mut acc = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        acc.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&acc[..header_end]).to_string();
                    let content_len = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while acc.len() < header_end + content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        acc.extend_from_slice(&chunk[..n]);
                    }
                    let req = String::from_utf8_lossy(&acc).to_string();
                    let lower = req.to_ascii_lowercase();
                    if let Some(auth_line) = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    {
                        auth_req.lock().unwrap().push(auth_line.trim().to_string());
                    }
                    if !lower.contains("authorization: bearer ctrl-super-secret") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let first_line = req.lines().next().unwrap_or_default();
                    if first_line.starts_with("GET /proxies/MengDeck-Switch ") {
                        let now = current_req.lock().unwrap().clone();
                        let body = serde_json::json!({
                            "now": now,
                            "all": ["DIRECT", "MengDeck-Capture"]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("PUT /proxies/MengDeck-Switch ") {
                        let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("");
                        let parsed: serde_json::Value =
                            serde_json::from_str(body_part).unwrap_or_default();
                        if let Some(name) = parsed.get("name").and_then(|v| v.as_str()) {
                            *current_req.lock().unwrap() = name.to_string();
                        }
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let url = format!("http://127.0.0.1:{port}");
        let probed = probe_controller(&url, "MengDeck-Switch", &vault).await;
        assert!(probed.reachable);
        assert!(probed.group_found);
        assert_eq!(probed.current_proxy.as_deref(), Some("DIRECT"));
        assert_eq!(probed.available_proxies, vec!["DIRECT", "MengDeck-Capture"]);

        switch_controller_group(&url, "MengDeck-Switch", "MengDeck-Capture", &vault)
            .await
            .expect("switch to MengDeck-Capture");
        assert_eq!(*current.lock().unwrap(), "MengDeck-Capture");

        switch_controller_group(&url, "MengDeck-Switch", "DIRECT", &vault)
            .await
            .expect("restore DIRECT");
        assert_eq!(*current.lock().unwrap(), "DIRECT");

        {
            let headers = auth_seen.lock().unwrap();
            assert_eq!(headers.len(), 3);
            assert!(headers.iter().all(|h| {
                h.eq_ignore_ascii_case("authorization: Bearer ctrl-super-secret")
            }));
        }

        // Wrong secret must return HTTP 401 without echoing the secret value.
        vault
            .set_secret(
                MIHOMO_CONTROLLER_SECRET_SCOPE,
                MIHOMO_CONTROLLER_SECRET_KEY,
                "wrong-secret-value",
            )
            .expect("overwrite secret");
        let err = switch_controller_group(&url, "MengDeck-Switch", "MengDeck-Capture", &vault)
            .await
            .unwrap_err();
        assert!(err.contains("401"));
        assert!(!err.contains("wrong-secret-value"));

        srv.abort();
    }

    #[tokio::test]
    async fn istqb_mihomo_yaml_boundaries_and_options() {
        // Ports BVA: 16 pass, 17 and 0 rejected.
        let base = MihomoMergeRequest {
            domains: vec!["api.example.com".to_string()],
            ports: (1..=16).collect(),
            return_listener_port: 1024,
            ..Default::default()
        };
        assert!(generate_mihomo_merge_yaml(&base, 8888).is_ok());
        assert!(generate_mihomo_merge_yaml(
            &MihomoMergeRequest {
                return_listener_port: 65535,
                ports: (1..=17).collect(),
                ..base.clone()
            },
            8888
        )
        .is_err());
        assert!(generate_mihomo_merge_yaml(
            &MihomoMergeRequest {
                ports: vec![443, 0],
                ..base.clone()
            },
            8888
        )
        .is_err());
        assert!(generate_mihomo_merge_yaml(
            &MihomoMergeRequest {
                return_listener_port: 1023,
                ..base.clone()
            },
            8888
        )
        .is_err());
        assert!(generate_mihomo_merge_yaml(
            &MihomoMergeRequest {
                return_listener_port: 65535,
                ..base.clone()
            },
            8888
        )
        .is_ok());

        // Selector count BVA: 64 pass, 65 rejected.
        let s64 = MihomoMergeRequest {
            domains: (0..64).map(|i| format!("s{i}.example.com")).collect(),
            ports: vec![443],
            ..Default::default()
        };
        assert!(generate_mihomo_merge_yaml(&s64, 8888).is_ok());
        let mut s65 = s64;
        s65.domains.push("s64.example.com".to_string());
        assert!(generate_mihomo_merge_yaml(&s65, 8888).is_err());

        // block_quic_udp_443 = false emits zero UDP REJECT rules; spaced process name stays balanced.
        let no_quic = generate_mihomo_merge_yaml(
            &MihomoMergeRequest {
                domains: vec![],
                process_names: vec!["Google Chrome".to_string()],
                ports: vec![443],
                block_quic_udp_443: false,
                ..Default::default()
            },
            8888,
        )
        .unwrap();
        assert!(!no_quic.yaml.contains("NETWORK,udp"));
        assert!(no_quic.yaml.contains("(PROCESS-NAME,Google Chrome)"));
        for line in no_quic.yaml.lines() {
            if line.trim_start().starts_with("- 'AND,") {
                assert!(has_balanced_parens(line), "unbalanced rule: {line}");
            }
        }

        // Unsafe token rejections.
        for bad in ["-lead", "?ask", "a'b", "a\"b", "a\nb", "a,b", "a(b)"] {
            assert!(
                validate_mihomo_token(bad, "字段", "Field").is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Controller probe error handling on unreachable loopback port and 404 group.
        let dir = tempfile::tempdir().unwrap();
        let vault = KeyringVault::new(dir.path().to_path_buf(), KeyringBackendMode::EncryptedFileOnly);
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = unused.local_addr().unwrap().port();
        drop(unused);
        let dead_probe = probe_controller(&format!("http://127.0.0.1:{dead_port}"), "MengDeck-Switch", &vault).await;
        assert!(!dead_probe.reachable);
        assert!(!dead_probe.group_found);
        assert!(dead_probe.error.is_some());
    }

    #[test]
    fn deep_validate_controller_url_rejects_query_and_fragment() {
        for bad in [
            "http://127.0.0.1:9097?foo=1",
            "http://127.0.0.1:9097/api#section",
            "https://localhost:9097/?a=b#c",
        ] {
            let err = validate_controller_url(bad).unwrap_err();
            assert_eq!(err.code, "capture.invalid_mihomo_controller", "for {bad}");
        }
        assert!(validate_controller_url("http://127.0.0.1:9097/").is_ok());
    }
}
