//! Shared strongly-typed DTOs, settings validation, domain matching, and redaction helpers
//! for the desktop HTTP/HTTPS traffic capture subsystem.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DesktopHostError;

/// Default local listen port for the independent traffic capture proxy.
pub const DEFAULT_CAPTURE_PORT: u16 = 8888;
/// Default local bind address (loopback only for safety).
pub const DEFAULT_CAPTURE_BIND_HOST: &str = "127.0.0.1";
/// Default maximum entries kept in the frontend hot window.
pub const DEFAULT_MEMORY_WINDOW_LIMIT: usize = 2_000;
/// Default maximum entries retained in private SQLite WAL storage.
pub const DEFAULT_SQLITE_MAX_ENTRIES: usize = 10_000;
/// Default maximum bytes sampled per request/response body preview.
pub const DEFAULT_BODY_PREVIEW_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum body bytes buffered when suspended by a breakpoint.
pub const DEFAULT_BREAKPOINT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default timeout in seconds before a suspended breakpoint auto-skips upstream/client.
pub const DEFAULT_BREAKPOINT_TIMEOUT_SECS: u64 = 120;
/// Default OS proxy bypass domains to avoid interfering with local services.
pub const DEFAULT_BYPASS_DOMAINS: [&str; 4] = ["localhost", "127.0.0.1", "::1", "*.local"];

/// Sensitive HTTP headers redacted by default on export / Mock / cURL generation.
pub const SENSITIVE_HEADER_NAMES: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
];

/// Placeholder value replacing redacted sensitive headers.
pub const REDACTED_VALUE: &str = "<REDACTED>";

fn default_true() -> bool {
    true
}

fn default_loopback_host() -> String {
    DEFAULT_CAPTURE_BIND_HOST.to_string()
}

/// Local reverse-proxy capture listener forwarding straight to a configured target base URL
/// without modifying OS proxy settings or requiring client root CA installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseProxyRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_loopback_host")]
    pub listen_host: String,
    pub listen_port: u16,
    pub target_base_url: String,
    #[serde(default)]
    pub listen_tls: bool,
    #[serde(default)]
    pub tls_host: Option<String>,
}

/// Conditional upstream routing rule directing matching destination domains to a specific
/// upstream proxy (or directly when `proxy_url` is empty/`None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamRouteRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
}

/// HTTPS interception strategy for CONNECT tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsDecryptMode {
    /// Decrypt all HTTPS hosts except those matching `decrypt_blacklist`.
    #[default]
    All,
    /// Decrypt only HTTPS hosts matching `decrypt_whitelist`.
    Whitelist,
    /// Never decrypt HTTPS; forward all CONNECT tunnels transparently.
    HttpOnly,
}

/// Strategy for chaining outbound captured traffic through an upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyMode {
    /// Connect directly to destination servers.
    Direct,
    /// Automatically chain through the pre-existing OS proxy detected before takeover.
    #[default]
    AutoFollowOriginal,
    /// Forward through an explicitly configured upstream HTTP proxy URL.
    Manual,
}

/// Read-only trust state of the local SimMock root CA in the OS certificate store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaTrustState {
    #[default]
    NotExported,
    Untrusted,
    Trusted,
    Unknown,
}

/// TLS capture disposition for an individual captured entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsCaptureState {
    #[default]
    PlainHttp,
    MitmDecrypted,
    BypassTunnel,
    TlsFailed,
}

/// Network throttling preset applied by the proxy during forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrottleProfile {
    #[default]
    Off,
    Fast4g,
    Regular3g,
    Slow3g,
    HighLatency,
    Custom,
}

/// Returns `(latency_ms, download_kbps, upload_kbps)` derived from preset or custom fields.
#[must_use]
pub fn effective_throttle_params(settings: &CaptureSettings) -> (u64, u64, u64) {
    match settings.throttle_profile {
        ThrottleProfile::Off => (0, 0, 0),
        ThrottleProfile::Fast4g => (40, 4096, 1536),
        ThrottleProfile::Regular3g => (120, 750, 250),
        ThrottleProfile::Slow3g => (300, 250, 100),
        ThrottleProfile::HighLatency => (600, 0, 0),
        ThrottleProfile::Custom => (
            settings.throttle_latency_ms.min(10_000),
            settings.throttle_download_kbps,
            settings.throttle_upload_kbps,
        ),
    }
}

/// Scope deciding whether breakpoints intercept all traffic or only configured rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointScope {
    /// Intercept every request/response matching the active direction toggles (default).
    #[default]
    All,
    /// Intercept only requests/responses matching an enabled rule in `capture_breakpoints`.
    RulesOnly,
}

/// Interception stage for declarative breakpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptPhase {
    Request,
    Response,
}

/// Category of client source attributed to a captured proxy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAppKind {
    LocalApp,
    RemoteDevice,
    Replay,
    #[default]
    Unknown,
}

/// Target dimension for a sidebar pinned bookmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBookmarkKind {
    Host,
    App,
}

/// Persisted sidebar bookmark pinning a frequently inspected host or application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureBookmark {
    pub kind: CaptureBookmarkKind,
    pub key: String,
    pub label: String,
}

/// Persisted capture proxy configuration (single source of truth across popover and SettingsModal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CaptureSettings {
    pub port: u16,
    pub bind_host: String,
    pub auto_system_proxy: bool,
    #[serde(default)]
    pub takeover_system_socks_proxy: bool,
    pub capture_loopback: bool,
    pub upstream_proxy_mode: UpstreamProxyMode,
    pub manual_upstream_proxy: Option<String>,
    #[serde(default)]
    pub upstream_routing_rules: Vec<UpstreamRouteRule>,
    pub https_decrypt_mode: HttpsDecryptMode,
    pub decrypt_whitelist: Vec<String>,
    pub decrypt_blacklist: Vec<String>,
    pub bypass_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub always_bypass_upstream_for_local: bool,
    #[serde(default)]
    pub upstream_bypass_domains: Vec<String>,
    #[serde(default)]
    pub pac_whitelist_domains: Vec<String>,
    #[serde(default)]
    pub reverse_proxy_rules: Vec<ReverseProxyRule>,
    #[serde(default = "default_true")]
    pub strip_alt_svc_header: bool,
    #[serde(default)]
    pub capture_raw_tcp_preview: bool,
    pub allow_insecure_upstream: bool,
    #[serde(default = "default_true")]
    pub auto_bypass_https_when_ca_untrusted: bool,
    pub breakpoint_timeout_secs: u64,
    pub breakpoint_max_body_bytes: usize,
    pub replay_skip_breakpoints: bool,
    #[serde(default)]
    pub breakpoint_scope: BreakpointScope,
    #[serde(default)]
    pub breakpoint_skip_static_assets: bool,
    pub memory_window_limit: usize,
    pub sqlite_max_entries: usize,
    pub body_preview_max_bytes: usize,
    pub clear_on_exit: bool,
    pub redact_sensitive_on_export: bool,
    #[serde(default)]
    pub throttle_profile: ThrottleProfile,
    #[serde(default)]
    pub throttle_latency_ms: u64,
    #[serde(default)]
    pub throttle_download_kbps: u64,
    #[serde(default)]
    pub throttle_upload_kbps: u64,
    #[serde(default)]
    pub hidden_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub identify_client_app: bool,
    #[serde(default)]
    pub hidden_apps: Vec<String>,
    #[serde(default)]
    pub pinned_bookmarks: Vec<CaptureBookmark>,
    #[serde(default)]
    pub mihomo_controller_enabled: bool,
    #[serde(default)]
    pub mihomo_controller_url: Option<String>,
    #[serde(default = "default_mihomo_switch_group_setting")]
    pub mihomo_switch_group: String,
    #[serde(default = "default_mihomo_capture_proxy_setting")]
    pub mihomo_capture_proxy_name: String,
    #[serde(default = "default_mihomo_fallback_proxy_setting")]
    pub mihomo_fallback_proxy_name: String,
}

fn default_mihomo_switch_group_setting() -> String {
    crate::capture::mihomo::MIHOMO_SWITCH_GROUP_NAME.to_string()
}

fn default_mihomo_capture_proxy_setting() -> String {
    crate::capture::mihomo::MIHOMO_CAPTURE_PROXY_NAME.to_string()
}

fn default_mihomo_fallback_proxy_setting() -> String {
    "DIRECT".to_string()
}

impl Default for CaptureSettings {
    fn default() -> Self {
        Self {
            port: DEFAULT_CAPTURE_PORT,
            bind_host: DEFAULT_CAPTURE_BIND_HOST.to_string(),
            auto_system_proxy: false,
            takeover_system_socks_proxy: false,
            capture_loopback: false,
            upstream_proxy_mode: UpstreamProxyMode::AutoFollowOriginal,
            manual_upstream_proxy: None,
            upstream_routing_rules: Vec::new(),
            https_decrypt_mode: HttpsDecryptMode::All,
            decrypt_whitelist: Vec::new(),
            decrypt_blacklist: Vec::new(),
            bypass_domains: DEFAULT_BYPASS_DOMAINS.iter().map(|s| (*s).to_string()).collect(),
            always_bypass_upstream_for_local: true,
            upstream_bypass_domains: Vec::new(),
            pac_whitelist_domains: Vec::new(),
            reverse_proxy_rules: Vec::new(),
            strip_alt_svc_header: true,
            capture_raw_tcp_preview: false,
            allow_insecure_upstream: false,
            auto_bypass_https_when_ca_untrusted: true,
            breakpoint_timeout_secs: DEFAULT_BREAKPOINT_TIMEOUT_SECS,
            breakpoint_max_body_bytes: DEFAULT_BREAKPOINT_MAX_BODY_BYTES,
            replay_skip_breakpoints: true,
            breakpoint_scope: BreakpointScope::All,
            breakpoint_skip_static_assets: false,
            memory_window_limit: DEFAULT_MEMORY_WINDOW_LIMIT,
            sqlite_max_entries: DEFAULT_SQLITE_MAX_ENTRIES,
            body_preview_max_bytes: DEFAULT_BODY_PREVIEW_MAX_BYTES,
            clear_on_exit: false,
            redact_sensitive_on_export: true,
            throttle_profile: ThrottleProfile::Off,
            throttle_latency_ms: 0,
            throttle_download_kbps: 0,
            throttle_upload_kbps: 0,
            hidden_hosts: Vec::new(),
            identify_client_app: true,
            hidden_apps: Vec::new(),
            pinned_bookmarks: Vec::new(),
            mihomo_controller_enabled: false,
            mihomo_controller_url: None,
            mihomo_switch_group: default_mihomo_switch_group_setting(),
            mihomo_capture_proxy_name: default_mihomo_capture_proxy_setting(),
            mihomo_fallback_proxy_name: default_mihomo_fallback_proxy_setting(),
        }
    }
}

impl CaptureSettings {
    /// Validates numeric bounds, port safety, and manual upstream proxy URL syntax.
    pub fn validate(&self) -> Result<(), DesktopHostError> {
        if self.port < 1024 {
            return Err(DesktopHostError::new(
                "capture.invalid_port",
                format!("抓包监听端口必须在 1024–65535 之间，当前值：{}", self.port),
                format!("Capture proxy port must be between 1024 and 65535, got {}", self.port),
            ));
        }

        let bind_trimmed = self.bind_host.trim();
        if bind_trimmed.is_empty() {
            return Err(DesktopHostError::new(
                "capture.invalid_bind_host",
                "抓包监听地址不能为空",
                "Capture bind host must not be empty",
            ));
        }
        let bind_unbracketed = bind_trimmed.trim_matches(|c| c == '[' || c == ']');
        if !bind_trimmed.eq_ignore_ascii_case("localhost")
            && bind_unbracketed.parse::<std::net::IpAddr>().is_err()
        {
            return Err(DesktopHostError::new(
                "capture.invalid_bind_host",
                format!("抓包监听地址必须是有效的 IP 地址或 localhost，当前值：{bind_trimmed}"),
                format!(
                    "Capture bind host must be a valid IP address or localhost, got {bind_trimmed}"
                ),
            ));
        }

        for entry in &self.bypass_domains {
            let trimmed = entry.trim();
            let has_bad_char = trimmed.chars().any(|ch| {
                ch.is_control()
                    || ch.is_whitespace()
                    || matches!(ch, '\'' | '"' | '\\' | ';')
            });
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.eq_ignore_ascii_case("empty")
                || has_bad_char
            {
                return Err(DesktopHostError::new(
                    "capture.invalid_bypass_domain",
                    format!("绕过代理域名规则非法：{entry}"),
                    format!("Invalid proxy bypass domain pattern: {entry}"),
                ));
            }
        }

        if self.upstream_bypass_domains.len() > 200 {
            return Err(DesktopHostError::new(
                "capture.invalid_upstream_bypass_domain",
                "上游绕行域名规则最多保留 200 项",
                "Upstream bypass domain list supports at most 200 entries",
            ));
        }
        for entry in &self.upstream_bypass_domains {
            let trimmed = entry.trim();
            let has_bad_char = trimmed.chars().any(|ch| {
                ch.is_control()
                    || ch.is_whitespace()
                    || matches!(ch, '\'' | '"' | '\\' | ';')
            });
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.eq_ignore_ascii_case("empty")
                || has_bad_char
            {
                return Err(DesktopHostError::new(
                    "capture.invalid_upstream_bypass_domain",
                    format!("上游绕行域名规则非法：{entry}"),
                    format!("Invalid upstream bypass domain pattern: {entry}"),
                ));
            }
        }

        if self.pac_whitelist_domains.len() > 200 {
            return Err(DesktopHostError::new(
                "capture.invalid_pac_whitelist",
                "PAC 白名单域名最多保留 200 项",
                "PAC whitelist supports at most 200 entries",
            ));
        }
        for entry in &self.pac_whitelist_domains {
            let trimmed = entry.trim();
            let has_bad_char = trimmed.chars().any(|ch| {
                ch.is_control()
                    || ch.is_whitespace()
                    || matches!(ch, '\'' | '"' | '\\' | ';')
            });
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.eq_ignore_ascii_case("empty")
                || has_bad_char
            {
                return Err(DesktopHostError::new(
                    "capture.invalid_pac_whitelist",
                    format!("PAC 白名单域名规则非法：{entry}"),
                    format!("Invalid PAC whitelist domain pattern: {entry}"),
                ));
            }
        }

        if self.reverse_proxy_rules.len() > 20 {
            return Err(DesktopHostError::new(
                "capture.invalid_reverse_proxy",
                "反向代理抓包规则最多配置 20 条",
                "At most 20 reverse proxy capture rules are supported",
            ));
        }
        let mut seen_rev_ports = std::collections::BTreeSet::new();
        for rule in &self.reverse_proxy_rules {
            if rule.id.trim().is_empty() || rule.name.trim().is_empty() {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    "反向代理规则 ID 和名称不能为空",
                    "Reverse proxy rule id and name must not be empty",
                ));
            }
            let rhost = rule.listen_host.trim();
            let rhost_unbracketed = rhost.trim_matches(|c| c == '[' || c == ']');
            if rhost.is_empty()
                || (!rhost.eq_ignore_ascii_case("localhost")
                    && rhost_unbracketed.parse::<std::net::IpAddr>().is_err())
            {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    format!("反向代理监听地址无效：{rhost}"),
                    format!("Invalid reverse proxy listen host: {rhost}"),
                ));
            }
            if rule.listen_port < 1024 {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    format!("反向代理端口必须在 1024–65535 之间，当前值：{}", rule.listen_port),
                    format!(
                        "Reverse proxy port must be between 1024 and 65535, got {}",
                        rule.listen_port
                    ),
                ));
            }
            if rule.enabled {
                if rule.listen_port == self.port {
                    return Err(DesktopHostError::new(
                        "capture.invalid_reverse_proxy",
                        format!(
                            "反向代理端口 :{} 不能与抓包主端口相同",
                            rule.listen_port
                        ),
                        format!(
                            "Reverse proxy port :{} must differ from the main capture port",
                            rule.listen_port
                        ),
                    ));
                }
                if !seen_rev_ports.insert(rule.listen_port) {
                    return Err(DesktopHostError::new(
                        "capture.invalid_reverse_proxy",
                        format!("反向代理端口 :{} 存在重复启用规则", rule.listen_port),
                        format!("Duplicate enabled reverse proxy port :{}", rule.listen_port),
                    ));
                }
            }
            let parsed_target = Url::parse(rule.target_base_url.trim()).map_err(|err| {
                DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    format!("反向代理目标地址无效：{err}"),
                    format!("Invalid reverse proxy target URL: {err}"),
                )
            })?;
            if !matches!(parsed_target.scheme(), "http" | "https")
                || parsed_target.host_str().is_none()
            {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    "反向代理目标地址仅支持带主机名的 http:// 或 https:// URL",
                    "Reverse proxy target URL must use http:// or https:// with a valid host",
                ));
            }
            if !parsed_target.username().is_empty() || parsed_target.password().is_some() {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    "反向代理目标地址禁止嵌入账号密码",
                    "Reverse proxy target URL must not embed credentials",
                ));
            }
            let target_host_unbracketed = parsed_target
                .host_str()
                .unwrap_or_default()
                .trim_matches(|c| c == '[' || c == ']');
            let target_port = parsed_target
                .port_or_known_default()
                .unwrap_or(if parsed_target.scheme() == "https" { 443 } else { 80 });
            let target_is_loopback = target_host_unbracketed.eq_ignore_ascii_case("localhost")
                || target_host_unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            let listen_is_loopback_or_any = rhost_unbracketed.eq_ignore_ascii_case("localhost")
                || rhost_unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
            let hosts_collide = target_host_unbracketed.eq_ignore_ascii_case(rhost_unbracketed)
                || (target_is_loopback && listen_is_loopback_or_any);
            if target_port == rule.listen_port && hosts_collide {
                return Err(DesktopHostError::new(
                    "capture.invalid_reverse_proxy",
                    format!(
                        "反向代理目标端口 :{} 不能指向自身监听地址",
                        rule.listen_port
                    ),
                    format!(
                        "Reverse proxy target port :{} must not point back to its own listener",
                        rule.listen_port
                    ),
                ));
            }
            if let Some(tls_host) = rule.tls_host.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                if tls_host.len() > 253
                    || tls_host
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
                {
                    return Err(DesktopHostError::new(
                        "capture.invalid_reverse_proxy",
                        format!("反向代理证书域名无效：{tls_host}"),
                        format!("Invalid reverse proxy TLS hostname: {tls_host}"),
                    ));
                }
            }
        }

        if self.upstream_routing_rules.len() > 50 {
            return Err(DesktopHostError::new(
                "capture.invalid_upstream_route",
                "多上游分流规则最多配置 50 条",
                "At most 50 upstream routing rules are supported",
            ));
        }
        for rule in &self.upstream_routing_rules {
            if rule.id.trim().is_empty() || rule.name.trim().is_empty() {
                return Err(DesktopHostError::new(
                    "capture.invalid_upstream_route",
                    "上游分流规则 ID 和名称不能为空",
                    "Upstream routing rule id and name must not be empty",
                ));
            }
            if rule.domains.is_empty() || rule.domains.len() > 50 {
                return Err(DesktopHostError::new(
                    "capture.invalid_upstream_route",
                    format!("上游分流规则「{}」需包含 1–50 个域名模式", rule.name),
                    format!(
                        "Upstream routing rule '{}' must contain 1–50 domain patterns",
                        rule.name
                    ),
                ));
            }
            for pat in &rule.domains {
                let p = pat.trim();
                if p.is_empty()
                    || p.chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
                {
                    return Err(DesktopHostError::new(
                        "capture.invalid_upstream_route",
                        format!("上游分流规则域名无效：{pat}"),
                        format!("Invalid upstream routing domain pattern: {pat}"),
                    ));
                }
            }
            if let Some(proxy_raw) = rule
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_upstream_proxy_url(proxy_raw, self.port)?;
            }
        }

        if !(15..=600).contains(&self.breakpoint_timeout_secs) {
            return Err(DesktopHostError::new(
                "capture.invalid_timeout",
                "断点挂起超时时间必须在 15–600 秒之间",
                "Breakpoint timeout must be between 15 and 600 seconds",
            ));
        }

        if !(64 * 1024..=16 * 1024 * 1024).contains(&self.breakpoint_max_body_bytes) {
            return Err(DesktopHostError::new(
                "capture.invalid_buffer_limit",
                "断点单 Body 最大缓冲必须在 64 KB–16 MB 之间",
                "Breakpoint max body buffer must be between 64 KB and 16 MB",
            ));
        }

        if !(100..=20_000).contains(&self.memory_window_limit) {
            return Err(DesktopHostError::new(
                "capture.invalid_window_limit",
                "内存热窗条数上限必须在 100–20000 之间",
                "Memory window limit must be between 100 and 20000",
            ));
        }

        if !(500..=200_000).contains(&self.sqlite_max_entries) {
            return Err(DesktopHostError::new(
                "capture.invalid_sqlite_limit",
                "SQLite 保留条数上限必须在 500–200000 之间",
                "SQLite retention limit must be between 500 and 200000",
            ));
        }

        if !(64 * 1024..=16 * 1024 * 1024).contains(&self.body_preview_max_bytes) {
            return Err(DesktopHostError::new(
                "capture.invalid_preview_limit",
                "单条 Body 预览上限必须在 64 KB–16 MB 之间",
                "Body preview limit must be between 64 KB and 16 MB",
            ));
        }

        if self.hidden_apps.len() > 200 {
            return Err(DesktopHostError::new(
                "capture.invalid_hidden_app",
                "已隐藏应用列表最多保留 200 项",
                "Hidden apps list supports at most 200 entries",
            ));
        }
        for entry in &self.hidden_apps {
            if entry.trim().is_empty() {
                return Err(DesktopHostError::new(
                    "capture.invalid_hidden_app",
                    "已隐藏应用标识不能为空",
                    "Hidden app identifier must not be empty",
                ));
            }
        }
        if self.pinned_bookmarks.len() > 100 {
            return Err(DesktopHostError::new(
                "capture.invalid_bookmark",
                "书签最多保留 100 项",
                "Pinned bookmarks list supports at most 100 entries",
            ));
        }
        for bm in &self.pinned_bookmarks {
            if bm.key.trim().is_empty() || bm.label.trim().is_empty() {
                return Err(DesktopHostError::new(
                    "capture.invalid_bookmark",
                    "书签标识与名称不能为空",
                    "Bookmark key and label must not be empty",
                ));
            }
        }

        if self.upstream_proxy_mode == UpstreamProxyMode::Manual {
            let raw = self.manual_upstream_proxy.as_deref().unwrap_or("").trim();
            if raw.is_empty() {
                return Err(DesktopHostError::new(
                    "capture.invalid_upstream_proxy",
                    "手动上游代理模式必须填写有效的 HTTP 代理地址",
                    "Manual upstream proxy mode requires a valid HTTP proxy URL",
                ));
            }
            validate_upstream_proxy_url(raw, self.port)?;
        }

        let ctrl_url_trimmed = self
            .mihomo_controller_url
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        if self.mihomo_controller_enabled || !ctrl_url_trimmed.is_empty() {
            crate::capture::mihomo::validate_controller_url(ctrl_url_trimmed)?;
            let switch_group = crate::capture::mihomo::validate_mihomo_token(
                &self.mihomo_switch_group,
                "Mihomo 切换组名称",
                "Mihomo switch group name",
            )?;
            let capture_proxy = crate::capture::mihomo::validate_mihomo_token(
                &self.mihomo_capture_proxy_name,
                "Mihomo 抓包代理名称",
                "Mihomo capture proxy name",
            )?;
            let fallback_proxy = crate::capture::mihomo::validate_mihomo_token(
                &self.mihomo_fallback_proxy_name,
                "Mihomo 默认出口名称",
                "Mihomo fallback proxy name",
            )?;
            if capture_proxy == fallback_proxy {
                return Err(DesktopHostError::new(
                    "capture.invalid_mihomo_config",
                    format!("Mihomo 切换组「{switch_group}」的抓包代理与默认出口名称不能相同"),
                    format!("Mihomo switch group '{switch_group}' capture proxy and fallback proxy must differ"),
                ));
            }
        }

        Ok(())
    }
}

/// Category of reversible capture-list mutation stored in the in-memory undo stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureUndoActionKind {
    ClearAll,
    DeleteEntries,
    DeleteByHost,
    DeleteByApp,
}

/// Lightweight metadata describing the top undo or redo capture action (no body blobs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureUndoMeta {
    #[serde(default)]
    pub step_id: u64,
    pub action_kind: CaptureUndoActionKind,
    pub affected_count: usize,
    pub host: Option<String>,
}

/// Result returned by `capture_undo_entries` and `capture_redo_entries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureUndoResult {
    pub performed: bool,
    #[serde(default)]
    pub step_id: Option<u64>,
    pub action_kind: Option<CaptureUndoActionKind>,
    pub affected_count: usize,
    pub host: Option<String>,
    pub entries: Vec<CaptureEntrySummary>,
    pub total_captured: u64,
    pub can_undo: bool,
    pub can_redo: bool,
    pub next_undo: Option<CaptureUndoMeta>,
    pub next_redo: Option<CaptureUndoMeta>,
}

/// Candidate local HTTP/mixed proxy port discovered during TUN override auto-probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedLocalProxyCandidate {
    pub url: String,
    pub port: u16,
    pub label: String,
    pub protocol: String,
}

/// Live status snapshot emitted to the frontend StatusBar, ActivityRail, tray, and menus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStatus {
    pub running: bool,
    pub port: u16,
    pub bind_host: String,
    pub recording_paused: bool,
    pub system_proxy_enabled: bool,
    pub active_upstream_proxy: Option<String>,
    #[serde(default)]
    pub upstream_proxy_error: Option<String>,
    pub breakpoints_enabled: bool,
    pub intercept_request_enabled: bool,
    pub intercept_response_enabled: bool,
    pub breakpoint_scope: BreakpointScope,
    pub pending_intercept_count: usize,
    pub stale_proxy_snapshot: Option<SysProxySnapshot>,
    pub total_captured: u64,
    pub dropped_samples: u64,
    pub ca_trust_state: CaTrustState,
    pub https_mitm_active: bool,
    pub sys_proxy_override_interface: Option<String>,
    #[serde(default)]
    pub tun_detected_upstream_candidates: Vec<DetectedLocalProxyCandidate>,
    #[serde(default)]
    pub proxy_restore_skipped_reason: Option<String>,
    #[serde(default)]
    pub detected_os_pac_url: Option<String>,
    #[serde(default)]
    pub active_reverse_proxy_ports: Vec<u16>,
    #[serde(default)]
    pub reverse_proxy_errors: BTreeMap<String, String>,
    #[serde(default)]
    pub mihomo_controller_active: bool,
    #[serde(default)]
    pub mihomo_controller_error: Option<String>,
    #[serde(default)]
    pub can_undo: bool,
    #[serde(default)]
    pub can_redo: bool,
    #[serde(default)]
    pub next_undo: Option<CaptureUndoMeta>,
    #[serde(default)]
    pub next_redo: Option<CaptureUndoMeta>,
}

/// Result of probing TCP reachability of a candidate or active upstream proxy URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyProbeResult {
    pub proxy_url: Option<String>,
    pub reachable: bool,
    pub error: Option<String>,
}

/// Five-segment request timing breakdown (milliseconds).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaptureTiming {
    pub dns_ms: f64,
    pub tcp_ms: f64,
    pub tls_ms: f64,
    pub ttfb_ms: f64,
    pub download_ms: f64,
    pub total_ms: f64,
}

/// Lightweight summary row pushed in throttled IPC batches (`capture://entry-batch`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureEntrySummary {
    pub id: String,
    pub seq_no: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query_string: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub resource_type: String,
    pub tls_state: TlsCaptureState,
    pub is_replay: bool,
    pub intercepted_phase: Option<InterceptPhase>,
    pub error_code: Option<String>,
    pub request_size: u64,
    pub response_size: u64,
    pub duration_ms: f64,
    pub started_at_ms: i64,
    pub req_truncated: bool,
    pub resp_truncated: bool,
    pub is_binary: bool,
    #[serde(default)]
    pub matched_rule: Option<String>,
    #[serde(default)]
    pub ws_frame_count: usize,
    #[serde(default)]
    pub client_app_id: Option<String>,
    #[serde(default)]
    pub client_app_name: Option<String>,
    #[serde(default)]
    pub client_pid: Option<u32>,
    #[serde(default)]
    pub client_app_kind: ClientAppKind,
    #[serde(default)]
    pub outbound_route: Option<String>,
}

/// Decoded RFC 6455 WebSocket frame recorded passively for inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedWsFrame {
    pub seq: u64,
    pub direction: String,
    pub opcode: String,
    pub payload_preview: String,
    pub size_bytes: usize,
    pub is_base64: bool,
    pub truncated: bool,
    pub timestamp_ms: i64,
}

/// Full captured entry detail loaded lazily when a row is selected in the inspector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureEntryDetail {
    pub summary: CaptureEntrySummary,
    pub reason: String,
    pub protocol: String,
    pub client_addr: String,
    pub remote_ip: String,
    pub upstream_proxy_used: Option<String>,
    pub timing: CaptureTiming,
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
    pub request_body_preview: String,
    pub response_body_preview: String,
    pub request_body_is_base64: bool,
    pub response_body_is_base64: bool,
    pub error_message: Option<String>,
    #[serde(default)]
    pub ws_frames: Vec<CapturedWsFrame>,
}

/// Persistence record bundling detail and raw sampled preview blobs for SQLite WAL writes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureEntryRecord {
    pub detail: CaptureEntryDetail,
    pub request_body_blob: Vec<u8>,
    pub response_body_blob: Vec<u8>,
}

/// Multi-dimensional filter criteria for listing captured entries from SQLite.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CaptureListFilter {
    pub keyword: Option<String>,
    pub is_regex: bool,
    pub search_body: bool,
    pub protocols: Vec<String>,
    pub resource_types: Vec<String>,
    pub methods: Vec<String>,
    pub status_groups: Vec<String>,
    pub host_focus: Option<String>,
    #[serde(default)]
    pub app_focus: Option<String>,
    pub only_replayed: bool,
    pub only_intercepted: bool,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Declarative pure-Rust breakpoint rule (zero JS sandbox).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureBreakpointRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub url_pattern: String,
    pub is_regex: bool,
    #[serde(default)]
    pub methods: Vec<String>,
    pub break_request: bool,
    pub break_response: bool,
    #[serde(default)]
    pub status_filter: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
}

/// Live pending intercepted request or response suspended waiting for user resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub intercept_id: String,
    pub entry_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub phase: InterceptPhase,
    pub method: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub reason: String,
    pub headers: BTreeMap<String, String>,
    pub body_text: String,
    pub is_binary: bool,
    pub created_at_ms: i64,
    pub timeout_secs: u64,
}

/// User action for resolving a suspended breakpoint item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptAction {
    /// Apply edited fields and continue forwarding to upstream or client.
    Execute,
    /// Resume forwarding with original unmodified bytes.
    Skip,
    /// Skip upstream completely and return a synthetic response to the client (request phase only).
    MockReply,
    /// Terminate the connection immediately without forwarding.
    Abort,
}

/// Resolution payload submitted by the breakpoint editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptResolution {
    pub action: InterceptAction,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub body_text: Option<String>,
    #[serde(default)]
    pub body_is_base64: bool,
}

/// Persisted snapshot of the original OS system proxy configuration prior to takeover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysProxySnapshot {
    pub id: String,
    pub platform: String,
    pub service_or_scope: String,
    pub original_state_json: String,
    pub captured_port: u16,
    pub upstream_proxy_url: Option<String>,
    pub active: bool,
    pub created_at_utc: String,
}

/// Public metadata for the local ECDSA P-256 MITM root CA (never contains private key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaInfo {
    pub subject: String,
    pub fingerprint_sha256: String,
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub cert_path: String,
    pub exported: bool,
    pub trust_state: CaTrustState,
    #[serde(default)]
    pub spki_sha256_base64: String,
}

/// LAN discovery info returned for mobile QR capture setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureLanInfo {
    pub lan_ips: Vec<String>,
    pub port: u16,
    pub bind_host: String,
    pub lan_enabled: bool,
    pub cert_page_url: String,
    pub cert_download_url: String,
}

/// Non-blocking automatic rewrite rule category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteRuleKind {
    MapLocalMock,
    MapLocalFile,
    MapRemote,
    Rewrite,
}

/// Single declarative rewrite transformation action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RewriteAction {
    SetRequestHeader { key: String, value: String },
    RemoveRequestHeader { key: String },
    SetQueryParam { key: String, value: String },
    RemoveQueryParam { key: String },
    SetResponseHeader { key: String, value: String },
    RemoveResponseHeader { key: String },
    ReplaceRequestBody { search: String, replacement: String, is_regex: bool },
    ReplaceResponseBody { search: String, replacement: String, is_regex: bool },
    SetResponseStatus { status_code: u16 },
}

/// Persisted declarative non-blocking rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRewriteRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub kind: RewriteRuleKind,
    pub url_pattern: String,
    pub is_regex: bool,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub local_file_path: Option<String>,
    #[serde(default)]
    pub mock_port: Option<u16>,
    #[serde(default)]
    pub mock_path_override: Option<String>,
    #[serde(default)]
    pub actions: Vec<RewriteAction>,
    #[serde(default)]
    pub sort_order: i32,
}

/// Request options for batch/advanced replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayAdvancedRequest {
    pub entry_id: String,
    pub count: usize,
    pub concurrency: usize,
    pub interval_ms: u64,
    pub skip_breakpoints: bool,
    #[serde(default)]
    pub per_worker: bool,
}

/// Aggregated summary of an advanced replay batch execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayAdvancedReport {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub entry_ids: Vec<String>,
    #[serde(default)]
    pub cancelled: bool,
}

/// Real-time progress payload emitted during batch/advanced replay execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayProgressEvent {
    pub run_id: String,
    pub entry_id: String,
    pub total: usize,
    pub completed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub running: bool,
    pub cancelled: bool,
}

/// Validates an upstream proxy URL (`http`/`https`/`socks5`/`socks5h`), forbidding embedded
/// credentials and self-loop references back to MengDeck's capture port.
pub fn validate_upstream_proxy_url(raw: &str, own_port: u16) -> Result<(), DesktopHostError> {
    let parsed = Url::parse(raw.trim()).map_err(|err| {
        DesktopHostError::new(
            "capture.invalid_upstream_proxy",
            format!("上游代理地址格式无效：{err}"),
            format!("Invalid upstream proxy URL: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h")
        || parsed.host_str().is_none()
    {
        return Err(DesktopHostError::new(
            "capture.invalid_upstream_proxy",
            "上游代理地址仅支持带主机名的 http://、https://、socks5:// 或 socks5h:// URL",
            "Upstream proxy URL must use http://, https://, socks5://, or socks5h:// with a valid host",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopHostError::new(
            "capture.upstream_secret_in_url",
            "上游代理地址禁止直接嵌入账号密码，请使用系统钥匙串保存凭据",
            "Do not embed credentials directly in the upstream proxy URL; store them in the OS keychain",
        ));
    }
    if let Some(raw_host) = parsed.host_str() {
        let unbracketed = raw_host
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        let is_loopback = unbracketed == "localhost"
            || unbracketed
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback() || ip.is_unspecified())
                .unwrap_or(false);
        let default_port = if matches!(parsed.scheme(), "socks5" | "socks5h") {
            1080
        } else if parsed.scheme() == "https" {
            443
        } else {
            80
        };
        let target_port = parsed.port_or_known_default().unwrap_or(default_port);
        if is_loopback && target_port == own_port {
            return Err(DesktopHostError::new(
                "capture.upstream_self_port",
                format!(
                    "手动上游代理不能指向 MengDeck 抓包自身监听端口（:{own_port}），否则会造成代理自循环"
                ),
                format!(
                    "Manual upstream proxy cannot point to MengDeck's own capture port (:{own_port}), which would cause a proxy loop"
                ),
            ));
        }
    }
    Ok(())
}

/// Evaluates conditional domain-to-upstream routing rules in priority order.
/// Returns:
/// - `Some(None)` if an enabled rule explicitly directs `host` to `DIRECT`;
/// - `Some(Some(proxy_url))` if an enabled rule routes `host` to `proxy_url`;
/// - `None` if no enabled rule matched `host`.
#[must_use]
pub fn resolve_upstream_route_for_host(
    host: &str,
    settings: &CaptureSettings,
) -> Option<Option<String>> {
    for rule in &settings.upstream_routing_rules {
        if !rule.enabled {
            continue;
        }
        if rule.domains.iter().any(|p| matches_domain_pattern(host, p)) {
            let trimmed = rule
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return Some(trimmed);
        }
    }
    None
}

/// Statically extracts candidate upstream proxy endpoints from PAC text without executing JS.
#[must_use]
pub fn extract_pac_proxy_candidates(
    pac_text: &str,
    own_port: u16,
) -> Vec<DetectedLocalProxyCandidate> {
    use std::collections::BTreeSet;
    let Ok(re) = regex::Regex::new(
        r"(?i)\b(PROXY|HTTP|HTTPS|SOCKS5|SOCKS4|SOCKS)\s+([a-zA-Z0-9._\-\[\]:]+):(\d{1,5})\b",
    ) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for caps in re.captures_iter(pac_text) {
        let Some(kind_m) = caps.get(1) else {
            continue;
        };
        let Some(host_m) = caps.get(2) else {
            continue;
        };
        let Some(port_m) = caps.get(3) else {
            continue;
        };
        let Ok(port) = port_m.as_str().parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let raw_host = host_m.as_str().trim_matches(|c| c == '[' || c == ']');
        if raw_host.is_empty() {
            continue;
        }
        let is_loopback = raw_host.eq_ignore_ascii_case("localhost")
            || raw_host
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback() || ip.is_unspecified())
                .unwrap_or(false);
        if is_loopback && port == own_port {
            continue;
        }
        let host_fmt = if raw_host.contains(':') {
            format!("[{raw_host}]")
        } else {
            raw_host.to_string()
        };
        let kind_upper = kind_m.as_str().to_ascii_uppercase();
        let (scheme, protocol) = match kind_upper.as_str() {
            "HTTPS" => ("https", "https"),
            "SOCKS5" | "SOCKS4" | "SOCKS" => ("socks5", "socks5"),
            _ => ("http", "http"),
        };
        let url = format!("{scheme}://{host_fmt}:{port}");
        if seen.insert(url.clone()) {
            out.push(DetectedLocalProxyCandidate {
                url,
                port,
                label: format!("PAC ({kind_upper} {host_fmt}:{port})"),
                protocol: protocol.to_string(),
            });
            if out.len() >= 20 {
                break;
            }
        }
    }
    out
}

/// Normalizes a hostname for case-insensitive matching (strips optional brackets/port).
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[1..end].to_string();
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, port)) = trimmed.split_once(':') {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                return host.trim_end_matches('.').to_string();
            }
        }
    }
    trimmed.trim_end_matches('.').to_string()
}

/// Normalizes a `host` or `host:port` decrypt pattern while preserving an explicit `:port` suffix
/// (including bracketed IPv6 literals such as `[::1]:8443`).
#[must_use]
pub fn normalize_host_port_pattern(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip_part, tail)) = rest.split_once(']') {
            if let Some(port_str) = tail.strip_prefix(':') {
                let port_trimmed = port_str.trim();
                if let Ok(pat_port) = port_trimmed.parse::<u16>() {
                    let ip_norm = normalize_host(ip_part);
                    if !ip_norm.is_empty() {
                        return format!("[{ip_norm}]:{pat_port}");
                    }
                }
            }
            return normalize_host(ip_part);
        }
    }
    if let Some((host_part, port_str)) = trimmed.rsplit_once(':') {
        if !host_part.contains(':') {
            let port_trimmed = port_str.trim();
            if let Ok(pat_port) = port_trimmed.parse::<u16>() {
                let host_norm = normalize_host(host_part);
                if !host_norm.is_empty() {
                    return format!("{host_norm}:{pat_port}");
                }
            }
        }
    }
    normalize_host(&trimmed)
}

/// Matches a hostname against an exact domain or leading wildcard pattern (e.g. `*.example.com`).
#[must_use]
pub fn matches_domain_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_host(host);
    let p = normalize_host(pattern);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        return h == suffix || h.ends_with(&format!(".{suffix}"));
    }
    h == p
}

/// Returns `true` when `host` identifies a loopback, link-local, RFC1918 private, IPv6 ULA/link-local,
/// unspecified, `localhost`, `*.localhost`, or `*.local` destination.
#[must_use]
pub fn is_local_or_private_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "localhost" || trimmed.ends_with(".localhost") || trimmed.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return mapped.is_loopback()
                        || mapped.is_private()
                        || mapped.is_link_local()
                        || mapped.is_unspecified();
                }
                let seg0 = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (seg0 & 0xfe00) == 0xfc00
                    || (seg0 & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

/// Returns `true` when outbound traffic for `host` should bypass the configured upstream proxy.
#[must_use]
pub fn should_bypass_upstream_proxy(host: &str, settings: &CaptureSettings) -> bool {
    if settings.always_bypass_upstream_for_local && is_local_or_private_host(host) {
        return true;
    }
    settings
        .upstream_bypass_domains
        .iter()
        .any(|pattern| matches_domain_pattern(host, pattern))
}

/// Matches a `host` + `port` against a decrypt pattern supporting optional `:port` suffix
/// (e.g. `api.example.com:8443`, `*.example.com:443`, `[::1]:8443`, or portless `example.com`).
#[must_use]
pub fn matches_host_port_pattern(host: &str, port: u16, pattern: &str) -> bool {
    let raw = pattern.trim();
    if raw.is_empty() {
        return false;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((ip_part, tail)) = rest.split_once(']') {
            if let Some(port_str) = tail.strip_prefix(':') {
                if let Ok(pat_port) = port_str.trim().parse::<u16>() {
                    return port == pat_port && matches_domain_pattern(host, ip_part);
                }
                return false;
            }
            return matches_domain_pattern(host, ip_part);
        }
    }
    if let Some((host_part, port_str)) = raw.rsplit_once(':') {
        // Avoid mis-parsing bare IPv6 literals without brackets as host:port.
        if !host_part.contains(':') {
            if let Ok(pat_port) = port_str.trim().parse::<u16>() {
                return port == pat_port && matches_domain_pattern(host, host_part);
            }
        }
    }
    matches_domain_pattern(host, raw)
}

/// Generates a dynamic `FindProxyForURL(url, host)` PAC script routing only
/// `pac_whitelist_domains` (or all non-bypassed hosts when empty) through MengDeck.
#[must_use]
pub fn generate_pac_script(
    proxy_host: &str,
    proxy_port: u16,
    settings: &CaptureSettings,
    fallback_upstream: Option<&str>,
) -> String {
    let fallback_directive = fallback_upstream
        .and_then(|raw| Url::parse(raw.trim()).ok())
        .and_then(|parsed| {
            let host = parsed.host_str()?;
            let host_fmt = if host.contains(':') {
                format!("[{}]", host.trim_matches(|c| c == '[' || c == ']'))
            } else {
                host.to_string()
            };
            match parsed.scheme() {
                "http" | "https" => {
                    let port = parsed
                        .port_or_known_default()
                        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
                    Some(format!("PROXY {host_fmt}:{port}; DIRECT"))
                }
                "socks5" | "socks5h" => {
                    let port = parsed.port_or_known_default().unwrap_or(1080);
                    Some(format!("SOCKS5 {host_fmt}:{port}; DIRECT"))
                }
                _ => None,
            }
        })
        .unwrap_or_else(|| "DIRECT".to_string());

    let host_clean = proxy_host.trim().trim_matches(|c| c == '[' || c == ']');
    let proxy_addr = if host_clean.contains(':') {
        format!("[{host_clean}]:{proxy_port}")
    } else {
        format!("{host_clean}:{proxy_port}")
    };
    let bypass_json =
        serde_json::to_string(&effective_bypass_domains(settings)).unwrap_or_else(|_| "[]".to_string());
    let whitelist_json =
        serde_json::to_string(&settings.pac_whitelist_domains).unwrap_or_else(|_| "[]".to_string());
    let fallback_json = serde_json::to_string(&fallback_directive)
        .unwrap_or_else(|_| "\"DIRECT\"".to_string());
    let capture_json = serde_json::to_string(&format!("PROXY {proxy_addr}; {fallback_directive}"))
        .unwrap_or_else(|_| format!("\"PROXY 127.0.0.1:{proxy_port}; DIRECT\""));

    format!(
        "function matchDomain(host, pattern) {{\n\
  var h = String(host || '').toLowerCase();\n\
  var p = String(pattern || '').toLowerCase().trim();\n\
  if (!h || !p) return false;\n\
  if (p === '*') return true;\n\
  if (p.indexOf('*.') === 0) {{\n\
    var suffix = p.slice(2);\n\
    return suffix.length > 0 && (h === suffix || h.slice(-suffix.length - 1) === '.' + suffix);\n\
  }}\n\
  return h === p;\n\
}}\n\
function FindProxyForURL(url, host) {{\n\
  var bypass = {bypass_json};\n\
  var whitelist = {whitelist_json};\n\
  var fallback = {fallback_json};\n\
  var capture = {capture_json};\n\
  for (var i = 0; i < bypass.length; i++) {{\n\
    if (matchDomain(host, bypass[i])) return 'DIRECT';\n\
  }}\n\
  if (whitelist.length > 0) {{\n\
    for (var j = 0; j < whitelist.length; j++) {{\n\
      if (matchDomain(host, whitelist[j])) return capture;\n\
    }}\n\
    return fallback;\n\
  }}\n\
  return capture;\n\
}}\n"
    )
}

/// Evaluates whether an HTTPS/TLS tunnel target `host:port` should be decrypted (MITM) or bypassed.
#[must_use]
pub fn should_decrypt_host_port(host: &str, port: u16, settings: &CaptureSettings) -> bool {
    match settings.https_decrypt_mode {
        HttpsDecryptMode::HttpOnly => false,
        HttpsDecryptMode::Whitelist => settings
            .decrypt_whitelist
            .iter()
            .any(|pattern| matches_host_port_pattern(host, port, pattern)),
        HttpsDecryptMode::All => !settings
            .decrypt_blacklist
            .iter()
            .any(|pattern| matches_host_port_pattern(host, port, pattern)),
    }
}

/// Evaluates whether an HTTPS CONNECT target host should be decrypted (MITM) or bypassed.
#[must_use]
pub fn should_decrypt_host(host: &str, settings: &CaptureSettings) -> bool {
    should_decrypt_host_port(host, 443, settings)
}

/// Returns the effective OS proxy bypass domain list, stripping loopback entries when
/// `capture_loopback` is enabled so local dev servers and API traffic enter the capture proxy.
#[must_use]
pub fn effective_bypass_domains(settings: &CaptureSettings) -> Vec<String> {
    if !settings.capture_loopback {
        return settings.bypass_domains.clone();
    }
    settings
        .bypass_domains
        .iter()
        .filter(|entry| {
            let norm = entry.trim().to_ascii_lowercase();
            !matches!(norm.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]")
        })
        .cloned()
        .collect()
}

/// Normalizes historical or alias `resource_type` tokens to the canonical DevTools-style enum.
///
/// Canonical values:
/// `xhr`, `doc`, `css`, `js`, `font`, `img`, `media`, `manifest`, `ws`, `sse`, `wasm`, `tunnel`, `other`.
#[must_use]
pub fn canonicalize_resource_type(raw: &str, content_type: &str) -> &'static str {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "xhr" | "fetch" | "fetch/xhr" | "json" | "xml" | "form" => "xhr",
        "doc" | "document" | "html" => "doc",
        "css" | "stylesheet" => "css",
        "js" | "script" => "js",
        "font" => "font",
        "img" | "image" => "img",
        "media" => "media",
        "manifest" => "manifest",
        "ws" | "websocket" => "ws",
        "sse" | "eventsource" => "sse",
        "wasm" => "wasm",
        "tunnel" => "tunnel",
        "" | "other" => {
            if content_type.trim().eq_ignore_ascii_case("tunnel") {
                "tunnel"
            } else {
                "other"
            }
        }
        "bin" => "other",
        _ => "other",
    }
}

/// Expands a canonical or legacy `resource_type` filter token to all matching stored values
/// so SQLite queries stay backward-compatible with previously recorded rows.
#[must_use]
pub fn expand_resource_type_filter_tokens(raw: &str) -> Vec<&'static str> {
    match canonicalize_resource_type(raw, "") {
        "xhr" => vec!["xhr", "fetch", "fetch/xhr", "json", "xml", "form"],
        "doc" => vec!["doc", "document", "html"],
        "js" => vec!["js", "script"],
        "css" => vec!["css", "stylesheet"],
        "img" => vec!["img", "image"],
        "ws" => vec!["ws", "websocket"],
        "sse" => vec!["sse", "eventsource"],
        "other" => vec!["other", "bin"],
        other => vec![other],
    }
}

fn lookup_req_header_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Classifies a capture entry into a DevTools-style resource type using request intent first
/// (`Sec-Fetch-Dest`, `X-Requested-With`, protocol/extension), then response MIME and API heuristics.
#[must_use]
pub fn classify_resource_type_with_context(
    method: &str,
    path: &str,
    request_headers: &BTreeMap<String, String>,
    content_type: &str,
) -> String {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let path_clean = path.split('#').next().unwrap_or(path);
    let path_lower = path_clean
        .split('?')
        .next()
        .unwrap_or(path_clean)
        .to_ascii_lowercase();

    // 1. Protocol & high-specificity types (must precede `Sec-Fetch-Dest: empty`).
    if ct.contains("event-stream") {
        return "sse".to_string();
    }
    if ct == "websocket" {
        return "ws".to_string();
    }
    if ct == "tunnel" || method.eq_ignore_ascii_case("CONNECT") {
        return "tunnel".to_string();
    }
    if ct == "application/wasm" || path_lower.ends_with(".wasm") {
        return "wasm".to_string();
    }
    if ct == "application/manifest+json"
        || path_lower.ends_with(".webmanifest")
        || path_lower.ends_with("/manifest.json")
        || path_lower == "manifest.json"
    {
        return "manifest".to_string();
    }

    // 2. Browser Fetch Metadata (`Sec-Fetch-Dest`).
    if let Some(dest) = lookup_req_header_ci(request_headers, "sec-fetch-dest") {
        match dest.to_ascii_lowercase().as_str() {
            "empty" => {
                if lookup_req_header_ci(request_headers, "accept")
                    .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"))
                {
                    return "sse".to_string();
                }
                return "xhr".to_string();
            }
            "document" | "iframe" | "frame" | "fencedframe" | "embed" | "object" => {
                return "doc".to_string();
            }
            "style" => return "css".to_string(),
            "script" | "worker" | "sharedworker" | "serviceworker" | "xslt" => {
                return "js".to_string();
            }
            "image" => return "img".to_string(),
            "font" => return "font".to_string(),
            "audio" | "video" | "track" => return "media".to_string(),
            "manifest" => return "manifest".to_string(),
            _ => {}
        }
    }

    // 3. Legacy XHR indicator header.
    if lookup_req_header_ci(request_headers, "x-requested-with")
        .is_some_and(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
    {
        return "xhr".to_string();
    }

    // 4. Response Content-Type (non-browser clients & plain HTTP without Fetch Metadata).
    if ct.contains("json") {
        return "xhr".to_string();
    }
    if ct.contains("html") || ct.contains("xhtml") {
        return "doc".to_string();
    }
    if ct.contains("javascript") || ct.contains("ecmascript") {
        return "js".to_string();
    }
    if ct.contains("css") {
        return "css".to_string();
    }
    if ct.starts_with("image/") {
        return "img".to_string();
    }
    if ct.starts_with("font/")
        || ct.contains("font-woff")
        || ct.contains("fontobject")
        || ct.contains("truetype")
        || ct.contains("opentype")
        || ct == "application/font-sfnt"
    {
        return "font".to_string();
    }
    if ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.contains("mpegurl")
        || ct.contains("dash+xml")
    {
        return "media".to_string();
    }
    if ct.contains("xml") {
        return "xhr".to_string();
    }
    if ct.contains("x-www-form-urlencoded")
        || ct.contains("multipart/form-data")
        || ct.contains("grpc")
        || ct.contains("protobuf")
    {
        return "xhr".to_string();
    }

    // 5. Path extension fallback (handles 304/204/missing Content-Type).
    if path_lower.ends_with(".js") || path_lower.ends_with(".mjs") || path_lower.ends_with(".cjs") {
        return "js".to_string();
    }
    if path_lower.ends_with(".css") {
        return "css".to_string();
    }
    if path_lower.ends_with(".png")
        || path_lower.ends_with(".jpg")
        || path_lower.ends_with(".jpeg")
        || path_lower.ends_with(".gif")
        || path_lower.ends_with(".webp")
        || path_lower.ends_with(".svg")
        || path_lower.ends_with(".ico")
        || path_lower.ends_with(".avif")
        || path_lower.ends_with(".bmp")
    {
        return "img".to_string();
    }
    if path_lower.ends_with(".woff2")
        || path_lower.ends_with(".woff")
        || path_lower.ends_with(".ttf")
        || path_lower.ends_with(".otf")
        || path_lower.ends_with(".eot")
    {
        return "font".to_string();
    }
    if path_lower.ends_with(".mp4")
        || path_lower.ends_with(".webm")
        || path_lower.ends_with(".mov")
        || path_lower.ends_with(".m4v")
        || path_lower.ends_with(".mp3")
        || path_lower.ends_with(".wav")
        || path_lower.ends_with(".ogg")
        || path_lower.ends_with(".m4a")
        || path_lower.ends_with(".flac")
        || path_lower.ends_with(".aac")
        || path_lower.ends_with(".m3u8")
        || path_lower.ends_with(".mpd")
    {
        return "media".to_string();
    }
    if path_lower.ends_with(".html") || path_lower.ends_with(".htm") {
        return "doc".to_string();
    }
    if path_lower.ends_with(".json") {
        return "xhr".to_string();
    }

    // 6. Request-side API heuristics (only when response Content-Type is empty or text/plain).
    if ct.is_empty() || ct == "text/plain" {
        if let Some(accept) = lookup_req_header_ci(request_headers, "accept") {
            let accept_lower = accept.to_ascii_lowercase();
            if accept_lower.contains("text/event-stream") {
                return "sse".to_string();
            }
            if accept_lower.contains("application/json") && !accept_lower.contains("text/html") {
                return "xhr".to_string();
            }
        }
        if let Some(req_ct) = lookup_req_header_ci(request_headers, "content-type") {
            let req_ct_lower = req_ct.to_ascii_lowercase();
            if req_ct_lower.contains("json")
                || req_ct_lower.contains("xml")
                || req_ct_lower.contains("x-www-form-urlencoded")
                || req_ct_lower.contains("multipart/form-data")
                || req_ct_lower.contains("graphql")
                || req_ct_lower.contains("protobuf")
                || req_ct_lower.contains("grpc")
            {
                return "xhr".to_string();
            }
        }
        let method_upper = method.to_ascii_uppercase();
        if matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            return "xhr".to_string();
        }
        if method_upper == "OPTIONS"
            && (lookup_req_header_ci(request_headers, "origin").is_some()
                || lookup_req_header_ci(request_headers, "access-control-request-method").is_some())
        {
            return "xhr".to_string();
        }
    }

    "other".to_string()
}

/// Classifies a compact DevTools-style resource type token from `Content-Type` header and request path.
#[must_use]
pub fn classify_resource_type(content_type: &str, path: &str) -> String {
    classify_resource_type_with_context("GET", path, &BTreeMap::new(), content_type)
}

/// Returns a copy of `headers` with sensitive authentication/cookie values replaced by `<REDACTED>`.
#[must_use]
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            let is_sensitive = SENSITIVE_HEADER_NAMES.contains(&lower.as_str())
                || lower.contains("secret")
                || lower.contains("token")
                || lower.contains("password")
                || lower.contains("passwd")
                || lower.contains("api-key")
                || lower.contains("api_key")
                || lower.contains("apikey")
                || lower.contains("credential")
                || lower.contains("private-key")
                || lower.contains("private_key")
                || lower.contains("session")
                || lower.contains("authenticate");
            if is_sensitive {
                (k.clone(), REDACTED_VALUE.to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "key" | "sig" | "auth" | "jwt")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("access_token")
        || lower.contains("refresh_token")
        || lower.contains("signature")
        || lower.contains("session")
        || lower.contains("credential")
        || lower.contains("jwt")
}

/// Redacts sensitive query parameter values in a raw query string (without leading `?`).
#[must_use]
pub fn redact_query_string_secrets(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if is_sensitive_query_key(&k) {
            ser.append_pair(&k, REDACTED_VALUE);
        } else {
            ser.append_pair(&k, &v);
        }
    }
    ser.finish()
}

/// Redacts sensitive query parameter values inside a full or relative URL string.
#[must_use]
pub fn redact_url_query_secrets(raw_url: &str) -> String {
    let (without_hash, hash) = match raw_url.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (raw_url, None),
    };
    let Some((base, query)) = without_hash.split_once('?') else {
        return raw_url.to_string();
    };
    let redacted_query = redact_query_string_secrets(query);
    match hash {
        Some(frag) => format!("{base}?{redacted_query}#{frag}"),
        None => format!("{base}?{redacted_query}"),
    }
}

/// Common high-sensitivity or certificate-pinning domains suggested for optional bypass import.
#[must_use]
pub fn suggested_pinning_domains() -> Vec<&'static str> {
    vec![
        "*.apple.com",
        "*.icloud.com",
        "*.mzstatic.com",
        "*.windowsupdate.com",
        "*.digicert.com",
        "*.ocsp.apple.com",
        "*.gvt1.com",
        "*.accounts.google.com",
        "*.bankofchina.com",
        "*.icbc.com.cn",
        "*.cmbchina.com",
        "*.alipay.com",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_wildcard_matching_and_normalization() {
        assert_eq!(normalize_host("API.Example.COM:443"), "api.example.com");
        assert_eq!(normalize_host("[::1]:8888"), "::1");
        assert!(matches_domain_pattern("api.example.com", "*.example.com"));
        assert!(matches_domain_pattern("example.com", "*.example.com"));
        assert!(matches_domain_pattern("API.EXAMPLE.COM:443", "*.example.com"));
        assert!(!matches_domain_pattern("notexample.com", "*.example.com"));
        assert!(matches_domain_pattern("foo.bar", "FOO.BAR"));
        assert!(!matches_domain_pattern("sub.foo.bar", "foo.bar"));
    }

    #[test]
    fn should_decrypt_respects_all_whitelist_and_http_only_modes() {
        let mut settings = CaptureSettings {
            decrypt_blacklist: vec!["*.apple.com".to_string()],
            ..Default::default()
        };
        assert!(should_decrypt_host("api.example.com", &settings));
        assert!(!should_decrypt_host("push.apple.com", &settings));

        settings.https_decrypt_mode = HttpsDecryptMode::Whitelist;
        settings.decrypt_whitelist = vec!["*.internal.test".to_string()];
        assert!(should_decrypt_host("gw.internal.test", &settings));
        assert!(!should_decrypt_host("api.example.com", &settings));

        settings.https_decrypt_mode = HttpsDecryptMode::HttpOnly;
        assert!(!should_decrypt_host("gw.internal.test", &settings));
    }

    #[test]
    fn settings_validation_rejects_bad_ports_and_embedded_proxy_secrets() {
        let ok = CaptureSettings::default();
        assert!(ok.validate().is_ok());

        let mut bad_port = ok.clone();
        bad_port.port = 80;
        assert_eq!(bad_port.validate().unwrap_err().code, "capture.invalid_port");

        let mut bad_timeout = ok.clone();
        bad_timeout.breakpoint_timeout_secs = 5;
        assert_eq!(
            bad_timeout.validate().unwrap_err().code,
            "capture.invalid_timeout"
        );

        let mut secret_url = ok;
        secret_url.upstream_proxy_mode = UpstreamProxyMode::Manual;
        secret_url.manual_upstream_proxy = Some("http://user:pass@127.0.0.1:7890".to_string());
        assert_eq!(
            secret_url.validate().unwrap_err().code,
            "capture.upstream_secret_in_url"
        );
    }

    #[test]
    fn redacts_sensitive_headers_case_insensitively() {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret-jwt".to_string());
        headers.insert("Cookie".to_string(), "sid=abc".to_string());
        headers.insert("X-Custom-Token".to_string(), "tok_123".to_string());
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let redacted = redact_headers(&headers);
        assert_eq!(redacted.get("Authorization").unwrap(), REDACTED_VALUE);
        assert_eq!(redacted.get("Cookie").unwrap(), REDACTED_VALUE);
        assert_eq!(redacted.get("X-Custom-Token").unwrap(), REDACTED_VALUE);
        assert_eq!(
            redacted.get("Content-Type").unwrap(),
            "application/json"
        );
    }

    #[test]
    fn effective_bypass_domains_strips_loopback_when_enabled() {
        let mut settings = CaptureSettings::default();
        assert!(settings.auto_bypass_https_when_ca_untrusted);
        assert!(effective_bypass_domains(&settings).iter().any(|d| d == "localhost"));
        assert!(effective_bypass_domains(&settings).iter().any(|d| d == "127.0.0.1"));

        settings.capture_loopback = true;
        let effective = effective_bypass_domains(&settings);
        assert!(!effective.iter().any(|d| d == "localhost" || d == "127.0.0.1" || d == "::1"));
        assert!(effective.iter().any(|d| d == "*.local"));

        let legacy_json = serde_json::json!({
            "port": 8888,
            "bind_host": "127.0.0.1",
            "auto_system_proxy": false,
            "capture_loopback": false,
            "upstream_proxy_mode": "auto_follow_original",
            "manual_upstream_proxy": null,
            "https_decrypt_mode": "all",
            "decrypt_whitelist": [],
            "decrypt_blacklist": [],
            "bypass_domains": ["localhost", "127.0.0.1"],
            "allow_insecure_upstream": false,
            "breakpoint_timeout_secs": 120,
            "breakpoint_max_body_bytes": 4194304,
            "replay_skip_breakpoints": true,
            "memory_window_limit": 2000,
            "sqlite_max_entries": 10000,
            "body_preview_max_bytes": 2097152,
            "clear_on_exit": false,
            "redact_sensitive_on_export": true
        });
        let deserialized: CaptureSettings = serde_json::from_value(legacy_json).unwrap();
        assert!(deserialized.auto_bypass_https_when_ca_untrusted);
        assert_eq!(deserialized.breakpoint_scope, BreakpointScope::All);
        assert!(!deserialized.breakpoint_skip_static_assets);
    }

    #[test]
    fn validates_bind_host_bypass_domains_and_redacts_query_secrets() {
        let mut settings = CaptureSettings {
            bind_host: "0.0.0.0".to_string(),
            ..Default::default()
        };
        assert!(settings.validate().is_ok());
        settings.bind_host = "::1".to_string();
        assert!(settings.validate().is_ok());
        settings.bind_host = "localhost".to_string();
        assert!(settings.validate().is_ok());
        settings.bind_host = "not-an-ip.example.com".to_string();
        assert_eq!(settings.validate().unwrap_err().code, "capture.invalid_bind_host");

        settings.bind_host = "127.0.0.1".to_string();
        for bad in ["-evil", "Empty", "a;b", "a'b", "a\\b", "a b"] {
            settings.bypass_domains = vec![bad.to_string()];
            assert_eq!(
                settings.validate().unwrap_err().code,
                "capture.invalid_bypass_domain",
                "expected invalid bypass domain for {bad}"
            );
        }

        let mut hdrs = BTreeMap::new();
        hdrs.insert("X-API_KEY".to_string(), "k".to_string());
        hdrs.insert("X-User-Session".to_string(), "s".to_string());
        hdrs.insert("WWW-Authenticate".to_string(), "Bearer realm".to_string());
        hdrs.insert("X-Private-Key".to_string(), "p".to_string());
        hdrs.insert("X-Passwd".to_string(), "pw".to_string());
        hdrs.insert("X-Credential".to_string(), "c".to_string());
        let red = redact_headers(&hdrs);
        assert!(red.values().all(|v| v == REDACTED_VALUE));

        let url = "https://api.example.com/cb?page=1&access_token=abc&sig=xyz&name=ok#frag";
        let red_url = redact_url_query_secrets(url);
        assert!(red_url.contains("page=1"));
        assert!(red_url.contains("name=ok"));
        assert!(!red_url.contains("abc"));
        assert!(!red_url.contains("xyz"));
        assert!(red_url.ends_with("#frag"));
    }

    #[test]
    fn manual_upstream_proxy_rejects_own_capture_port() {
        let mut settings = CaptureSettings {
            port: 8888,
            upstream_proxy_mode: UpstreamProxyMode::Manual,
            manual_upstream_proxy: Some("http://127.0.0.1:8888".to_string()),
            ..Default::default()
        };
        assert_eq!(
            settings.validate().unwrap_err().code,
            "capture.upstream_self_port"
        );

        settings.manual_upstream_proxy = Some("http://localhost:8888".to_string());
        assert_eq!(
            settings.validate().unwrap_err().code,
            "capture.upstream_self_port"
        );

        settings.manual_upstream_proxy = Some("http://[::1]:8888".to_string());
        assert_eq!(
            settings.validate().unwrap_err().code,
            "capture.upstream_self_port"
        );

        settings.manual_upstream_proxy = Some("http://127.0.0.1:7890".to_string());
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn classify_resource_type_follows_devtools_intent_and_fallbacks() {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("Sec-Fetch-Dest".to_string(), "empty".to_string());
        assert_eq!(
            classify_resource_type_with_context("GET", "/api/user", &hdrs, "text/plain"),
            "xhr"
        );
        // EventSource sends `Sec-Fetch-Dest: empty` too — SSE must take precedence.
        assert_eq!(
            classify_resource_type_with_context(
                "GET",
                "/events",
                &hdrs,
                "text/event-stream; charset=utf-8"
            ),
            "sse"
        );
        let mut sse_accept = hdrs.clone();
        sse_accept.insert("Accept".to_string(), "text/event-stream".to_string());
        assert_eq!(
            classify_resource_type_with_context("GET", "/stream", &sse_accept, ""),
            "sse"
        );
        // Wasm & Manifest must precede `Sec-Fetch-Dest: empty`.
        assert_eq!(
            classify_resource_type_with_context("GET", "/app/core.wasm", &hdrs, "application/wasm"),
            "wasm"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/manifest.json", &hdrs, "application/json"),
            "manifest"
        );
        assert_eq!(
            classify_resource_type_with_context(
                "GET",
                "/site.webmanifest",
                &hdrs,
                "application/manifest+json"
            ),
            "manifest"
        );

        for (dest, expected) in [
            ("document", "doc"),
            ("iframe", "doc"),
            ("style", "css"),
            ("script", "js"),
            ("worker", "js"),
            ("image", "img"),
            ("font", "font"),
            ("audio", "media"),
            ("video", "media"),
            ("manifest", "manifest"),
        ] {
            let mut h = BTreeMap::new();
            h.insert("sec-fetch-dest".to_string(), dest.to_string());
            assert_eq!(
                classify_resource_type_with_context("GET", "/res", &h, ""),
                expected,
                "Sec-Fetch-Dest={dest}"
            );
        }

        // Legacy XHR header.
        let mut xrw = BTreeMap::new();
        xrw.insert("X-Requested-With".to_string(), "XMLHttpRequest".to_string());
        assert_eq!(
            classify_resource_type_with_context("GET", "/legacy", &xrw, "text/html"),
            "xhr"
        );

        // Non-browser MIME & extension fallbacks.
        let empty = BTreeMap::new();
        assert_eq!(
            classify_resource_type_with_context("CONNECT", "/", &empty, ""),
            "tunnel"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/", &empty, "tunnel"),
            "tunnel"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/ws", &empty, "websocket"),
            "ws"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/a", &empty, "application/json"),
            "xhr"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/v.mp4", &empty, "video/mp4"),
            "media"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/s.mp3", &empty, "audio/mpeg"),
            "media"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/p.png", &empty, "image/png"),
            "img"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/f.woff2", &empty, ""),
            "font"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/f", &empty, "font/woff2"),
            "font"
        );
        assert_eq!(
            classify_resource_type_with_context("GET", "/doc.pdf", &empty, "application/pdf"),
            "other"
        );
        assert_eq!(
            classify_resource_type_with_context("POST", "/save", &empty, ""),
            "xhr"
        );

        let mut preflight = BTreeMap::new();
        preflight.insert("Origin".to_string(), "https://app.test".to_string());
        assert_eq!(
            classify_resource_type_with_context("OPTIONS", "/api/items", &preflight, ""),
            "xhr"
        );
        assert_eq!(
            classify_resource_type_with_context("OPTIONS", "/api/items", &empty, ""),
            "other"
        );

        // Canonicalization and filter token expansion.
        assert_eq!(canonicalize_resource_type("json", "application/json"), "xhr");
        assert_eq!(canonicalize_resource_type("xml", "application/xml"), "xhr");
        assert_eq!(canonicalize_resource_type("form", ""), "xhr");
        assert_eq!(canonicalize_resource_type("html", "text/html"), "doc");
        assert_eq!(canonicalize_resource_type("image", "image/png"), "img");
        assert_eq!(
            canonicalize_resource_type("bin", "application/octet-stream"),
            "other"
        );
        assert_eq!(canonicalize_resource_type("other", "tunnel"), "tunnel");
        assert_eq!(canonicalize_resource_type("other", "text/plain"), "other");
        assert_eq!(
            expand_resource_type_filter_tokens("json"),
            vec!["xhr", "fetch", "fetch/xhr", "json", "xml", "form"]
        );
        assert_eq!(
            expand_resource_type_filter_tokens("doc"),
            vec!["doc", "document", "html"]
        );
        assert_eq!(expand_resource_type_filter_tokens("font"), vec!["font"]);
    }

    #[test]
    fn local_or_private_host_and_upstream_bypass_validation() {
        for local in [
            "localhost",
            "api.localhost",
            "printer.local",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "[::1]",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_local_or_private_host(local), "expected local/private: {local}");
        }

        for public in [
            "example.com",
            "8.8.8.8",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_local_or_private_host(public), "expected public: {public}");
        }

        // Backwards-compatible serde defaults for pre-existing settings JSON.
        let legacy: CaptureSettings = serde_json::from_str("{}").unwrap();
        assert!(legacy.always_bypass_upstream_for_local);
        assert!(legacy.strip_alt_svc_header);
        assert!(legacy.upstream_bypass_domains.is_empty());

        let mut settings = CaptureSettings {
            always_bypass_upstream_for_local: true,
            upstream_bypass_domains: vec!["*.corp.internal".to_string()],
            ..Default::default()
        };
        assert!(should_bypass_upstream_proxy("127.0.0.1", &settings));
        assert!(should_bypass_upstream_proxy("auth.corp.internal", &settings));
        assert!(!should_bypass_upstream_proxy("api.example.com", &settings));

        settings.always_bypass_upstream_for_local = false;
        assert!(!should_bypass_upstream_proxy("127.0.0.1", &settings));
        assert!(should_bypass_upstream_proxy("auth.corp.internal", &settings));

        settings.upstream_bypass_domains = vec!["bad domain".to_string()];
        assert_eq!(
            settings.validate().unwrap_err().code,
            "capture.invalid_upstream_bypass_domain"
        );
        settings.upstream_bypass_domains = (0..201).map(|i| format!("d{i}.internal")).collect();
        assert_eq!(
            settings.validate().unwrap_err().code,
            "capture.invalid_upstream_bypass_domain"
        );
    }

    #[test]
    fn host_port_decrypt_patterns_and_socks5_upstream_validation() {
        assert!(matches_host_port_pattern("api.example.com", 8443, "api.example.com:8443"));
        assert!(!matches_host_port_pattern("api.example.com", 443, "api.example.com:8443"));
        assert!(matches_host_port_pattern("sub.example.com", 443, "*.example.com:443"));
        assert!(!matches_host_port_pattern("sub.example.com", 8443, "*.example.com:443"));
        assert!(matches_host_port_pattern("::1", 8443, "[::1]:8443"));
        assert!(!matches_host_port_pattern("::1", 443, "[::1]:8443"));
        assert!(matches_host_port_pattern("api.example.com", 9443, "api.example.com"));

        let wl = CaptureSettings {
            https_decrypt_mode: HttpsDecryptMode::Whitelist,
            decrypt_whitelist: vec!["api.example.com:8443".to_string()],
            ..Default::default()
        };
        assert!(should_decrypt_host_port("api.example.com", 8443, &wl));
        assert!(!should_decrypt_host_port("api.example.com", 443, &wl));

        let mut s = CaptureSettings {
            upstream_proxy_mode: UpstreamProxyMode::Manual,
            manual_upstream_proxy: Some("socks5://127.0.0.1:7890".to_string()),
            ..Default::default()
        };
        assert!(s.validate().is_ok());
        s.manual_upstream_proxy = Some("socks5h://127.0.0.1:7890".to_string());
        assert!(s.validate().is_ok());
        s.manual_upstream_proxy = Some("socks5://user:pass@127.0.0.1:7890".to_string());
        assert_eq!(s.validate().unwrap_err().code, "capture.upstream_secret_in_url");
        s.manual_upstream_proxy = Some("socks5://127.0.0.1:8888".to_string());
        assert_eq!(s.validate().unwrap_err().code, "capture.upstream_self_port");
    }

    #[test]
    fn generate_pac_script_handles_whitelist_bypass_and_fallbacks() {
        let mut settings = CaptureSettings {
            pac_whitelist_domains: vec!["api.example.com".to_string(), "*.dev.local".to_string()],
            bypass_domains: vec!["internal.corp".to_string()],
            ..Default::default()
        };
        let pac = generate_pac_script(
            "127.0.0.1",
            8888,
            &settings,
            Some("socks5://127.0.0.1:7890"),
        );
        assert!(pac.contains("function FindProxyForURL(url, host)"));
        assert!(pac.contains("\"PROXY 127.0.0.1:8888; SOCKS5 127.0.0.1:7890; DIRECT\""));
        assert!(pac.contains("\"SOCKS5 127.0.0.1:7890; DIRECT\""));
        assert!(pac.contains("\"api.example.com\""));
        assert!(pac.contains("\"*.dev.local\""));
        assert!(pac.contains("\"internal.corp\""));

        settings.pac_whitelist_domains.clear();
        let pac_http = generate_pac_script(
            "127.0.0.1",
            9999,
            &settings,
            Some("http://127.0.0.1:7897"),
        );
        assert!(pac_http.contains("\"PROXY 127.0.0.1:9999; PROXY 127.0.0.1:7897; DIRECT\""));

        let pac_direct = generate_pac_script("127.0.0.1", 8888, &settings, None);
        assert!(pac_direct.contains("\"PROXY 127.0.0.1:8888; DIRECT\""));
        assert!(pac_direct.contains("var fallback = \"DIRECT\";"));

        // Malicious JS chars are rejected by validation and JSON-escaped in script generation.
        let evil = CaptureSettings {
            pac_whitelist_domains: vec!["a\");alert(1);//".to_string()],
            ..Default::default()
        };
        assert!(evil.validate().is_err());
        let evil_pac = generate_pac_script("127.0.0.1", 8888, &evil, None);
        assert!(evil_pac.contains("\\\""));
    }

    #[test]
    fn reverse_proxy_rule_and_pac_validation() {
        let valid_rule = ReverseProxyRule {
            id: "rp-1".to_string(),
            name: "Orders".to_string(),
            enabled: true,
            listen_host: "127.0.0.1".to_string(),
            listen_port: 18080,
            target_base_url: "http://127.0.0.1:9000/api".to_string(),
            listen_tls: false,
            tls_host: None,
        };
        let ok = CaptureSettings {
            port: 8888,
            pac_whitelist_domains: vec!["*.example.com".to_string()],
            reverse_proxy_rules: vec![valid_rule.clone()],
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        let self_port = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_port: 8888,
                ..valid_rule.clone()
            }],
            ..Default::default()
        };
        assert!(self_port.validate().is_err());

        let dup_port = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![
                valid_rule.clone(),
                ReverseProxyRule {
                    id: "rp-2".to_string(),
                    name: "Dup".to_string(),
                    ..valid_rule.clone()
                },
            ],
            ..Default::default()
        };
        assert!(dup_port.validate().is_err());

        let bad_scheme = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![ReverseProxyRule {
                target_base_url: "ftp://127.0.0.1:21/files".to_string(),
                ..valid_rule.clone()
            }],
            ..Default::default()
        };
        assert!(bad_scheme.validate().is_err());

        let with_secret = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![ReverseProxyRule {
                target_base_url: "http://admin:secret@127.0.0.1:9000/api".to_string(),
                ..valid_rule.clone()
            }],
            ..Default::default()
        };
        assert!(with_secret.validate().is_err());

        let self_loop = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_host: "127.0.0.1".to_string(),
                listen_port: 18080,
                target_base_url: "http://localhost:18080/api".to_string(),
                ..valid_rule.clone()
            }],
            ..Default::default()
        };
        assert_eq!(self_loop.validate().unwrap_err().code, "capture.invalid_reverse_proxy");

        let bad_tls_host = CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_tls: true,
                tls_host: Some("bad host/name".to_string()),
                ..valid_rule
            }],
            ..Default::default()
        };
        assert_eq!(bad_tls_host.validate().unwrap_err().code, "capture.invalid_reverse_proxy");
    }

    #[test]
    fn upstream_routing_rules_and_pac_candidate_extraction() {
        let settings = CaptureSettings {
            port: 8888,
            upstream_proxy_mode: UpstreamProxyMode::Manual,
            manual_upstream_proxy: Some("http://127.0.0.1:7890".to_string()),
            upstream_routing_rules: vec![
                UpstreamRouteRule {
                    id: "r1".to_string(),
                    name: "Corp direct".to_string(),
                    enabled: true,
                    domains: vec!["*.corp.internal".to_string()],
                    proxy_url: None,
                },
                UpstreamRouteRule {
                    id: "r2".to_string(),
                    name: "Local override".to_string(),
                    enabled: true,
                    domains: vec!["mock.local".to_string()],
                    proxy_url: Some("socks5h://127.0.0.1:1080".to_string()),
                },
                UpstreamRouteRule {
                    id: "r3".to_string(),
                    name: "Disabled".to_string(),
                    enabled: false,
                    domains: vec!["api.example.com".to_string()],
                    proxy_url: Some("http://127.0.0.1:9999".to_string()),
                },
            ],
            ..Default::default()
        };
        assert!(settings.validate().is_ok());
        assert_eq!(resolve_upstream_route_for_host("git.corp.internal", &settings), Some(None));
        assert_eq!(
            resolve_upstream_route_for_host("mock.local", &settings),
            Some(Some("socks5h://127.0.0.1:1080".to_string()))
        );
        assert_eq!(resolve_upstream_route_for_host("api.example.com", &settings), None);

        let mut bad = settings.clone();
        bad.upstream_routing_rules[0].proxy_url =
            Some("http://user:pass@127.0.0.1:7890".to_string());
        assert_eq!(bad.validate().unwrap_err().code, "capture.upstream_secret_in_url");
        bad.upstream_routing_rules[0].proxy_url = Some("http://127.0.0.1:8888".to_string());
        assert_eq!(bad.validate().unwrap_err().code, "capture.upstream_self_port");

        let pac = r#"
function FindProxyForURL(url, host) {
  if (shExpMatch(host, "*.internal")) return "PROXY 10.0.0.2:8080; DIRECT";
  if (shExpMatch(host, "*.google.*")) return "SOCKS5 127.0.0.1:1080; PROXY 127.0.0.1:8888";
  return "HTTPS proxy.corp.test:8443; PROXY 10.0.0.2:8080; DIRECT";
}
"#;
        let extracted = extract_pac_proxy_candidates(pac, 8888);
        let urls: Vec<&str> = extracted.iter().map(|c| c.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "http://10.0.0.2:8080",
                "socks5://127.0.0.1:1080",
                "https://proxy.corp.test:8443",
            ]
        );
    }

    #[test]
    fn istqb_upstream_routing_pac_and_reverse_proxy_boundaries() {
        // upstream_routing_rules BVA: 50 rules pass, 51 rejected.
        let mk_route = |i: usize| UpstreamRouteRule {
            id: format!("r-{i}"),
            name: format!("Route {i}"),
            enabled: true,
            domains: vec![format!("svc-{i}.test")],
            proxy_url: None,
        };
        let s50 = CaptureSettings {
            upstream_routing_rules: (0..50).map(mk_route).collect(),
            ..Default::default()
        };
        assert!(s50.validate().is_ok());
        let s51 = CaptureSettings {
            upstream_routing_rules: (0..51).map(mk_route).collect(),
            ..Default::default()
        };
        assert_eq!(s51.validate().unwrap_err().code, "capture.invalid_upstream_route");

        // Domain count BVA per rule: 50 pass, 0 and 51 rejected.
        let mut r_dom = mk_route(0);
        r_dom.domains = (0..50).map(|i| format!("d{i}.example.com")).collect();
        assert!(CaptureSettings {
            upstream_routing_rules: vec![r_dom.clone()],
            ..Default::default()
        }
        .validate()
        .is_ok());
        r_dom.domains.push("d50.example.com".to_string());
        assert!(CaptureSettings {
            upstream_routing_rules: vec![r_dom.clone()],
            ..Default::default()
        }
        .validate()
        .is_err());
        r_dom.domains.clear();
        assert!(CaptureSettings {
            upstream_routing_rules: vec![r_dom.clone()],
            ..Default::default()
        }
        .validate()
        .is_err());
        r_dom.domains = vec!["bad/domain.test".to_string()];
        assert!(CaptureSettings {
            upstream_routing_rules: vec![r_dom],
            ..Default::default()
        }
        .validate()
        .is_err());

        // pac_whitelist_domains BVA: 200 pass, 201 rejected.
        assert!(CaptureSettings {
            pac_whitelist_domains: (0..200).map(|i| format!("h{i}.test")).collect(),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(CaptureSettings {
            pac_whitelist_domains: (0..201).map(|i| format!("h{i}.test")).collect(),
            ..Default::default()
        }
        .validate()
        .is_err());

        // reverse_proxy_rules BVA: 20 pass, 21 rejected; port 1023 rejected, 1024 & 65535 pass.
        let mk_rp = |i: usize, port: u16| ReverseProxyRule {
            id: format!("rp-{i}"),
            name: format!("RP {i}"),
            enabled: true,
            listen_host: "127.0.0.1".to_string(),
            listen_port: port,
            target_base_url: "http://127.0.0.1:9000".to_string(),
            listen_tls: false,
            tls_host: None,
        };
        assert!(CaptureSettings {
            reverse_proxy_rules: (0..20).map(|i| mk_rp(i, 18000 + i as u16)).collect(),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(CaptureSettings {
            reverse_proxy_rules: (0..21).map(|i| mk_rp(i, 18000 + i as u16)).collect(),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(CaptureSettings {
            reverse_proxy_rules: vec![mk_rp(0, 1023)],
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(CaptureSettings {
            reverse_proxy_rules: vec![mk_rp(0, 1024), mk_rp(1, 65535)],
            ..Default::default()
        }
        .validate()
        .is_ok());
        // Disabled rule colliding with main port is allowed; enabled is rejected.
        let mut disabled_same = mk_rp(0, 8888);
        disabled_same.enabled = false;
        assert!(CaptureSettings {
            port: 8888,
            reverse_proxy_rules: vec![disabled_same],
            ..Default::default()
        }
        .validate()
        .is_ok());
        // 0.0.0.0 listener colliding with localhost target on same port is rejected.
        assert!(CaptureSettings {
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_host: "0.0.0.0".to_string(),
                listen_port: 18080,
                target_base_url: "http://localhost:18080/api".to_string(),
                ..mk_rp(0, 18080)
            }],
            ..Default::default()
        }
        .validate()
        .is_err());
        // tls_host length BVA: 253 pass, 254 rejected.
        assert!(CaptureSettings {
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_tls: true,
                tls_host: Some("a".repeat(253)),
                ..mk_rp(0, 18080)
            }],
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(CaptureSettings {
            reverse_proxy_rules: vec![ReverseProxyRule {
                listen_tls: true,
                tls_host: Some("a".repeat(254)),
                ..mk_rp(0, 18080)
            }],
            ..Default::default()
        }
        .validate()
        .is_err());

        // extract_pac_proxy_candidates BVA + IPv6 + invalid ports + cap 20.
        let mut many_pac = String::new();
        for p in 10000..10025 {
            many_pac.push_str(&format!("PROXY 10.0.0.1:{p}; "));
        }
        many_pac.push_str("PROXY 10.0.0.1:0; PROXY 10.0.0.1:99999; SOCKS5 [::1]:7890; PROXY 127.0.0.1:8888");
        let capped = extract_pac_proxy_candidates(&many_pac, 8888);
        assert_eq!(capped.len(), 20);
        let ipv6 = extract_pac_proxy_candidates(
            "/* PROXY 127.0.0.1:8888 */ SOCKS5 [::1]:7890; PROXY [::1]:7891",
            8888,
        );
        assert_eq!(
            ipv6.iter().map(|c| c.url.as_str()).collect::<Vec<_>>(),
            vec!["socks5://[::1]:7890", "http://[::1]:7891"]
        );
    }
}
