//! Single and concurrent batch replay engine for captured HTTP/HTTPS requests.

use std::collections::{BTreeMap, HashSet};
use std::error::Error as StdError;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::Utc;
use reqwest::{Client, Method, Proxy, Version};
use simmock_template::{OutboundCaller, OutboundContext, OutboundPolicy};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use url::Url;
use uuid::Uuid;

/// Maximum number of requests allowed in a single batch replay run (aligned with default SQLite cap).
pub const MAX_REPLAY_ADVANCED_COUNT: usize = 10_000;
/// Maximum concurrent in-flight requests allowed in batch replay (reserving headroom under proxy cap 1024).
pub const MAX_REPLAY_ADVANCED_CONCURRENCY: usize = 256;
/// Maximum inter-request launch delay allowed in batch replay (ms).
pub const MAX_REPLAY_ADVANCED_INTERVAL_MS: u64 = 10_000;
/// Connect timeout applied to replay clients so hanging/unreachable proxies fail fast.
pub const REPLAY_CONNECT_TIMEOUT_SECS: u64 = 10;
const REPLAY_POOL_MAX_IDLE_PER_HOST: usize = 64;
const REPLAY_POOL_IDLE_TIMEOUT_SECS: u64 = 90;

/// Callback invoked when replay detects or clears an upstream proxy connectivity error.
pub type UpstreamErrorCallback = Arc<dyn Fn(Option<String>) + Send + Sync>;
/// Callback invoked with `(completed, succeeded, failed)` as batch replay requests finish.
pub type ReplayProgressCallback = Arc<dyn Fn(usize, usize, usize) + Send + Sync>;

/// Cache key identifying a reusable replay `reqwest::Client` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayClientCacheKey {
    pub via_capture_proxy: bool,
    pub skip_breakpoints: bool,
    pub capture_proxy_url: Option<String>,
    pub upstream_proxy_url: Option<String>,
    pub upstream_proxy_auth: Option<String>,
    pub root_ca_pem: Option<String>,
    pub allow_insecure_upstream: bool,
    pub timeout_secs: u64,
}

/// Optional runtime hooks and connection-pool overrides for [`replay_advanced`].
#[derive(Default)]
pub struct ReplayAdvancedOptions {
    pub client_override: Option<(Client, bool)>,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub on_progress: Option<ReplayProgressCallback>,
    pub on_upstream_error: Option<UpstreamErrorCallback>,
}

use crate::capture::capture_store::CaptureStore;
use crate::capture::proxy_server::{
    CAPTURE_HOP_HEADER, CAPTURE_REPLAY_INTERNAL_MITM_HEADER, CAPTURE_REPLAY_NO_RECORD_HEADER,
    UPSTREAM_PROXY_SECRET_SCOPE,
};
use crate::capture::types::{
    classify_resource_type_with_context, CaptureEntryDetail, CaptureEntryRecord,
    CaptureEntrySummary, CaptureSettings, CaptureTiming, ReplayAdvancedReport,
    ReplayAdvancedRequest, TlsCaptureState,
};
use crate::error::DesktopHostError;
use crate::keyring::KeyringVault;

/// Returns `true` when `url` specifies a `socks5://` or `socks5h://` upstream proxy.
pub fn is_socks5_upstream_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("socks5://") || lower.starts_with("socks5h://")
}

/// Builds a cache key for pooling replay HTTP clients across consecutive requests.
pub fn resolve_replay_client_key(
    settings: &CaptureSettings,
    capture_proxy_url: Option<&str>,
    upstream_proxy_url: Option<&str>,
    root_ca_pem: Option<&str>,
    vault: Option<&KeyringVault>,
    skip_breakpoints: bool,
) -> ReplayClientCacheKey {
    let is_socks_upstream = upstream_proxy_url
        .map(is_socks5_upstream_url)
        .unwrap_or(false);
    let via_capture_proxy =
        capture_proxy_url.is_some() && (!skip_breakpoints || is_socks_upstream);
    let timeout_secs = if via_capture_proxy && !skip_breakpoints {
        settings.breakpoint_timeout_secs.saturating_add(30)
    } else {
        30
    };
    let upstream_proxy_auth = if !via_capture_proxy && upstream_proxy_url.is_some() {
        vault.and_then(|v| {
            v.resolve_secret_ref(&format!("{UPSTREAM_PROXY_SECRET_SCOPE}/auth"))
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
    } else {
        None
    };

    ReplayClientCacheKey {
        via_capture_proxy,
        skip_breakpoints,
        capture_proxy_url: via_capture_proxy
            .then(|| capture_proxy_url.map(str::to_string))
            .flatten(),
        upstream_proxy_url: (!via_capture_proxy)
            .then(|| upstream_proxy_url.map(str::to_string))
            .flatten(),
        upstream_proxy_auth,
        root_ca_pem: via_capture_proxy
            .then(|| root_ca_pem.map(str::to_string))
            .flatten(),
        allow_insecure_upstream: settings.allow_insecure_upstream,
        timeout_secs,
    }
}

/// Builds a pooled replay HTTP client from a resolved [`ReplayClientCacheKey`].
pub fn build_replay_client_from_key(
    key: &ReplayClientCacheKey,
) -> Result<(Client, bool), DesktopHostError> {
    let mut client_builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(REPLAY_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(key.timeout_secs))
        .pool_max_idle_per_host(REPLAY_POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(Duration::from_secs(REPLAY_POOL_IDLE_TIMEOUT_SECS))
        .tcp_nodelay(true)
        .danger_accept_invalid_certs(key.allow_insecure_upstream);

    if key.via_capture_proxy {
        if let Some(proxy_url) = key.capture_proxy_url.as_deref() {
            if let Ok(mut proxy) = Proxy::all(proxy_url) {
                if key.root_ca_pem.is_some() {
                    let mut proxy_headers = reqwest::header::HeaderMap::new();
                    proxy_headers.insert(
                        reqwest::header::HeaderName::from_static(
                            CAPTURE_REPLAY_INTERNAL_MITM_HEADER,
                        ),
                        reqwest::header::HeaderValue::from_static("1"),
                    );
                    proxy = proxy.headers(proxy_headers);
                }
                client_builder = client_builder.proxy(proxy);
            }
        }
        if let Some(pem) = key.root_ca_pem.as_deref() {
            if let Ok(cert) = reqwest::Certificate::from_pem(pem.as_bytes()) {
                client_builder = client_builder.add_root_certificate(cert);
            }
        }
    } else if let Some(up) = key.upstream_proxy_url.as_deref() {
        let mut proxy = Proxy::all(up).map_err(|err| {
            DesktopHostError::invalid_input(
                format!("无效的上游代理地址（{up}）：{err}"),
                format!("Invalid upstream proxy URL ({up}): {err}"),
            )
        })?;
        if let Some(cred) = key.upstream_proxy_auth.as_deref() {
            let (user, pass) = cred.split_once(':').unwrap_or((cred, ""));
            proxy = proxy.basic_auth(user, pass);
        }
        client_builder = client_builder.proxy(proxy);
    } else {
        client_builder = client_builder.no_proxy();
    }

    let client = client_builder.build().map_err(|err| {
        DesktopHostError::internal(
            format!("创建重放 HTTP 客户端失败：{err}"),
            format!("Failed to build replay HTTP client: {err}"),
        )
    })?;
    Ok((client, key.via_capture_proxy))
}

/// Returns a cached pooled replay client if the resolved configuration matches, rebuilding otherwise.
#[allow(clippy::too_many_arguments)]
pub fn get_or_build_replay_client(
    cache: &Mutex<Option<(ReplayClientCacheKey, Client)>>,
    settings: &CaptureSettings,
    capture_proxy_url: Option<&str>,
    upstream_proxy_url: Option<&str>,
    root_ca_pem: Option<&str>,
    vault: Option<&KeyringVault>,
    skip_breakpoints: bool,
) -> Result<(Client, bool), DesktopHostError> {
    let key = resolve_replay_client_key(
        settings,
        capture_proxy_url,
        upstream_proxy_url,
        root_ca_pem,
        vault,
        skip_breakpoints,
    );
    if let Ok(guard) = cache.lock() {
        if let Some((cached_key, cached_client)) = guard.as_ref() {
            if cached_key == &key {
                return Ok((cached_client.clone(), key.via_capture_proxy));
            }
        }
    }
    let (client, via_capture_proxy) = build_replay_client_from_key(&key)?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((key, client.clone()));
    }
    Ok((client, via_capture_proxy))
}

fn build_replay_client(
    settings: &CaptureSettings,
    capture_proxy_url: Option<&str>,
    upstream_proxy_url: Option<&str>,
    root_ca_pem: Option<&str>,
    vault: Option<&KeyringVault>,
    skip_breakpoints: bool,
) -> Result<(Client, bool), DesktopHostError> {
    let key = resolve_replay_client_key(
        settings,
        capture_proxy_url,
        upstream_proxy_url,
        root_ca_pem,
        vault,
        skip_breakpoints,
    );
    build_replay_client_from_key(&key)
}

fn format_http_version(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string()
}

fn format_reqwest_error_chain(err: &reqwest::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    let first = err.to_string();
    if !first.is_empty() {
        parts.push(first);
    }
    let mut source: Option<&(dyn StdError + 'static)> = StdError::source(err);
    while let Some(src) = source {
        let msg = src.to_string();
        if !msg.is_empty() && !parts.iter().any(|existing| existing == &msg) {
            parts.push(msg);
        }
        source = src.source();
    }
    let mut combined = parts.join(": ");
    let lower = combined.to_ascii_lowercase();
    if err.is_timeout() && !lower.contains("timed out") && !lower.contains("timeout") {
        combined.push_str(" (timed out)");
    } else if err.is_connect() && !lower.contains("connect") {
        combined.push_str(" (connect failed)");
    }
    combined
}

fn collect_connection_header_tokens(headers: &BTreeMap<String, String>) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let normalized = token.trim().to_ascii_lowercase();
                if !normalized.is_empty() {
                    tokens.insert(normalized);
                }
            }
        }
    }
    tokens
}

async fn wait_cancelled(cancel_rx: Option<&mut watch::Receiver<bool>>) {
    match cancel_rx {
        Some(rx) => {
            while !*rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

fn validate_replay_source(source: &CaptureEntryRecord) -> Result<(Method, Url), DesktopHostError> {
    let src_sum = &source.detail.summary;
    if src_sum.method.eq_ignore_ascii_case("CONNECT")
        || !matches!(src_sum.scheme.as_str(), "http" | "https")
    {
        return Err(DesktopHostError::new(
            "capture.replay_unsupported_protocol",
            format!(
                "暂不支持重放 {} {} 请求（仅支持 HTTP/HTTPS）",
                src_sum.method, src_sum.scheme
            ),
            format!(
                "Replaying {} {} requests is unsupported (HTTP/HTTPS only)",
                src_sum.method, src_sum.scheme
            ),
        ));
    }
    let url_str = build_entry_url(src_sum);
    let parsed_url = Url::parse(&url_str).map_err(|err| {
        DesktopHostError::new(
            "capture.invalid_url",
            format!("重放目标 URL 无效：{err}"),
            format!("Invalid replay target URL: {err}"),
        )
    })?;
    let method = Method::from_bytes(src_sum.method.as_bytes()).map_err(|err| {
        DesktopHostError::new(
            "capture.invalid_method",
            format!("重放 HTTP 方法无效：{err}"),
            format!("Invalid replay HTTP method: {err}"),
        )
    })?;
    Ok((method, parsed_url))
}

async fn check_replay_outbound(
    parsed_url: &Url,
    outbound_policy: &dyn OutboundPolicy,
) -> Result<(), DesktopHostError> {
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(DesktopHostError::new(
            "capture.outbound_blocked",
            format!(
                "重放目标协议 `{}` 被出站策略拦截（仅支持 HTTP/HTTPS）",
                parsed_url.scheme()
            ),
            format!(
                "Replay target scheme `{}` blocked by outbound policy (HTTP/HTTPS only)",
                parsed_url.scheme()
            ),
        ));
    }
    let ctx = OutboundContext {
        caller: Some(OutboundCaller::RunnerStep),
        local_mock_port: None,
        hop_count: 0,
    };
    outbound_policy
        .check_url(parsed_url, &ctx)
        .await
        .map_err(|blocked| {
            DesktopHostError::new(
                "capture.outbound_blocked",
                format!("重放请求被出站策略拦截：{}", blocked.error.zh),
                format!(
                    "Replay request blocked by outbound policy: {}",
                    blocked.error.en
                ),
            )
        })
}

#[allow(clippy::too_many_arguments)]
async fn execute_replay_request(
    client: &Client,
    outbound_policy: &Arc<dyn OutboundPolicy>,
    source: &CaptureEntryRecord,
    method: Method,
    parsed_url: Url,
    settings: &CaptureSettings,
    upstream_proxy_url: Option<&str>,
    via_capture_proxy: bool,
    skip_breakpoints: bool,
    next_seq: i64,
    mut cancel_rx: Option<&mut watch::Receiver<bool>>,
    on_upstream_error: Option<&UpstreamErrorCallback>,
) -> Option<(CaptureEntryDetail, CaptureEntryRecord)> {
    if cancel_rx.as_deref().is_some_and(|rx| *rx.borrow()) {
        return None;
    }

    let src_sum = &source.detail.summary;
    let started_at_ms = Utc::now().timestamp_millis();
    let started = Instant::now();

    if let Err(blocked) = check_replay_outbound(&parsed_url, outbound_policy.as_ref()).await {
        let total_ms = started.elapsed().as_secs_f64() * 1000.0;
        let detail = CaptureEntryDetail {
            summary: CaptureEntrySummary {
                id: Uuid::new_v4().to_string(),
                seq_no: next_seq,
                scheme: src_sum.scheme.clone(),
                host: src_sum.host.clone(),
                port: src_sum.port,
                method: src_sum.method.clone(),
                path: src_sum.path.clone(),
                query_string: src_sum.query_string.clone(),
                status_code: None,
                content_type: String::new(),
                resource_type: classify_resource_type_with_context(
                    &src_sum.method,
                    &src_sum.path,
                    &source.detail.request_headers,
                    "",
                ),
                tls_state: if src_sum.scheme == "https" {
                    TlsCaptureState::MitmDecrypted
                } else {
                    TlsCaptureState::PlainHttp
                },
                is_replay: true,
                intercepted_phase: None,
                error_code: Some(blocked.code),
                request_size: source.request_body_blob.len() as u64,
                response_size: 0,
                duration_ms: total_ms,
                started_at_ms,
                req_truncated: false,
                resp_truncated: false,
                is_binary: false,
                matched_rule: None,
                ws_frame_count: 0,
                client_app_id: Some(crate::capture::app_resolver::REPLAY_CLIENT_APP_ID.to_string()),
                client_app_name: Some(
                    crate::capture::app_resolver::REPLAY_CLIENT_APP_NAME.to_string(),
                ),
                client_pid: Some(std::process::id()),
                client_app_kind: crate::capture::types::ClientAppKind::Replay,
                outbound_route: upstream_proxy_url.map(|_| "upstream".to_string()),
            },
            reason: String::new(),
            protocol: "HTTP/1.1".to_string(),
            client_addr: "replay".to_string(),
            remote_ip: String::new(),
            upstream_proxy_used: upstream_proxy_url.map(str::to_string),
            timing: CaptureTiming {
                total_ms,
                ttfb_ms: total_ms,
                ..Default::default()
            },
            request_headers: source.detail.request_headers.clone(),
            response_headers: BTreeMap::new(),
            request_body_preview: source.detail.request_body_preview.clone(),
            response_body_preview: String::new(),
            request_body_is_base64: source.detail.request_body_is_base64,
            response_body_is_base64: false,
            error_message: Some(blocked.message_en),
            ws_frames: Vec::new(),
        };
        let record = CaptureEntryRecord {
            detail: detail.clone(),
            request_body_blob: source.request_body_blob.clone(),
            response_body_blob: Vec::new(),
        };
        return Some((detail, record));
    }

    let connection_tokens = collect_connection_header_tokens(&source.detail.request_headers);
    let mut req_builder = client.request(method, parsed_url);
    let mut forwarded_headers = BTreeMap::new();
    for (k, v) in &source.detail.request_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "accept-encoding"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "proxy-connection"
            || lower == "upgrade"
            || lower == "te"
            || connection_tokens.contains(&lower)
            || lower == CAPTURE_HOP_HEADER
            || lower == CAPTURE_REPLAY_NO_RECORD_HEADER
            || lower == CAPTURE_REPLAY_INTERNAL_MITM_HEADER
            || lower == "x-simmock-skip-breakpoints"
        {
            continue;
        }
        req_builder = req_builder.header(k.as_str(), v.as_str());
        forwarded_headers.insert(k.clone(), v.clone());
    }
    if via_capture_proxy {
        req_builder = req_builder.header(CAPTURE_REPLAY_NO_RECORD_HEADER, "1");
        if skip_breakpoints {
            req_builder = req_builder.header("x-simmock-skip-breakpoints", "1");
        }
    }
    if !source.request_body_blob.is_empty() {
        req_builder = req_builder.body(source.request_body_blob.clone());
    }

    let resp_result = tokio::select! {
        biased;
        () = wait_cancelled(cancel_rx.as_deref_mut()) => return None,
        res = req_builder.send() => res,
    };

    let preview_limit = settings.body_preview_max_bytes;
    let using_upstream_proxy = !via_capture_proxy && upstream_proxy_url.is_some();
    let (
        protocol,
        status_code,
        reason,
        resp_headers,
        resp_preview_bytes,
        total_resp_bytes,
        resp_truncated,
        error_code,
        error_message,
    ) = match resp_result {
        Ok(mut resp) => {
            if using_upstream_proxy {
                if let Some(cb) = on_upstream_error {
                    cb(None);
                }
            }
            let proto = format_http_version(resp.version());
            let status = resp.status();
            let reason_str = status.canonical_reason().unwrap_or("").to_string();
            let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    let key = k.to_string();
                    let sep = if key.eq_ignore_ascii_case("set-cookie") {
                        "\n"
                    } else {
                        ", "
                    };
                    if let Some(existing) = hdrs.get_mut(&key) {
                        existing.push_str(sep);
                        existing.push_str(s);
                    } else {
                        hdrs.insert(key, s.to_string());
                    }
                }
            }
            let mut preview_buf = Vec::new();
            let mut total_bytes: u64 = 0;
            let mut truncated = false;
            let mut read_err: Option<String> = None;
            loop {
                let chunk_res = tokio::select! {
                    biased;
                    () = wait_cancelled(cancel_rx.as_deref_mut()) => return None,
                    res = resp.chunk() => res,
                };
                match chunk_res {
                    Ok(Some(chunk)) => {
                        total_bytes += chunk.len() as u64;
                        if preview_buf.len() < preview_limit {
                            let remain = preview_limit - preview_buf.len();
                            if chunk.len() <= remain {
                                preview_buf.extend_from_slice(&chunk);
                            } else {
                                preview_buf.extend_from_slice(&chunk[..remain]);
                                truncated = true;
                            }
                        } else if !chunk.is_empty() {
                            truncated = true;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        read_err = Some(format_reqwest_error_chain(&err));
                        break;
                    }
                }
            }
            let err_code = read_err
                .as_ref()
                .map(|_| "capture.replay_body_read_failed".to_string());
            (
                proto,
                Some(status.as_u16()),
                reason_str,
                hdrs,
                preview_buf,
                total_bytes,
                truncated,
                err_code,
                read_err,
            )
        }
        Err(err) => {
            let formatted = format_reqwest_error_chain(&err);
            let is_upstream_proxy_err =
                using_upstream_proxy && (err.is_connect() || err.is_timeout() || err.is_request());
            let code = if is_upstream_proxy_err {
                if let Some(cb) = on_upstream_error {
                    cb(Some(formatted.clone()));
                }
                "capture.upstream_proxy_failed"
            } else {
                "capture.replay_failed"
            };
            (
                "HTTP/1.1".to_string(),
                None,
                String::new(),
                BTreeMap::new(),
                Vec::new(),
                0,
                false,
                Some(code.to_string()),
                Some(formatted),
            )
        }
    };

    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    let resp_slice = resp_preview_bytes.as_slice();
    let (resp_preview, resp_is_b64) = match std::str::from_utf8(resp_slice) {
        Ok(s) => (s.to_string(), false),
        Err(err) => {
            if resp_truncated && err.error_len().is_none() && err.valid_up_to() > 0 {
                let valid = &resp_slice[..err.valid_up_to()];
                (String::from_utf8_lossy(valid).to_string(), false)
            } else {
                (BASE64_STD.encode(resp_slice), true)
            }
        }
    };
    let content_type = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    let new_id = Uuid::new_v4().to_string();
    let tls_state = if src_sum.scheme == "https" {
        TlsCaptureState::MitmDecrypted
    } else {
        TlsCaptureState::PlainHttp
    };

    let detail = CaptureEntryDetail {
        summary: CaptureEntrySummary {
            id: new_id,
            seq_no: next_seq,
            scheme: src_sum.scheme.clone(),
            host: src_sum.host.clone(),
            port: src_sum.port,
            method: src_sum.method.clone(),
            path: src_sum.path.clone(),
            query_string: src_sum.query_string.clone(),
            status_code,
            content_type: content_type.clone(),
            resource_type: classify_resource_type_with_context(
                &src_sum.method,
                &src_sum.path,
                &forwarded_headers,
                &content_type,
            ),
            tls_state,
            is_replay: true,
            intercepted_phase: None,
            error_code,
            request_size: source.request_body_blob.len() as u64,
            response_size: total_resp_bytes,
            duration_ms: total_ms,
            started_at_ms,
            req_truncated: false,
            resp_truncated,
            is_binary: resp_is_b64,
            matched_rule: None,
            ws_frame_count: 0,
            client_app_id: Some(crate::capture::app_resolver::REPLAY_CLIENT_APP_ID.to_string()),
            client_app_name: Some(crate::capture::app_resolver::REPLAY_CLIENT_APP_NAME.to_string()),
            client_pid: Some(std::process::id()),
            client_app_kind: crate::capture::types::ClientAppKind::Replay,
            outbound_route: upstream_proxy_url.map(|_| "upstream".to_string()),
        },
        reason,
        protocol,
        client_addr: "replay".to_string(),
        remote_ip: String::new(),
        upstream_proxy_used: upstream_proxy_url.map(str::to_string),
        timing: CaptureTiming {
            total_ms,
            ttfb_ms: total_ms,
            ..Default::default()
        },
        request_headers: forwarded_headers,
        response_headers: resp_headers,
        request_body_preview: source.detail.request_body_preview.clone(),
        response_body_preview: resp_preview,
        request_body_is_base64: source.detail.request_body_is_base64,
        response_body_is_base64: resp_is_b64,
        error_message,
        ws_frames: Vec::new(),
    };

    let record = CaptureEntryRecord {
        detail: detail.clone(),
        request_body_blob: source.request_body_blob.clone(),
        response_body_blob: resp_slice.to_vec(),
    };
    Some((detail, record))
}

/// Replays a single captured entry and records the result as a new entry marked `is_replay = true`.
#[allow(clippy::too_many_arguments)]
pub async fn replay_single_entry(
    store: &CaptureStore,
    settings: &CaptureSettings,
    capture_proxy_url: Option<&str>,
    upstream_proxy_url: Option<&str>,
    root_ca_pem: Option<&str>,
    vault: Option<&KeyringVault>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    entry_id: &str,
    skip_breakpoints: bool,
    next_seq: impl Fn() -> i64,
) -> Result<(CaptureEntryDetail, CaptureEntryRecord), DesktopHostError> {
    replay_single_entry_with_options(
        store,
        settings,
        capture_proxy_url,
        upstream_proxy_url,
        root_ca_pem,
        vault,
        outbound_policy,
        entry_id,
        skip_breakpoints,
        None,
        None,
        next_seq,
    )
    .await
}

/// Replays a single captured entry with optional cached client reuse and upstream error reporting.
#[allow(clippy::too_many_arguments)]
pub async fn replay_single_entry_with_options(
    store: &CaptureStore,
    settings: &CaptureSettings,
    capture_proxy_url: Option<&str>,
    upstream_proxy_url: Option<&str>,
    root_ca_pem: Option<&str>,
    vault: Option<&KeyringVault>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    entry_id: &str,
    skip_breakpoints: bool,
    client_override: Option<(Client, bool)>,
    on_upstream_error: Option<UpstreamErrorCallback>,
    next_seq: impl Fn() -> i64,
) -> Result<(CaptureEntryDetail, CaptureEntryRecord), DesktopHostError> {
    let source = store
        .get_entry_record(entry_id)
        .await?
        .ok_or_else(|| DesktopHostError::not_found("抓包记录", "Capture entry"))?;

    let (method, parsed_url) = validate_replay_source(&source)?;
    check_replay_outbound(&parsed_url, outbound_policy.as_ref()).await?;
    let (client, via_capture_proxy) = match client_override {
        Some(pair) => pair,
        None => build_replay_client(
            settings,
            capture_proxy_url,
            upstream_proxy_url,
            root_ca_pem,
            vault,
            skip_breakpoints,
        )?,
    };

    execute_replay_request(
        &client,
        &outbound_policy,
        &source,
        method,
        parsed_url,
        settings,
        upstream_proxy_url,
        via_capture_proxy,
        skip_breakpoints,
        next_seq(),
        None,
        on_upstream_error.as_ref(),
    )
    .await
    .ok_or_else(|| DesktopHostError::internal("重放已取消", "Replay cancelled"))
}

/// Runs concurrent batch replay respecting `MAX_REPLAY_ADVANCED_COUNT`, `MAX_REPLAY_ADVANCED_CONCURRENCY`, and `interval_ms`.
/// When `per_worker` is `true`, launches `concurrency` workers each executing `count` sequential rounds (Charles / JMeter semantics).
#[allow(clippy::too_many_arguments)]
pub async fn replay_advanced(
    store: CaptureStore,
    settings: CaptureSettings,
    capture_proxy_url: Option<String>,
    upstream_proxy_url: Option<String>,
    root_ca_pem: Option<String>,
    vault: Option<KeyringVault>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    req: ReplayAdvancedRequest,
    next_seq: Arc<dyn Fn() -> i64 + Send + Sync>,
    on_record: Arc<dyn Fn(CaptureEntryRecord) + Send + Sync>,
    options: ReplayAdvancedOptions,
) -> Result<ReplayAdvancedReport, DesktopHostError> {
    if !(1..=MAX_REPLAY_ADVANCED_CONCURRENCY).contains(&req.concurrency) {
        return Err(DesktopHostError::invalid_input(
            format!("高级重放并发数必须在 1–{MAX_REPLAY_ADVANCED_CONCURRENCY} 之间"),
            format!(
                "Advanced replay concurrency must be between 1 and {MAX_REPLAY_ADVANCED_CONCURRENCY}"
            ),
        ));
    }
    if req.interval_ms > MAX_REPLAY_ADVANCED_INTERVAL_MS {
        return Err(DesktopHostError::invalid_input(
            format!("高级重放间隔不能超过 {MAX_REPLAY_ADVANCED_INTERVAL_MS} ms"),
            format!(
                "Advanced replay interval must not exceed {MAX_REPLAY_ADVANCED_INTERVAL_MS} ms"
            ),
        ));
    }
    let total_requests = if req.per_worker {
        if req.count == 0 {
            return Err(DesktopHostError::invalid_input(
                format!("每并发轮次必须在 1–{MAX_REPLAY_ADVANCED_COUNT} 之间"),
                format!("Rounds per worker must be between 1 and {MAX_REPLAY_ADVANCED_COUNT}"),
            ));
        }
        let total = req.count.checked_mul(req.concurrency).ok_or_else(|| {
            DesktopHostError::invalid_input(
                format!("总请求数不能超过 {MAX_REPLAY_ADVANCED_COUNT}"),
                format!("Total requests must not exceed {MAX_REPLAY_ADVANCED_COUNT}"),
            )
        })?;
        if total > MAX_REPLAY_ADVANCED_COUNT {
            return Err(DesktopHostError::invalid_input(
                format!("总请求数不能超过 {MAX_REPLAY_ADVANCED_COUNT}（当前 {total}）"),
                format!(
                    "Total requests must not exceed {MAX_REPLAY_ADVANCED_COUNT} (current: {total})"
                ),
            ));
        }
        total
    } else {
        if !(1..=MAX_REPLAY_ADVANCED_COUNT).contains(&req.count) {
            return Err(DesktopHostError::invalid_input(
                format!("高级重放次数必须在 1–{MAX_REPLAY_ADVANCED_COUNT} 之间"),
                format!("Advanced replay count must be between 1 and {MAX_REPLAY_ADVANCED_COUNT}"),
            ));
        }
        req.count
    };

    let source = store
        .get_entry_record(&req.entry_id)
        .await?
        .ok_or_else(|| DesktopHostError::not_found("抓包记录", "Capture entry"))?;
    let (method, parsed_url) = validate_replay_source(&source)?;
    check_replay_outbound(&parsed_url, outbound_policy.as_ref()).await?;
    let (client, via_capture_proxy) = match options.client_override {
        Some(pair) => pair,
        None => build_replay_client(
            &settings,
            capture_proxy_url.as_deref(),
            upstream_proxy_url.as_deref(),
            root_ca_pem.as_deref(),
            vault.as_ref(),
            req.skip_breakpoints,
        )?,
    };

    let source = Arc::new(source);
    let client = Arc::new(client);
    let settings = Arc::new(settings);
    let upstream_proxy: Option<Arc<str>> = upstream_proxy_url.map(Arc::from);
    let on_progress = options.on_progress;
    let on_upstream_error = options.on_upstream_error;
    let mut cancel_rx = options.cancel_rx;

    let completed_count = Arc::new(AtomicUsize::new(0));
    let succeeded_count = Arc::new(AtomicUsize::new(0));
    let failed_count = Arc::new(AtomicUsize::new(0));
    let outcomes = Arc::new(Mutex::new(Vec::<(String, f64, bool)>::with_capacity(
        total_requests,
    )));
    let mut cancelled = cancel_rx.as_ref().is_some_and(|rx| *rx.borrow());

    if !cancelled {
        if req.per_worker {
            let mut worker_set: JoinSet<()> = JoinSet::new();
            for _ in 0..req.concurrency {
                let client_c = Arc::clone(&client);
                let policy_c = Arc::clone(&outbound_policy);
                let source_c = Arc::clone(&source);
                let settings_c = Arc::clone(&settings);
                let method_c = method.clone();
                let url_c = parsed_url.clone();
                let up_proxy_c = upstream_proxy.clone();
                let next_seq_c = Arc::clone(&next_seq);
                let on_record_c = Arc::clone(&on_record);
                let on_progress_c = on_progress.clone();
                let on_upstream_err_c = on_upstream_error.clone();
                let outcomes_c = Arc::clone(&outcomes);
                let completed_c = Arc::clone(&completed_count);
                let succeeded_c = Arc::clone(&succeeded_count);
                let failed_c = Arc::clone(&failed_count);
                let mut worker_cancel = cancel_rx.clone();
                let rounds = req.count;
                let interval_ms = req.interval_ms;

                worker_set.spawn(async move {
                    for round in 0..rounds {
                        if worker_cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            break;
                        }
                        if round > 0 && interval_ms > 0 {
                            tokio::select! {
                                biased;
                                () = wait_cancelled(worker_cancel.as_mut()) => break,
                                () = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                            }
                        }
                        let Some((detail, rec)) = execute_replay_request(
                            &client_c,
                            &policy_c,
                            &source_c,
                            method_c.clone(),
                            url_c.clone(),
                            &settings_c,
                            up_proxy_c.as_deref(),
                            via_capture_proxy,
                            req.skip_breakpoints,
                            next_seq_c(),
                            worker_cancel.as_mut(),
                            on_upstream_err_c.as_ref(),
                        )
                        .await
                        else {
                            break;
                        };
                        on_record_c(rec);
                        let ok = detail.summary.error_code.is_none()
                            && matches!(detail.summary.status_code, Some(100..=399));
                        if let Ok(mut guard) = outcomes_c.lock() {
                            guard.push((detail.summary.id, detail.summary.duration_ms, ok));
                        }
                        let done = completed_c.fetch_add(1, Ordering::Relaxed) + 1;
                        let succ = if ok {
                            succeeded_c.fetch_add(1, Ordering::Relaxed) + 1
                        } else {
                            succeeded_c.load(Ordering::Relaxed)
                        };
                        let fail = if ok {
                            failed_c.load(Ordering::Relaxed)
                        } else {
                            failed_c.fetch_add(1, Ordering::Relaxed) + 1
                        };
                        if let Some(cb) = &on_progress_c {
                            cb(done, succ, fail);
                        }
                    }
                });
            }

            loop {
                tokio::select! {
                    biased;
                    () = wait_cancelled(cancel_rx.as_mut()) => {
                        cancelled = true;
                        worker_set.abort_all();
                        while worker_set.join_next().await.is_some() {}
                        break;
                    }
                    joined = worker_set.join_next() => {
                        if joined.is_none() {
                            break;
                        }
                    }
                }
            }
        } else {
            let sem = Arc::new(Semaphore::new(req.concurrency));
            let mut join_set: JoinSet<()> = JoinSet::new();
            let mut next_launch_at = tokio::time::Instant::now();

            for idx in 0..total_requests {
                while join_set.try_join_next().is_some() {}
                if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    cancelled = true;
                    break;
                }
                let permit = tokio::select! {
                    biased;
                    () = wait_cancelled(cancel_rx.as_mut()) => {
                        cancelled = true;
                        break;
                    }
                    res = sem.clone().acquire_owned() => res.map_err(|_| {
                        DesktopHostError::internal("重放信号量已关闭", "Replay semaphore closed")
                    })?,
                };
                if req.interval_ms > 0 {
                    if idx > 0 {
                        let now = tokio::time::Instant::now();
                        if next_launch_at > now {
                            tokio::select! {
                                biased;
                                () = wait_cancelled(cancel_rx.as_mut()) => {
                                    drop(permit);
                                    cancelled = true;
                                    break;
                                }
                                () = tokio::time::sleep_until(next_launch_at) => {}
                            }
                        }
                    }
                    next_launch_at =
                        tokio::time::Instant::now() + Duration::from_millis(req.interval_ms);
                }

                let client_c = Arc::clone(&client);
                let policy_c = Arc::clone(&outbound_policy);
                let source_c = Arc::clone(&source);
                let settings_c = Arc::clone(&settings);
                let method_c = method.clone();
                let url_c = parsed_url.clone();
                let up_proxy_c = upstream_proxy.clone();
                let next_seq_c = Arc::clone(&next_seq);
                let on_record_c = Arc::clone(&on_record);
                let on_progress_c = on_progress.clone();
                let on_upstream_err_c = on_upstream_error.clone();
                let outcomes_c = Arc::clone(&outcomes);
                let completed_c = Arc::clone(&completed_count);
                let succeeded_c = Arc::clone(&succeeded_count);
                let failed_c = Arc::clone(&failed_count);
                let mut task_cancel = cancel_rx.clone();

                join_set.spawn(async move {
                    let _permit = permit;
                    let Some((detail, rec)) = execute_replay_request(
                        &client_c,
                        &policy_c,
                        &source_c,
                        method_c,
                        url_c,
                        &settings_c,
                        up_proxy_c.as_deref(),
                        via_capture_proxy,
                        req.skip_breakpoints,
                        next_seq_c(),
                        task_cancel.as_mut(),
                        on_upstream_err_c.as_ref(),
                    )
                    .await
                    else {
                        return;
                    };
                    on_record_c(rec);
                    let ok = detail.summary.error_code.is_none()
                        && matches!(detail.summary.status_code, Some(100..=399));
                    if let Ok(mut guard) = outcomes_c.lock() {
                        guard.push((detail.summary.id, detail.summary.duration_ms, ok));
                    }
                    let done = completed_c.fetch_add(1, Ordering::Relaxed) + 1;
                    let succ = if ok {
                        succeeded_c.fetch_add(1, Ordering::Relaxed) + 1
                    } else {
                        succeeded_c.load(Ordering::Relaxed)
                    };
                    let fail = if ok {
                        failed_c.load(Ordering::Relaxed)
                    } else {
                        failed_c.fetch_add(1, Ordering::Relaxed) + 1
                    };
                    if let Some(cb) = &on_progress_c {
                        cb(done, succ, fail);
                    }
                });
            }

            if cancelled {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
            } else {
                loop {
                    tokio::select! {
                        biased;
                        () = wait_cancelled(cancel_rx.as_mut()) => {
                            cancelled = true;
                            join_set.abort_all();
                            while join_set.join_next().await.is_some() {}
                            break;
                        }
                        joined = join_set.join_next() => {
                            if joined.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let collected = outcomes
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard))
        .unwrap_or_default();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut latencies = Vec::with_capacity(collected.len());
    let mut entry_ids = Vec::with_capacity(collected.len());
    for (id, duration_ms, ok) in collected {
        latencies.push(duration_ms);
        entry_ids.push(id);
        if ok {
            succeeded += 1;
        } else {
            failed += 1;
        }
    }

    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_ms = latencies.first().copied().unwrap_or(0.0);
    let max_ms = latencies.last().copied().unwrap_or(0.0);
    let avg_ms = if latencies.is_empty() {
        0.0
    } else {
        latencies.iter().sum::<f64>() / latencies.len() as f64
    };
    let p95_ms = if latencies.is_empty() {
        0.0
    } else {
        let idx = ((latencies.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(latencies.len() - 1);
        latencies[idx]
    };

    Ok(ReplayAdvancedReport {
        total: total_requests,
        succeeded,
        failed,
        min_ms,
        avg_ms,
        p95_ms,
        max_ms,
        entry_ids,
        cancelled,
    })
}

fn build_entry_url(s: &CaptureEntrySummary) -> String {
    let default_port = (s.scheme == "https" && s.port == 443) || (s.scheme == "http" && s.port == 80);
    let authority = if default_port {
        if s.host.contains(':') {
            format!("[{}]", s.host)
        } else {
            s.host.clone()
        }
    } else if s.host.contains(':') {
        format!("[{}]:{}", s.host, s.port)
    } else {
        format!("{}:{}", s.host, s.port)
    };
    if s.query_string.is_empty() {
        format!("{}://{}{}", s.scheme, authority, s.path)
    } else {
        format!("{}://{}{}?{}", s.scheme, authority, s.path, s.query_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simmock_template::DesktopLocalPolicy;
    use sqlx::sqlite::SqlitePoolOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_entry(id: &str, scheme: &str, host: &str, port: u16, path: &str) -> CaptureEntryRecord {
        let detail = CaptureEntryDetail {
            summary: CaptureEntrySummary {
                id: id.to_string(),
                seq_no: 1,
                scheme: scheme.to_string(),
                host: host.to_string(),
                port,
                method: "GET".to_string(),
                path: path.to_string(),
                query_string: String::new(),
                status_code: Some(200),
                content_type: "application/json".to_string(),
                resource_type: "fetch".to_string(),
                tls_state: TlsCaptureState::PlainHttp,
                is_replay: false,
                intercepted_phase: None,
                error_code: None,
                request_size: 0,
                response_size: 0,
                duration_ms: 1.0,
                started_at_ms: 0,
                req_truncated: false,
                resp_truncated: false,
                is_binary: false,
                matched_rule: None,
                ws_frame_count: 0,
                client_app_id: None,
                client_app_name: None,
                client_pid: None,
                client_app_kind: crate::capture::types::ClientAppKind::Unknown,
                outbound_route: None,
            },
            reason: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            client_addr: "127.0.0.1:1".to_string(),
            remote_ip: "127.0.0.1".to_string(),
            upstream_proxy_used: None,
            timing: CaptureTiming::default(),
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            request_body_preview: String::new(),
            response_body_preview: String::new(),
            request_body_is_base64: false,
            response_body_is_base64: false,
            error_message: None,
            ws_frames: Vec::new(),
        };
        CaptureEntryRecord {
            detail,
            request_body_blob: Vec::new(),
            response_body_blob: Vec::new(),
        }
    }

    async fn init_memory_store() -> CaptureStore {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite memory pool");
        CaptureStore::init(pool).await.expect("init capture store")
    }

    async fn spawn_ok_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nreplay-pong";
                    let _ = socket.write_all(resp).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn replay_blocks_denylisted_host_and_disallowed_scheme_with_outbound_blocked() {
        let store = init_memory_store().await;
        let blocked_entry = sample_entry("blocked-1", "http", "blocked.example", 80, "/secret");
        store
            .insert_entries_batch(std::slice::from_ref(&blocked_entry), 100)
            .await
            .expect("insert blocked entry");

        let policy: Arc<dyn OutboundPolicy> = Arc::new(
            DesktopLocalPolicy::new().with_deny_hosts(["blocked.example"]),
        );
        let settings = CaptureSettings::default();

        let single_err = replay_single_entry(
            &store,
            &settings,
            None,
            None,
            None,
            None,
            Arc::clone(&policy),
            "blocked-1",
            true,
            || 10,
        )
        .await
        .expect_err("denylisted host must fail single replay");
        assert_eq!(single_err.code, "capture.outbound_blocked");

        let batch_err = replay_advanced(
            store.clone(),
            settings.clone(),
            None,
            None,
            None,
            None,
            Arc::clone(&policy),
            ReplayAdvancedRequest {
                entry_id: "blocked-1".to_string(),
                count: 2,
                concurrency: 1,
                per_worker: false,
                interval_ms: 0,
                skip_breakpoints: true,
            },
            Arc::new(|| 11),
            Arc::new(|_| {}),
            ReplayAdvancedOptions::default(),
        )
        .await
        .expect_err("denylisted host must fail batch replay");
        assert_eq!(batch_err.code, "capture.outbound_blocked");

        let client = Client::new();
        let (exec_detail, _) = execute_replay_request(
            &client,
            &policy,
            &blocked_entry,
            Method::GET,
            Url::parse("file:///etc/passwd").expect("file url"),
            &settings,
            None,
            false,
            false,
            12,
            None,
            None,
        )
        .await
        .expect("blocked replay should produce detail");
        assert_eq!(
            exec_detail.summary.error_code.as_deref(),
            Some("capture.outbound_blocked")
        );
        assert_eq!(exec_detail.summary.status_code, None);
    }

    #[tokio::test]
    async fn replay_allows_loopback_with_desktop_local_policy() {
        let port = spawn_ok_server().await;
        let store = init_memory_store().await;
        let ok_entry = sample_entry("loopback-1", "http", "127.0.0.1", port, "/ping");
        store
            .insert_entries_batch(&[ok_entry], 100)
            .await
            .expect("insert loopback entry");

        let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
        let (detail, _) = replay_single_entry(
            &store,
            &CaptureSettings::default(),
            None,
            None,
            None,
            None,
            policy,
            "loopback-1",
            true,
            || 2,
        )
        .await
        .expect("loopback replay must succeed");

        assert!(detail.summary.is_replay);
        assert_eq!(detail.summary.status_code, Some(200));
        assert_eq!(detail.summary.error_code, None);
        assert_eq!(detail.response_body_preview, "replay-pong");
    }

    #[tokio::test]
    async fn replay_strips_hop_by_hop_headers_and_reuses_keep_alive_connection() {
        let accept_count = Arc::new(AtomicUsize::new(0));
        let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let accept_c = Arc::clone(&accept_count);
        let seen_c = Arc::clone(&seen_headers);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                accept_c.fetch_add(1, Ordering::SeqCst);
                let seen_conn = Arc::clone(&seen_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = socket.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Ok(mut guard) = seen_conn.lock() {
                            guard.push(raw.to_ascii_lowercase());
                        }
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if socket.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let store = init_memory_store().await;
        let mut entry = sample_entry("ka-1", "http", "127.0.0.1", port, "/reuse");
        entry
            .detail
            .request_headers
            .insert("Connection".to_string(), "close, X-Custom-Hop".to_string());
        entry
            .detail
            .request_headers
            .insert("Keep-Alive".to_string(), "timeout=5".to_string());
        entry
            .detail
            .request_headers
            .insert("Proxy-Connection".to_string(), "keep-alive".to_string());
        entry
            .detail
            .request_headers
            .insert("Upgrade".to_string(), "websocket".to_string());
        entry
            .detail
            .request_headers
            .insert("TE".to_string(), "trailers".to_string());
        entry
            .detail
            .request_headers
            .insert("X-Custom-Hop".to_string(), "drop-me".to_string());
        entry
            .detail
            .request_headers
            .insert("X-Keep-Me".to_string(), "present".to_string());
        store
            .insert_entries_batch(&[entry], 100)
            .await
            .expect("insert ka entry");

        let settings = CaptureSettings::default();
        let cache = Mutex::new(None);
        let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());

        for i in 1..=3 {
            let client_override = get_or_build_replay_client(
                &cache,
                &settings,
                None,
                None,
                None,
                None,
                true,
            )
            .expect("get cached client");
            let (detail, _) = replay_single_entry_with_options(
                &store,
                &settings,
                None,
                None,
                None,
                None,
                Arc::clone(&policy),
                "ka-1",
                true,
                Some(client_override),
                None,
                || i,
            )
            .await
            .expect("replay succeeds");
            assert_eq!(detail.summary.status_code, Some(200));
            assert_eq!(detail.protocol, "HTTP/1.1");
            assert!(!detail.request_headers.contains_key("Connection"));
            assert!(!detail.request_headers.contains_key("Keep-Alive"));
            assert!(!detail.request_headers.contains_key("Proxy-Connection"));
            assert!(!detail.request_headers.contains_key("Upgrade"));
            assert!(!detail.request_headers.contains_key("TE"));
            assert!(!detail.request_headers.contains_key("X-Custom-Hop"));
            assert_eq!(
                detail.request_headers.get("X-Keep-Me").map(String::as_str),
                Some("present")
            );
        }

        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "pooled replay client must reuse a single keep-alive TCP connection"
        );
        let recorded = seen_headers.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        for raw in recorded.iter() {
            assert!(!raw.contains("\nconnection: close"));
            assert!(!raw.contains("\nkeep-alive:"));
            assert!(!raw.contains("\nproxy-connection:"));
            assert!(!raw.contains("\nupgrade:"));
            assert!(!raw.contains("\nte:"));
            assert!(!raw.contains("\nx-custom-hop:"));
            assert!(raw.contains("\nx-keep-me: present"));
        }
    }

    #[tokio::test]
    async fn replay_advanced_cancels_inflight_hanging_requests_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _keep = socket;
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
            }
        });

        let store = init_memory_store().await;
        let hang_entry = sample_entry("hang-1", "http", "127.0.0.1", port, "/hang");
        store
            .insert_entries_batch(&[hang_entry], 100)
            .await
            .expect("insert hang entry");

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = cancel_tx.send(true);
        });

        let started = Instant::now();
        let report = replay_advanced(
            store,
            CaptureSettings::default(),
            None,
            None,
            None,
            None,
            policy,
            ReplayAdvancedRequest {
                entry_id: "hang-1".to_string(),
                count: 5,
                concurrency: 1,
                per_worker: false,
                interval_ms: 0,
                skip_breakpoints: true,
            },
            Arc::new(|| 1),
            Arc::new(|_| {}),
            ReplayAdvancedOptions {
                cancel_rx: Some(cancel_rx),
                ..Default::default()
            },
        )
        .await
        .expect("cancelled batch replay returns report");
        cancel_handle.await.expect("cancel task");

        assert!(report.cancelled, "report must be marked cancelled");
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "cancellation should abort hanging requests promptly, elapsed={:?}",
            started.elapsed()
        );
        assert_eq!(report.total, 5);
        assert_eq!(report.succeeded + report.failed, 0);
    }

    #[tokio::test]
    async fn replay_marks_upstream_proxy_failure_and_preserves_error_chain() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dead_port = listener.local_addr().expect("addr").port();
        drop(listener);

        let store = init_memory_store().await;
        let entry = sample_entry("up-1", "https", "example.invalid", 443, "/fail");
        store
            .insert_entries_batch(&[entry], 100)
            .await
            .expect("insert entry");

        let reported_err = Arc::new(Mutex::new(None::<Option<String>>));
        let reported_c = Arc::clone(&reported_err);
        let cb: UpstreamErrorCallback = Arc::new(move |err| {
            if let Ok(mut guard) = reported_c.lock() {
                *guard = Some(err);
            }
        });

        let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
        let (detail, _) = replay_single_entry_with_options(
            &store,
            &CaptureSettings::default(),
            None,
            Some(&format!("http://127.0.0.1:{dead_port}")),
            None,
            None,
            policy,
            "up-1",
            true,
            None,
            Some(cb),
            || 7,
        )
        .await
        .expect("returns failed detail");

        assert_eq!(
            detail.summary.error_code.as_deref(),
            Some("capture.upstream_proxy_failed")
        );
        let msg = detail.error_message.expect("error message must be present");
        assert!(
            msg.contains(':'),
            "error message should preserve reqwest cause chain, got: {msg}"
        );
        let cb_val = reported_err
            .lock()
            .unwrap()
            .clone()
            .expect("upstream error callback must have been called");
        assert!(cb_val.is_some());
    }
}
