//! Unified multi-project Mock gateway and optional per-project standalone listeners.
//!
//! - The unified gateway delegates directly to [`simmock_runner::MultiProjectMockGateway`],
//!   mounting projects by `project_code` under `/mock/{project_code}/{base_path}/{path}` and
//!   rejecting duplicate `project_code` bindings across distinct `mock_projects` records.
//! - Standalone listeners (`standalone_port: Option<u16>`, rejecting `Some(0)`) run per project:
//!   - When `standalone_keep_prefix == true`: binds a dedicated single-project
//!     [`MultiProjectMockGateway`] so `/mock/{project_code}` prefix rules match the unified gateway.
//!   - When `standalone_keep_prefix == false`: binds a lightweight HTTP/1.1 streaming & WebSocket
//!     upgrade listener that strips **only** `/mock/{project_code}` while preserving
//!     `project.base_path`, forwarding to an internal ephemeral loopback [`MockServerHandle`].
//! - Both paths always keep `allow_persistent_writeback = false` (memory-only per request) and
//!   read strictly from the project's own directory (never top-level personal sets).

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CONNECTION, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING,
    UPGRADE,
};
use http::{HeaderMap, HeaderName, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde::{Deserialize, Serialize};
use simmock_runner::{
    MockServerConfig, MockServerHandle, MultiProjectGatewayHandle, MultiProjectMockGateway,
    ProjectRuntimeSnapshot, SecretProvider,
};
use simmock_template::{DesktopLocalPolicy, OutboundPolicy};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{sanitize_ascii, DesktopHostError};
use crate::runtime_db::MockProjectRecord;

/// Default unified multi-project Mock gateway TCP port.
pub const DEFAULT_UNIFIED_GATEWAY_PORT: u16 = 9000;

const MAX_PROXY_HOPS: u32 = 5;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const INTERNAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const HEADER_X_SIMMOCK_HOP: &str = "x-simmock-hop";

type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Live status view of the unified multi-project Mock gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedGatewayStatus {
    /// Whether the unified gateway listener is currently running.
    pub running: bool,
    /// Configured default port stored in `app_settings.unified_gateway_port`.
    pub port: u16,
    /// Actual bound TCP port while running (`None` when stopped).
    pub bound_port: Option<u16>,
    /// Sorted list of mounted project codes.
    pub mounted_projects: Vec<String>,
    /// Per-project non-fatal mount or standalone binding errors isolated from other projects.
    #[serde(default)]
    pub project_errors: BTreeMap<String, DesktopHostError>,
}

/// Registered Mock project record combined with live unified-gateway and standalone status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockProjectSummary {
    /// Persisted `mock_projects` metadata record.
    pub record: MockProjectRecord,
    /// Whether this project is currently mounted on the unified gateway.
    pub mounted_on_gateway: bool,
    /// Active unified gateway bound port when mounted.
    pub gateway_port: Option<u16>,
    /// Active standalone listener bound port when running.
    pub standalone_bound_port: Option<u16>,
    /// Non-fatal isolated error from the last mount/import attempt, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<DesktopHostError>,
    /// Optional legacy bank migration summary returned by `mock_project_import_legacy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_report: Option<simmock_protocol::LegacyBankMigrationReport>,
    /// External or broken symlinks skipped during legacy import copy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_symlinks: Vec<String>,
}

pub(crate) struct UnifiedGatewayState {
    pub(crate) handle: MultiProjectGatewayHandle,
    pub(crate) port: u16,
    /// Maps `mock_project.id -> mounted project_code` to prevent duplicate-code clobbering.
    pub(crate) mounted_by_id: HashMap<String, String>,
    /// Maps `project_code -> mock_project.id` for O(1) conflict detection.
    pub(crate) id_by_code: HashMap<String, String>,
}

pub(crate) enum StandaloneBackend {
    PrefixKept(MultiProjectGatewayHandle),
    PrefixStripped {
        backend: MockServerHandle,
        shutdown_tx: watch::Sender<bool>,
        accept_task: JoinHandle<()>,
        drain_rx: mpsc::Receiver<()>,
    },
}

pub(crate) struct StandaloneListenerEntry {
    pub(crate) port: u16,
    pub(crate) keep_prefix: bool,
    pub(crate) project_code: String,
    pub(crate) backend: StandaloneBackend,
}

impl StandaloneListenerEntry {
    pub(crate) async fn shutdown(self) {
        match self.backend {
            StandaloneBackend::PrefixKept(handle) => {
                handle.shutdown().await;
            }
            StandaloneBackend::PrefixStripped {
                backend,
                shutdown_tx,
                mut accept_task,
                mut drain_rx,
            } => {
                let _ = shutdown_tx.send(true);
                if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut accept_task)
                    .await
                    .is_err()
                {
                    accept_task.abort();
                }
                let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain_rx.recv()).await;
                backend.shutdown().await;
            }
        }
    }
}

/// Validates a non-zero persistent TCP port for the unified gateway or a standalone listener.
pub(crate) fn validate_nonzero_port(
    port: u16,
    label_zh: &str,
    label_en: &str,
) -> Result<(), DesktopHostError> {
    if port == 0 {
        return Err(DesktopHostError::invalid_input(
            format!("{label_zh} 不能为 0，请输入 1..=65535 的端口"),
            format!("{label_en} cannot be 0; provide a port in 1..=65535"),
        ));
    }
    Ok(())
}

/// Validates a project code against the canonical `simmock-protocol` slug rules.
pub(crate) fn validate_project_code(code: &str) -> Result<String, DesktopHostError> {
    let trimmed = code.trim();
    simmock_protocol::validate_project_code(trimmed).map_err(DesktopHostError::from)?;
    Ok(trimmed.to_string())
}

/// Strips **only** an exact `/mock/{project_code}` prefix from `raw_path`, preserving
/// `project.base_path` and never stripping partial segment prefixes (e.g. `/mock/proj_a_extra`).
pub(crate) fn strip_mock_project_prefix(raw_path: &str, project_code: &str) -> String {
    let Some(rest) = raw_path.strip_prefix("/mock/") else {
        return raw_path.to_owned();
    };
    let (raw_seg, tail) = match rest.split_once('/') {
        Some((seg, t)) => (seg, Some(t)),
        None => (rest, None),
    };
    let decoded_seg = percent_decode_segment(raw_seg);
    if decoded_seg.as_deref() != Some(project_code) {
        return raw_path.to_owned();
    }
    match tail {
        None | Some("") => "/".to_owned(),
        Some(after) => format!("/{after}"),
    }
}

fn percent_decode_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves `<storage_root>/<relative_path>` safely ensuring it remains contained inside `storage_root`.
pub(crate) fn resolve_project_root_dir(
    storage_root: &Path,
    relative_path: &str,
) -> Result<PathBuf, DesktopHostError> {
    crate::workspace_store::resolve_safe_workspace_path(storage_root, relative_path)
}

/// Builds a [`ProjectRuntimeSnapshot`] strictly from a project's own directory envelope
/// (never merging top-level personal domain variable sets), resolving project-domain secrets
/// locally while keeping `allow_persistent_writeback = false`.
pub(crate) fn build_project_runtime_snapshot(
    project_root: PathBuf,
    loaded: &crate::workspace_store::WorkspaceLoadResult,
    active_env_slug: Option<String>,
    secrets: Arc<dyn SecretProvider>,
) -> ProjectRuntimeSnapshot {
    let mut snap = ProjectRuntimeSnapshot::new(loaded.project.clone())
        .with_proto_sources(loaded.proto_sources.clone())
        .with_asset_root(project_root)
        .with_secrets(secrets)
        .with_resolve_mock_secrets(true);
    if let Some(slug) = active_env_slug.filter(|s| !s.trim().is_empty()) {
        snap = snap.with_active_env(slug);
    }
    snap
}

/// Starts a standalone listener for a single project on `127.0.0.1:<port>`.
///
/// Always binds the target socket before spawning any internal backend server so port conflicts
/// fail fast with `desktop.port_in_use` and never disturb the unified gateway or other projects.
pub(crate) async fn start_standalone_listener(
    project_code: String,
    project_root: PathBuf,
    loaded: &crate::workspace_store::WorkspaceLoadResult,
    port: u16,
    keep_prefix: bool,
    policy: Arc<DesktopLocalPolicy>,
    secrets: Arc<dyn SecretProvider>,
) -> Result<StandaloneListenerEntry, DesktopHostError> {
    validate_nonzero_port(port, "独立监听端口", "Standalone port")?;
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    if keep_prefix {
        let handle = MultiProjectMockGateway::start(
            bind_addr,
            policy as Arc<dyn OutboundPolicy>,
            Arc::clone(&secrets),
        )
        .await
        .map_err(|err| map_bind_error(err, port, bind_addr))?;

        let snapshot = build_project_runtime_snapshot(project_root, loaded, None, Arc::clone(&secrets));
        let base_path = loaded.project.project.base_path.clone();
        if let Err(err) = handle
            .upsert_project(project_code.clone(), base_path, snapshot)
            .await
        {
            handle.shutdown().await;
            return Err(DesktopHostError::from(err));
        }

        return Ok(StandaloneListenerEntry {
            port: handle.port(),
            keep_prefix: true,
            project_code,
            backend: StandaloneBackend::PrefixKept(handle),
        });
    }

    // Bind the public standalone port FIRST so conflicts never spin up an ephemeral backend.
    let listener = TcpListener::bind(bind_addr).await.map_err(|io_err| {
        if io_err.kind() == std::io::ErrorKind::AddrInUse {
            DesktopHostError::port_in_use(port)
        } else {
            DesktopHostError::io(
                format!("无法绑定项目 `{project_code}` 独立端口 `{port}`"),
                format!(
                    "Failed to bind standalone port `{port}` for project `{}`",
                    sanitize_ascii(&project_code)
                ),
                io_err,
            )
        }
    })?;
    let bound_port = listener
        .local_addr()
        .map_err(|err| {
            DesktopHostError::io(
                format!("无法读取独立监听端口 `{port}` 地址"),
                format!("Failed to read standalone listener address on port `{port}`"),
                err,
            )
        })?
        .port();

    // Start an internal ephemeral MockServerHandle (always allow_persistent_writeback = false).
    let cfg = MockServerConfig::new(loaded.project.clone(), policy as Arc<dyn OutboundPolicy>)
        .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .with_proto_sources(loaded.proto_sources.clone())
        .with_asset_root(project_root);
    let backend = MockServerHandle::start(cfg)
        .await
        .map_err(DesktopHostError::from)?;
    let backend_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), backend.port());

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (drain_tx, drain_rx) = mpsc::channel::<()>(1);
    let code_for_accept = project_code.clone();

    let accept_task = tokio::spawn(async move {
        let _accept_guard = drain_tx;
        loop {
            let accepted = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };

            let Ok((stream, _peer)) = accepted else {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            };

            let mut conn_shutdown_rx = shutdown_rx.clone();
            let conn_drain_tx = _accept_guard.clone();
            let code_for_conn = code_for_accept.clone();

            tokio::spawn(async move {
                let _conn_guard = conn_drain_tx;
                let io = TokioIo::new(stream);
                let service_drain_tx = _conn_guard.clone();
                let service_shutdown_rx = conn_shutdown_rx.clone();
                let service = service_fn(move |req: Request<Incoming>| {
                    let code = code_for_conn.clone();
                    let req_drain = service_drain_tx.clone();
                    let req_shutdown = service_shutdown_rx.clone();
                    async move {
                        Ok::<Response<ProxyBody>, Infallible>(
                            forward_stripped_request(
                                req,
                                backend_addr,
                                &code,
                                bound_port,
                                req_drain,
                                req_shutdown,
                            )
                            .await,
                        )
                    }
                });
                let builder = AutoServerBuilder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(io, service);
                tokio::pin!(conn);

                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = conn_shutdown_rx.changed() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
                    }
                }
            });
        }
    });

    Ok(StandaloneListenerEntry {
        port: bound_port,
        keep_prefix: false,
        project_code,
        backend: StandaloneBackend::PrefixStripped {
            backend,
            shutdown_tx,
            accept_task,
            drain_rx,
        },
    })
}

fn map_bind_error(
    err: simmock_template::BilingualError,
    port: u16,
    bind_addr: SocketAddr,
) -> DesktopHostError {
    let lower = err.en.to_ascii_lowercase();
    let in_use = lower.contains("already in use")
        || lower.contains("eaddrinuse")
        || lower.contains("os error 48")
        || lower.contains("os error 98")
        || lower.contains("os error 10048")
        || matches!(
            std::net::TcpListener::bind(bind_addr),
            Err(io_err) if io_err.kind() == std::io::ErrorKind::AddrInUse
        );
    if err.code == "runner.mock_bind_failed" && port != 0 && in_use {
        DesktopHostError::port_in_use(port)
    } else {
        DesktopHostError::from(err)
    }
}

fn empty_full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn header_map_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    map
}

fn error_json_response(
    status: StatusCode,
    semantic_code: &str,
    zh: &str,
    en: &str,
    req_headers: &HeaderMap,
) -> Response<ProxyBody> {
    let locale = simmock_template::resolve_error_locale_from_headers(&header_map_to_btree(req_headers));
    let body_str = simmock_template::mock_error_json_raw(status.as_u16(), zh, en, locale);
    let mut resp = Response::new(empty_full_body(Bytes::from(body_str)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(hv) = http::HeaderValue::from_str(semantic_code) {
        resp.headers_mut().insert(
            HeaderName::from_static(simmock_template::SIMMOCK_ERROR_CODE_HEADER),
            hv,
        );
    }
    resp
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade_hdr = headers.contains_key(UPGRADE);
    let conn_mentions_upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| {
            raw.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_upgrade_hdr && conn_mentions_upgrade
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap, keep_upgrade: bool, is_h2: bool) {
    let mut custom_hops: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(raw) = val.to_str() {
            for tok in raw.split(',') {
                let name = tok.trim();
                if keep_upgrade && name.eq_ignore_ascii_case("upgrade") {
                    continue;
                }
                if let Ok(hdr_name) = HeaderName::from_bytes(name.as_bytes()) {
                    custom_hops.push(hdr_name);
                }
            }
        }
    }
    for name in custom_hops {
        headers.remove(name);
    }
    if !keep_upgrade {
        headers.remove(CONNECTION);
        headers.remove(UPGRADE);
    }
    for hdr in [PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TRANSFER_ENCODING] {
        headers.remove(hdr);
    }
    headers.remove("keep-alive");
    if is_h2 {
        // HTTP/2 allows `te: trailers` (required by gRPC) and forbids other `te` values.
        let keep_te_trailers = headers
            .get_all(TE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.trim().eq_ignore_ascii_case("trailers"));
        if !keep_te_trailers {
            headers.remove(TE);
        }
    } else {
        headers.remove(TE);
        headers.remove(TRAILER);
        headers.remove("trailers");
    }
}

fn parse_incoming_hop_fail_closed(headers: &HeaderMap) -> u32 {
    let mut values = headers.get_all(HEADER_X_SIMMOCK_HOP).iter();
    let Some(raw) = values.next() else {
        return 0;
    };
    if values.next().is_some() {
        return u32::MAX;
    }
    let Ok(text) = raw.to_str() else {
        return u32::MAX;
    };
    text.trim().parse::<u32>().unwrap_or(u32::MAX)
}

async fn forward_stripped_request(
    mut req: Request<Incoming>,
    backend_addr: SocketAddr,
    project_code: &str,
    standalone_port: u16,
    drain_tx: mpsc::Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Response<ProxyBody> {
    let orig_headers = req.headers().clone();
    let hop = parse_incoming_hop_fail_closed(&orig_headers);
    if hop >= MAX_PROXY_HOPS {
        return error_json_response(
            StatusCode::FORBIDDEN,
            "outbound.self_loop",
            &format!(
                "独立端口 {standalone_port} 透传跳数 ({hop}) 非法或已达上限 ({MAX_PROXY_HOPS})，已阻断递归环路"
            ),
            &format!(
                "Standalone port {standalone_port} passthrough hop count ({hop}) is invalid or reached max ({MAX_PROXY_HOPS}); loop blocked"
            ),
            &orig_headers,
        );
    }
    let next_hop = hop.saturating_add(1);

    let is_h2 = req.version() == http::Version::HTTP_2;
    let raw_path = req.uri().path();
    let stripped_path = strip_mock_project_prefix(raw_path, project_code);
    let new_path_and_query = match req.uri().query() {
        Some(q) => format!("{stripped_path}?{q}"),
        None => stripped_path,
    };
    let new_uri: Uri = if is_h2 {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                req.headers()
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| backend_addr.to_string());
        format!("http://{authority}{new_path_and_query}").parse()
    } else {
        new_path_and_query.parse()
    }
    .unwrap_or_else(|_| Uri::from_static("/__invalid__"));
    if new_uri.path() == "/__invalid__" && new_path_and_query != "/__invalid__" {
        return error_json_response(
            StatusCode::BAD_REQUEST,
            "desktop.invalid_input",
            "无法构造转发请求路径",
            "Failed to build forwarded URI",
            &orig_headers,
        );
    }

    let want_upgrade = !is_h2 && is_upgrade_request(req.headers());
    let req_upgrade_future = want_upgrade.then(|| hyper::upgrade::on(&mut req));

    let (mut parts, body) = req.into_parts();
    parts.uri = new_uri;
    strip_hop_by_hop_headers(&mut parts.headers, want_upgrade, is_h2);
    if let Ok(hv) = http::HeaderValue::from_str(&next_hop.to_string()) {
        parts.headers.insert(HEADER_X_SIMMOCK_HOP, hv);
    }
    if is_h2 {
        // HTTP/2 carries authority in `:authority`; omit legacy `Host` header to avoid clashes.
        parts.headers.remove(HOST);
    } else if !parts.headers.contains_key(HOST) {
        if let Ok(hv) = http::HeaderValue::from_str(&backend_addr.to_string()) {
            parts.headers.insert(HOST, hv);
        }
    }
    let outbound_req = Request::from_parts(parts, body);

    let stream = match tokio::time::timeout(INTERNAL_CONNECT_TIMEOUT, TcpStream::connect(backend_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return error_json_response(
                StatusCode::BAD_GATEWAY,
                "runner.connect_failed",
                &format!("无法连接内部 Mock 后端：{err}"),
                &format!("Failed to connect to internal Mock backend: {err}"),
                &orig_headers,
            );
        }
        Err(_) => {
            return error_json_response(
                StatusCode::GATEWAY_TIMEOUT,
                "runner.connect_timeout",
                "连接内部 Mock 后端超时",
                "Timed out connecting to internal Mock backend",
                &orig_headers,
            );
        }
    };

    if is_h2 {
        let (mut sender, conn) = match tokio::time::timeout(
            INTERNAL_CONNECT_TIMEOUT,
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                return error_json_response(
                    StatusCode::BAD_GATEWAY,
                    "runner.connect_failed",
                    &format!("内部 Mock 后端 HTTP/2 握手失败：{err}"),
                    &format!("Internal Mock backend HTTP/2 handshake failed: {err}"),
                    &orig_headers,
                );
            }
            Err(_) => {
                return error_json_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "runner.connect_timeout",
                    "内部 Mock 后端 HTTP/2 握手超时",
                    "Internal Mock backend HTTP/2 handshake timed out",
                    &orig_headers,
                );
            }
        };
        let conn_drain = drain_tx.clone();
        tokio::spawn(async move {
            let _guard = conn_drain;
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = shutdown_rx.changed() => {}
            }
        });
        let upstream_resp = match sender.send_request(outbound_req).await {
            Ok(resp) => resp,
            Err(err) => {
                return error_json_response(
                    StatusCode::BAD_GATEWAY,
                    "runner.connect_failed",
                    &format!("内部 Mock 后端 HTTP/2 请求失败：{err}"),
                    &format!("Internal Mock backend HTTP/2 request failed: {err}"),
                    &orig_headers,
                );
            }
        };
        let (mut resp_parts, resp_body) = upstream_resp.into_parts();
        strip_hop_by_hop_headers(&mut resp_parts.headers, false, true);
        return Response::from_parts(resp_parts, resp_body.boxed());
    }

    let (mut sender, conn) = match tokio::time::timeout(
        INTERNAL_CONNECT_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            return error_json_response(
                StatusCode::BAD_GATEWAY,
                "runner.connect_failed",
                &format!("内部 Mock 后端握手失败：{err}"),
                &format!("Internal Mock backend handshake failed: {err}"),
                &orig_headers,
            );
        }
        Err(_) => {
            return error_json_response(
                StatusCode::GATEWAY_TIMEOUT,
                "runner.connect_timeout",
                "内部 Mock 后端握手超时",
                "Internal Mock backend handshake timed out",
                &orig_headers,
            );
        }
    };
    let conn_drain = drain_tx.clone();
    let mut conn_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _guard = conn_drain;
        let driver = conn.with_upgrades();
        tokio::pin!(driver);
        tokio::select! {
            _ = driver.as_mut() => {}
            _ = conn_shutdown_rx.changed() => {
                let _ = tokio::time::timeout(Duration::from_millis(500), driver).await;
            }
        }
    });

    let mut upstream_resp = match sender.send_request(outbound_req).await {
        Ok(resp) => resp,
        Err(err) => {
            return error_json_response(
                StatusCode::BAD_GATEWAY,
                "runner.connect_failed",
                &format!("内部 Mock 后端请求失败：{err}"),
                &format!("Internal Mock backend request failed: {err}"),
                &orig_headers,
            );
        }
    };

    if want_upgrade && upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        if let Some(client_upgrade) = req_upgrade_future {
            let ws_drain = drain_tx;
            tokio::spawn(async move {
                let _guard = ws_drain;
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {}
                    joined = async {
                        if let (Ok(client_io), Ok(upstream_io)) =
                            tokio::join!(client_upgrade, upstream_upgrade)
                        {
                            let mut client_stream = TokioIo::new(client_io);
                            let mut upstream_stream = TokioIo::new(upstream_io);
                            let _ = tokio::io::copy_bidirectional(
                                &mut client_stream,
                                &mut upstream_stream,
                            )
                            .await;
                        }
                    } => { let () = joined; }
                }
            });
        }
        let (mut resp_parts, resp_body) = upstream_resp.into_parts();
        strip_hop_by_hop_headers(&mut resp_parts.headers, true, false);
        return Response::from_parts(resp_parts, resp_body.boxed());
    }

    let (mut resp_parts, resp_body) = upstream_resp.into_parts();
    strip_hop_by_hop_headers(&mut resp_parts.headers, false, false);
    Response::from_parts(resp_parts, resp_body.boxed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn parse_incoming_hop_fail_closed_rejects_duplicates_and_invalid_values() {
        let empty = HeaderMap::new();
        assert_eq!(parse_incoming_hop_fail_closed(&empty), 0);

        let mut single = HeaderMap::new();
        single.insert(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static(" 2 "));
        assert_eq!(parse_incoming_hop_fail_closed(&single), 2);

        let mut dup_spoof = HeaderMap::new();
        dup_spoof.append(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static("0"));
        dup_spoof.append(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static("999"));
        assert_eq!(parse_incoming_hop_fail_closed(&dup_spoof), u32::MAX);

        let mut dup_same = HeaderMap::new();
        dup_same.append(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static("0"));
        dup_same.append(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static("0"));
        assert_eq!(parse_incoming_hop_fail_closed(&dup_same), u32::MAX);

        let mut non_numeric = HeaderMap::new();
        non_numeric.insert(HEADER_X_SIMMOCK_HOP, HeaderValue::from_static("abc"));
        assert_eq!(parse_incoming_hop_fail_closed(&non_numeric), u32::MAX);

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            HEADER_X_SIMMOCK_HOP,
            HeaderValue::from_bytes(&[0xff, 0xfe]).expect("raw bytes header"),
        );
        assert_eq!(parse_incoming_hop_fail_closed(&non_utf8), u32::MAX);
    }
}
