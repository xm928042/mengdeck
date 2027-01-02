//! Native desktop host runtime orchestrating multi-workspace single-port five-protocol mock
//! servers, watcher-driven hot reload, in-process multi-protocol debugging, Data Bank connectors,
//! three-phase scenarios, import/export, and dual-track three-way sync.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use simmock_matcher::{
    schema_diff, templatize, SchemaDiffOptions, SchemaDiffReport, TemplatizeOptions, WsFrameMessage,
};
use simmock_protocol::{
    api_canonical_sha256, bank_datasource_canonical_sha256, bank_set_canonical_sha256,
    canonical_sha256, compute_project_sync_plan, environment_canonical_sha256, export_api_to_curl,
    export_native_json, export_openapi_json, export_openapi_yaml, export_postman_collection,
    export_proto, import_auto, import_curl, import_har, import_native_json, import_openapi,
    import_postman_collection, import_proto, import_websocat, load_plan_canonical_sha256,
    scenario_canonical_sha256, validate_project_json_secrets, validate_project_secrets, ApiSpec,
    AssertionSpec, AssetKind, AssetManifestEntry, BankOperationType, BankVariableSetSpec,
    DataSourceSpec, EnvironmentScope, EnvironmentSpec, GrpcCallType, ImportFormat, ImportOptions,
    ImportReport, ProtocolKind, SimMockProjectEnvelope, SyncPlan, PROJECT_FORMAT,
};
use simmock_runner::{
    detect_main_bank_ops, encode_multipart_form_data, evaluate_assertions,
    generate_multipart_boundary, AssertionOutcome, BankConnectorConfig, BankConnectorManager,
    BankOperationResult, DataSourceHealthReport, DynamicProtoRegistry, GraphQlClient,
    GraphQlClientRequest, GraphQlClientResponse, GrpcClient, GrpcClientRequest, GrpcClientResponse,
    HttpTimingBreakdown, MockServerConfig, MockServerHandle, MockTrafficEvent, MultipartField,
    MultipartFieldValue, MultiProjectMockGateway, RunnerHttpClient, RunnerHttpRequest,
    RunnerHttpTransport, ScenarioExecutionReport, ScenarioExecutor, ScenarioRunConfig,
    SecretProvider, SseClient, SseClientRequest, SseReceivedEvent, SseStreamResult,
    StepResponseView, WsClient, WsClientRequest, WsConnectRequest, WsLiveEvent, WsLiveHandle,
    WsSessionResult, DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RESPONSE_BYTES,
};
use simmock_template::{
    DesktopLocalPolicy, GuardedHttpClient, OutboundCaller, OutboundContext, OutboundPolicy,
    TemplateEngine, VarExpandOptions,
};
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

use crate::error::{sanitize_ascii, scrub_sensitive_text, DesktopHostError};
use crate::gateway_manager::{
    self, MockProjectSummary, StandaloneListenerEntry, UnifiedGatewayState, UnifiedGatewayStatus,
    DEFAULT_UNIFIED_GATEWAY_PORT,
};
use crate::keyring::KeyringVault;
use crate::personal_domain::{
    self, PersonalBankSetsSnapshot, PersonalEnvsSnapshot, PersonalRequestsSnapshot, StorageStatus,
};
use crate::postman_request_import::{
    parse_postman_collection_to_requests, PersonalRequestImportReport,
};
use crate::server_auth::{
    CloudProjectListResponse, PasswordLoginRequest, PersonalSyncApplyPullResponse,
    PersonalSyncPlanResponse, PersonalSyncPushOutcome, PersonalSyncPushRequest, PkceSessionStatus,
    PkceStartRequest, PkceStartResult, ServerAuthManager, ServerProfileSummary, TokenLoginRequest,
};
use crate::runtime_db::{
    DebugHistoryQuery, DebugHistoryRecord, MockProjectRecord, RuntimeDb, WorkspaceRecord,
    DEFAULT_LOG_MAX_ROWS, DEFAULT_LOG_RETENTION_DAYS, SETTING_UNIFIED_GATEWAY_PORT,
};
use crate::storage_manager::StorageManager;
use crate::watcher::{
    WorkspaceChangedEvent, WorkspaceWatcher, DEFAULT_DEBOUNCE_MS,
    DEFAULT_SELF_WRITE_SUPPRESSION_MS,
};
use crate::workspace_store::{
    self, ApiKeyLocation, MultipartFieldKind, MultipartFieldSpec, RequestAuthKind, RequestAuthSpec,
    RequestBodyMode, RequestExtractRuleSpec, SavedRequestSpec, WorkspaceLayoutKind,
    WorkspaceLoadResult, WorkspaceParseError,
};

const TRAFFIC_CHANNEL_CAPACITY: usize = 512;
const BROADCAST_CAPACITY: usize = 256;
const TRAFFIC_TASK_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const REMOTE_SYNC_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CSV_PREVIEW_BYTES: usize = 256 * 1024;
const MAX_CSV_ASSET_BYTES: usize = 5 * 1024 * 1024;
const MAX_DEBUG_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;
const MAX_HISTORY_BODY_PREVIEW_BYTES: usize = 64 * 1024;
const DEFAULT_DESKTOP_USER_AGENT: &str = "MengDeck/1.0.0";

const EXACT_SENSITIVE_HEADERS: [&str; 8] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-simmock-token",
    "x-auth-token",
    "x-access-token",
];

const SENSITIVE_HEADER_SUBSTRINGS: [&str; 8] = [
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "api-key",
    "api_key",
    "apikey",
];

const fn default_true() -> bool {
    true
}

fn default_get_method() -> String {
    "GET".to_string()
}

const fn default_grpc_unary() -> GrpcCallType {
    GrpcCallType::Unary
}

/// Summary view of a registered workspace combined with live open/mock state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    /// Persisted workspace metadata from [`RuntimeDb`].
    pub record: WorkspaceRecord,
    /// Whether this workspace is currently loaded and watched in memory.
    pub is_open: bool,
    /// Whether a local multi-protocol mock server is running for this workspace.
    pub mock_running: bool,
    /// Bound local TCP port if the mock server is currently running.
    pub mock_port: Option<u16>,
    /// Number of fault-isolated single-file parse errors detected during the last load.
    pub parse_error_count: usize,
}

/// Complete live snapshot of an open workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    /// Persisted workspace metadata record.
    pub record: WorkspaceRecord,
    /// Loaded project contract envelope.
    pub project: SimMockProjectEnvelope,
    /// Fault-isolated single-file parse or hygiene diagnostics.
    pub parse_errors: Vec<WorkspaceParseError>,
    /// Loaded `.proto` sources keyed by workspace-relative path.
    pub proto_sources: BTreeMap<String, String>,
    /// Detected on-disk layout (`split_directory` or `monolithic_file`).
    pub layout: WorkspaceLayoutKind,
    /// Live status of the workspace's mock server, if running.
    pub mock_status: Option<MockServerStatus>,
    /// Loaded desktop-local API caller requests from `requests/`.
    #[serde(default)]
    pub requests: Vec<SavedRequestSpec>,
    /// Loaded desktop-local API caller folder list from `requests/collection.json`.
    #[serde(default)]
    pub request_directories: Vec<String>,
    /// Optional standalone listener port declared in `simmock.project.json`.
    #[serde(default)]
    pub standalone_port: Option<u16>,
    /// Whether standalone listener keeps `/mock/{project_code}` prefix (defaults to `true`).
    #[serde(default = "default_true")]
    pub standalone_keep_prefix: bool,
    /// Whether saving/reloading this workspace hot-reloaded an active Mock listener/gateway.
    #[serde(default)]
    pub hot_reloaded: bool,
}

/// Live status summary of a workspace's single-port five-protocol mock server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockServerStatus {
    /// Owning workspace identifier.
    pub workspace_id: String,
    /// Project slug code.
    pub project_code: String,
    /// Project display name.
    pub name: String,
    /// Bound local TCP port.
    pub port: u16,
    /// Whether the mock listener is actively serving traffic.
    pub running: bool,
    /// Currently selected active environment slug, if any.
    pub active_env_slug: Option<String>,
    /// Monotonic count of handled traffic events since server start.
    pub request_count: u64,
    /// RFC-3339 UTC timestamp when this mock server instance started.
    pub started_at_utc: String,
}

/// Live secret-scrubbed traffic event notification broadcast to host subscribers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceTrafficNotification {
    /// Owning workspace identifier.
    pub workspace_id: String,
    /// Secret-scrubbed traffic telemetry event.
    pub event: MockTrafficEvent,
    /// Updated request count for the workspace's running mock server.
    pub request_count: u64,
}

/// Notification broadcast whenever external filesystem edits trigger an automatic workspace reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceReloadNotification {
    /// Owning workspace identifier.
    pub workspace_id: String,
    /// Canonical workspace root path.
    pub root_path: String,
    /// Sorted unique workspace-relative paths reported by the watcher.
    pub changed_relative_paths: Vec<String>,
    /// Fault-isolated parse diagnostics from the reload.
    pub parse_errors: Vec<WorkspaceParseError>,
    /// Whether an active [`MockServerHandle`] was hot-reloaded.
    pub mock_reloaded: bool,
    /// RFC-3339 UTC timestamp when reload completed.
    pub reloaded_at_utc: String,
    /// Non-fatal bilingual error if manifest loading or `.proto` hot-reload failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<DesktopHostError>,
}

/// Outbound HTTP debug request executed in-process via [`RunnerHttpClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugHttpRequest {
    /// Optional client-assigned request identifier enabling cancellation via `cancel_debug_request`.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Optional workspace ID used to resolve environment variables and local mock port.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Optional environment slug overriding the workspace's active environment.
    #[serde(default)]
    pub env_slug: Option<String>,
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, etc.).
    pub method: String,
    /// Target URL (`http://` or `https://`), supporting `${vars.*}`, `:param`, and `{param}` templates.
    pub url: String,
    /// Optional custom request headers, supporting `${vars.*}` templates.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional body mode used to infer default `Content-Type` and multipart encoding.
    #[serde(default)]
    pub body_mode: Option<RequestBodyMode>,
    /// Optional UTF-8 request body string, supporting `${vars.*}` templates.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional base64-encoded binary request body (used when `body` is omitted).
    #[serde(default)]
    pub body_base64: Option<String>,
    /// Optional `multipart/form-data` rows (text and local file parts).
    #[serde(default)]
    pub multipart_fields: Vec<MultipartFieldSpec>,
    /// Optional local file path uploaded as raw binary request body.
    #[serde(default)]
    pub binary_file_path: Option<String>,
    /// Optional declarative authentication configuration (Bearer / Basic / API Key).
    #[serde(default)]
    pub auth: Option<RequestAuthSpec>,
    /// Optional path parameter substitutions for `:param` and `{param}` segments.
    #[serde(default)]
    pub path_params: BTreeMap<String, String>,
    /// Lowercased auto-generated header names explicitly disabled by the user.
    #[serde(default)]
    pub disabled_auto_headers: Vec<String>,
    /// Optional request timeout override in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Whether to follow HTTP 3xx redirects (defaults to `true`).
    #[serde(default = "default_true")]
    pub follow_redirects: bool,
    /// Optional maximum redirect hops (defaults to `DEFAULT_MAX_REDIRECTS`).
    #[serde(default)]
    pub max_redirects: Option<usize>,
    /// Optional maximum response payload bytes (defaults to `DEFAULT_MAX_RESPONSE_BYTES`).
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    /// When `true`, skips TLS server certificate verification for this local debug request.
    #[serde(default)]
    pub insecure_tls: bool,
    /// Whether to automatically decompress `gzip`, `deflate`, and `br` responses (defaults to `true`).
    #[serde(default = "default_true")]
    pub auto_decompress: bool,
    /// Optional HTTP/HTTPS/SOCKS proxy URL used to route this debug request (e.g. MengDeck capture proxy).
    #[serde(default)]
    pub proxy_url: Option<String>,
    /// Optional declarative response assertions evaluated after receiving the response.
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
    /// Optional declarative response variable extraction rules applied to active local env or keyring.
    #[serde(default)]
    pub extract_rules: Vec<RequestExtractRuleSpec>,
    /// Optional pre-request step pipeline executed via `ScenarioExecutor` before sending HTTP.
    #[serde(default)]
    pub pre_steps: Vec<simmock_protocol::ScenarioStepSpec>,
    /// Optional post-request step pipeline executed via `ScenarioExecutor` after extract rules.
    #[serde(default)]
    pub post_steps: Vec<simmock_protocol::ScenarioStepSpec>,
    /// Explicit execution domain (`"personal"` or `"project"`). Defaults to `"project"` when
    /// `workspace_id` is present, otherwise `"personal"`.
    #[serde(default)]
    pub domain: Option<String>,
    /// Optional default bank variable set slug for `SetVar` / extract mutations.
    #[serde(default)]
    pub target_set_slug_default: Option<String>,
    /// Whether to persist a secret-scrubbed entry in SQLite `debug_history` (defaults to `true`).
    #[serde(default = "default_true")]
    pub record_history: bool,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    #[serde(default)]
    pub extra_vars: BTreeMap<String, Value>,
}

impl Default for DebugHttpRequest {
    fn default() -> Self {
        Self {
            request_id: None,
            workspace_id: None,
            env_slug: None,
            method: default_get_method(),
            url: String::new(),
            headers: BTreeMap::new(),
            body_mode: None,
            body: None,
            body_base64: None,
            multipart_fields: Vec::new(),
            binary_file_path: None,
            auth: None,
            path_params: BTreeMap::new(),
            disabled_auto_headers: Vec::new(),
            timeout_ms: None,
            follow_redirects: true,
            max_redirects: None,
            max_response_bytes: None,
            insecure_tls: false,
            auto_decompress: true,
            proxy_url: None,
            assertions: Vec::new(),
            extract_rules: Vec::new(),
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            domain: None,
            target_set_slug_default: None,
            record_history: true,
            extra_vars: BTreeMap::new(),
        }
    }
}

/// Secret-scrubbed snapshot of the effective outbound HTTP request sent on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResolvedHttpRequestSnapshot {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_size_bytes: usize,
    #[serde(default)]
    pub body_preview: String,
}

/// Outcome of evaluating and optionally applying one single-request extract rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedVarOutcome {
    pub variable_name: String,
    pub source: String,
    pub value_preview: String,
    pub save_as_secret: bool,
    pub applied: bool,
    pub message_zh: String,
    pub message_en: String,
}

/// Item passed to `apply_extracted_vars` to persist extracted values into runtime overrides,
/// local env file (when `persist_to_env_file == true`), or OS keyring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedVarApplyItem {
    pub variable_name: String,
    pub value: String,
    #[serde(default)]
    pub save_as_secret: bool,
    #[serde(default)]
    pub persist_to_env_file: bool,
}

/// Structured HTTP debug response with phase timings and assertion evaluation results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugHttpResult {
    /// HTTP status code.
    pub status: u16,
    /// Final resolved URL after any redirects.
    pub final_url: String,
    /// Lowercased response headers.
    pub headers: BTreeMap<String, String>,
    /// Preserved individual `Set-Cookie` headers in wire order.
    #[serde(default)]
    pub set_cookies: Vec<String>,
    /// Lowercased raw response headers preserving duplicate keys.
    #[serde(default)]
    pub raw_headers: Vec<(String, String)>,
    /// Normalized response `Content-Type` header if present.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Decompressed encoding label (`gzip`, `deflate`, `br`) if auto-decompressed.
    #[serde(default)]
    pub decompressed_from: Option<String>,
    /// Number of HTTP 3xx redirects followed.
    #[serde(default)]
    pub redirect_count: usize,
    /// Lossy UTF-8 response body text.
    pub body_text: String,
    /// Optional base64-encoded exact raw response bytes for binary preview/download.
    #[serde(default)]
    pub body_base64: Option<String>,
    /// Parsed JSON response body when valid JSON.
    pub body_json: Option<Value>,
    /// Raw (or decompressed) response body size in bytes.
    pub body_size_bytes: usize,
    /// Network phase timing breakdown in milliseconds.
    pub timings: HttpTimingBreakdown,
    /// Per-assertion evaluation outcomes (secret-scrubbed).
    pub assertions: Vec<AssertionOutcome>,
    /// Whether all requested assertions passed (`true` when `assertions` is empty).
    pub assertions_passed: bool,
    /// Secret-scrubbed snapshot of the actual outbound request sent.
    #[serde(default)]
    pub resolved_request: ResolvedHttpRequestSnapshot,
    /// Outcomes for any configured single-request extract rules.
    #[serde(default)]
    pub extracted_vars: Vec<ExtractedVarOutcome>,
    /// True when `pre_steps` failed and blocked sending the main HTTP request.
    #[serde(default)]
    pub pre_steps_failed: bool,
    /// Execution trace of `pre_steps`.
    #[serde(default)]
    pub pre_step_outcomes: Vec<simmock_runner::StepExecutionOutcome>,
    /// Execution trace of `post_steps`.
    #[serde(default)]
    pub post_step_outcomes: Vec<simmock_runner::StepExecutionOutcome>,
    /// Non-secret (or redacted) runtime variable mutations persisted into `runtime_var_overrides`.
    #[serde(default)]
    pub persisted_mutations: Vec<simmock_runner::CapturedVarMutation>,
    /// Structured error when `pre_steps_failed == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DesktopHostError>,
}

/// Outbound GraphQL debug request executed in-process via [`GraphQlClient`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugGraphQlRequest {
    /// Optional workspace ID for environment variable and local mock port resolution.
    pub workspace_id: Option<String>,
    /// Optional environment slug override.
    pub env_slug: Option<String>,
    /// Target GraphQL endpoint URL (`http://` or `https://`).
    pub url: String,
    /// GraphQL query or mutation document.
    pub query: String,
    /// Optional operation name.
    pub operation_name: Option<String>,
    /// Optional JSON variables payload.
    pub variables: Option<Value>,
    /// Optional custom HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Optional timeout override in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

/// Outbound SSE debug request executed in-process via [`SseClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugSseRequest {
    /// Optional client-assigned request identifier used for cancellation via `debug_cancel_request`.
    pub request_id: Option<String>,
    /// Optional workspace ID for environment variable and local mock port resolution.
    pub workspace_id: Option<String>,
    /// Optional environment slug override.
    pub env_slug: Option<String>,
    /// Target SSE endpoint URL.
    pub url: String,
    /// HTTP method used to establish the SSE stream (defaults to `"GET"`).
    #[serde(default = "default_get_method")]
    pub method: String,
    /// Optional custom HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Optional UTF-8 request body.
    pub body: Option<String>,
    /// Optional stream timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional cap on total collected SSE events.
    pub max_events: Option<usize>,
    /// Optional cap on total bytes read across the stream.
    pub max_response_bytes: Option<usize>,
    /// When `true`, keep streaming until EOF or manual cancellation instead of timing out.
    pub unlimited_stream: bool,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

impl Default for DebugSseRequest {
    fn default() -> Self {
        Self {
            request_id: None,
            workspace_id: None,
            env_slug: None,
            url: String::new(),
            method: default_get_method(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: None,
            max_events: None,
            max_response_bytes: None,
            unlimited_stream: false,
            extra_vars: BTreeMap::new(),
        }
    }
}

/// Interactive WebSocket connect request executed in-process via [`WsClient::connect`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugWsConnectRequest {
    /// Client-assigned session identifier used for send and disconnect operations.
    pub session_id: String,
    /// Optional workspace ID for environment variable and local mock port resolution.
    pub workspace_id: Option<String>,
    /// Optional environment slug override.
    pub env_slug: Option<String>,
    /// Target WebSocket URL (`ws://` or `wss://`).
    pub url: String,
    /// Optional custom HTTP upgrade headers.
    pub headers: BTreeMap<String, String>,
    /// Optional `Sec-WebSocket-Protocol` subprotocols offered during handshake.
    pub subprotocols: Vec<String>,
    /// Optional handshake timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

/// Handshake metadata returned after an interactive WebSocket session connects.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugWsConnectResponse {
    /// Active session identifier.
    pub session_id: String,
    /// HTTP upgrade response status code (`101` on success).
    pub status_code: u16,
    /// Negotiated `Sec-WebSocket-Protocol` value, if any.
    pub negotiated_subprotocol: Option<String>,
    /// Lowercased HTTP upgrade response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Handshake elapsed duration in milliseconds.
    pub handshake_ms: f64,
}

/// Request payload to send a frame over an active interactive WebSocket session.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugWsSendRequest {
    /// Target active WebSocket session identifier.
    pub session_id: String,
    /// Optional workspace ID for resolving `${vars.*}` / `${secrets.*}` inside the frame payload.
    pub workspace_id: Option<String>,
    /// Optional environment slug override.
    pub env_slug: Option<String>,
    /// Frame to transmit.
    pub frame: WsFrameMessage,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

/// Real-time event streamed to the frontend over a Tauri channel for an active WebSocket session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DebugWsLiveEvent {
    /// Inbound data frame received from the peer.
    Frame {
        session_id: String,
        frame: WsFrameMessage,
    },
    /// Session terminated cleanly or unexpectedly.
    Closed {
        session_id: String,
        closed_cleanly: bool,
        code: Option<u16>,
        reason: Option<String>,
    },
    /// Transport or protocol error emitted on the live session.
    Error {
        session_id: String,
        error: DesktopHostError,
    },
}

/// Outbound WebSocket debug request executed in-process via [`WsClient`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugWsRequest {
    /// Optional workspace ID for environment variable and local mock port resolution.
    pub workspace_id: Option<String>,
    /// Optional environment slug override.
    pub env_slug: Option<String>,
    /// Target WebSocket URL (`ws://` or `wss://`).
    pub url: String,
    /// Optional custom upgrade headers.
    pub headers: BTreeMap<String, String>,
    /// Optional `Sec-WebSocket-Protocol` subprotocols offered during handshake.
    pub subprotocols: Vec<String>,
    /// Ordered outbound frames dispatched after handshake succeeds.
    pub outbound_frames: Vec<WsFrameMessage>,
    /// Optional number of inbound data frames to wait for before closing cleanly.
    pub expected_receive_count: Option<usize>,
    /// Optional handshake + session timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

/// Outbound gRPC debug request executed in-process via [`GrpcClient`] and [`DynamicProtoRegistry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugGrpcRequest {
    /// Target gRPC server endpoint (`http://host:port` or `https://host:port`).
    pub endpoint: String,
    /// Fully-qualified gRPC service name (for example `"demo.Greeter"`).
    pub service: String,
    /// RPC method name within `service`.
    pub method_name: String,
    /// gRPC streaming mode (defaults to `unary`).
    #[serde(default = "default_grpc_unary")]
    pub call_type: GrpcCallType,
    /// Custom request metadata headers.
    pub metadata: BTreeMap<String, String>,
    /// Ordered JSON request message payloads.
    pub request_messages: Vec<Value>,
    /// Optional invocation timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional environment slug override when a workspace is attached.
    pub env_slug: Option<String>,
    /// Optional inline `.proto` sources merged with (or used without) workspace `.proto` files.
    pub inline_proto_sources: BTreeMap<String, String>,
    /// Optional ad-hoc variable overrides merged into `${vars.*}`.
    pub extra_vars: BTreeMap<String, Value>,
}

impl Default for DebugGrpcRequest {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            service: String::new(),
            method_name: String::new(),
            call_type: GrpcCallType::Unary,
            metadata: BTreeMap::new(),
            request_messages: Vec::new(),
            timeout_ms: None,
            env_slug: None,
            inline_proto_sources: BTreeMap::new(),
            extra_vars: BTreeMap::new(),
        }
    }
}

/// Introspected RPC method metadata from compiled workspace `.proto` descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoMethodSummary {
    /// Short RPC method name (for example `"SayHello"`).
    pub name: String,
    /// Fully-qualified gRPC path (`"/pkg.Service/Method"`).
    pub full_name: String,
    /// Fully-qualified input Protobuf message name.
    pub input_type: String,
    /// Fully-qualified output Protobuf message name.
    pub output_type: String,
    /// Detected gRPC streaming call pattern.
    pub call_type: GrpcCallType,
}

/// Introspected Protobuf service metadata returned by [`DesktopHostRuntime::inspect_proto_services`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoServiceSummary {
    /// Fully-qualified service name (for example `"demo.Greeter"`).
    pub full_name: String,
    /// Short service name (for example `"Greeter"`).
    pub name: String,
    /// Sorted RPC methods declared on this service.
    pub methods: Vec<ProtoMethodSummary>,
}

/// Scenario execution output paired with `main`-phase Data Bank operation warnings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioExecutionBundle {
    /// Full three-phase (`setup` / `main` / `teardown`) scenario execution report.
    pub report: ScenarioExecutionReport,
    /// Deduplicated sorted `BankOp` keys detected inside `main_steps` or referenced API pre/post steps.
    pub main_bank_op_warnings: Vec<String>,
}

/// Supported export formats for [`DesktopHostRuntime::export_project`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormatKind {
    /// Canonical pretty-printed SimMock native JSON envelope.
    NativeJson,
    /// Postman Collection JSON.
    PostmanCollection,
    /// OpenAPI specification JSON.
    OpenApiJson,
    /// OpenAPI specification YAML.
    OpenApiYaml,
    /// Generated `.proto` definition from gRPC APIs.
    Proto,
    /// Shell `curl` command(s).
    Curl,
}

/// Result of [`DesktopHostRuntime::sync_push_to_server`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncPushOutcome {
    /// Computed three-way sync plan prior to pushing.
    pub plan: SyncPlan,
    /// Whether the push was sent (`false` when conflicts require explicit resolution).
    pub pushed: bool,
    /// Updated canonical sync base hashes persisted to [`RuntimeDb`].
    pub updated_base_hashes: BTreeMap<String, String>,
    /// Optional parsed JSON body returned by the remote SimMock Server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_response: Option<Value>,
}

/// Request payload for atomically committing a three-way sync merge or conflict resolution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResolutionRequest {
    /// Target workspace ID.
    pub workspace_id: String,
    /// Merged project envelope produced by applying pull updates and conflict choices.
    pub merged_project: SimMockProjectEnvelope,
    /// Remote project envelope pulled from the SimMock Server used as the new sync baseline.
    pub remote_project: SimMockProjectEnvelope,
    /// Entity keys whose remote baseline hash (or removal) has been acknowledged.
    pub acknowledged_entity_keys: Vec<String>,
    /// Whether `local`-scoped environments were included in this sync comparison.
    pub include_local_envs: bool,
    /// Optional SimMock Server base URL used to materialize missing remote asset blobs.
    #[serde(default)]
    pub server_url: Option<String>,
    /// Optional SimMock Server project reference used to materialize missing remote asset blobs.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Optional keyring secret ref for the bearer token used to materialize missing asset blobs.
    #[serde(default)]
    pub token_secret_ref: Option<String>,
}

/// Bounded RFC 4180 CSV preview payload returned by [`DesktopHostRuntime::preview_csv_asset`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsvAssetPreview {
    /// Asset key matching `assets_manifest`.
    pub asset_key: String,
    /// Workspace-relative path of the CSV file.
    pub relative_path: String,
    /// Parsed header row (first non-empty CSV record).
    pub headers: Vec<String>,
    /// Sampled data rows (capped by `max_rows`, 1..=50).
    pub rows: Vec<Vec<String>>,
    /// Number of sampled data rows returned in `rows`.
    pub total_rows_sampled: usize,
    /// True when the file exceeded 256 KiB or contained more rows than `max_rows`.
    pub truncated: bool,
    /// Total file size in bytes on disk.
    pub size_bytes: u64,
}

struct OpenWorkspaceState {
    record: WorkspaceRecord,
    root_path: PathBuf,
    load_result: WorkspaceLoadResult,
}

struct RunningMockEntry {
    handle: MockServerHandle,
    traffic_task: JoinHandle<()>,
}

#[derive(Clone)]
struct MockStatusMeta {
    workspace_id: String,
    project_code: String,
    name: String,
    port: u16,
    active_env_slug: Option<String>,
    started_at_utc: String,
    request_count: Arc<AtomicU64>,
}

impl MockStatusMeta {
    fn to_status(&self) -> MockServerStatus {
        MockServerStatus {
            workspace_id: self.workspace_id.clone(),
            project_code: self.project_code.clone(),
            name: self.name.clone(),
            port: self.port,
            running: true,
            active_env_slug: self.active_env_slug.clone(),
            request_count: self.request_count.load(Ordering::Relaxed),
            started_at_utc: self.started_at_utc.clone(),
        }
    }
}

type WorkspaceMockSlot = Arc<Mutex<Option<RunningMockEntry>>>;

struct ActiveWsSession {
    handle: WsLiveHandle,
    generation: u64,
}

struct DesktopHostInner {
    db: RuntimeDb,
    vault: KeyringVault,
    storage_manager: StorageManager,
    server_auth: ServerAuthManager,
    watcher: WorkspaceWatcher,
    outbound_policy: Arc<DesktopLocalPolicy>,
    open_workspaces: RwLock<HashMap<String, OpenWorkspaceState>>,
    running_mocks: StdRwLock<HashMap<String, WorkspaceMockSlot>>,
    mock_status_index: StdRwLock<HashMap<String, MockStatusMeta>>,
    unified_gateway: Mutex<Option<UnifiedGatewayState>>,
    standalone_listeners: Mutex<HashMap<String, StandaloneListenerEntry>>,
    storage_change_lock: Mutex<()>,
    project_errors: StdRwLock<BTreeMap<String, DesktopHostError>>,
    active_debug_cancels: StdMutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
    active_ws_sessions: StdMutex<HashMap<String, ActiveWsSession>>,
    ws_session_gen: AtomicU64,
    traffic_tx: broadcast::Sender<WorkspaceTrafficNotification>,
    reload_tx: broadcast::Sender<WorkspaceReloadNotification>,
    storage_root_tx: broadcast::Sender<StorageStatus>,
    watcher_shutdown_tx: watch::Sender<bool>,
    watcher_task: Mutex<Option<JoinHandle<()>>>,
    is_shutdown: AtomicBool,
}

/// Native pure-Rust desktop host runtime managing workspaces, five-protocol mock servers,
/// live watcher hot-reloads, in-process protocol debugging, Data Bank connectors, scenarios,
/// import/export, and dual-track three-way sync.
#[derive(Clone)]
pub struct DesktopHostRuntime {
    inner: Arc<DesktopHostInner>,
}

impl std::fmt::Debug for DesktopHostRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopHostRuntime")
            .field("running_mocks", &self.list_mock_statuses().len())
            .field(
                "is_shutdown",
                &self.inner.is_shutdown.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl DesktopHostRuntime {
    /// Creates a new [`DesktopHostRuntime`] with default watcher debounce (`200ms`).
    pub fn new(db: RuntimeDb, vault: KeyringVault) -> Result<Self, DesktopHostError> {
        Self::with_watcher_debounce(db, vault, DEFAULT_DEBOUNCE_MS)
    }

    /// Creates a new [`DesktopHostRuntime`] with a custom filesystem watcher debounce duration.
    pub fn with_watcher_debounce(
        db: RuntimeDb,
        vault: KeyringVault,
        debounce_ms: u64,
    ) -> Result<Self, DesktopHostError> {
        Self::with_storage_manager(db, vault, StorageManager::new(), debounce_ms)
    }

    /// Creates a new [`DesktopHostRuntime`] with an explicit [`StorageManager`] and watcher debounce.
    pub fn with_storage_manager(
        db: RuntimeDb,
        vault: KeyringVault,
        storage_manager: StorageManager,
        debounce_ms: u64,
    ) -> Result<Self, DesktopHostError> {
        let rt_handle = tokio::runtime::Handle::try_current().map_err(|err| {
            DesktopHostError::internal(
                format!("初始化桌面宿主运行时需要有效的 Tokio 运行时：{err}"),
                format!(
                    "Initializing desktop host runtime requires an active Tokio runtime: {err}"
                ),
            )
        })?;

        let watcher = WorkspaceWatcher::with_config(
            Duration::from_millis(debounce_ms.max(10)),
            Duration::from_millis(DEFAULT_SELF_WRITE_SUPPRESSION_MS),
        );
        let (traffic_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (reload_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (storage_root_tx, _) = broadcast::channel(16);
        let (watcher_shutdown_tx, watcher_shutdown_rx) = watch::channel(false);

        let inner = Arc::new(DesktopHostInner {
            db,
            vault,
            storage_manager,
            server_auth: ServerAuthManager::new(),
            watcher,
            outbound_policy: Arc::new(DesktopLocalPolicy::new()),
            open_workspaces: RwLock::new(HashMap::new()),
            running_mocks: StdRwLock::new(HashMap::new()),
            mock_status_index: StdRwLock::new(HashMap::new()),
            unified_gateway: Mutex::new(None),
            standalone_listeners: Mutex::new(HashMap::new()),
            storage_change_lock: Mutex::new(()),
            project_errors: StdRwLock::new(BTreeMap::new()),
            active_debug_cancels: StdMutex::new(HashMap::new()),
            active_ws_sessions: StdMutex::new(HashMap::new()),
            ws_session_gen: AtomicU64::new(0),
            traffic_tx,
            reload_tx,
            storage_root_tx,
            watcher_shutdown_tx,
            watcher_task: Mutex::new(None),
            is_shutdown: AtomicBool::new(false),
        });

        let runtime = Self { inner };
        let loop_runtime = runtime.clone();
        let watcher_rx = runtime.inner.watcher.subscribe();
        let handle = rt_handle.spawn(run_watcher_reload_loop(
            loop_runtime,
            watcher_rx,
            watcher_shutdown_rx,
        ));
        if let Ok(mut guard) = runtime.inner.watcher_task.try_lock() {
            *guard = Some(handle);
        }

        Ok(runtime)
    }

    /// Returns a reference to the application-private SQLite WAL [`RuntimeDb`].
    #[must_use]
    pub fn db(&self) -> &RuntimeDb {
        &self.inner.db
    }

    /// Returns a reference to the dual-layer [`KeyringVault`].
    #[must_use]
    pub fn vault(&self) -> &KeyringVault {
        &self.inner.vault
    }

    /// Subscribes to live secret-scrubbed [`WorkspaceTrafficNotification`] broadcasts.
    #[must_use]
    pub fn subscribe_traffic(&self) -> broadcast::Receiver<WorkspaceTrafficNotification> {
        self.inner.traffic_tx.subscribe()
    }

    /// Subscribes to external-edit [`WorkspaceReloadNotification`] broadcasts.
    #[must_use]
    pub fn subscribe_workspace_reloads(&self) -> broadcast::Receiver<WorkspaceReloadNotification> {
        self.inner.reload_tx.subscribe()
    }

    // =========================================================================
    // Workspace Management
    // =========================================================================

    /// Opens an existing workspace directory, updates [`RuntimeDb`] & search index,
    /// caches it in memory, and starts recursive filesystem watching.
    pub async fn open_workspace(
        &self,
        root_path: &Path,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let requested_path = root_path.to_path_buf();
        let (canonical_root, load_result) = tokio::task::spawn_blocking(move || {
            let resolved_root = workspace_store::resolve_open_workspace_data_root(&requested_path)?;
            let loaded = workspace_store::load_workspace(&resolved_root)?;
            Ok::<_, DesktopHostError>((resolved_root, loaded))
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("加载工作区后台任务异常中断：{err}"),
                format!("Workspace load blocking task failed: {err}"),
            )
        })??;

        let canonical_str = canonical_root.to_string_lossy().into_owned();
        let existing = self.inner.db.get_workspace_by_path(&canonical_str).await?;

        let now = now_utc_rfc3339();
        let record = match existing {
            Some(mut prev) => {
                prev.root_path = canonical_str;
                prev.project_code = load_result.project.project.code.clone();
                prev.name = load_result.project.project.name.clone();
                if prev.active_env_slug.is_none() {
                    prev.active_env_slug = default_env_slug(&load_result.project);
                }
                prev.updated_at = now;
                prev
            }
            None => WorkspaceRecord {
                id: Uuid::new_v4().to_string(),
                root_path: canonical_str,
                project_code: load_result.project.project.code.clone(),
                name: load_result.project.project.name.clone(),
                local_port_override: None,
                active_env_slug: default_env_slug(&load_result.project),
                last_sync_hashes_json: "{}".to_string(),
                remote_server_url: None,
                remote_project_id: None,
                updated_at: now,
            },
        };

        self.ensure_not_shutdown()?;
        let persisted = self.inner.db.upsert_workspace(&record).await?;
        self.inner
            .db
            .rebuild_search_index_with_requests(
                &persisted.id,
                &load_result.project,
                &load_result.requests,
            )
            .await?;

        self.ensure_not_shutdown()?;
        {
            let mut guard = self.inner.open_workspaces.write().await;
            if self.inner.is_shutdown.load(Ordering::SeqCst) {
                return Err(runtime_shutdown_error());
            }
            guard.insert(
                persisted.id.clone(),
                OpenWorkspaceState {
                    record: persisted.clone(),
                    root_path: canonical_root.clone(),
                    load_result: load_result.clone(),
                },
            );
        }

        if let Err(err) = self
            .inner
            .watcher
            .watch_workspace(&persisted.id, &canonical_root)
        {
            let mut guard = self.inner.open_workspaces.write().await;
            guard.remove(&persisted.id);
            return Err(err);
        }

        if self.inner.is_shutdown.load(Ordering::SeqCst) {
            let _ = self.inner.watcher.unwatch_workspace(&persisted.id);
            let mut guard = self.inner.open_workspaces.write().await;
            guard.remove(&persisted.id);
            return Err(runtime_shutdown_error());
        }

        let mock_status = self.mock_status_for(&persisted.id);
        Ok(WorkspaceSnapshot {
            record: persisted,
            project: load_result.project,
            parse_errors: load_result.parse_errors,
            proto_sources: load_result.proto_sources,
            layout: load_result.layout,
            mock_status,
            requests: load_result.requests,
            request_directories: load_result.request_directories,
            standalone_port: load_result.standalone_port,
            standalone_keep_prefix: load_result.standalone_keep_prefix,
            hot_reloaded: false,
        })
    }

    /// Initializes a new Git-friendly workspace directory under `<root_path>/<workspace_name>`
    /// (reusing an existing uninitialized folder of the same name without nesting) and opens it immediately.
    pub async fn create_workspace(
        &self,
        root_path: &Path,
        code: &str,
        name: &str,
        default_port: u16,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let project = workspace_store::create_default_project(code, name, default_port);
        let requested_root = root_path.to_path_buf();
        let workspace_name = name.to_string();
        let project_code = code.to_string();
        let tracker = self.inner.watcher.tracker();
        let target_root = tokio::task::spawn_blocking(move || {
            let resolved_root = workspace_store::resolve_create_workspace_data_root(
                &requested_root,
                &workspace_name,
                &project_code,
            )?;
            workspace_store::save_workspace(&resolved_root, &project, Some(&tracker))?;
            Ok::<_, DesktopHostError>(resolved_root)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("创建工作区写入任务异常中断：{err}"),
                format!("Workspace creation write task failed: {err}"),
            )
        })??;

        self.open_workspace(&target_root).await
    }

    /// Probes `folder_path` read-only for a root `simmock.project.json` manifest without mutating
    /// disk or scanning subdirectories.
    pub async fn inspect_workspace_folder(
        &self,
        folder_path: &Path,
    ) -> Result<workspace_store::WorkspaceFolderInspection, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let requested_path = folder_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            workspace_store::inspect_workspace_folder(&requested_path)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("探测工作区目录后台任务异常中断：{err}"),
                format!("Workspace folder inspect blocking task failed: {err}"),
            )
        })?
    }

    /// Saves `project` atomically to the workspace directory with self-write suppression,
    /// refreshes [`RuntimeDb`] metadata & search index, and hot-reloads any running mock server.
    pub async fn save_workspace_project(
        &self,
        workspace_id: &str,
        project: SimMockProjectEnvelope,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let (root_path, existing_record) = self.resolve_workspace_root_and_record(workspace_id).await?;
        let previous_project = {
            let guard = self.inner.open_workspaces.read().await;
            guard.get(&existing_record.id).map(|o| o.load_result.project.clone())
        };
        let previous_project = match previous_project {
            Some(p) => Some(p),
            None => {
                let read_root = root_path.clone();
                tokio::task::spawn_blocking(move || {
                    workspace_store::load_workspace(&read_root).ok().map(|l| l.project)
                })
                .await
                .ok()
                .flatten()
            }
        };

        let write_root = root_path.clone();
        let tracker = self.inner.watcher.tracker();
        let project_to_write = project;
        let load_result = tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace(&write_root, &project_to_write, Some(&tracker))?;
            workspace_store::load_workspace(&write_root)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存工作区后台任务异常中断：{err}"),
                format!("Workspace save blocking task failed: {err}"),
            )
        })??;

        if let Some(prev) = previous_project.as_ref() {
            let _cleanup_warnings = cleanup_removed_project_secrets(
                &self.inner.vault,
                &prev.project.code,
                prev,
                &load_result.project,
            );
        }

        let persisted = self
            .inner
            .db
            .update_workspace_project_meta(
                &existing_record.id,
                &load_result.project.project.code,
                &load_result.project.project.name,
            )
            .await?;
        self.inner
            .db
            .rebuild_search_index_with_requests(
                &persisted.id,
                &load_result.project,
                &load_result.requests,
            )
            .await?;

        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(&persisted.id) {
                open.record = persisted.clone();
                open.root_path = root_path.clone();
                open.load_result = load_result.clone();
            }
        }

        // Hot-reload active mock server, unified gateway, and standalone listeners if running.
        let hot_reloaded = self
            .hot_reload_running_mock(
                &persisted.id,
                &root_path,
                &load_result,
                persisted.active_env_slug.clone(),
            )
            .await?;

        let mock_status = self.mock_status_for(&persisted.id);
        Ok(WorkspaceSnapshot {
            record: persisted,
            project: load_result.project,
            parse_errors: load_result.parse_errors,
            proto_sources: load_result.proto_sources,
            layout: load_result.layout,
            mock_status,
            requests: load_result.requests,
            request_directories: load_result.request_directories,
            standalone_port: load_result.standalone_port,
            standalone_keep_prefix: load_result.standalone_keep_prefix,
            hot_reloaded,
        })
    }

    /// Saves desktop-local API caller `requests` & `request_directories` atomically under
    /// `requests/` with secret hard-gating and search index refresh, without reloading Mock routes.
    pub async fn save_workspace_requests(
        &self,
        workspace_id: &str,
        requests: Vec<SavedRequestSpec>,
        request_directories: Vec<String>,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let (root_path, existing_record) =
            self.resolve_workspace_root_and_record(workspace_id).await?;

        let write_root = root_path.clone();
        let tracker = self.inner.watcher.tracker();
        let load_result = tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace_requests(
                &write_root,
                &requests,
                &request_directories,
                Some(&tracker),
                false,
            )?;
            workspace_store::load_workspace(&write_root)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存 API 请求集合后台任务异常中断：{err}"),
                format!("Workspace requests save blocking task failed: {err}"),
            )
        })??;

        self.inner
            .db
            .rebuild_search_index_with_requests(
                &existing_record.id,
                &load_result.project,
                &load_result.requests,
            )
            .await?;

        let latest_record = {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(&existing_record.id) {
                open.root_path = root_path;
                open.load_result = load_result.clone();
                open.record.clone()
            } else {
                existing_record
            }
        };

        let mock_status = self.mock_status_for(&latest_record.id);
        Ok(WorkspaceSnapshot {
            record: latest_record,
            project: load_result.project,
            parse_errors: load_result.parse_errors,
            proto_sources: load_result.proto_sources,
            layout: load_result.layout,
            mock_status,
            requests: load_result.requests,
            request_directories: load_result.request_directories,
            standalone_port: load_result.standalone_port,
            standalone_keep_prefix: load_result.standalone_keep_prefix,
            hot_reloaded: false,
        })
    }

    /// Stops any active mock server, unregisters the filesystem watcher, and evicts `workspace_id`
    /// from the open in-memory cache.
    pub async fn close_workspace(&self, workspace_id: &str) -> Result<(), DesktopHostError> {
        self.stop_mock_server(workspace_id).await?;
        self.prune_idle_mock_slot(workspace_id);
        let _ = self.inner.watcher.unwatch_workspace(workspace_id);
        let mut guard = self.inner.open_workspaces.write().await;
        guard.remove(workspace_id);
        Ok(())
    }

    /// Closes any active mock server/watcher for `workspace_id` and unregisters the workspace
    /// from [`RuntimeDb`] without deleting any files from disk.
    pub async fn remove_workspace(&self, workspace_id: &str) -> Result<bool, DesktopHostError> {
        self.ensure_not_shutdown()?;
        self.close_workspace(workspace_id).await?;
        self.inner.db.delete_workspace(workspace_id).await
    }

    /// Authoritatively resolves the disk root directory for a registered workspace and verifies
    /// that it still exists as a directory.
    pub async fn resolve_workspace_root_path(
        &self,
        workspace_id: &str,
    ) -> Result<PathBuf, DesktopHostError> {
        let record = self
            .inner
            .db
            .get_workspace(workspace_id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("工作区 `{workspace_id}`"),
                    format!("workspace `{workspace_id}`"),
                )
            })?;
        let path = PathBuf::from(&record.root_path);
        if !path.is_dir() {
            return Err(DesktopHostError::new(
                "desktop.not_found",
                format!("工作区目录不存在或已被移动：{}", record.root_path),
                format!(
                    "Workspace directory does not exist or was moved: {}",
                    record.root_path
                ),
            ));
        }
        Ok(path)
    }

    /// Lists all workspaces registered in [`RuntimeDb`] enriched with live open and mock statuses.
    pub async fn list_workspaces(&self) -> Result<Vec<WorkspaceSummary>, DesktopHostError> {
        let records = self.inner.db.list_workspaces().await?;
        let open_guard = self.inner.open_workspaces.read().await;
        let status_guard = self
            .inner
            .mock_status_index
            .read()
            .unwrap_or_else(|p| p.into_inner());

        let mut summaries = Vec::with_capacity(records.len());
        for record in records {
            let open_state = open_guard.get(&record.id);
            let mock_meta = status_guard.get(&record.id);
            summaries.push(WorkspaceSummary {
                is_open: open_state.is_some(),
                mock_running: mock_meta.is_some(),
                mock_port: mock_meta.map(|m| m.port),
                parse_error_count: open_state
                    .map(|s| s.load_result.parse_errors.len())
                    .unwrap_or(0),
                record,
            });
        }
        Ok(summaries)
    }

    /// Returns the live [`WorkspaceSnapshot`] for an open workspace (or loads it from [`RuntimeDb`] if registered).
    pub async fn get_workspace_snapshot(
        &self,
        workspace_id: &str,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let mock_status = self.mock_status_for(&state.record.id);
        Ok(WorkspaceSnapshot {
            record: state.record,
            project: state.load_result.project,
            parse_errors: state.load_result.parse_errors,
            proto_sources: state.load_result.proto_sources,
            layout: state.load_result.layout,
            mock_status,
            requests: state.load_result.requests,
            request_directories: state.load_result.request_directories,
            standalone_port: state.load_result.standalone_port,
            standalone_keep_prefix: state.load_result.standalone_keep_prefix,
            hot_reloaded: false,
        })
    }

    /// Updates the workspace's active environment slug in [`RuntimeDb`], memory cache,
    /// and updates any running mock server to serve with the newly selected environment.
    pub async fn set_workspace_active_env(
        &self,
        workspace_id: &str,
        env_slug: Option<String>,
    ) -> Result<WorkspaceRecord, DesktopHostError> {
        let normalized_slug = env_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(slug) = normalized_slug.as_deref() {
            let state = self.get_or_load_open_workspace(workspace_id).await?;
            if !state
                .load_result
                .project
                .environments
                .iter()
                .any(|env| env.slug == slug)
            {
                return Err(DesktopHostError::not_found(
                    format!("环境 `{slug}`"),
                    format!("Environment `{}`", sanitize_ascii(slug)),
                ));
            }
        }

        let updated = self
            .inner
            .db
            .update_workspace_active_env(workspace_id, normalized_slug.as_deref())
            .await?;

        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(workspace_id) {
                open.record = updated.clone();
            }
        }

        // MockServerHandle binds active_env_slug at start time, so restart on the same bound port
        // when the legacy single-workspace mock server is active.
        if let Some(current_port) = self.running_mock_port(workspace_id) {
            let _ = self
                .start_mock_server(workspace_id, Some(current_port))
                .await?;
        }
        // Also hot-reload unified gateway / standalone listeners with the newly active env.
        let root_and_loaded = {
            let guard = self.inner.open_workspaces.read().await;
            guard
                .get(workspace_id)
                .map(|o| (o.root_path.clone(), o.load_result.clone()))
        };
        if let Some((root_path, loaded)) = root_and_loaded {
            let _ = self
                .hot_reload_running_mock(
                    workspace_id,
                    &root_path,
                    &loaded,
                    updated.active_env_slug.clone(),
                )
                .await;
        }

        Ok(updated)
    }

    /// Updates the workspace's local port override in [`RuntimeDb`] and open cache.
    pub async fn set_workspace_port_override(
        &self,
        workspace_id: &str,
        port_override: Option<u16>,
    ) -> Result<WorkspaceRecord, DesktopHostError> {
        let updated = self
            .inner
            .db
            .update_workspace_port_override(workspace_id, port_override)
            .await?;

        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(workspace_id) {
                open.record = updated.clone();
            }
        }

        Ok(updated)
    }

    /// Restores a saved stub snapshot from `runtime_db.example_versions`, saves the workspace
    /// atomically, and hot-reloads any running mock server.
    pub async fn rollback_example_version(
        &self,
        workspace_id: &str,
        version_id: i64,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        let version = self
            .inner
            .db
            .get_example_version(workspace_id, version_id)
            .await?;
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let mut project = state.load_result.project;

        let target_api = project
            .apis
            .iter_mut()
            .find(|api| api_matches_key(api, &version.api_key))
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("接口路由 `{}`", version.api_key),
                    format!("API route `{}`", sanitize_ascii(&version.api_key)),
                )
            })?;

        if let Some(existing) = target_api
            .examples
            .iter_mut()
            .find(|stub| stub.name == version.example_name || stub.name == version.stub.name)
        {
            *existing = version.stub;
        } else {
            target_api.examples.push(version.stub);
        }

        self.save_workspace_project(workspace_id, project).await
    }

    /// Reads and parses a bounded RFC 4180 preview of a `DatasetCsv` asset inside `workspace_id`.
    pub async fn preview_csv_asset(
        &self,
        workspace_id: &str,
        asset_key: &str,
        max_rows: Option<usize>,
    ) -> Result<CsvAssetPreview, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let trimmed_key = asset_key.trim();
        let entry = state
            .load_result
            .project
            .assets_manifest
            .iter()
            .find(|item| item.asset_key == trimmed_key && item.kind == AssetKind::DatasetCsv)
            .cloned()
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("CSV 数据集资源 `{trimmed_key}`"),
                    format!("CSV dataset asset `{}`", sanitize_ascii(trimmed_key)),
                )
            })?;

        let cap = max_rows.unwrap_or(20).clamp(1, 50);
        let root_path = state.root_path.clone();
        let rel_path = entry.relative_path.clone();
        let out_key = entry.asset_key.clone();

        tokio::task::spawn_blocking(move || {
            let target_path = workspace_store::resolve_safe_workspace_path(&root_path, &rel_path)?;
            let meta = fs::symlink_metadata(&target_path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    DesktopHostError::not_found(
                        format!("CSV 文件 `{rel_path}`"),
                        format!("CSV file `{}`", sanitize_ascii(&rel_path)),
                    )
                } else {
                    DesktopHostError::io(
                        format!("无法读取 CSV 文件元数据 `{rel_path}`"),
                        format!("Failed to inspect CSV file metadata `{}`", sanitize_ascii(&rel_path)),
                        err,
                    )
                }
            })?;
            if meta.file_type().is_symlink() {
                let canonical_root = fs::canonicalize(&root_path).map_err(|err| {
                    DesktopHostError::io(
                        "无法解析工作区根目录",
                        "Failed to canonicalize workspace root",
                        err,
                    )
                })?;
                let resolved = fs::canonicalize(&target_path).map_err(|err| {
                    DesktopHostError::invalid_input(
                        format!("无效的符号链接 CSV 路径 `{rel_path}`：{err}"),
                        format!("Invalid symlink CSV path `{}`: {err}", sanitize_ascii(&rel_path)),
                    )
                })?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(DesktopHostError::invalid_input(
                        format!("检测到 CSV 符号链接越界逃逸 `{rel_path}`"),
                        format!("CSV symlink escape rejected for `{}`", sanitize_ascii(&rel_path)),
                    ));
                }
            }
            if !target_path.is_file() {
                return Err(DesktopHostError::invalid_input(
                    format!("CSV 路径 `{rel_path}` 不是普通文件"),
                    format!("CSV path `{}` is not a regular file", sanitize_ascii(&rel_path)),
                ));
            }

            let file = File::open(&target_path).map_err(|err| {
                DesktopHostError::io(
                    format!("无法打开 CSV 文件 `{rel_path}`"),
                    format!("Failed to open CSV file `{}`", sanitize_ascii(&rel_path)),
                    err,
                )
            })?;
            let size_bytes = file
                .metadata()
                .map_err(|err| {
                    DesktopHostError::io(
                        format!("无法读取 CSV 文件大小 `{rel_path}`"),
                        format!("Failed to read CSV file size `{}`", sanitize_ascii(&rel_path)),
                        err,
                    )
                })?
                .len();

            let mut bounded = Vec::new();
            file.take((MAX_CSV_PREVIEW_BYTES + 1) as u64)
                .read_to_end(&mut bounded)
                .map_err(|err| {
                    DesktopHostError::io(
                        format!("读取 CSV 文件失败 `{rel_path}`"),
                        format!("Failed to read CSV file `{}`", sanitize_ascii(&rel_path)),
                        err,
                    )
                })?;

            let byte_truncated = bounded.len() > MAX_CSV_PREVIEW_BYTES;
            if byte_truncated {
                bounded.truncate(MAX_CSV_PREVIEW_BYTES);
            }

            let text = if byte_truncated {
                let mut decoded = match std::str::from_utf8(&bounded) {
                    Ok(valid) => valid.to_string(),
                    Err(err) => {
                        if err.error_len().is_some() {
                            return Err(DesktopHostError::invalid_input(
                                format!("CSV 文件 `{rel_path}` 不是有效的 UTF-8 编码：{err}"),
                                format!(
                                    "CSV file `{}` is not valid UTF-8: {err}",
                                    sanitize_ascii(&rel_path)
                                ),
                            ));
                        }
                        std::str::from_utf8(&bounded[..err.valid_up_to()])
                            .unwrap_or("")
                            .to_string()
                    }
                };
                if let Some(last_nl) = decoded.rfind('\n') {
                    decoded.truncate(last_nl);
                }
                decoded
            } else {
                String::from_utf8(bounded).map_err(|err| {
                    DesktopHostError::invalid_input(
                        format!("CSV 文件 `{rel_path}` 不是有效的 UTF-8 编码：{err}"),
                        format!("CSV file `{}` is not valid UTF-8: {err}", sanitize_ascii(&rel_path)),
                    )
                })?
            };

            let (headers, rows, has_more_rows) = parse_csv_preview(&text, cap);
            let total_rows_sampled = rows.len();

            Ok(CsvAssetPreview {
                asset_key: out_key,
                relative_path: rel_path,
                headers,
                rows,
                total_rows_sampled,
                truncated: byte_truncated || has_more_rows,
                size_bytes,
            })
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("CSV 预览后台任务异常中断：{err}"),
                format!("CSV preview task failed: {err}"),
            )
        })?
    }

    /// Validates and atomically saves a CSV dataset under `datasets/<filename>` with
    /// watcher self-write suppression and returns its [`AssetManifestEntry`].
    pub async fn save_csv_asset(
        &self,
        workspace_id: &str,
        asset_key: &str,
        filename: &str,
        content: &str,
    ) -> Result<AssetManifestEntry, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let state = self.get_or_load_open_workspace(workspace_id).await?;

        let clean_asset_key = asset_key.trim();
        let valid_key = !clean_asset_key.is_empty()
            && clean_asset_key.len() <= 128
            && !clean_asset_key.contains("..")
            && clean_asset_key
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric())
            && clean_asset_key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
        if !valid_key {
            return Err(DesktopHostError::invalid_input(
                format!("非法的 CSV 资源键 `{asset_key}`：仅允许字母数字开头及 `[A-Za-z0-9._-]`"),
                format!(
                    "Invalid CSV asset key `{}`: must start with ASCII alphanumeric and contain only `[A-Za-z0-9._-]`",
                    sanitize_ascii(asset_key)
                ),
            ));
        }

        let clean_filename = sanitize_csv_filename(filename)?;
        let size_bytes = content.len();
        if size_bytes > MAX_CSV_ASSET_BYTES {
            return Err(DesktopHostError::invalid_input(
                format!("CSV 文件大小超出 5 MiB 上限（当前 {size_bytes} 字节）"),
                format!("CSV content exceeds 5 MiB limit (got {size_bytes} bytes)"),
            ));
        }

        let relative_path = format!("datasets/{clean_filename}");
        let sha256 = format!("{:x}", Sha256::digest(content.as_bytes()));
        let root_path = state.root_path;
        let rel_clone = relative_path.clone();
        let bytes = content.as_bytes().to_vec();
        let tracker = self.inner.watcher.tracker();

        tokio::task::spawn_blocking(move || {
            let target_path = workspace_store::resolve_safe_workspace_path(&root_path, &rel_clone)?;
            if target_path.is_dir() {
                return Err(DesktopHostError::invalid_input(
                    format!("目标路径 `{rel_clone}` 是一个目录"),
                    format!("Target path `{}` is a directory", sanitize_ascii(&rel_clone)),
                ));
            }
            workspace_store::atomic_write_bytes(&target_path, &bytes, Some(&tracker))
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存 CSV 文件后台任务异常中断：{err}"),
                format!("CSV save task failed: {err}"),
            )
        })??;

        Ok(AssetManifestEntry {
            asset_key: clean_asset_key.to_string(),
            kind: AssetKind::DatasetCsv,
            relative_path,
            sha256,
            size_bytes: size_bytes as u64,
            mime_type: "text/csv".to_string(),
        })
    }

    /// Validates and atomically saves a `.proto` schema under a safe workspace-relative path
    /// with watcher self-write suppression and returns its [`AssetManifestEntry`].
    pub async fn save_proto_asset(
        &self,
        workspace_id: &str,
        asset_key: &str,
        relative_path: &str,
        content: &str,
    ) -> Result<AssetManifestEntry, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let state = self.get_or_load_open_workspace(workspace_id).await?;

        let clean_asset_key = asset_key.trim();
        let valid_key = !clean_asset_key.is_empty()
            && clean_asset_key.len() <= 128
            && !clean_asset_key.contains("..")
            && clean_asset_key
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric())
            && clean_asset_key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
        if !valid_key {
            return Err(DesktopHostError::invalid_input(
                format!("非法的 Proto 资源键 `{asset_key}`：仅允许字母数字开头及 `[A-Za-z0-9._-]`"),
                format!(
                    "Invalid Proto asset key `{}`: must start with ASCII alphanumeric and contain only `[A-Za-z0-9._-]`",
                    sanitize_ascii(asset_key)
                ),
            ));
        }

        let size_bytes = content.len();
        if size_bytes > workspace_store::MAX_ASSET_BLOB_BYTES {
            return Err(DesktopHostError::invalid_input(
                format!("Proto 文件大小超出 32 MiB 上限（当前 {size_bytes} 字节）"),
                format!("Proto content exceeds 32 MiB limit (got {size_bytes} bytes)"),
            ));
        }

        let clean_path = workspace_store::validate_asset_target_relative_path(relative_path)?;
        let is_proto = clean_path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("proto"));
        if !is_proto {
            return Err(DesktopHostError::invalid_input(
                format!("Proto 资源路径 `{relative_path}` 必须以 `.proto` 结尾"),
                format!(
                    "Proto asset path `{}` must end with `.proto`",
                    sanitize_ascii(relative_path)
                ),
            ));
        }
        let normalized_relative_path = clean_path
            .components()
            .filter_map(|component| match component {
                std::path::Component::Normal(segment) => {
                    Some(segment.to_string_lossy().into_owned())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");

        let sha256 = format!("{:x}", Sha256::digest(content.as_bytes()));
        let root_path = state.root_path;
        let rel_for_write = normalized_relative_path.clone();
        let bytes = content.as_bytes().to_vec();
        let tracker = self.inner.watcher.tracker();

        tokio::task::spawn_blocking(move || {
            let target_path =
                workspace_store::resolve_safe_workspace_path(&root_path, &rel_for_write)?;
            if target_path.is_dir() {
                return Err(DesktopHostError::invalid_input(
                    format!("目标路径 `{rel_for_write}` 是一个目录"),
                    format!(
                        "Target path `{}` is a directory",
                        sanitize_ascii(&rel_for_write)
                    ),
                ));
            }
            workspace_store::atomic_write_bytes(&target_path, &bytes, Some(&tracker))
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存 Proto 文件后台任务异常中断：{err}"),
                format!("Proto save task failed: {err}"),
            )
        })??;

        Ok(AssetManifestEntry {
            asset_key: clean_asset_key.to_string(),
            kind: AssetKind::Proto,
            relative_path: normalized_relative_path,
            sha256,
            size_bytes: size_bytes as u64,
            mime_type: "text/plain; charset=utf-8".to_string(),
        })
    }

    // =========================================================================
    // Multi-Workspace Single-Port Five-Protocol Mock Manager
    // =========================================================================

    /// Starts (or restarts) a single-port five-protocol [`MockServerHandle`] for `workspace_id`.
    ///
    /// Port resolution precedence: `port_override` > `record.local_port_override` > `project.default_port`
    /// (`0` requests an ephemeral OS-assigned port).
    pub async fn start_mock_server(
        &self,
        workspace_id: &str,
        port_override: Option<u16>,
    ) -> Result<MockServerStatus, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        self.ensure_not_shutdown()?;

        let ws_slot = self.get_or_create_mock_slot(&state.record.id);
        let mut slot_guard = ws_slot.lock().await;
        self.ensure_not_shutdown()?;

        // Stop any existing running instance for this workspace while holding its per-workspace slot
        // so concurrent start/stop/reload calls for the same workspace serialize cleanly and never
        // invert status index updates, without blocking unrelated workspaces.
        if let Some(old_entry) = slot_guard.take() {
            {
                let mut idx = self
                    .inner
                    .mock_status_index
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                idx.remove(&state.record.id);
            }
            stop_mock_entry(old_entry).await;
        }
        self.ensure_not_shutdown()?;

        let target_port = port_override
            .or(state.record.local_port_override)
            .unwrap_or(state.load_result.project.project.default_port);
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);

        let (traffic_tx, traffic_rx) = mpsc::channel::<MockTrafficEvent>(TRAFFIC_CHANNEL_CAPACITY);
        let mut config = MockServerConfig::new(
            state.load_result.project.clone(),
            Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
        )
        .with_bind_addr(bind_addr)
        .with_proto_sources(state.load_result.proto_sources.clone())
        .with_asset_root(state.root_path.clone())
        .with_traffic_tx(traffic_tx);

        if let Some(env_slug) = state.record.active_env_slug.clone() {
            config = config.with_active_env(env_slug);
        }

        let handle = MockServerHandle::start(config).await.map_err(|err| {
            if err.code == "runner.mock_bind_failed"
                && target_port != 0
                && is_port_in_use_error(&err.en, bind_addr)
            {
                DesktopHostError::port_in_use(target_port)
            } else {
                DesktopHostError::from(err)
            }
        })?;

        let bound_port = handle.port();
        let started_at_utc = now_utc_rfc3339();
        let request_count = Arc::new(AtomicU64::new(0));

        let traffic_task = tokio::spawn(run_traffic_consumer(
            state.record.id.clone(),
            self.inner.db.clone(),
            self.inner.traffic_tx.clone(),
            Arc::clone(&request_count),
            traffic_rx,
        ));

        let new_entry = RunningMockEntry {
            handle,
            traffic_task,
        };

        if self.inner.is_shutdown.load(Ordering::SeqCst) {
            stop_mock_entry(new_entry).await;
            return Err(runtime_shutdown_error());
        }

        let status_meta = MockStatusMeta {
            workspace_id: state.record.id.clone(),
            project_code: state.load_result.project.project.code.clone(),
            name: state.load_result.project.project.name.clone(),
            port: bound_port,
            active_env_slug: state.record.active_env_slug.clone(),
            started_at_utc: started_at_utc.clone(),
            request_count: Arc::clone(&request_count),
        };
        let status = status_meta.to_status();

        *slot_guard = Some(new_entry);
        {
            let mut idx = self
                .inner
                .mock_status_index
                .write()
                .unwrap_or_else(|p| p.into_inner());
            idx.insert(state.record.id, status_meta);
        }

        Ok(status)
    }

    /// Gracefully stops the running mock server and flushes its traffic consumer for `workspace_id`.
    pub async fn stop_mock_server(&self, workspace_id: &str) -> Result<(), DesktopHostError> {
        let Some(ws_slot) = self.find_mock_slot(workspace_id) else {
            let mut idx = self
                .inner
                .mock_status_index
                .write()
                .unwrap_or_else(|p| p.into_inner());
            idx.remove(workspace_id);
            return Ok(());
        };

        let mut slot_guard = ws_slot.lock().await;
        let removed = slot_guard.take();
        {
            let mut idx = self
                .inner
                .mock_status_index
                .write()
                .unwrap_or_else(|p| p.into_inner());
            idx.remove(workspace_id);
        }

        if let Some(entry) = removed {
            stop_mock_entry(entry).await;
        }
        Ok(())
    }

    /// Lists statuses of all currently running workspace mock servers (sorted by `workspace_id`).
    #[must_use]
    pub fn list_mock_statuses(&self) -> Vec<MockServerStatus> {
        let guard = self
            .inner
            .mock_status_index
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let mut statuses: Vec<MockServerStatus> =
            guard.values().map(MockStatusMeta::to_status).collect();
        statuses.sort_by(|a, b| a.workspace_id.cmp(&b.workspace_id));
        statuses
    }

    /// Returns the currently bound local TCP port for `workspace_id`, if its mock server is running.
    #[must_use]
    pub fn running_mock_port(&self, workspace_id: &str) -> Option<u16> {
        let guard = self
            .inner
            .mock_status_index
            .read()
            .unwrap_or_else(|p| p.into_inner());
        guard.get(workspace_id).map(|m| m.port)
    }

    /// Returns the workspace's configured local mock port (`local_port_override` or `default_port`),
    /// if the workspace is open and configured with a non-zero port.
    async fn configured_mock_port(&self, workspace_id: &str) -> Option<u16> {
        let guard = self.inner.open_workspaces.read().await;
        let state = guard.get(workspace_id)?;
        let port = state
            .record
            .local_port_override
            .unwrap_or(state.load_result.project.project.default_port);
        (port > 0).then_some(port)
    }

    async fn rewrite_mock_not_running_if_applicable(
        &self,
        err: DesktopHostError,
        workspace_id: Option<&str>,
        target_url: &str,
        running_mock_port: Option<u16>,
    ) -> DesktopHostError {
        if running_mock_port.is_some() || !is_connection_refused_error(&err) {
            return err;
        }
        let Some(ws_id) = workspace_id else {
            return err;
        };
        let expected_port = self.configured_mock_port(ws_id).await;
        maybe_rewrite_mock_not_running_error(err, target_url, expected_port, running_mock_port)
    }

    // =========================================================================
    // In-Process Multi-Protocol Debug, Data Bank, Scenario, Helpers & Sync
    // =========================================================================

    /// Cancels an in-flight HTTP debug request identified by `request_id`.
    ///
    /// Returns `true` if a matching active request was signalled, `false` if already completed.
    #[must_use]
    pub fn cancel_debug_request(&self, request_id: &str) -> bool {
        let trimmed = request_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let sender = self
            .inner
            .active_debug_cancels
            .lock()
            .ok()
            .and_then(|mut map| map.remove(trimmed));
        if let Some(tx) = sender {
            let _ = tx.send(());
            return true;
        }
        false
    }

    /// Queries client-side debug history from the application-private SQLite cache.
    pub async fn query_debug_history(
        &self,
        query: DebugHistoryQuery,
    ) -> Result<Vec<DebugHistoryRecord>, DesktopHostError> {
        self.inner.db.query_debug_history(&query).await
    }

    /// Deletes a single client-side debug history record by ID.
    pub async fn delete_debug_history(&self, id: &str) -> Result<bool, DesktopHostError> {
        self.inner.db.delete_debug_history(id).await
    }

    /// Clears client-side debug history for a workspace (`None` clears all buckets).
    pub async fn clear_debug_history(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<u64, DesktopHostError> {
        self.inner.db.clear_debug_history(workspace_id).await
    }

    /// Atomically clears debug history for a workspace (`None` clears all buckets) and returns
    /// the deleted records for session undo.
    pub async fn clear_debug_history_returning(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<DebugHistoryRecord>, DesktopHostError> {
        self.inner
            .db
            .clear_debug_history_returning(workspace_id)
            .await
    }

    /// Restores debug history records verbatim without running the 500-row cap prune.
    pub async fn restore_debug_history(
        &self,
        records: &[DebugHistoryRecord],
    ) -> Result<usize, DesktopHostError> {
        self.inner.db.restore_debug_history(records).await
    }

    /// Deletes a specific batch of debug history records by ID (used for Redo of clear/delete).
    pub async fn delete_debug_history_batch(
        &self,
        ids: &[String],
    ) -> Result<u64, DesktopHostError> {
        self.inner.db.delete_debug_history_batch(ids).await
    }

    /// Writes exact decoded response bytes to `path` for the response "Save to File" action.
    pub async fn save_response_file(
        &self,
        path: &str,
        body_base64: Option<&str>,
        body_text: Option<&str>,
    ) -> Result<usize, DesktopHostError> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(DesktopHostError::invalid_input(
                "保存文件路径不能为空",
                "Target file path cannot be empty",
            ));
        }
        let bytes = if let Some(b64) = body_base64 {
            BASE64.decode(b64.trim()).map_err(|err| {
                DesktopHostError::invalid_input(
                    format!("响应体 Base64 解码失败：{err}"),
                    format!("Failed to decode response body base64: {err}"),
                )
            })?
        } else {
            body_text.unwrap_or_default().as_bytes().to_vec()
        };
        let len = bytes.len();
        tokio::fs::write(trimmed, &bytes).await.map_err(|err| {
            DesktopHostError::io(
                format!("保存响应文件失败 `{trimmed}`"),
                format!("Failed to save response file `{}`", sanitize_ascii(trimmed)),
                err,
            )
        })?;
        Ok(len)
    }

    /// Applies extracted variables: sensitive names (or `save_as_secret == true`) are forced into
    /// OS keyring under canonical `env_secret_ref`; non-secret values default to SQLite
    /// `runtime_var_overrides` (never dirtying `.env.json`) unless `persist_to_env_file == true`.
    pub async fn apply_extracted_vars(
        &self,
        workspace_id: Option<&str>,
        env_slug: Option<&str>,
        items: Vec<ExtractedVarApplyItem>,
    ) -> Result<Vec<ExtractedVarOutcome>, DesktopHostError> {
        self.apply_extracted_vars_for_domain(None, workspace_id, env_slug, items)
            .await
    }

    pub async fn apply_extracted_vars_for_domain(
        &self,
        domain: Option<&str>,
        workspace_id: Option<&str>,
        env_slug: Option<&str>,
        items: Vec<ExtractedVarApplyItem>,
    ) -> Result<Vec<ExtractedVarOutcome>, DesktopHostError> {
        let is_personal = domain
            .map(|d| d.trim().eq_ignore_ascii_case("personal"))
            .unwrap_or_else(|| {
                workspace_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
            });
        let domain_str = if is_personal { "personal" } else { "project" };
        let project_code_opt: Option<String> = if is_personal {
            None
        } else if let Some(ws_id) = workspace_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.get_workspace_snapshot(ws_id)
                .await
                .ok()
                .map(|s| s.project.project.code)
        } else {
            None
        };
        let domain_key = if is_personal {
            "personal".to_string()
        } else {
            format!(
                "project:{}",
                workspace_id.map(str::trim).unwrap_or_default()
            )
        };

        let mut outcomes = Vec::with_capacity(items.len());
        let mut env_updates: Vec<(String, String)> = Vec::new();
        let mut secret_env_markers: Vec<String> = Vec::new();

        for item in items {
            let var_name = item.variable_name.trim().to_string();
            if var_name.is_empty() {
                continue;
            }
            let force_secret =
                item.save_as_secret || simmock_protocol::is_secret_variable_name(&var_name);
            let target_slug = env_slug
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");

            if force_secret {
                let canonical_ref = if is_personal || project_code_opt.is_some() {
                    simmock_protocol::env_secret_ref(
                        domain_str,
                        project_code_opt.as_deref(),
                        target_slug,
                        &var_name,
                    )
                } else {
                    format!("debug-extract/{var_name}")
                };
                let (scope, key) = crate::keyring::canonical_ref_to_slot(&canonical_ref)
                    .unwrap_or_else(|_| ("debug-extract".to_string(), var_name.clone()));
                let res = self.inner.vault.set_secret(&scope, &key, &item.value);
                match res {
                    Ok(_) => {
                        secret_env_markers.push(var_name.clone());
                        outcomes.push(ExtractedVarOutcome {
                            variable_name: var_name.clone(),
                            source: "manual".to_string(),
                            value_preview: "[REDACTED]".to_string(),
                            save_as_secret: true,
                            applied: true,
                            message_zh: format!("已存入 OS 钥匙串 `{canonical_ref}`"),
                            message_en: format!(
                                "Stored in OS keyring as `{}`",
                                sanitize_ascii(&canonical_ref)
                            ),
                        });
                    }
                    Err(err) => outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "manual".to_string(),
                        value_preview: "[REDACTED]".to_string(),
                        save_as_secret: true,
                        applied: false,
                        message_zh: err.message_zh,
                        message_en: err.message_en,
                    }),
                }
            } else if !item.persist_to_env_file {
                match personal_domain::set_runtime_env_override(
                    &self.inner.db,
                    &domain_key,
                    env_slug.unwrap_or("").trim(),
                    &var_name,
                    &item.value,
                )
                .await
                {
                    Ok(()) => outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name.clone(),
                        source: "runtime".to_string(),
                        value_preview: truncate_utf8_preview(&scrub_sensitive_text(&item.value), 80),
                        save_as_secret: false,
                        applied: true,
                        message_zh: format!(
                            "已写入本地运行时覆盖 `{domain_key}` 变量 `{var_name}`（未修改环境文件）"
                        ),
                        message_en: format!(
                            "Saved `{}` in runtime overrides `{}` without dirtying env file",
                            sanitize_ascii(&var_name),
                            sanitize_ascii(&domain_key)
                        ),
                    }),
                    Err(err) => outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "runtime".to_string(),
                        value_preview: "[REDACTED]".to_string(),
                        save_as_secret: false,
                        applied: false,
                        message_zh: err.message_zh,
                        message_en: err.message_en,
                    }),
                }
            } else {
                env_updates.push((var_name, item.value));
            }
        }

        // Ensure forced-secret variables carry `is_secret: true, default_value: None` in local env files.
        if !secret_env_markers.is_empty() && !is_personal {
            if let Some(ws_id) = workspace_id.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(mut snap) = self.get_workspace_snapshot(ws_id).await {
                    let target_slug = env_slug
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| snap.record.active_env_slug.clone());
                    if let Some(slug) = target_slug {
                        if let Some(env) = snap
                            .project
                            .environments
                            .iter_mut()
                            .find(|e| e.slug == slug && e.scope != EnvironmentScope::Server)
                        {
                            let mut changed = false;
                            for key in &secret_env_markers {
                                if let Some(existing) =
                                    env.variables.iter_mut().find(|v| v.key == *key)
                                {
                                    if !existing.is_secret || existing.default_value.is_some() {
                                        existing.is_secret = true;
                                        existing.default_value = None;
                                        changed = true;
                                    }
                                } else {
                                    env.variables.push(simmock_protocol::EnvVariableSpec {
                                        key: key.clone(),
                                        default_value: None,
                                        is_secret: true,
                                        description: "Stored in OS keyring".to_string(),
                                    });
                                    changed = true;
                                }
                            }
                            if changed {
                                let _ = self.save_workspace_project(ws_id, snap.project).await;
                            }
                        }
                    }
                }
            }
        }

        if !env_updates.is_empty() {
            let Some(ws_id) = workspace_id.map(str::trim).filter(|s| !s.is_empty()) else {
                for (var_name, val) in env_updates {
                    outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "manual".to_string(),
                        value_preview: truncate_utf8_preview(&scrub_sensitive_text(&val), 80),
                        save_as_secret: false,
                        applied: false,
                        message_zh: "未打开工作区，无法写入环境变量；请打开工作区或改存 OS 钥匙串".to_string(),
                        message_en: "No active workspace to update environment variable; open a workspace or save to OS keyring".to_string(),
                    });
                }
                return Ok(outcomes);
            };

            let mut snap = self.get_workspace_snapshot(ws_id).await?;
            let target_slug = env_slug
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| snap.record.active_env_slug.clone());

            let Some(slug) = target_slug else {
                for (var_name, val) in env_updates {
                    outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "manual".to_string(),
                        value_preview: truncate_utf8_preview(&scrub_sensitive_text(&val), 80),
                        save_as_secret: false,
                        applied: false,
                        message_zh: "未选择激活环境，无法写入提取变量".to_string(),
                        message_en: "No active environment selected for extracted variables".to_string(),
                    });
                }
                return Ok(outcomes);
            };

            let env_pos = snap.project.environments.iter().position(|e| e.slug == slug);
            let Some(idx) = env_pos else {
                for (var_name, val) in env_updates {
                    outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "manual".to_string(),
                        value_preview: truncate_utf8_preview(&scrub_sensitive_text(&val), 80),
                        save_as_secret: false,
                        applied: false,
                        message_zh: format!("未找到环境 `{slug}`"),
                        message_en: format!("Environment `{}` not found", sanitize_ascii(&slug)),
                    });
                }
                return Ok(outcomes);
            };

            if snap.project.environments[idx].scope == EnvironmentScope::Server {
                for (var_name, val) in env_updates {
                    outcomes.push(ExtractedVarOutcome {
                        variable_name: var_name,
                        source: "manual".to_string(),
                        value_preview: truncate_utf8_preview(&scrub_sensitive_text(&val), 80),
                        save_as_secret: false,
                        applied: false,
                        message_zh: format!("环境 `{slug}` 属于 server 作用域，禁止自动写回；请切换 local 环境或勾选存入 OS 钥匙串"),
                        message_en: format!("Environment `{}` is server-scoped; switch to a local environment or store in OS keyring", sanitize_ascii(&slug)),
                    });
                }
                return Ok(outcomes);
            }

            {
                let env = &mut snap.project.environments[idx];
                for (var_name, val) in &env_updates {
                    if let Some(existing) = env.variables.iter_mut().find(|v| v.key == *var_name) {
                        existing.default_value = Some(val.clone());
                    } else {
                        env.variables.push(simmock_protocol::EnvVariableSpec {
                            key: var_name.clone(),
                            default_value: Some(val.clone()),
                            is_secret: false,
                            description: "Extracted from API debug response".to_string(),
                        });
                    }
                }
            }

            self.save_workspace_project(ws_id, snap.project).await?;
            for (var_name, val) in env_updates {
                outcomes.push(ExtractedVarOutcome {
                    variable_name: var_name.clone(),
                    source: "manual".to_string(),
                    value_preview: truncate_utf8_preview(&scrub_sensitive_text(&val), 80),
                    save_as_secret: false,
                    applied: true,
                    message_zh: format!("已写入 local 环境 `{slug}` 变量 `{var_name}`"),
                    message_en: format!(
                        "Updated variable `{}` in local environment `{}`",
                        sanitize_ascii(&var_name),
                        sanitize_ascii(&slug)
                    ),
                });
            }
        }

        Ok(outcomes)
    }

    /// Executes an HTTP debug request in-process with [`DesktopLocalPolicy`], optional workspace
    /// variable/secret resolution, auto-generated default headers, multipart/binary encoding,
    /// cancellation, response decompression, declarative assertions, extract rules, and SQLite
    /// debug history recording.
    pub async fn execute_http(
        &self,
        req: DebugHttpRequest,
    ) -> Result<DebugHttpResult, DesktopHostError> {
        let cancel_rx = req
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|req_id| {
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                if let Ok(mut map) = self.inner.active_debug_cancels.lock() {
                    map.insert(req_id.to_string(), tx);
                }
                (req_id.to_string(), rx)
            });

        let _cancel_guard = cancel_rx.as_ref().map(|(req_id, _)| DebugCancelGuard {
            runtime: self.clone(),
            request_id: req_id.clone(),
        });
        let cancel_waiter = cancel_rx.map(|(_, rx)| rx);

        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let explicit_domain = req.domain.clone();
        let is_personal = explicit_domain
            .as_deref()
            .map(|d| d.trim().eq_ignore_ascii_case("personal"))
            .unwrap_or_else(|| {
                req.workspace_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
            });
        let domain_str = if is_personal { "personal" } else { "project" };
        let mut resolved_ctx = self
            .resolve_debug_vars_for_domain(
                Some(domain_str),
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let mut secrets = resolved_ctx.secrets.clone();
        let req_ws_id = req.workspace_id.clone();
        let req_env_slug = req.env_slug.clone();
        let req_method_upper = req.method.to_ascii_uppercase();
        let req_record_history = req.record_history;
        let req_url_raw_for_history = req.url.clone();
        let pre_steps = req.pre_steps.clone();
        let post_steps = req.post_steps.clone();
        let default_target_set = req
            .target_set_slug_default
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let result = async {
            let mut pre_step_outcomes: Vec<simmock_runner::StepExecutionOutcome> = Vec::new();
            let mut post_step_outcomes: Vec<simmock_runner::StepExecutionOutcome> = Vec::new();
            let mut persisted_mutations: Vec<simmock_runner::CapturedVarMutation> = Vec::new();
            let mut step_executor: Option<(
                ScenarioExecutor,
                String,
                Vec<simmock_protocol::BankVariableSetSpec>,
            )> = None;
            let mut step_vars: BTreeMap<String, Value> = resolved_ctx.vars.clone();

            if !pre_steps.is_empty() || !post_steps.is_empty() {
                let (mut synth_proj, domain_key, sqlite_root, proto_sources) = self
                    .build_step_execution_envelope(is_personal, req_ws_id.as_deref())
                    .await?;
                if let Some(ref set_slug) = default_target_set {
                    if !synth_proj.bank.sets.iter().any(|s| s.slug == *set_slug) {
                        synth_proj
                            .bank
                            .sets
                            .push(simmock_protocol::BankVariableSetSpec {
                                slug: set_slug.clone(),
                                name: set_slug.clone(),
                                description: String::new(),
                                is_builtin: false,
                                variables: Vec::new(),
                                operations: Vec::new(),
                            });
                    }
                }
                let working_sets = synth_proj.bank.sets.clone();
                let mut cfg = ScenarioRunConfig::new(
                    synth_proj,
                    Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                    Arc::new(self.inner.vault.clone()),
                )
                .with_caller(OutboundCaller::RunnerStep)
                .with_local_mock_port(local_port)
                .with_proto_sources(proto_sources)
                .with_sqlite_root(sqlite_root)
                .with_allow_persistent_writeback(true)
                .with_set_var_default_target_global(true)
                .with_domain(domain_str);
                if let Some(ref slug) = req_env_slug {
                    if !slug.trim().is_empty() {
                        cfg = cfg.with_env_slug(slug.trim());
                    }
                }
                let executor = ScenarioExecutor::build(cfg)
                    .await
                    .map_err(DesktopHostError::from)?;
                step_executor = Some((executor, domain_key, working_sets));
            }

            if !pre_steps.is_empty() {
                if let Some((ref executor, ref domain_key, ref working_sets)) = step_executor {
                    let mut extra_ns = BTreeMap::new();
                    extra_ns.insert("env".to_string(), Value::Object(resolved_ctx.env.clone()));
                    let outcomes = executor
                        .run_phase(
                            simmock_runner::ScenarioPhase::Setup,
                            &pre_steps,
                            &mut step_vars,
                            &extra_ns,
                            true,
                        )
                        .await;
                    let failed_outcome = outcomes.iter().find(|o| !o.passed).cloned();
                    pre_step_outcomes = outcomes;
                    if let Some(bad) = failed_outcome {
                        executor.bank_manager().close_all().await;
                        let host_err = bad.error.map(DesktopHostError::from).unwrap_or_else(|| {
                            DesktopHostError::new(
                                "debug.pre_step_failed",
                                format!("前置步骤 `{}` 执行失败，已阻断主请求", bad.step_id),
                                format!(
                                    "Pre-step `{}` failed; main HTTP request blocked",
                                    sanitize_ascii(&bad.step_id)
                                ),
                            )
                        });
                        return Ok(DebugHttpResult {
                            status: 0,
                            final_url: String::new(),
                            headers: BTreeMap::new(),
                            set_cookies: Vec::new(),
                            raw_headers: Vec::new(),
                            content_type: None,
                            decompressed_from: None,
                            redirect_count: 0,
                            body_text: String::new(),
                            body_base64: None,
                            body_json: None,
                            body_size_bytes: 0,
                            timings: HttpTimingBreakdown::default(),
                            assertions: Vec::new(),
                            assertions_passed: false,
                            resolved_request: ResolvedHttpRequestSnapshot::default(),
                            extracted_vars: Vec::new(),
                            pre_steps_failed: true,
                            pre_step_outcomes,
                            post_step_outcomes: Vec::new(),
                            persisted_mutations: Vec::new(),
                            error: Some(scrub_host_error_secrets(host_err, &secrets)),
                        });
                    }
                    let mut pre_mutations = Vec::new();
                    for out in &pre_step_outcomes {
                        pre_mutations.extend(out.captured_mutations.clone());
                    }
                    if !pre_mutations.is_empty() {
                        let _ = personal_domain::persist_runtime_captured_mutations(
                            &self.inner.db,
                            domain_key,
                            working_sets,
                            &pre_mutations,
                        )
                        .await;
                        persisted_mutations.extend(redact_captured_mutations(
                            &pre_mutations,
                            working_sets,
                            &secrets,
                        ));
                    }
                    resolved_ctx.vars = step_vars.clone();
                }
            }

            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let substituted_url = substitute_url_path_params(&req.url, &req.path_params);
            let mut rendered_url = render_template_field(
                &mut engine,
                "请求 URL",
                "request URL",
                &substituted_url,
                &tpl_ctx,
            )?;
            let mut rendered_headers = render_template_map_fields(
                &mut engine,
                "请求头键名",
                "request header name",
                "请求头值",
                "request header value",
                &req.headers,
                &tpl_ctx,
            )?;

            if let Some(auth) = &req.auth {
                apply_request_auth(
                    auth,
                    &mut engine,
                    &tpl_ctx,
                    &mut rendered_url,
                    &mut rendered_headers,
                    &mut secrets,
                )?;
            }

            let mut inferred_content_type: Option<String> = None;
            let has_multipart = req.body_mode == Some(RequestBodyMode::Multipart)
                || !req.multipart_fields.is_empty();
            let body_bytes = if has_multipart {
                let (ct, bytes) =
                    build_multipart_body(&req.multipart_fields, &mut engine, &tpl_ctx).await?;
                inferred_content_type = Some(ct);
                Some(bytes)
            } else if let Some(bin_path) = req
                .binary_file_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let (mime, bytes) = read_binary_upload_file(bin_path).await?;
                inferred_content_type = Some(mime);
                Some(bytes)
            } else if let Some(body_str) = &req.body {
                let rendered = render_template_field(
                    &mut engine,
                    "请求体",
                    "request body",
                    body_str,
                    &tpl_ctx,
                )?;
                inferred_content_type = req.body_mode.and_then(default_content_type_for_body_mode);
                Some(rendered.into_bytes())
            } else if let Some(b64) = &req.body_base64 {
                let decoded = BASE64.decode(b64.trim()).map_err(|err| {
                    DesktopHostError::invalid_input(
                        format!("请求体 Base64 解码失败：{err}"),
                        format!("Failed to decode base64 request body: {err}"),
                    )
                })?;
                inferred_content_type = req.body_mode.and_then(default_content_type_for_body_mode);
                Some(decoded)
            } else {
                None
            };

            apply_auto_default_headers(
                &mut rendered_headers,
                &req.disabled_auto_headers,
                req.auto_decompress,
                inferred_content_type.as_deref(),
            );

            let req_body_size = body_bytes.as_ref().map_or(0, Vec::len);
            let req_body_preview = body_bytes
                .as_deref()
                .map(|bytes| {
                    let preview = String::from_utf8_lossy(
                        &bytes[..bytes.len().min(MAX_HISTORY_BODY_PREVIEW_BYTES)],
                    );
                    truncate_utf8_preview(
                        &scrub_explicit_secrets(&preview, &secrets),
                        MAX_HISTORY_BODY_PREVIEW_BYTES,
                    )
                })
                .unwrap_or_default();
            let resolved_request = ResolvedHttpRequestSnapshot {
                method: req_method_upper.clone(),
                url: scrub_explicit_secrets(&rendered_url, &secrets),
                headers: scrub_headers_with_secrets(&rendered_headers, &secrets),
                body_size_bytes: req_body_size,
                body_preview: req_body_preview,
            };

            let target_url_for_err = rendered_url.clone();
            let runner_req = RunnerHttpRequest {
                method: req.method,
                url: rendered_url,
                headers: rendered_headers,
                body: body_bytes,
                timeout_ms: req.timeout_ms,
                follow_redirects: req.follow_redirects,
                max_redirects: req.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS),
                max_response_bytes: req.max_response_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
                insecure_tls: req.insecure_tls,
                auto_decompress: req.auto_decompress,
            };

            let proxy_override = req
                .proxy_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let client = RunnerHttpClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port)
            .with_proxy_url(proxy_override)
            .with_allow_insecure_tls(true);

            let exec_res = if let Some(rx) = cancel_waiter {
                tokio::select! {
                    res = client.execute(runner_req) => res.map_err(DesktopHostError::from),
                    _ = rx => {
                        return Err(DesktopHostError::new(
                            "debug.cancelled",
                            "请求已取消",
                            "Request cancelled",
                        ));
                    }
                }
            } else {
                client.execute(runner_req).await.map_err(DesktopHostError::from)
            };
            let resp = match exec_res {
                Ok(resp) => resp,
                Err(err) => {
                    return Err(self
                        .rewrite_mock_not_running_if_applicable(
                            err,
                            req_ws_id.as_deref(),
                            &target_url_for_err,
                            local_port,
                        )
                        .await);
                }
            };

            let body_size_bytes = resp.body.len();
            let content_type = resp.headers.get("content-type").cloned();
            let is_binary_response = std::str::from_utf8(&resp.body).is_err()
                || is_binary_content_type(content_type.as_deref());
            let body_base64 = if is_binary_response && !resp.body.is_empty() && resp.body.len() <= 16 * 1024 * 1024 {
                Some(BASE64.encode(&resp.body))
            } else {
                None
            };
            let body_json = resp.json();
            let body_text = resp.body_text();

            let mut assertions = if req.assertions.is_empty() {
                Vec::new()
            } else {
                let view = StepResponseView {
                    status_code: Some(resp.status),
                    grpc_status: None,
                    latency_ms: resp.timings.total_ms,
                    headers: resp.headers.clone(),
                    body_text: body_text.clone(),
                    body_json: body_json.clone(),
                };
                evaluate_assertions(&req.assertions, &view, &mut engine, &tpl_ctx)
                    .map_err(DesktopHostError::from)?
            };
            scrub_assertion_outcomes(&mut assertions, &secrets);
            let assertions_passed = assertions.iter().all(|a| a.passed);

            let mut extracted_vars = Vec::new();
            let mut to_apply: Vec<(String, String, String, bool)> = Vec::new();
            for rule in req.extract_rules.iter().filter(|r| r.enabled) {
                let var_name = rule.variable_name.trim().to_string();
                let source = rule.source.trim().to_string();
                if var_name.is_empty() || source.is_empty() {
                    continue;
                }
                match extract_value_from_response(&source, &body_json, &resp.headers, &resp.set_cookies) {
                    Ok(val) => {
                        to_apply.push((var_name, source, val, rule.save_as_secret));
                    }
                    Err((zh, en)) => {
                        extracted_vars.push(ExtractedVarOutcome {
                            variable_name: var_name,
                            source,
                            value_preview: String::new(),
                            save_as_secret: rule.save_as_secret,
                            applied: false,
                            message_zh: zh,
                            message_en: en,
                        });
                    }
                }
            }
            if !to_apply.is_empty() {
                let apply_items: Vec<ExtractedVarApplyItem> = to_apply
                    .iter()
                    .map(|(variable_name, _, value, save_as_secret)| ExtractedVarApplyItem {
                        variable_name: variable_name.clone(),
                        value: value.clone(),
                        save_as_secret: *save_as_secret,
                        persist_to_env_file: false,
                    })
                    .collect();
                let applied_outcomes = self
                    .apply_extracted_vars_for_domain(
                        Some(domain_str),
                        req_ws_id.as_deref(),
                        req_env_slug.as_deref(),
                        apply_items,
                    )
                    .await?;
                for ((_, source, _, _), mut outcome) in to_apply.into_iter().zip(applied_outcomes) {
                    outcome.source = source;
                    extracted_vars.push(outcome);
                }
            }

            if !post_steps.is_empty() {
                if let Some((ref executor, ref domain_key, ref working_sets)) = step_executor {
                    let mut extra_ns = BTreeMap::new();
                    extra_ns.insert("env".to_string(), Value::Object(resolved_ctx.env.clone()));
                    extra_ns.insert(
                        "response".to_string(),
                        json!({
                            "status": resp.status,
                            "headers": resp.headers,
                            "body": body_json.clone().unwrap_or_else(|| Value::String(body_text.clone())),
                            "body_text": body_text,
                        }),
                    );
                    let outcomes = executor
                        .run_phase(
                            simmock_runner::ScenarioPhase::Teardown,
                            &post_steps,
                            &mut step_vars,
                            &extra_ns,
                            false,
                        )
                        .await;
                    let mut post_mutations = Vec::new();
                    for out in &outcomes {
                        post_mutations.extend(out.captured_mutations.clone());
                    }
                    if !post_mutations.is_empty() {
                        let _ = personal_domain::persist_runtime_captured_mutations(
                            &self.inner.db,
                            domain_key,
                            working_sets,
                            &post_mutations,
                        )
                        .await;
                        persisted_mutations.extend(redact_captured_mutations(
                            &post_mutations,
                            working_sets,
                            &secrets,
                        ));
                    }
                    post_step_outcomes = outcomes;
                }
            }
            if let Some((executor, _, _)) = step_executor {
                executor.bank_manager().close_all().await;
            }

            let out = DebugHttpResult {
                status: resp.status,
                final_url: scrub_explicit_secrets(&resp.final_url, &secrets),
                headers: resp.headers,
                set_cookies: resp.set_cookies,
                raw_headers: resp.raw_headers,
                content_type,
                decompressed_from: resp.decompressed_from,
                redirect_count: resp.redirect_count,
                body_text,
                body_base64,
                body_json,
                body_size_bytes,
                timings: resp.timings,
                assertions,
                assertions_passed,
                resolved_request,
                extracted_vars,
                pre_steps_failed: false,
                pre_step_outcomes,
                post_step_outcomes,
                persisted_mutations,
                error: None,
            };

            if req_record_history {
                let history_record = DebugHistoryRecord {
                    id: format!("hist-{}", Uuid::new_v4()),
                    workspace_id: req_ws_id.clone(),
                    protocol: "http".to_string(),
                    method: out.resolved_request.method.clone(),
                    url: out.resolved_request.url.clone(),
                    status_code: Some(i64::from(out.status)),
                    latency_ms: Some(out.timings.total_ms),
                    response_size_bytes: Some(i64::try_from(out.body_size_bytes).unwrap_or(i64::MAX)),
                    request_snapshot_json: serde_json::to_string(&out.resolved_request)
                        .unwrap_or_else(|_| "{}".to_string()),
                    response_snapshot_json: serde_json::to_string(&json!({
                        "status": out.status,
                        "final_url": out.final_url,
                        "headers": scrub_headers_with_secrets(&out.headers, &secrets),
                        "content_type": out.content_type,
                        "decompressed_from": out.decompressed_from,
                        "redirect_count": out.redirect_count,
                        "body_size_bytes": out.body_size_bytes,
                        "body_preview": truncate_utf8_preview(
                            &scrub_explicit_secrets(&out.body_text, &secrets),
                            MAX_HISTORY_BODY_PREVIEW_BYTES
                        ),
                        "timings": out.timings,
                    }))
                    .unwrap_or_else(|_| "{}".to_string()),
                    error_json: None,
                    created_at_utc: now_utc_rfc3339(),
                };
                let _ = self.inner.db.insert_debug_history(&history_record).await;
            }

            Ok(out)
        }
        .await;

        match result {
            Ok(val) => Ok(val),
            Err(err) => {
                let scrubbed_err = scrub_host_error_secrets(err, &secrets);
                if req_record_history && scrubbed_err.code != "debug.cancelled" {
                    let history_record = DebugHistoryRecord {
                        id: format!("hist-{}", Uuid::new_v4()),
                        workspace_id: req_ws_id,
                        protocol: "http".to_string(),
                        method: req_method_upper,
                        url: scrub_explicit_secrets(&req_url_raw_for_history, &secrets),
                        status_code: None,
                        latency_ms: None,
                        response_size_bytes: None,
                        request_snapshot_json: serde_json::to_string(&json!({
                            "url": scrub_explicit_secrets(&req_url_raw_for_history, &secrets),
                        }))
                        .unwrap_or_else(|_| "{}".to_string()),
                        response_snapshot_json: "{}".to_string(),
                        error_json: serde_json::to_string(&scrubbed_err).ok(),
                        created_at_utc: now_utc_rfc3339(),
                    };
                    let _ = self.inner.db.insert_debug_history(&history_record).await;
                }
                Err(scrubbed_err)
            }
        }
    }

    /// Executes a GraphQL query or mutation in-process via [`GraphQlClient`].
    pub async fn execute_graphql(
        &self,
        req: DebugGraphQlRequest,
    ) -> Result<GraphQlClientResponse, DesktopHostError> {
        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let resolved_ctx = self
            .resolve_debug_vars(
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let result = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let url = render_template_field(&mut engine, "GraphQL URL", "GraphQL URL", &req.url, &tpl_ctx)?;
            let headers = render_template_map_fields(
                &mut engine,
                "请求头键名",
                "request header name",
                "请求头值",
                "request header value",
                &req.headers,
                &tpl_ctx,
            )?;
            let variables = match &req.variables {
                Some(val) if json_contains_template_expr(val) => Some(
                    engine.render_json(val, &tpl_ctx).map_err(|err| {
                        DesktopHostError::new(
                            err.code,
                            format!("GraphQL 变量 渲染失败：{}", err.zh),
                            format!("Failed to render GraphQL variables: {}", err.en),
                        )
                    })?,
                ),
                other => other.clone(),
            };

            let client = GraphQlClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port);

            let target_url_for_err = url.clone();
            match client
                .execute(GraphQlClientRequest {
                    url,
                    query: req.query,
                    operation_name: req.operation_name,
                    variables,
                    headers,
                    timeout_ms: req.timeout_ms,
                })
                .await
                .map_err(DesktopHostError::from)
            {
                Ok(resp) => Ok(resp),
                Err(err) => Err(self
                    .rewrite_mock_not_running_if_applicable(
                        err,
                        req.workspace_id.as_deref(),
                        &target_url_for_err,
                        local_port,
                    )
                    .await),
            }
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secrets))
    }

    /// Executes a streaming SSE request in-process, invoking `on_event` for each parsed event in real time.
    pub async fn execute_sse<F>(
        &self,
        req: DebugSseRequest,
        mut on_event: F,
    ) -> Result<SseStreamResult, DesktopHostError>
    where
        F: FnMut(SseReceivedEvent) + Send,
    {
        let cancel_rx = req
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|req_id| {
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                if let Ok(mut map) = self.inner.active_debug_cancels.lock() {
                    map.insert(req_id.to_string(), tx);
                }
                (req_id.to_string(), rx)
            });

        let _cancel_guard = cancel_rx.as_ref().map(|(req_id, _)| DebugCancelGuard {
            runtime: self.clone(),
            request_id: req_id.clone(),
        });
        let cancel_receiver = cancel_rx.map(|(_, rx)| rx);

        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let resolved_ctx = self
            .resolve_debug_vars(
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let result = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let url = render_template_field(&mut engine, "SSE URL", "SSE URL", &req.url, &tpl_ctx)?;
            let headers = render_template_map_fields(
                &mut engine,
                "请求头键名",
                "request header name",
                "请求头值",
                "request header value",
                &req.headers,
                &tpl_ctx,
            )?;
            let body = match &req.body {
                Some(b) => Some(
                    render_template_field(&mut engine, "SSE 请求体", "SSE request body", b, &tpl_ctx)?
                        .into_bytes(),
                ),
                None => None,
            };

            let client = SseClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port);

            let target_url_for_err = url.clone();
            let sse_req = SseClientRequest {
                url,
                method: req.method,
                headers,
                body,
                timeout_ms: req.timeout_ms,
                max_events: req.max_events,
                max_response_bytes: req.max_response_bytes,
                unlimited_stream: req.unlimited_stream,
            };

            let (tx, mut rx) = mpsc::channel::<SseReceivedEvent>(64);
            let stream_fut = client.execute_streaming_cancellable(sse_req, Some(tx), cancel_receiver);
            let forward_fut = async {
                while let Some(event) = rx.recv().await {
                    on_event(event);
                }
            };
            let (res, ()) = tokio::join!(stream_fut, forward_fut);
            match res.map_err(DesktopHostError::from) {
                Ok(resp) => Ok(resp),
                Err(err) => Err(self
                    .rewrite_mock_not_running_if_applicable(
                        err,
                        req.workspace_id.as_deref(),
                        &target_url_for_err,
                        local_port,
                    )
                    .await),
            }
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secrets))
    }

    /// Opens a persistent interactive WebSocket session and spawns a background task forwarding
    /// inbound frames, close notifications, and errors to `on_event`.
    pub async fn ws_connect<F>(
        &self,
        req: DebugWsConnectRequest,
        mut on_event: F,
    ) -> Result<DebugWsConnectResponse, DesktopHostError>
    where
        F: FnMut(DebugWsLiveEvent) + Send + 'static,
    {
        let session_id = {
            let trimmed = req.session_id.trim();
            if trimmed.is_empty() {
                format!("ws-{}", Uuid::new_v4())
            } else {
                trimmed.to_string()
            }
        };

        // Close any stale session using the same session_id before establishing a new one.
        let prev_handle = self
            .inner
            .active_ws_sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&session_id))
            .map(|s| s.handle);
        if let Some(handle) = prev_handle {
            let _ = handle.close().await;
        }

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        if let Ok(mut map) = self.inner.active_debug_cancels.lock() {
            map.insert(session_id.clone(), cancel_tx);
        }
        let _cancel_guard = DebugCancelGuard {
            runtime: self.clone(),
            request_id: session_id.clone(),
        };

        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let resolved_ctx = self
            .resolve_debug_vars(
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let connect_res = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let url = render_template_field(&mut engine, "WebSocket URL", "WebSocket URL", &req.url, &tpl_ctx)?;
            let headers = render_template_map_fields(
                &mut engine,
                "请求头键名",
                "request header name",
                "请求头值",
                "request header value",
                &req.headers,
                &tpl_ctx,
            )?;

            let client = WsClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port);

            let target_url_for_err = url.clone();
            let (tx, rx) = mpsc::channel::<WsLiveEvent>(64);
            let handle = match client
                .connect_cancellable(
                    WsConnectRequest {
                        url,
                        headers,
                        subprotocols: req.subprotocols,
                        handshake_timeout_ms: req.timeout_ms,
                    },
                    tx,
                    Some(cancel_rx),
                )
                .await
                .map_err(DesktopHostError::from)
            {
                Ok(handle) => handle,
                Err(err) => {
                    return Err(self
                        .rewrite_mock_not_running_if_applicable(
                            err,
                            req.workspace_id.as_deref(),
                            &target_url_for_err,
                            local_port,
                        )
                        .await);
                }
            };
            Ok::<_, DesktopHostError>((handle, rx))
        }
        .await;

        let (handle, mut rx) = connect_res.map_err(|err| scrub_host_error_secrets(err, &secrets))?;
        let handshake = handle.handshake().clone();
        let generation = self.inner.ws_session_gen.fetch_add(1, Ordering::Relaxed) + 1;

        if let Ok(mut map) = self.inner.active_ws_sessions.lock() {
            map.insert(
                session_id.clone(),
                ActiveWsSession {
                    handle: handle.clone(),
                    generation,
                },
            );
        }

        let runtime_bg = self.clone();
        let sid_bg = session_id.clone();
        let secrets_bg = secrets;
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let mapped = match ev {
                    WsLiveEvent::Frame { frame } => DebugWsLiveEvent::Frame {
                        session_id: sid_bg.clone(),
                        frame,
                    },
                    WsLiveEvent::Closed {
                        closed_cleanly,
                        code,
                        reason,
                    } => {
                        if let Ok(mut map) = runtime_bg.inner.active_ws_sessions.lock() {
                            if map.get(&sid_bg).is_some_and(|s| s.generation == generation) {
                                map.remove(&sid_bg);
                            }
                        }
                        DebugWsLiveEvent::Closed {
                            session_id: sid_bg.clone(),
                            closed_cleanly,
                            code,
                            reason: reason.map(|r| scrub_explicit_secrets(&r, &secrets_bg)),
                        }
                    }
                    WsLiveEvent::Error { error } => DebugWsLiveEvent::Error {
                        session_id: sid_bg.clone(),
                        error: scrub_host_error_secrets(DesktopHostError::from(error), &secrets_bg),
                    },
                };
                let is_closed = matches!(mapped, DebugWsLiveEvent::Closed { .. });
                on_event(mapped);
                if is_closed {
                    break;
                }
            }
            if let Ok(mut map) = runtime_bg.inner.active_ws_sessions.lock() {
                if map.get(&sid_bg).is_some_and(|s| s.generation == generation) {
                    map.remove(&sid_bg);
                }
            }
        });

        Ok(DebugWsConnectResponse {
            session_id,
            status_code: handshake.status_code,
            negotiated_subprotocol: handshake.negotiated_subprotocol,
            response_headers: handshake.response_headers,
            handshake_ms: handshake.handshake_ms,
        })
    }

    /// Sends a single frame over an active interactive WebSocket session and returns a
    /// secret-scrubbed copy suitable for displaying in the UI stream log.
    pub async fn ws_send(
        &self,
        req: DebugWsSendRequest,
    ) -> Result<WsFrameMessage, DesktopHostError> {
        let session_id = req.session_id.trim();
        let handle = self
            .inner
            .active_ws_sessions
            .lock()
            .ok()
            .and_then(|map| map.get(session_id).map(|s| s.handle.clone()))
            .ok_or_else(|| {
                DesktopHostError::new(
                    "ws.not_connected",
                    "WebSocket 尚未连接或已断开",
                    "WebSocket is not connected",
                )
            })?;

        if handle.is_closed() {
            if let Ok(mut map) = self.inner.active_ws_sessions.lock() {
                map.remove(session_id);
            }
            return Err(DesktopHostError::new(
                "ws.not_connected",
                "WebSocket 尚未连接或已断开",
                "WebSocket is not connected",
            ));
        }

        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let resolved_ctx = self
            .resolve_debug_vars(
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let rendered = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;
            let payload = render_template_field(
                &mut engine,
                "WebSocket 发送消息",
                "WebSocket outbound frame",
                &req.frame.payload,
                &tpl_ctx,
            )?;
            Ok::<_, DesktopHostError>(WsFrameMessage {
                frame_type: req.frame.frame_type.clone(),
                payload,
            })
        }
        .await
        .map_err(|err| scrub_host_error_secrets(err, &secrets))?;

        handle
            .send_frame(&rendered)
            .await
            .map_err(|err| scrub_host_error_secrets(DesktopHostError::from(err), &secrets))?;

        Ok(WsFrameMessage {
            frame_type: rendered.frame_type,
            payload: scrub_explicit_secrets(&rendered.payload, &secrets),
        })
    }

    /// Cancels a connecting WebSocket handshake or cleanly closes an active WebSocket session.
    pub async fn ws_disconnect(&self, session_id: &str) -> Result<bool, DesktopHostError> {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let cancelled_handshake = self.cancel_debug_request(trimmed);
        let removed = self
            .inner
            .active_ws_sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(trimmed));
        if let Some(session) = removed {
            let _ = session.handle.close().await;
            return Ok(true);
        }
        Ok(cancelled_handshake)
    }

    /// Executes a full-duplex WebSocket debug session in-process, invoking `on_frame` for each
    /// inbound [`WsFrameMessage`] in real time.
    pub async fn execute_ws<F>(
        &self,
        req: DebugWsRequest,
        mut on_frame: F,
    ) -> Result<WsSessionResult, DesktopHostError>
    where
        F: FnMut(WsFrameMessage) + Send,
    {
        let local_port = req
            .workspace_id
            .as_deref()
            .and_then(|id| self.running_mock_port(id));
        let resolved_ctx = self
            .resolve_debug_vars(
                req.workspace_id.as_deref(),
                req.env_slug.as_deref(),
                &req.extra_vars,
            )
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let result = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let url = render_template_field(&mut engine, "WebSocket URL", "WebSocket URL", &req.url, &tpl_ctx)?;
            let headers = render_template_map_fields(
                &mut engine,
                "请求头键名",
                "request header name",
                "请求头值",
                "request header value",
                &req.headers,
                &tpl_ctx,
            )?;
            let mut outbound_frames = Vec::with_capacity(req.outbound_frames.len());
            for (idx, frame) in req.outbound_frames.iter().enumerate() {
                outbound_frames.push(WsFrameMessage {
                    frame_type: frame.frame_type.clone(),
                    payload: render_template_field(
                        &mut engine,
                        &format!("WebSocket 消息 #{}", idx + 1),
                        &format!("WebSocket frame #{}", idx + 1),
                        &frame.payload,
                        &tpl_ctx,
                    )?,
                });
            }

            let client = WsClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port);

            let target_url_for_err = url.clone();
            let ws_req = WsClientRequest {
                url,
                headers,
                subprotocols: req.subprotocols,
                outbound_frames,
                expected_receive_count: req.expected_receive_count,
                timeout_ms: req.timeout_ms,
            };

            let (tx, mut rx) = mpsc::channel::<WsFrameMessage>(64);
            let ws_fut = client.execute_with_channel(ws_req, Some(tx));
            let forward_fut = async {
                while let Some(frame) = rx.recv().await {
                    on_frame(frame);
                }
            };
            let (res, ()) = tokio::join!(ws_fut, forward_fut);
            match res.map_err(DesktopHostError::from) {
                Ok(resp) => Ok(resp),
                Err(err) => Err(self
                    .rewrite_mock_not_running_if_applicable(
                        err,
                        req.workspace_id.as_deref(),
                        &target_url_for_err,
                        local_port,
                    )
                    .await),
            }
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secrets))
    }

    /// Invokes a dynamic gRPC method in-process using workspace and/or inline `.proto` definitions.
    pub async fn execute_grpc(
        &self,
        workspace_id: Option<&str>,
        req: DebugGrpcRequest,
    ) -> Result<GrpcClientResponse, DesktopHostError> {
        let local_port = workspace_id.and_then(|id| self.running_mock_port(id));
        let mut proto_sources = BTreeMap::new();
        if let Some(ws_id) = workspace_id {
            let state = self.get_or_load_open_workspace(ws_id).await?;
            proto_sources.extend(state.load_result.proto_sources);
        }
        proto_sources.extend(req.inline_proto_sources.clone());

        if proto_sources.is_empty() {
            return Err(DesktopHostError::invalid_input(
                "未找到可用于 gRPC 调用的 `.proto` 定义文件",
                "No `.proto` definitions available for gRPC invocation",
            ));
        }

        let resolved_ctx = self
            .resolve_debug_vars(workspace_id, req.env_slug.as_deref(), &req.extra_vars)
            .await?;
        let secrets = resolved_ctx.secrets.clone();

        let result = async {
            let mut engine = self.new_template_engine(resolved_ctx.locale.as_deref(), local_port);
            let tpl_ctx = build_expanded_tpl_ctx_with_env(
                &mut engine,
                &resolved_ctx.vars,
                &resolved_ctx.env,
            )?;

            let endpoint = render_template_field(&mut engine, "gRPC 端点", "gRPC endpoint", &req.endpoint, &tpl_ctx)?;
            let metadata = render_template_map_fields(
                &mut engine,
                "gRPC Metadata 键名",
                "gRPC metadata key",
                "gRPC Metadata 值",
                "gRPC metadata value",
                &req.metadata,
                &tpl_ctx,
            )?;
            let mut request_messages = Vec::with_capacity(req.request_messages.len());
            for (idx, msg) in req.request_messages.iter().enumerate() {
                if json_contains_template_expr(msg) {
                    request_messages.push(engine.render_json(msg, &tpl_ctx).map_err(|err| {
                        DesktopHostError::new(
                            err.code,
                            format!("gRPC 请求消息 #{} 渲染失败：{}", idx + 1, err.zh),
                            format!("Failed to render gRPC request message #{}: {}", idx + 1, err.en),
                        )
                    })?);
                } else {
                    request_messages.push(msg.clone());
                }
            }

            let registry = compile_proto_registry_blocking(proto_sources).await?;
            let client = GrpcClient::new(
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                OutboundCaller::RunnerStep,
            )
            .with_local_mock_port(local_port);

            let target_url_for_err = endpoint.clone();
            match client
                .invoke(
                    &registry,
                    GrpcClientRequest {
                        endpoint,
                        service: req.service,
                        method_name: req.method_name,
                        call_type: req.call_type,
                        metadata,
                        request_messages,
                        timeout_ms: req.timeout_ms,
                    },
                )
                .await
                .map_err(DesktopHostError::from)
            {
                Ok(resp) => Ok(resp),
                Err(err) => Err(self
                    .rewrite_mock_not_running_if_applicable(
                        err,
                        workspace_id,
                        &target_url_for_err,
                        local_port,
                    )
                    .await),
            }
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secrets))
    }

    /// Returns raw `.proto` source files loaded for the workspace (empty if none exist).
    pub async fn get_workspace_proto_sources(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        Ok(state.load_result.proto_sources.clone())
    }

    /// Compiles the workspace's `.proto` files and returns sorted service/method introspection metadata.
    pub async fn inspect_proto_services(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ProtoServiceSummary>, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        if state.load_result.proto_sources.is_empty() {
            return Ok(Vec::new());
        }

        let registry = compile_proto_registry_blocking(state.load_result.proto_sources).await?;
        let mut services = Vec::new();
        for svc in registry.pool().services() {
            let mut methods = Vec::new();
            for method in svc.methods() {
                let call_type = match (method.is_client_streaming(), method.is_server_streaming()) {
                    (false, false) => GrpcCallType::Unary,
                    (false, true) => GrpcCallType::ServerStreaming,
                    (true, false) => GrpcCallType::ClientStreaming,
                    (true, true) => GrpcCallType::BidiStreaming,
                };
                methods.push(ProtoMethodSummary {
                    name: method.name().to_string(),
                    full_name: format!("/{}/{}", svc.full_name(), method.name()),
                    input_type: method.input().full_name().to_string(),
                    output_type: method.output().full_name().to_string(),
                    call_type,
                });
            }
            methods.sort_by(|a, b| a.name.cmp(&b.name));
            services.push(ProtoServiceSummary {
                full_name: svc.full_name().to_string(),
                name: svc.name().to_string(),
                methods,
            });
        }
        services.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        Ok(services)
    }

    /// Probes connectivity to a configured Data Bank datasource (`SELECT 1` for SQL, `PING` for Redis).
    pub async fn test_datasource(
        &self,
        workspace_id: &str,
        datasource_key: &str,
    ) -> Result<DataSourceHealthReport, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let ds = state
            .load_result
            .project
            .bank
            .datasources
            .iter()
            .find(|d| d.key == datasource_key)
            .cloned()
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("数据源 `{datasource_key}`"),
                    format!("Datasource `{}`", sanitize_ascii(datasource_key)),
                )
            })?;

        let manager = self.build_bank_manager(&state.root_path, self.running_mock_port(workspace_id));
        let res = manager.test_connection(&ds).await.map_err(DesktopHostError::from);
        manager.close_all().await;
        res
    }

    /// Executes a named Data Bank SQL, Redis, or HTTP operation with workspace env/secret
    /// resolution. Non-secret captured mutations are persisted strictly to SQLite local runtime
    /// state without modifying `.set.json` files or dirtying cloud sync hashes.
    pub async fn execute_bank_operation(
        &self,
        workspace_id: &str,
        operation_key: &str,
        vars: BTreeMap<String, Value>,
    ) -> Result<BankOperationResult, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let mut working_sets: Vec<BankVariableSetSpec> = state.load_result.project.bank.sets.clone();
        let runtime_key = personal_domain::runtime_var_overrides_project_key(workspace_id);
        let overrides =
            personal_domain::load_runtime_var_overrides(&self.inner.db, &runtime_key).await?;
        personal_domain::apply_runtime_var_overrides_to_sets(&mut working_sets, &overrides);

        let (owning_set_slug, op) = working_sets
            .iter()
            .find_map(|s| {
                s.operations
                    .iter()
                    .find(|o| o.key == operation_key)
                    .map(|o| (s.slug.clone(), o.clone()))
            })
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("数据银行操作 `{operation_key}`"),
                    format!("Bank operation `{}`", sanitize_ascii(operation_key)),
                )
            })?;

        let ds_opt = if op.op_type == BankOperationType::HttpCall {
            None
        } else {
            let ds = state
                .load_result
                .project
                .bank
                .datasources
                .iter()
                .find(|d| d.key == op.datasource_key)
                .cloned()
                .ok_or_else(|| {
                    DesktopHostError::not_found(
                        format!("数据源 `{}`", op.datasource_key),
                        format!("Datasource `{}`", sanitize_ascii(&op.datasource_key)),
                    )
                })?;
            Some(ds)
        };

        let resolved_ctx = self
            .resolve_debug_vars(Some(workspace_id), None, &vars)
            .await?;
        let secrets = resolved_ctx.secrets.clone();
        let template_ctx = json!({
            "vars": resolved_ctx.vars,
            "env": resolved_ctx.env,
        });

        let manager = self.build_bank_manager(&state.root_path, self.running_mock_port(workspace_id));
        let res = manager
            .execute_operation_with_sets(
                ds_opt.as_ref(),
                &op,
                &owning_set_slug,
                &template_ctx,
                &[],
                Some(&resolved_ctx.env),
                Some(&mut working_sets),
                true,
            )
            .await
            .map_err(|err| scrub_host_error_secrets(DesktopHostError::from(err), &secrets));
        manager.close_all().await;
        let result = res?;

        personal_domain::persist_runtime_captured_mutations(
            &self.inner.db,
            &runtime_key,
            &working_sets,
            &result.captured_mutations,
        )
        .await?;
        Ok(result)
    }

    /// Executes a three-phase (`setup` / `main` / `teardown`) scenario in-process and reports
    /// any `main`-phase Data Bank operation warnings. Non-secret captured mutations are persisted
    /// strictly to SQLite local runtime state without modifying `.set.json` files or sync hashes.
    pub async fn execute_scenario(
        &self,
        workspace_id: &str,
        scenario_id: &str,
        env_slug: Option<String>,
        override_vars: BTreeMap<String, Value>,
    ) -> Result<ScenarioExecutionBundle, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let mut project = state.load_result.project.clone();
        let runtime_key = personal_domain::runtime_var_overrides_project_key(workspace_id);
        let overrides =
            personal_domain::load_runtime_var_overrides(&self.inner.db, &runtime_key).await?;
        personal_domain::apply_runtime_var_overrides_to_sets(&mut project.bank.sets, &overrides);

        let target_scenario = project
            .scenarios
            .iter_mut()
            .find(|s| s.id == scenario_id)
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("场景 `{scenario_id}`"),
                    format!("Scenario `{}`", sanitize_ascii(scenario_id)),
                )
            })?;
        for (k, v) in override_vars {
            target_scenario.variables.insert(k, v);
        }
        let target_scenario_snapshot = target_scenario.clone();
        let main_bank_op_warnings = detect_main_bank_ops(&target_scenario_snapshot, &project);

        let effective_env = env_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| state.record.active_env_slug.clone());

        let working_sets_snapshot = project.bank.sets.clone();
        let mut cfg = ScenarioRunConfig::new(
            project,
            Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
            Arc::new(self.inner.vault.clone()),
        )
        .with_caller(OutboundCaller::RunnerStep)
        .with_local_mock_port(self.running_mock_port(workspace_id))
        .with_proto_sources(state.load_result.proto_sources.clone())
        .with_sqlite_root(state.root_path.clone())
        .with_allow_persistent_writeback(true);

        if let Some(slug) = effective_env {
            cfg = cfg.with_env_slug(slug);
        }

        let executor = ScenarioExecutor::build(cfg)
            .await
            .map_err(DesktopHostError::from)?;
        let run_res = executor
            .run_scenario(scenario_id)
            .await
            .map_err(DesktopHostError::from);
        executor.bank_manager().close_all().await;
        let report = run_res?;

        personal_domain::persist_runtime_captured_mutations(
            &self.inner.db,
            &runtime_key,
            &working_sets_snapshot,
            &report.persistent_mutations,
        )
        .await?;

        Ok(ScenarioExecutionBundle {
            report,
            main_bank_op_warnings,
        })
    }

    /// Evaluates a JSON or text SimMock template preview with [`DesktopLocalPolicy`].
    pub async fn preview_template(
        &self,
        template_source: &str,
        context_json: Value,
    ) -> Result<Value, DesktopHostError> {
        let source = template_source.to_string();
        let policy = Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>;
        tokio::task::spawn_blocking(move || {
            let http_client = RunnerHttpClient::new(Arc::clone(&policy), OutboundCaller::TemplateHttpFn);
            let guarded = GuardedHttpClient::new(
                policy,
                Arc::new(RunnerHttpTransport::new(http_client)),
                OutboundCaller::TemplateHttpFn,
            );
            let mut engine = TemplateEngine::new().with_http_client(guarded);
            let expanded_ctx = engine
                .expand_context_vars(&context_json, VarExpandOptions::default())
                .map_err(DesktopHostError::from)?;

            let trimmed = source.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(parsed_ast) = serde_json::from_str::<Value>(trimmed) {
                    return engine
                        .render_json(&parsed_ast, &expanded_ctx)
                        .map_err(DesktopHostError::from);
                }
            }
            engine
                .render_string(&source, &expanded_ctx)
                .map_err(DesktopHostError::from)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("模板预览任务异常中断：{err}"),
                format!("Template preview task failed: {err}"),
            )
        })?
    }

    /// Converts a concrete JSON payload into a dynamic SimMock Faker/template AST.
    pub fn templatize_payload(
        &self,
        input: &Value,
        options: Option<TemplatizeOptions>,
    ) -> Result<Value, DesktopHostError> {
        let opts = options.unwrap_or_default();
        Ok(templatize(input, &opts))
    }

    /// Computes a deterministic structural schema diff between `expected` and `actual`.
    pub fn compute_schema_diff(
        &self,
        expected: &Value,
        actual: &Value,
        options: Option<SchemaDiffOptions>,
    ) -> Result<SchemaDiffReport, DesktopHostError> {
        let opts = options.unwrap_or_default();
        Ok(schema_diff(expected, actual, &opts))
    }

    /// Imports external or native project content (auto-detecting format when `format` is `None`).
    pub fn import_content(
        &self,
        content: &str,
        format: Option<ImportFormat>,
        options: Option<ImportOptions>,
    ) -> Result<ImportReport, DesktopHostError> {
        let opts = options.unwrap_or_default();
        let res = match format {
            None => import_auto(content, &opts),
            Some(ImportFormat::Native) => import_native_json(content),
            Some(ImportFormat::PostmanCollection) => import_postman_collection(content, &opts),
            Some(ImportFormat::OpenApi) => import_openapi(content, &opts),
            Some(ImportFormat::Curl) => import_curl(content, &opts),
            Some(ImportFormat::Har) => import_har(content, &opts),
            Some(ImportFormat::Proto) => import_proto(content, &opts),
            Some(ImportFormat::Websocat) => import_websocat(content, &opts),
        };
        res.map_err(DesktopHostError::from)
    }

    /// Parses a Postman Collection JSON payload directly into Personal Domain [`SavedRequestSpec`]s.
    pub fn import_postman_personal_requests(
        &self,
        content: &str,
    ) -> Result<PersonalRequestImportReport, DesktopHostError> {
        parse_postman_collection_to_requests(content)
    }

    /// Exports the workspace project in the requested format (with secret validation enforced).
    pub async fn export_project(
        &self,
        workspace_id: &str,
        format: ExportFormatKind,
        api_key: Option<&str>,
    ) -> Result<String, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let project = &state.load_result.project;
        validate_project_secrets(project).map_err(DesktopHostError::from)?;

        match format {
            ExportFormatKind::NativeJson => {
                export_native_json(project, true).map_err(DesktopHostError::from)
            }
            ExportFormatKind::PostmanCollection => {
                export_postman_collection(project).map_err(DesktopHostError::from)
            }
            ExportFormatKind::OpenApiJson => {
                export_openapi_json(project).map_err(DesktopHostError::from)
            }
            ExportFormatKind::OpenApiYaml => {
                export_openapi_yaml(project).map_err(DesktopHostError::from)
            }
            ExportFormatKind::Proto => export_proto(project).map_err(DesktopHostError::from),
            ExportFormatKind::Curl => {
                let effective_port = self
                    .running_mock_port(workspace_id)
                    .or(state.record.local_port_override)
                    .unwrap_or(project.project.default_port);
                let base_url = resolve_export_base_url(
                    project,
                    state.record.active_env_slug.as_deref(),
                    effective_port,
                );

                if let Some(target_key) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
                    let api = project
                        .apis
                        .iter()
                        .find(|api| api_matches_key(api, target_key) || api.name == target_key)
                        .ok_or_else(|| {
                            DesktopHostError::not_found(
                                format!("导出目标接口 `{target_key}`"),
                                format!("Export target API `{}`", sanitize_ascii(target_key)),
                            )
                        })?;
                    Ok(export_api_to_curl(api, &base_url))
                } else {
                    let snippets: Vec<String> = project
                        .apis
                        .iter()
                        .filter(|api| {
                            matches!(
                                api.protocol,
                                ProtocolKind::Http | ProtocolKind::Graphql | ProtocolKind::Sse
                            )
                        })
                        .map(|api| export_api_to_curl(api, &base_url))
                        .collect();
                    if snippets.is_empty() {
                        return Err(DesktopHostError::invalid_input(
                            "工作区中没有可导出为 cURL 的 HTTP/GraphQL/SSE 接口",
                            "Workspace has no HTTP/GraphQL/SSE APIs available to export as cURL",
                        ));
                    }
                    Ok(snippets.join("\n\n"))
                }
            }
        }
    }

    /// Computes a dual-track (`local` vs `server`) three-way [`SyncPlan`] against `remote_project`
    /// using the last-sync canonical hash baseline persisted in [`RuntimeDb`].
    pub async fn compute_sync_plan(
        &self,
        workspace_id: &str,
        remote_project: &SimMockProjectEnvelope,
        include_local_envs: bool,
    ) -> Result<SyncPlan, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        let base_hashes = self.inner.db.get_sync_hashes(&state.record.id).await?;
        compute_project_sync_plan(
            &base_hashes,
            &state.load_result.project,
            remote_project,
            include_local_envs,
        )
        .map_err(DesktopHostError::from)
    }

    /// Pulls a remote project snapshot from a SimMock Server (`/api/projects/{project_id}/sync/pull`),
    /// loading the bearer token exclusively from [`KeyringVault`] and validating secret hygiene.
    pub async fn sync_pull_from_server(
        &self,
        workspace_id: &str,
        server_url: &str,
        project_id: &str,
        token_secret_ref: &str,
    ) -> Result<SimMockProjectEnvelope, DesktopHostError> {
        let _state = self.get_or_load_open_workspace(workspace_id).await?;
        let (base_url, clean_project_id) =
            self.validate_sync_endpoint(workspace_id, server_url, project_id).await?;
        let token = self.resolve_sync_token(token_secret_ref).await?;
        let secret_list = vec![token.clone()];

        let result = async {
            let endpoint = build_sync_endpoint_url(&base_url, &clean_project_id, "pull")?;
            let client = build_sync_http_client()?;
            let resp = client
                .get(endpoint)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|err| {
                    DesktopHostError::io(
                        "拉取远端 SimMock Server 项目失败",
                        "Failed to pull remote SimMock Server project",
                        err,
                    )
                })?;

            let status = resp.status();
            let body_bytes = read_bounded_sync_response(
                resp,
                DEFAULT_MAX_RESPONSE_BYTES,
                "读取远端同步响应体失败",
                "Failed to read remote sync response body",
            )
            .await?;

            if !status.is_success() {
                let preview = String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(512)]);
                return Err(DesktopHostError::new(
                    "desktop.sync_remote_error",
                    format!("远端同步拉取返回 HTTP {}：{preview}", status.as_u16()),
                    format!(
                        "Remote sync pull returned HTTP {}: {}",
                        status.as_u16(),
                        sanitize_ascii(&preview)
                    ),
                ));
            }

            let raw_json: Value = serde_json::from_slice(&body_bytes).map_err(|err| {
                DesktopHostError::new(
                    "desktop.sync_invalid_payload",
                    format!("远端同步响应不是有效 JSON：{err}"),
                    format!("Remote sync response is not valid JSON: {err}"),
                )
            })?;

            let remote_project = extract_project_envelope_from_sync_json(raw_json)?;
            validate_project_secrets(&remote_project).map_err(DesktopHostError::from)?;

            let normalized_base = base_url.as_str().trim_end_matches('/').to_string();
            let updated = self
                .inner
                .db
                .update_remote_binding(
                    workspace_id,
                    Some(&normalized_base),
                    Some(&clean_project_id),
                )
                .await?;
            {
                let mut guard = self.inner.open_workspaces.write().await;
                if let Some(open) = guard.get_mut(workspace_id) {
                    open.record = updated;
                }
            }

            Ok(remote_project)
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secret_list))
    }

    /// Computes a three-way sync plan against the remote Server and pushes local changes
    /// (`/api/projects/{project_id}/sync/push`) when conflict-free.
    pub async fn sync_push_to_server(
        &self,
        workspace_id: &str,
        server_url: &str,
        project_id: &str,
        token_secret_ref: &str,
        include_local_envs: bool,
    ) -> Result<SyncPushOutcome, DesktopHostError> {
        let state = self.get_or_load_open_workspace(workspace_id).await?;
        validate_project_secrets(&state.load_result.project).map_err(DesktopHostError::from)?;

        let remote_project = self
            .sync_pull_from_server(workspace_id, server_url, project_id, token_secret_ref)
            .await?;
        let plan = self
            .compute_sync_plan(workspace_id, &remote_project, include_local_envs)
            .await?;

        if plan.conflict_count > 0 || plan.pull_count > 0 {
            let current_hashes = self.inner.db.get_sync_hashes(&state.record.id).await?;
            return Ok(SyncPushOutcome {
                plan,
                pushed: false,
                updated_base_hashes: current_hashes,
                server_response: None,
            });
        }

        let (base_url, clean_project_id) =
            self.validate_sync_endpoint(workspace_id, server_url, project_id).await?;
        let token = self.resolve_sync_token(token_secret_ref).await?;
        let secret_list = vec![token.clone()];

        let mut push_project = state.load_result.project.clone();
        if !include_local_envs {
            push_project
                .environments
                .retain(|env| env.scope != EnvironmentScope::Local);
        }
        // Preserve remote server-managed preset datasources so a desktop push never strips or
        // overwrites `managed_by_server == true` definitions on the Server.
        let remote_managed_datasources: Vec<_> = remote_project
            .bank
            .datasources
            .iter()
            .filter(|ds| ds.managed_by_server)
            .cloned()
            .collect();
        if !remote_managed_datasources.is_empty() {
            let managed_keys: std::collections::HashSet<&str> = remote_managed_datasources
                .iter()
                .map(|ds| ds.key.as_str())
                .collect();
            push_project
                .bank
                .datasources
                .retain(|ds| !managed_keys.contains(ds.key.as_str()));
            push_project
                .bank
                .datasources
                .extend(remote_managed_datasources);
        }
        validate_project_secrets(&push_project).map_err(DesktopHostError::from)?;

        let result = async {
            let endpoint = build_sync_endpoint_url(&base_url, &clean_project_id, "push")?;
            let client = build_sync_http_client()?;
            let body = json!({
                "project": push_project,
                "plan": plan,
                "include_local_envs": include_local_envs,
            });

            let resp = client
                .post(endpoint)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(reqwest::header::ACCEPT, "application/json")
                .json(&body)
                .send()
                .await
                .map_err(|err| {
                    DesktopHostError::io(
                        "推送项目至远端 SimMock Server 失败",
                        "Failed to push project to remote SimMock Server",
                        err,
                    )
                })?;

            let status = resp.status();
            let body_bytes = read_bounded_sync_response(
                resp,
                DEFAULT_MAX_RESPONSE_BYTES,
                "读取远端推送响应体失败",
                "Failed to read remote push response body",
            )
            .await?;

            if !status.is_success() {
                let preview = String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(512)]);
                return Err(DesktopHostError::new(
                    "desktop.sync_remote_error",
                    format!("远端同步推送返回 HTTP {}：{preview}", status.as_u16()),
                    format!(
                        "Remote sync push returned HTTP {}: {}",
                        status.as_u16(),
                        sanitize_ascii(&preview)
                    ),
                ));
            }

            let server_response = if body_bytes.is_empty() {
                None
            } else {
                serde_json::from_slice::<Value>(&body_bytes).ok()
            };

            let existing_hashes = self.inner.db.get_sync_hashes(&state.record.id).await?;
            let mut updated_base_hashes =
                compute_project_entity_hashes(&push_project, include_local_envs)?;
            if !include_local_envs {
                for (key, hash) in existing_hashes {
                    if let Some(slug) = key.strip_prefix("env:") {
                        if updated_base_hashes.contains_key(&key) {
                            continue;
                        }
                        let is_local_in_local = state
                            .load_result
                            .project
                            .environments
                            .iter()
                            .any(|env| env.slug == slug && env.scope == EnvironmentScope::Local);
                        let is_server_in_remote = remote_project
                            .environments
                            .iter()
                            .any(|env| env.slug == slug && env.scope == EnvironmentScope::Server);
                        if is_local_in_local || !is_server_in_remote {
                            updated_base_hashes.insert(key, hash);
                        }
                    }
                }
            }
            self.inner
                .db
                .set_sync_hashes(&state.record.id, &updated_base_hashes)
                .await?;
            if let Ok(Some(fresh_record)) = self.inner.db.get_workspace(&state.record.id).await {
                let mut guard = self.inner.open_workspaces.write().await;
                if let Some(open) = guard.get_mut(&state.record.id) {
                    open.record = fresh_record;
                }
            }

            Ok(SyncPushOutcome {
                plan,
                pushed: true,
                updated_base_hashes,
                server_response,
            })
        }
        .await;

        result.map_err(|err| scrub_host_error_secrets(err, &secret_list))
    }

    /// Atomically validates secret hygiene, preserves remote `managed_by_server` datasources,
    /// persists `merged_project` to disk, and advances `last_sync_hashes_json` for all
    /// `acknowledged_entity_keys` to match `remote_project`.
    pub async fn sync_commit_resolution(
        &self,
        req: SyncResolutionRequest,
    ) -> Result<WorkspaceSnapshot, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let _state = self.get_or_load_open_workspace(&req.workspace_id).await?;

        validate_project_secrets(&req.merged_project).map_err(DesktopHostError::from)?;
        validate_project_secrets(&req.remote_project).map_err(DesktopHostError::from)?;

        let remote_hashes =
            compute_project_entity_hashes(&req.remote_project, req.include_local_envs)?;

        let mut merged = req.merged_project;
        let remote_managed: Vec<DataSourceSpec> = req
            .remote_project
            .bank
            .datasources
            .iter()
            .filter(|ds| ds.managed_by_server)
            .cloned()
            .collect();
        merged.bank.datasources.retain(|ds| !ds.managed_by_server);
        if !remote_managed.is_empty() {
            let managed_keys: std::collections::HashSet<&str> =
                remote_managed.iter().map(|ds| ds.key.as_str()).collect();
            merged
                .bank
                .datasources
                .retain(|ds| !managed_keys.contains(ds.key.as_str()));
            merged.bank.datasources.extend(remote_managed);
        }
        validate_project_secrets(&merged).map_err(DesktopHostError::from)?;

        // Materialize remote asset blobs referenced by the merged manifest BEFORE saving the
        // project JSON so a failed download cannot leave the local workspace referencing missing
        // asset files. Offline callers without a token ref keep working untouched.
        let mut snap = self
            .save_workspace_project(&req.workspace_id, merged)
            .await?;

        let mut next_hashes = self.inner.db.get_sync_hashes(&snap.record.id).await?;
        let mut seen = std::collections::BTreeSet::new();
        for key in &req.acknowledged_entity_keys {
            if !seen.insert(key.as_str()) {
                continue;
            }
            if let Some(hash) = remote_hashes.get(key) {
                next_hashes.insert(key.clone(), hash.clone());
            } else {
                next_hashes.remove(key);
            }
        }

        self.inner
            .db
            .set_sync_hashes(&snap.record.id, &next_hashes)
            .await?;

        let fresh_record = self
            .inner
            .db
            .get_workspace(&snap.record.id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("工作区 `{}`", snap.record.id),
                    format!("Workspace `{}`", sanitize_ascii(&snap.record.id)),
                )
            })?;
        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(&snap.record.id) {
                open.record = fresh_record.clone();
            }
        }
        snap.record = fresh_record;

        Ok(snap)
    }

    // =========================================================================
    // Storage Root, Unified Multi-Project Gateway & Personal Domain
    // =========================================================================

    /// Subscribes to storage root change notifications emitted after relocation/reset.
    #[must_use]
    pub fn subscribe_storage_root_changes(&self) -> broadcast::Receiver<StorageStatus> {
        self.inner.storage_root_tx.subscribe()
    }

    /// Ensures the unified `MengDeck` storage root is initialized and returns its status.
    pub async fn storage_get_status(&self) -> Result<StorageStatus, DesktopHostError> {
        let init = self
            .inner
            .storage_manager
            .ensure_initialized(&self.inner.db)
            .await?;
        Ok(StorageStatus {
            root: init.root.to_string_lossy().into_owned(),
            initialized: true,
            used_fallback: init.used_fallback,
            notice: init.notice,
            skipped_symlinks: Vec::new(),
        })
    }

    /// Resets `app_settings.storage_root` back to the platform default directory and rebinds.
    pub async fn storage_reset_to_default(&self) -> Result<StorageStatus, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let _lock = self.inner.storage_change_lock.lock().await;
        let init = self
            .inner
            .storage_manager
            .reset_to_default(&self.inner.db)
            .await?;
        let status = StorageStatus {
            root: init.root.to_string_lossy().into_owned(),
            initialized: true,
            used_fallback: init.used_fallback,
            notice: init.notice,
            skipped_symlinks: Vec::new(),
        };
        let _ = self.rescan_projects_for_root(&init.root).await?;
        self.rebind_gateways_after_root_change(&init.root).await?;
        let _ = self.inner.storage_root_tx.send(status.clone());
        Ok(status)
    }

    /// Relocates the unified `MengDeck` storage root (optionally migrating all files),
    /// serialized by `storage_change_lock`, rescanning projects on `migrate == false`,
    /// rebinding active gateways/standalone listeners, and emitting `storage:root-changed`.
    pub async fn storage_change_root(
        &self,
        target_path: &Path,
        migrate: bool,
    ) -> Result<StorageStatus, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let _lock = self.inner.storage_change_lock.lock().await;
        let prev_root = self.inner.db.get_storage_root().await.ok().flatten();
        let switch_res = self
            .inner
            .storage_manager
            .change_storage_root_detailed(&self.inner.db, target_path.to_path_buf(), migrate)
            .await?;
        let new_root = switch_res.root;
        let status = StorageStatus {
            root: new_root.to_string_lossy().into_owned(),
            initialized: true,
            used_fallback: false,
            notice: None,
            skipped_symlinks: switch_res.skipped_symlinks,
        };

        if migrate {
            if let Some(old_root) = prev_root {
                let old_str = old_root.trim_end_matches('/').to_string();
                let new_str = new_root.to_string_lossy().trim_end_matches('/').to_string();
                if !old_str.is_empty() && old_str != new_str {
                    let _ = sqlx::query(
                        "UPDATE workspaces
                         SET storage_root = ?,
                             root_path = ? || '/' || relative_path
                         WHERE storage_root = ? AND relative_path != ''",
                    )
                    .bind(&new_str)
                    .bind(&new_str)
                    .bind(&old_str)
                    .execute(self.inner.db.pool())
                    .await;
                }
            }
        }
        let _ = self.rescan_projects_for_root(&new_root).await?;

        self.rebind_gateways_after_root_change(&new_root).await?;
        let _ = self.inner.storage_root_tx.send(status.clone());
        Ok(status)
    }

    async fn rescan_projects_for_root(
        &self,
        root: &Path,
    ) -> Result<usize, DesktopHostError> {
        let root_str = root.to_string_lossy().into_owned();
        let projects_dir = root.join("projects");
        let discovered: Vec<(String, PathBuf, WorkspaceLoadResult)> =
            tokio::task::spawn_blocking(move || {
                let mut found = Vec::new();
                let Ok(entries) = fs::read_dir(&projects_dir) else {
                    return found;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() || !path.join("simmock.project.json").is_file() {
                        continue;
                    }
                    let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Ok(loaded) = workspace_store::load_workspace(&path) {
                        found.push((format!("projects/{dir_name}"), path, loaded));
                    }
                }
                found
            })
            .await
            .unwrap_or_default();

        let count = discovered.len();
        for (rel, _path, loaded) in discovered {
            let existing = self
                .inner
                .db
                .get_mock_project_by_root_and_relative_path(&root_str, &rel)
                .await?;
            let rec = MockProjectRecord {
                id: existing
                    .as_ref()
                    .map(|e| e.id.clone())
                    .unwrap_or_else(|| Uuid::new_v4().to_string()),
                project_code: loaded.project.project.code.clone(),
                name: loaded.project.project.name.clone(),
                relative_path: rel,
                storage_root: root_str.clone(),
                local_route_slug: existing
                    .as_ref()
                    .map(|e| e.local_route_slug.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| loaded.project.project.code.clone()),
                enabled: existing.as_ref().map(|e| e.enabled).unwrap_or(true),
                standalone_port: loaded.standalone_port,
                standalone_keep_prefix: loaded.standalone_keep_prefix,
                sort_order: existing.as_ref().map(|e| e.sort_order).unwrap_or(0),
                remote_server_url: existing.as_ref().and_then(|e| e.remote_server_url.clone()),
                remote_project_id: existing.as_ref().and_then(|e| e.remote_project_id.clone()),
                last_sync_hashes_json: existing
                    .as_ref()
                    .map(|e| e.last_sync_hashes_json.clone())
                    .unwrap_or_else(|| "{}".to_string()),
                updated_at: now_utc_rfc3339(),
            };
            let _ = self.inner.db.upsert_mock_project(&rec).await;
        }
        Ok(count)
    }

    async fn rebind_gateways_after_root_change(
        &self,
        new_root: &Path,
    ) -> Result<(), DesktopHostError> {
        let had_standalone = {
            let mut guard = self.inner.standalone_listeners.lock().await;
            let drained: Vec<StandaloneListenerEntry> =
                guard.drain().map(|(_, entry)| entry).collect();
            let had = !drained.is_empty();
            drop(guard);
            for entry in drained {
                entry.shutdown().await;
            }
            had
        };

        let gw_running_port = {
            let guard = self.inner.unified_gateway.lock().await;
            guard.as_ref().map(|gw| gw.port)
        };
        if let Some(port) = gw_running_port {
            self.gateway_stop().await?;
            let (_, first_standalone_err) = self.gateway_start_inner(Some(port)).await?;
            if let Some(err) = first_standalone_err {
                return Err(err);
            }
        } else if had_standalone {
            self.rebind_enabled_standalone_listeners(new_root).await?;
        }
        Ok(())
    }

    async fn rebind_enabled_standalone_listeners(
        &self,
        storage_root: &Path,
    ) -> Result<(), DesktopHostError> {
        let root_str = storage_root.to_string_lossy();
        let projects = self.inner.db.list_mock_projects_for_root(&root_str).await?;
        let mut first_err: Option<DesktopHostError> = None;
        for rec in projects {
            if !rec.enabled {
                continue;
            }
            let Some(port) = rec.standalone_port else {
                continue;
            };
            let res = async {
                self.check_standalone_port_available(&rec.id, port).await?;
                let (project_root, loaded) = self.load_mock_project_dir(storage_root, &rec).await?;
                gateway_manager::start_standalone_listener(
                    rec.project_code.clone(),
                    project_root,
                    &loaded,
                    port,
                    rec.standalone_keep_prefix,
                    Arc::clone(&self.inner.outbound_policy),
                    Arc::new(self.inner.vault.clone()),
                )
                .await
            }
            .await;
            match res {
                Ok(entry) => {
                    let prev = {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        guard.insert(rec.id.clone(), entry)
                    };
                    if let Some(old) = prev {
                        old.shutdown().await;
                    }
                    self.set_project_error(&rec.id, None);
                }
                Err(err) => {
                    self.set_project_error(&rec.id, Some(err.clone()));
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    async fn configured_unified_gateway_port(&self) -> Result<u16, DesktopHostError> {
        let Some(rec) = self
            .inner
            .db
            .get_app_setting(SETTING_UNIFIED_GATEWAY_PORT)
            .await?
        else {
            return Ok(DEFAULT_UNIFIED_GATEWAY_PORT);
        };
        match serde_json::from_str::<u16>(&rec.value_json) {
            Ok(p) if p > 0 => Ok(p),
            _ => Ok(DEFAULT_UNIFIED_GATEWAY_PORT),
        }
    }

    async fn unified_gateway_bound_port(&self) -> Option<u16> {
        let guard = self.inner.unified_gateway.lock().await;
        guard.as_ref().map(|gw| gw.handle.port())
    }

    async fn ensure_storage_root(&self) -> Result<PathBuf, DesktopHostError> {
        let init = self
            .inner
            .storage_manager
            .ensure_initialized(&self.inner.db)
            .await?;
        Ok(init.root)
    }

    fn set_project_error(&self, project_id: &str, err: Option<DesktopHostError>) {
        let mut guard = self
            .inner
            .project_errors
            .write()
            .unwrap_or_else(|p| p.into_inner());
        match err {
            Some(e) => {
                guard.insert(project_id.to_string(), e);
            }
            None => {
                guard.remove(project_id);
            }
        }
    }

    fn project_errors_snapshot(&self) -> BTreeMap<String, DesktopHostError> {
        self.inner
            .project_errors
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn project_error_for(&self, project_id: &str) -> Option<DesktopHostError> {
        self.inner
            .project_errors
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(project_id)
            .cloned()
    }

    async fn load_mock_project_dir(
        &self,
        storage_root: &Path,
        record: &MockProjectRecord,
    ) -> Result<(PathBuf, WorkspaceLoadResult), DesktopHostError> {
        let project_root =
            gateway_manager::resolve_project_root_dir(storage_root, &record.relative_path)?;
        let load_path = project_root.clone();
        let loaded = tokio::task::spawn_blocking(move || workspace_store::load_workspace(&load_path))
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("加载 Mock 项目任务异常中断：{err}"),
                    format!("Mock project load task panicked: {err}"),
                )
            })??;
        Ok((project_root, loaded))
    }

    async fn mount_project_on_gateway(
        &self,
        gw: &mut UnifiedGatewayState,
        storage_root: &Path,
        record: &MockProjectRecord,
    ) -> Result<(), DesktopHostError> {
        let mut route_slug = {
            let raw = record.local_route_slug.trim();
            if raw.is_empty() {
                record.project_code.clone()
            } else {
                raw.to_string()
            }
        };
        let mut slug_changed = route_slug != record.local_route_slug;
        if let Some(existing_owner) = gw.id_by_code.get(&route_slug) {
            if existing_owner != &record.id {
                let candidate = pick_unique_route_slug(
                    &record.project_code,
                    &record.id,
                    |s| gw.id_by_code.get(s).is_some_and(|owner| owner != &record.id),
                );
                route_slug = candidate;
                slug_changed = true;
            }
        }

        let (project_root, loaded) = self.load_mock_project_dir(storage_root, record).await?;
        if loaded.project.project.code != record.project_code {
            return Err(DesktopHostError::new(
                "desktop.project_code_mismatch",
                format!(
                    "磁盘项目编码 `{}` 与索引记录 `{}` 不一致，拒绝挂载",
                    loaded.project.project.code, record.project_code
                ),
                format!(
                    "On-disk project code `{}` does not match index record `{}`; refusing to mount",
                    sanitize_ascii(&loaded.project.project.code),
                    sanitize_ascii(&record.project_code)
                ),
            ));
        }

        if slug_changed {
            let mut updated = record.clone();
            updated.local_route_slug = route_slug.clone();
            updated.updated_at = now_utc_rfc3339();
            let _ = self.inner.db.upsert_mock_project(&updated).await?;
        }

        let base_path = loaded.project.project.base_path.clone();
        let active_env_slug = self
            .inner
            .db
            .get_workspace(&record.id)
            .await
            .ok()
            .flatten()
            .and_then(|w| w.active_env_slug);
        let snapshot = gateway_manager::build_project_runtime_snapshot(
            project_root,
            &loaded,
            active_env_slug,
            Arc::new(self.inner.vault.clone()),
        );
        gw.handle
            .upsert_project(route_slug.clone(), base_path, snapshot)
            .await
            .map_err(DesktopHostError::from)?;

        if let Some(prev_slug) = gw
            .mounted_by_id
            .insert(record.id.clone(), route_slug.clone())
        {
            if prev_slug != route_slug {
                gw.id_by_code.remove(&prev_slug);
                let _ = gw.handle.remove_project(&prev_slug).await;
            }
        }
        gw.id_by_code.insert(route_slug, record.id.clone());
        Ok(())
    }

    async fn check_standalone_port_available(
        &self,
        project_id: &str,
        port: u16,
    ) -> Result<(), DesktopHostError> {
        if let Some(gw_port) = self.unified_gateway_bound_port().await {
            if gw_port == port {
                return Err(DesktopHostError::port_in_use(port));
            }
        }
        let guard = self.inner.standalone_listeners.lock().await;
        for (other_id, entry) in guard.iter() {
            if other_id != project_id && entry.port == port {
                return Err(DesktopHostError::port_in_use(port));
            }
        }
        Ok(())
    }

    async fn build_mock_project_summary(&self, record: MockProjectRecord) -> MockProjectSummary {
        let (mounted_on_gateway, gateway_port) = {
            let guard = self.inner.unified_gateway.lock().await;
            match guard.as_ref() {
                Some(gw) if gw.mounted_by_id.contains_key(&record.id) => {
                    (true, Some(gw.handle.port()))
                }
                _ => (false, None),
            }
        };
        let standalone_bound_port = {
            let guard = self.inner.standalone_listeners.lock().await;
            guard.get(&record.id).map(|e| e.port)
        };
        let last_error = self.project_error_for(&record.id);
        MockProjectSummary {
            record,
            mounted_on_gateway,
            gateway_port,
            standalone_bound_port,
            last_error,
            migration_report: None,
            skipped_symlinks: Vec::new(),
        }
    }

    /// Starts the unified [`MultiProjectMockGateway`] and mounts all enabled `mock_projects`
    /// without allowing a single failing or conflicting project to block the others.
    pub async fn gateway_start(
        &self,
        port_override: Option<u16>,
    ) -> Result<UnifiedGatewayStatus, DesktopHostError> {
        let (status, _) = self.gateway_start_inner(port_override).await?;
        Ok(status)
    }

    async fn gateway_start_inner(
        &self,
        port_override: Option<u16>,
    ) -> Result<(UnifiedGatewayStatus, Option<DesktopHostError>), DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        let configured_port = self.configured_unified_gateway_port().await?;
        let target_port = port_override.unwrap_or(configured_port);

        {
            let mut gw_guard = self.inner.unified_gateway.lock().await;
            // Only drop the existing gateway upfront if rebinding to the exact same non-zero port;
            // otherwise bind the new port first so TOCTOU conflicts keep the old gateway alive.
            let old_same_port = gw_guard.as_ref().is_some_and(|old| {
                target_port != 0 && old.port == target_port
            });
            if old_same_port {
                if let Some(old_gw) = gw_guard.take() {
                    old_gw.handle.shutdown().await;
                }
            }
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);
            let handle = MultiProjectMockGateway::start(
                bind_addr,
                Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
                Arc::new(self.inner.vault.clone()),
            )
            .await
            .map_err(|err| {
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
                if err.code == "runner.mock_bind_failed" && target_port != 0 && in_use {
                    DesktopHostError::port_in_use(target_port)
                } else {
                    DesktopHostError::from(err)
                }
            })?;

            let mut gw_state = UnifiedGatewayState {
                port: handle.port(),
                handle,
                mounted_by_id: HashMap::new(),
                id_by_code: HashMap::new(),
            };

            let root_str = storage_root.to_string_lossy();
            let projects = self.inner.db.list_mock_projects_for_root(&root_str).await?;
            for rec in projects {
                if !rec.enabled {
                    self.set_project_error(&rec.id, None);
                    continue;
                }
                match self
                    .mount_project_on_gateway(&mut gw_state, &storage_root, &rec)
                    .await
                {
                    Ok(()) => self.set_project_error(&rec.id, None),
                    Err(err) => self.set_project_error(&rec.id, Some(err)),
                }
            }

            if let Some(old_gw) = gw_guard.replace(gw_state) {
                old_gw.handle.shutdown().await;
            }
        }

        // Start standalone listeners for enabled projects that configure `standalone_port`.
        let mut first_standalone_err: Option<DesktopHostError> = None;
        let root_str = storage_root.to_string_lossy();
        let projects = self.inner.db.list_mock_projects_for_root(&root_str).await?;
        for rec in projects {
            if !rec.enabled {
                continue;
            }
            let Some(port) = rec.standalone_port else {
                continue;
            };
            let already_bound = {
                let guard = self.inner.standalone_listeners.lock().await;
                guard.get(&rec.id).is_some_and(|e| {
                    e.port == port
                        && e.keep_prefix == rec.standalone_keep_prefix
                        && e.project_code == rec.project_code
                })
            };
            if already_bound {
                continue;
            }
            let res = async {
                self.check_standalone_port_available(&rec.id, port).await?;
                let (project_root, loaded) = self.load_mock_project_dir(&storage_root, &rec).await?;
                gateway_manager::start_standalone_listener(
                    rec.project_code.clone(),
                    project_root,
                    &loaded,
                    port,
                    rec.standalone_keep_prefix,
                    Arc::clone(&self.inner.outbound_policy),
                    Arc::new(self.inner.vault.clone()),
                )
                .await
            }
            .await;
            match res {
                Ok(entry) => {
                    let prev = {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        guard.insert(rec.id.clone(), entry)
                    };
                    if let Some(old) = prev {
                        old.shutdown().await;
                    }
                }
                Err(err) => {
                    self.set_project_error(&rec.id, Some(err.clone()));
                    if first_standalone_err.is_none() {
                        first_standalone_err = Some(err);
                    }
                }
            }
        }

        let status = self.gateway_status().await?;
        Ok((status, first_standalone_err))
    }

    /// Gracefully stops the unified multi-project Mock gateway.
    pub async fn gateway_stop(&self) -> Result<UnifiedGatewayStatus, DesktopHostError> {
        let removed = {
            let mut guard = self.inner.unified_gateway.lock().await;
            guard.take()
        };
        if let Some(gw) = removed {
            gw.handle.shutdown().await;
        }
        self.gateway_status().await
    }

    /// Returns the live status of the unified multi-project Mock gateway.
    pub async fn gateway_status(&self) -> Result<UnifiedGatewayStatus, DesktopHostError> {
        let configured_port = self.configured_unified_gateway_port().await?;
        let (running, bound_port, mounted_projects) = {
            let guard = self.inner.unified_gateway.lock().await;
            match guard.as_ref() {
                Some(gw) => (
                    true,
                    Some(gw.handle.port()),
                    gw.handle.mounted_project_codes().await,
                ),
                None => (false, None, Vec::new()),
            }
        };
        Ok(UnifiedGatewayStatus {
            running,
            port: configured_port,
            bound_port,
            mounted_projects,
            project_errors: self.project_errors_snapshot(),
        })
    }

    /// Persists the unified gateway listen port (rejecting `0`) and rebinds atomically if running.
    /// Keeps the old gateway and old configured port intact on any bind/TOCTOU failure.
    pub async fn gateway_set_port(
        &self,
        port: u16,
    ) -> Result<UnifiedGatewayStatus, DesktopHostError> {
        self.ensure_not_shutdown()?;
        gateway_manager::validate_nonzero_port(port, "统一网关端口", "Unified gateway port")?;

        let running_port = self.unified_gateway_bound_port().await;
        if running_port == Some(port) {
            self.inner
                .db
                .set_app_setting(SETTING_UNIFIED_GATEWAY_PORT, &port.to_string())
                .await?;
            return self.gateway_status().await;
        }

        if running_port.is_some() {
            // Attempt binding the new gateway BEFORE overwriting `unified_gateway_port`.
            // `gateway_start` binds the new port before tearing down the existing gateway on a
            // different port, so TOCTOU conflicts keep the old gateway serving uninterrupted.
            let _status = self.gateway_start(Some(port)).await?;
            self.inner
                .db
                .set_app_setting(SETTING_UNIFIED_GATEWAY_PORT, &port.to_string())
                .await?;
            return self.gateway_status().await;
        }

        self.inner
            .db
            .set_app_setting(SETTING_UNIFIED_GATEWAY_PORT, &port.to_string())
            .await?;
        self.gateway_status().await
    }

    /// Lists all registered Mock projects belonging to the active storage root.
    pub async fn mock_project_list(&self) -> Result<Vec<MockProjectSummary>, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let root_str = storage_root.to_string_lossy();
        let records = self.inner.db.list_mock_projects_for_root(&root_str).await?;
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            out.push(self.build_mock_project_summary(rec).await);
        }
        Ok(out)
    }

    /// Creates a new isolated Mock project under `<storage_root>/projects/<dir>/`, registers it in
    /// `mock_projects`, and mounts it onto the unified gateway (and standalone port) when running.
    #[allow(clippy::too_many_arguments)]
    pub async fn mock_project_create(
        &self,
        code: &str,
        name: &str,
        description: Option<String>,
        base_path: Option<String>,
        default_port: Option<u16>,
        standalone_port: Option<u16>,
        standalone_keep_prefix: Option<bool>,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let valid_code = gateway_manager::validate_project_code(code)?;
        let display_name = {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                valid_code.clone()
            } else {
                trimmed.to_string()
            }
        };
        if let Some(p) = standalone_port {
            gateway_manager::validate_nonzero_port(p, "独立监听端口", "Standalone port")?;
        }
        let keep_prefix = standalone_keep_prefix.unwrap_or(true);
        let storage_root = self.ensure_storage_root().await?;
        let root_str = storage_root.to_string_lossy().into_owned();
        let existing_records = self.inner.db.list_mock_projects_for_root(&root_str).await?;
        let used_slugs: BTreeSet<String> = existing_records
            .into_iter()
            .map(|r| r.local_route_slug)
            .collect();
        let new_id = Uuid::new_v4().to_string();
        let local_route_slug =
            pick_unique_route_slug(&valid_code, &new_id, |s| used_slugs.contains(s));

        let dir_base = workspace_store::sanitize_workspace_dir_name(&valid_code, &valid_code);
        let projects_root = storage_root.join("projects");
        let mut candidate_dir = dir_base.clone();
        let mut suffix = 2usize;
        while projects_root.join(&candidate_dir).exists() {
            candidate_dir = format!("{dir_base}-{suffix}");
            suffix += 1;
        }
        let relative_path = format!("projects/{candidate_dir}");
        let project_root = storage_root.join(&relative_path);

        let mut project = workspace_store::create_default_project(
            &valid_code,
            &display_name,
            default_port.unwrap_or(DEFAULT_UNIFIED_GATEWAY_PORT),
        );
        project.project.code = valid_code.clone();
        project.project.description = description.unwrap_or_default().trim().to_string();
        if let Some(bp) = base_path.map(|s| s.trim().to_string()) {
            project.project.base_path = bp;
        }
        let save_root = project_root.clone();
        let save_project = project.clone();
        tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace_with_options(
                &save_root,
                &save_project,
                standalone_port,
                keep_prefix,
                None,
                false,
            )?;
            workspace_store::ensure_global_bank_set_file(&save_root, None)?;
            Ok::<_, DesktopHostError>(())
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("创建 Mock 项目目录任务异常中断：{err}"),
                format!("Mock project creation task panicked: {err}"),
            )
        })??;

        let mut record = MockProjectRecord {
            id: new_id,
            project_code: valid_code,
            name: display_name,
            relative_path,
            storage_root: root_str,
            local_route_slug,
            enabled: true,
            standalone_port,
            standalone_keep_prefix: keep_prefix,
            sort_order: 0,
            remote_server_url: None,
            remote_project_id: None,
            last_sync_hashes_json: "{}".to_string(),
            updated_at: now_utc_rfc3339(),
        };
        let mut persisted = match self.inner.db.upsert_mock_project(&record).await {
            Ok(rec) => rec,
            Err(err) => {
                let _ = fs::remove_dir_all(&project_root);
                return Err(err);
            }
        };

        let mut port_err: Option<DesktopHostError> = None;
        if let Some(port) = standalone_port {
            let bind_res = async {
                self.check_standalone_port_available(&persisted.id, port)
                    .await?;
                let loaded = self.load_mock_project_dir(&storage_root, &persisted).await?;
                gateway_manager::start_standalone_listener(
                    persisted.local_route_slug.clone(),
                    loaded.0,
                    &loaded.1,
                    port,
                    keep_prefix,
                    Arc::clone(&self.inner.outbound_policy),
                    Arc::new(self.inner.vault.clone()),
                )
                .await
            }
            .await;
            match bind_res {
                Ok(entry) => {
                    let mut guard = self.inner.standalone_listeners.lock().await;
                    guard.insert(persisted.id.clone(), entry);
                }
                Err(err) => {
                    // Preserve project directory and DB record on port conflict (never delete!).
                    record.standalone_port = None;
                    record.updated_at = now_utc_rfc3339();
                    if let Ok(updated) = self.inner.db.upsert_mock_project(&record).await {
                        persisted = updated;
                    }
                    let manifest_root = project_root.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        workspace_store::update_manifest_standalone_options(
                            &manifest_root,
                            None,
                            keep_prefix,
                            None,
                        )
                    })
                    .await;
                    port_err = Some(err);
                }
            }
        }

        let mount_res = {
            let mut gw_guard = self.inner.unified_gateway.lock().await;
            if let Some(gw) = gw_guard.as_mut() {
                self.mount_project_on_gateway(gw, &storage_root, &persisted)
                    .await
            } else {
                Ok(())
            }
        };
        if let Err(err) = mount_res {
            self.set_project_error(&persisted.id, Some(err.clone()));
            if port_err.is_none() {
                return Err(err);
            }
        }
        if let Some(err) = port_err {
            self.set_project_error(&persisted.id, Some(err.clone()));
            return Err(err);
        }
        self.set_project_error(&persisted.id, None);
        Ok(self.build_mock_project_summary(persisted).await)
    }

    /// Removes a Mock project record (unmounting gateway & standalone listeners) and optionally
    /// deletes its directory strictly inside `<storage_root>/projects/`.
    pub async fn mock_project_delete(
        &self,
        project_record_id: &str,
        delete_files: bool,
    ) -> Result<bool, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let Some(record) = self.inner.db.get_mock_project(project_record_id).await? else {
            return Ok(false);
        };
        let storage_root = self.ensure_storage_root().await?;

        // Unmount from unified gateway if mounted.
        {
            let mut gw_guard = self.inner.unified_gateway.lock().await;
            if let Some(gw) = gw_guard.as_mut() {
                if let Some(slug) = gw.mounted_by_id.remove(&record.id) {
                    if gw.id_by_code.get(&slug).map(String::as_str) == Some(record.id.as_str()) {
                        gw.id_by_code.remove(&slug);
                    }
                    let _ = gw.handle.remove_project(&slug).await;
                }
            }
        }
        // Stop standalone listener if running.
        let removed_standalone = {
            let mut guard = self.inner.standalone_listeners.lock().await;
            guard.remove(&record.id)
        };
        if let Some(entry) = removed_standalone {
            entry.shutdown().await;
        }
        // Close legacy open workspace cache / watcher / mock server if open.
        let _ = self.close_workspace(&record.id).await;

        let deleted = self.inner.db.delete_mock_project(&record.id).await?;
        self.set_project_error(&record.id, None);

        if delete_files && !record.relative_path.trim().is_empty() {
            let canonical_root = workspace_store::canonicalize_workspace_root(&storage_root)?;
            let projects_dir = canonical_root.join("projects");
            let target = gateway_manager::resolve_project_root_dir(&canonical_root, &record.relative_path)?;
            if target.exists() {
                let canon_target = fs::canonicalize(&target).map_err(|err| {
                    DesktopHostError::io("解析项目目录路径失败", "Failed to canonicalize project path", err)
                })?;
                if !canon_target.starts_with(&projects_dir) || canon_target == projects_dir {
                    return Err(DesktopHostError::new(
                        "desktop.invalid_workspace_path",
                        "拒绝删除 `projects/` 目录以外或目录本身的路径",
                        "Refusing to delete path outside `projects/` or the `projects/` root itself",
                    ));
                }
                let code = record.project_code.clone();
                if let Ok(loaded) = workspace_store::load_workspace(&canon_target) {
                    for env in &loaded.project.environments {
                        let _ = self
                            .inner
                            .vault
                            .delete_scope_secrets(&format!("project/{code}/env/{}", env.slug));
                    }
                    for set in &loaded.project.bank.sets {
                        let _ = self
                            .inner
                            .vault
                            .delete_scope_secrets(&format!("project/{code}/bank-set/{}", set.slug));
                    }
                    for ds in &loaded.project.bank.datasources {
                        let _ = self
                            .inner
                            .vault
                            .delete_scope_secrets(&format!("project/{code}/ds/{}", ds.key));
                    }
                }
                fs::remove_dir_all(&canon_target).map_err(|err| {
                    DesktopHostError::io(
                        "删除项目目录失败",
                        "Failed to delete project directory",
                        err,
                    )
                })?;
            }
        }
        Ok(deleted)
    }

    /// Returns lightweight cloud-binding and dirty status summaries for active-root Mock projects.
    pub async fn mock_project_sync_statuses(
        &self,
    ) -> Result<Vec<MockProjectSyncStatus>, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let root_str = storage_root.to_string_lossy().into_owned();
        let records = self.inner.db.list_mock_projects_for_root(&root_str).await?;
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let base_map: BTreeMap<String, String> =
                serde_json::from_str(&rec.last_sync_hashes_json).unwrap_or_default();
            let has_baseline = !base_map.is_empty();
            let synced_entity_count = base_map.len();
            let root = storage_root.clone();
            let rec_clone = rec.clone();
            let dirty_count = tokio::task::spawn_blocking(move || {
                let Ok(dir) =
                    gateway_manager::resolve_project_root_dir(&root, &rec_clone.relative_path)
                else {
                    return 0usize;
                };
                let Ok(loaded) = workspace_store::load_workspace(&dir) else {
                    return 0usize;
                };
                let Ok(plan) = simmock_protocol::compute_project_sync_plan(
                    &base_map,
                    &loaded.project,
                    &loaded.project,
                    false,
                ) else {
                    return 0usize;
                };
                plan.push_count
            })
            .await
            .unwrap_or(0);
            out.push(MockProjectSyncStatus {
                id: rec.id,
                project_code: rec.project_code,
                local_route_slug: rec.local_route_slug,
                remote_server_url: rec.remote_server_url,
                remote_project_id: rec.remote_project_id,
                has_baseline,
                synced_entity_count,
                is_dirty: dirty_count > 0,
                dirty_count,
            });
        }
        Ok(out)
    }

    pub(crate) async fn personal_storage_root(&self) -> Result<PathBuf, DesktopHostError> {
        self.ensure_storage_root().await
    }

    pub(crate) fn vault_clone(&self) -> KeyringVault {
        self.inner.vault.clone()
    }

    pub(crate) fn outbound_policy_clone(&self) -> Arc<DesktopLocalPolicy> {
        Arc::clone(&self.inner.outbound_policy)
    }

    /// Toggles a single Mock project on/off on the unified gateway (and its standalone listener)
    /// without disrupting any other online project.
    pub async fn mock_project_toggle_gateway(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let mut record = self
            .inner
            .db
            .get_mock_project(id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("Mock 项目 `{id}`"),
                    format!("Mock project `{}`", sanitize_ascii(id)),
                )
            })?;
        let storage_root = self.ensure_storage_root().await?;

        if enabled {
            {
                let mut gw_guard = self.inner.unified_gateway.lock().await;
                if let Some(gw) = gw_guard.as_mut() {
                    self.mount_project_on_gateway(gw, &storage_root, &record)
                        .await?;
                }
            }
            if let Some(port) = record.standalone_port {
                let already_ok = {
                    let guard = self.inner.standalone_listeners.lock().await;
                    guard.get(&record.id).is_some_and(|e| {
                        e.port == port
                            && e.keep_prefix == record.standalone_keep_prefix
                            && e.project_code == record.project_code
                    })
                };
                if !already_ok {
                    let bind_res = async {
                        self.check_standalone_port_available(&record.id, port).await?;
                        let (project_root, loaded) =
                            self.load_mock_project_dir(&storage_root, &record).await?;
                        gateway_manager::start_standalone_listener(
                            record.project_code.clone(),
                            project_root,
                            &loaded,
                            port,
                            record.standalone_keep_prefix,
                            Arc::clone(&self.inner.outbound_policy),
                            Arc::new(self.inner.vault.clone()),
                        )
                        .await
                    }
                    .await;
                    let entry = match bind_res {
                        Ok(e) => e,
                        Err(err) => {
                            let mut gw_guard = self.inner.unified_gateway.lock().await;
                            if let Some(gw) = gw_guard.as_mut() {
                                if let Some(code) = gw.mounted_by_id.remove(&record.id) {
                                    if gw.id_by_code.get(&code).map(String::as_str)
                                        == Some(record.id.as_str())
                                    {
                                        gw.id_by_code.remove(&code);
                                        let _ = gw.handle.remove_project(&code).await;
                                    }
                                }
                            }
                            self.set_project_error(&record.id, Some(err.clone()));
                            return Err(err);
                        }
                    };
                    let prev = {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        guard.insert(record.id.clone(), entry)
                    };
                    if let Some(old) = prev {
                        old.shutdown().await;
                    }
                }
            }
            self.set_project_error(&record.id, None);
        } else {
            {
                let mut gw_guard = self.inner.unified_gateway.lock().await;
                if let Some(gw) = gw_guard.as_mut() {
                    if let Some(code) = gw.mounted_by_id.remove(&record.id) {
                        if gw.id_by_code.get(&code).map(String::as_str) == Some(record.id.as_str())
                        {
                            gw.id_by_code.remove(&code);
                            let _ = gw.handle.remove_project(&code).await;
                        }
                    }
                }
            }
            let removed_standalone = {
                let mut guard = self.inner.standalone_listeners.lock().await;
                guard.remove(&record.id)
            };
            if let Some(entry) = removed_standalone {
                entry.shutdown().await;
            }
            self.set_project_error(&record.id, None);
        }

        record.enabled = enabled;
        record.updated_at = now_utc_rfc3339();
        let persisted = self.inner.db.upsert_mock_project(&record).await?;
        Ok(self.build_mock_project_summary(persisted).await)
    }

    /// Configures or clears a project's optional standalone listener (`port: Some(0)` rejected).
    /// Port conflicts are strictly isolated to this project without disrupting the unified gateway
    /// or other online projects.
    pub async fn mock_project_set_standalone(
        &self,
        id: &str,
        port: Option<u16>,
        keep_prefix: bool,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        if let Some(p) = port {
            gateway_manager::validate_nonzero_port(p, "独立监听端口", "Standalone port")?;
        }
        let mut record = self
            .inner
            .db
            .get_mock_project(id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("Mock 项目 `{id}`"),
                    format!("Mock project `{}`", sanitize_ascii(id)),
                )
            })?;
        let storage_root = self.ensure_storage_root().await?;
        let (project_root, loaded) = self.load_mock_project_dir(&storage_root, &record).await?;

        let old_port = record.standalone_port;
        let old_keep_prefix = record.standalone_keep_prefix;
        let prev_running_spec: Option<(u16, bool, String)> = {
            let guard = self.inner.standalone_listeners.lock().await;
            guard
                .get(&record.id)
                .map(|e| (e.port, e.keep_prefix, e.project_code.clone()))
        };
        let mut started_new_entry = false;
        let mut displaced_entry: Option<StandaloneListenerEntry> = None;

        match port {
            None => {
                displaced_entry = {
                    let mut guard = self.inner.standalone_listeners.lock().await;
                    guard.remove(&record.id)
                };
            }
            Some(target_port) => {
                self.check_standalone_port_available(&record.id, target_port)
                    .await?;
                if record.enabled {
                    // Stop only this project's existing listener if it holds `target_port`.
                    let same_port_prev = {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        if guard.get(&record.id).is_some_and(|e| e.port == target_port) {
                            guard.remove(&record.id)
                        } else {
                            None
                        }
                    };
                    if let Some(old) = same_port_prev {
                        old.shutdown().await;
                    }
                    let entry = match gateway_manager::start_standalone_listener(
                        record.project_code.clone(),
                        project_root.clone(),
                        &loaded,
                        target_port,
                        keep_prefix,
                        Arc::clone(&self.inner.outbound_policy),
                        Arc::new(self.inner.vault.clone()),
                    )
                    .await
                    {
                        Ok(e) => e,
                        Err(err) => {
                            if let Some((prev_p, prev_keep, prev_code)) = prev_running_spec.clone() {
                                if prev_p == target_port {
                                    if let Ok(restored) = gateway_manager::start_standalone_listener(
                                        prev_code,
                                        project_root.clone(),
                                        &loaded,
                                        prev_p,
                                        prev_keep,
                                        Arc::clone(&self.inner.outbound_policy),
                                        Arc::new(self.inner.vault.clone()),
                                    )
                                    .await
                                    {
                                        let mut guard = self.inner.standalone_listeners.lock().await;
                                        guard.insert(record.id.clone(), restored);
                                    }
                                }
                            }
                            self.set_project_error(&record.id, Some(err.clone()));
                            return Err(err);
                        }
                    };
                    displaced_entry = {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        guard.insert(record.id.clone(), entry)
                    };
                    started_new_entry = true;
                }
            }
        }

        let manifest_root = project_root.clone();
        let tracker = self.inner.watcher.tracker();
        let manifest_res = tokio::task::spawn_blocking(move || {
            workspace_store::update_manifest_standalone_options(
                &manifest_root,
                port,
                keep_prefix,
                Some(&tracker),
            )
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("更新独立端口配置任务异常中断：{err}"),
                format!("Standalone manifest update task panicked: {err}"),
            )
        })
        .and_then(|r| r);

        if let Err(err) = manifest_res {
            self.rollback_standalone_change(
                &record.id,
                started_new_entry,
                displaced_entry,
                prev_running_spec,
                &project_root,
                &loaded,
            )
            .await;
            return Err(err);
        }

        record.standalone_port = port;
        record.standalone_keep_prefix = keep_prefix;
        record.updated_at = now_utc_rfc3339();
        let persisted = match self.inner.db.upsert_mock_project(&record).await {
            Ok(p) => p,
            Err(err) => {
                let restore_root = project_root.clone();
                let restore_tracker = self.inner.watcher.tracker();
                let _ = tokio::task::spawn_blocking(move || {
                    workspace_store::update_manifest_standalone_options(
                        &restore_root,
                        old_port,
                        old_keep_prefix,
                        Some(&restore_tracker),
                    )
                })
                .await;
                self.rollback_standalone_change(
                    &record.id,
                    started_new_entry,
                    displaced_entry,
                    prev_running_spec,
                    &project_root,
                    &loaded,
                )
                .await;
                return Err(err);
            }
        };
        if let Some(old) = displaced_entry {
            old.shutdown().await;
        }
        self.set_project_error(&persisted.id, None);
        Ok(self.build_mock_project_summary(persisted).await)
    }

    async fn rollback_standalone_change(
        &self,
        project_id: &str,
        started_new_entry: bool,
        displaced_entry: Option<StandaloneListenerEntry>,
        prev_running_spec: Option<(u16, bool, String)>,
        project_root: &Path,
        loaded: &WorkspaceLoadResult,
    ) {
        if started_new_entry {
            let new_entry = {
                let mut guard = self.inner.standalone_listeners.lock().await;
                guard.remove(project_id)
            };
            if let Some(entry) = new_entry {
                entry.shutdown().await;
            }
        }
        if let Some(old) = displaced_entry {
            let mut guard = self.inner.standalone_listeners.lock().await;
            guard.insert(project_id.to_string(), old);
        } else if let Some((prev_p, prev_keep, prev_code)) = prev_running_spec {
            if let Ok(restored) = gateway_manager::start_standalone_listener(
                prev_code,
                project_root.to_path_buf(),
                loaded,
                prev_p,
                prev_keep,
                Arc::clone(&self.inner.outbound_policy),
                Arc::new(self.inner.vault.clone()),
            )
            .await
            {
                let mut guard = self.inner.standalone_listeners.lock().await;
                guard.insert(project_id.to_string(), restored);
            }
        }
    }

    /// Imports a legacy `simmock.project.json` folder into `<storage_root>/projects/` without
    /// modifying the source directory. Starts the project's `standalone_port` if configured
    /// (rolling back the imported copy and DB row on standalone port conflict), and isolates
    /// unified-gateway duplicate `project_code` conflicts to `last_error`.
    pub async fn mock_project_import_legacy(
        &self,
        source_dir: &Path,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        let outcome = self
            .inner
            .storage_manager
            .import_legacy_project_detailed(&self.inner.db, source_dir)
            .await?;
        let persisted = outcome.record;
        let copied_root = storage_root.join(&persisted.relative_path);

        if persisted.enabled {
            if let Some(port) = persisted.standalone_port {
                let standalone_res = async {
                    gateway_manager::validate_nonzero_port(
                        port,
                        "独立监听端口",
                        "Standalone port",
                    )?;
                    self.check_standalone_port_available(&persisted.id, port)
                        .await?;
                    let (project_root, loaded) =
                        self.load_mock_project_dir(&storage_root, &persisted).await?;
                    gateway_manager::start_standalone_listener(
                        persisted.project_code.clone(),
                        project_root,
                        &loaded,
                        port,
                        persisted.standalone_keep_prefix,
                        Arc::clone(&self.inner.outbound_policy),
                        Arc::new(self.inner.vault.clone()),
                    )
                    .await
                }
                .await;
                match standalone_res {
                    Ok(entry) => {
                        let mut guard = self.inner.standalone_listeners.lock().await;
                        guard.insert(persisted.id.clone(), entry);
                    }
                    Err(err) => {
                        let _ = self.inner.db.delete_mock_project(&persisted.id).await;
                        let _ = fs::remove_dir_all(&copied_root);
                        return Err(err);
                    }
                }
            }

            let mount_res = {
                let mut gw_guard = self.inner.unified_gateway.lock().await;
                if let Some(gw) = gw_guard.as_mut() {
                    self.mount_project_on_gateway(gw, &storage_root, &persisted)
                        .await
                } else {
                    Ok(())
                }
            };
            if let Err(err) = mount_res {
                self.set_project_error(&persisted.id, Some(err));
            } else {
                self.set_project_error(&persisted.id, None);
            }
        }
        let mut summary = self.build_mock_project_summary(persisted).await;
        summary.migration_report = Some(outcome.migration_report);
        summary.skipped_symlinks = outcome.skipped_symlinks;
        Ok(summary)
    }

    /// Lists Personal Domain environments from `<storage_root>/environments/`.
    pub async fn personal_env_list(&self) -> Result<PersonalEnvsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || personal_domain::list_personal_envs(&storage_root))
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("加载个人环境任务异常中断：{err}"),
                    format!("Personal env list task panicked: {err}"),
                )
            })?
    }

    /// Validates and saves a Personal Domain environment under `<storage_root>/environments/`.
    pub async fn personal_env_save(
        &self,
        env: EnvironmentSpec,
    ) -> Result<EnvironmentSpec, DesktopHostError> {
        self.personal_env_save_with_migration(env, None, None).await
    }

    /// Saves a Personal Domain environment, optionally migrating Keychain secrets when an env slug
    /// or variable keys are renamed.
    pub async fn personal_env_save_with_migration(
        &self,
        env: EnvironmentSpec,
        previous_slug: Option<String>,
        renamed_keys: Option<BTreeMap<String, String>>,
    ) -> Result<EnvironmentSpec, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let saved =
            tokio::task::spawn_blocking(move || personal_domain::save_personal_env(&storage_root, env))
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("保存个人环境任务异常中断：{err}"),
                        format!("Personal env save task panicked: {err}"),
                    )
                })??;
        if let Some(old_slug) = previous_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != saved.slug)
        {
            let _ = self.inner.vault.rename_scope_secrets(
                &format!("personal/env/{old_slug}"),
                &format!("personal/env/{}", saved.slug),
            );
        }
        if let Some(renames) = renamed_keys {
            let scope = format!("personal/env/{}", saved.slug);
            for (old_key, new_key) in renames {
                let (ok, nk) = (old_key.trim(), new_key.trim());
                if !ok.is_empty() && !nk.is_empty() && ok != nk {
                    let _ = self.inner.vault.rename_secret_key(&scope, ok, nk);
                }
            }
        }
        Ok(saved)
    }

    /// Deletes a Personal Domain environment under `<storage_root>/environments/` and cleans its
    /// Keychain secret scope (non-blocking warning on error).
    pub async fn personal_env_delete(&self, slug: &str) -> Result<bool, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let owned = slug.to_string();
        let deleted = tokio::task::spawn_blocking(move || {
            personal_domain::delete_personal_env(&storage_root, &owned)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("删除个人环境任务异常中断：{err}"),
                format!("Personal env delete task panicked: {err}"),
            )
        })??;
        if deleted {
            let _ = self
                .inner
                .vault
                .delete_scope_secrets(&format!("personal/env/{}", slug.trim()));
        }
        Ok(deleted)
    }

    /// Lists Personal Domain Data Bank variable sets with local runtime overrides overlaid.
    pub async fn personal_bank_set_list(
        &self,
    ) -> Result<PersonalBankSetsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        personal_domain::list_personal_bank_sets(&storage_root, &self.inner.db).await
    }

    /// Validates and saves a Personal Domain Data Bank variable set.
    pub async fn personal_bank_set_save(
        &self,
        set: BankVariableSetSpec,
    ) -> Result<BankVariableSetSpec, DesktopHostError> {
        self.personal_bank_set_save_with_migration(set, None, None)
            .await
    }

    /// Saves a Personal Domain Data Bank variable set, optionally migrating Keychain slots on
    /// slug or variable key rename.
    pub async fn personal_bank_set_save_with_migration(
        &self,
        set: BankVariableSetSpec,
        previous_slug: Option<String>,
        renamed_keys: Option<BTreeMap<String, String>>,
    ) -> Result<BankVariableSetSpec, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let saved =
            personal_domain::save_personal_bank_set(&storage_root, &self.inner.db, set).await?;
        if let Some(old_slug) = previous_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != saved.slug)
        {
            let _ = self.inner.vault.rename_scope_secrets(
                &format!("personal/bank-set/{old_slug}"),
                &format!("personal/bank-set/{}", saved.slug),
            );
        }
        if let Some(renames) = renamed_keys {
            let scope = format!("personal/bank-set/{}", saved.slug);
            for (old_key, new_key) in renames {
                let (ok, nk) = (old_key.trim(), new_key.trim());
                if !ok.is_empty() && !nk.is_empty() && ok != nk {
                    let _ = self.inner.vault.rename_secret_key(&scope, ok, nk);
                }
            }
        }
        Ok(saved)
    }

    /// Deletes a Personal Domain Data Bank variable set (built-in `global` is protected), clears
    /// cached local runtime overrides, and deletes its Keychain secret scope.
    pub async fn personal_bank_set_delete(&self, slug: &str) -> Result<bool, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let owned = slug.to_string();
        let deleted = tokio::task::spawn_blocking(move || {
            personal_domain::delete_personal_bank_set(&storage_root, &owned)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("删除个人变量集任务异常中断：{err}"),
                format!("Personal bank set delete task panicked: {err}"),
            )
        })??;
        if deleted {
            personal_domain::remove_runtime_overrides_for_set(
                &self.inner.db,
                personal_domain::SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL,
                slug,
            )
            .await?;
            let _ = self
                .inner
                .vault
                .delete_scope_secrets(&format!("personal/bank-set/{}", slug.trim()));
        }
        Ok(deleted)
    }

    /// Atomically stores an auth secret into the canonical `env_secret_ref` Keychain slot (with
    /// `_2`/`_3` collision avoidance) and appends `is_secret: true, default_value: None` to the
    /// target environment JSON. Rolls back the Keychain slot if saving the env JSON fails.
    pub async fn auth_secret_store_and_bind(
        &self,
        input: AuthSecretStoreAndBindRequest,
    ) -> Result<AuthSecretStoreAndBindResponse, DesktopHostError> {
        self.ensure_not_shutdown()?;
        if input.secret_value.is_empty() {
            return Err(DesktopHostError::invalid_input(
                "凭据值不能为空",
                "Secret value must not be empty",
            ));
        }
        let domain = input.domain.trim().to_ascii_lowercase();
        if domain != "personal" && domain != "project" {
            return Err(DesktopHostError::invalid_input(
                format!("不支持的域 `{}`，仅支持 `personal` 或 `project`", input.domain),
                format!("Unsupported domain `{}`; expected `personal` or `project`", input.domain),
            ));
        }
        let base_key = sanitize_auth_secret_var_key(&input.preferred_key)?;
        let desc = input.description.unwrap_or_default();

        if domain == "personal" {
            let storage_root = self.ensure_storage_root().await?;
            let target_slug = input
                .env_slug
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local")
                .to_string();
            let list_root = storage_root.clone();
            let snapshot = tokio::task::spawn_blocking(move || {
                personal_domain::list_personal_envs(&list_root)
            })
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("读取个人环境失败：{err}"),
                    format!("Failed to list personal envs: {err}"),
                )
            })??;
            let mut env = snapshot
                .environments
                .into_iter()
                .find(|e| e.slug == target_slug)
                .unwrap_or_else(|| EnvironmentSpec {
                    slug: target_slug.clone(),
                    name: target_slug.clone(),
                    scope: simmock_protocol::EnvironmentScope::Local,
                    is_default: target_slug == "local",
                    variables: Vec::new(),
                });
            let scope = format!("personal/env/{target_slug}");
            let var_key = pick_non_colliding_env_key(&base_key, &env.variables, &self.inner.vault, &scope);
            let secret_ref = simmock_protocol::env_secret_ref("personal", None, &target_slug, &var_key);
            self.inner
                .vault
                .set_secret(&scope, &var_key, &input.secret_value)?;
            env.variables.push(simmock_protocol::EnvVariableSpec {
                key: var_key.clone(),
                default_value: None,
                is_secret: true,
                description: desc,
            });
            let save_root = storage_root.clone();
            let save_res = tokio::task::spawn_blocking(move || {
                personal_domain::save_personal_env(&save_root, env)
            })
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("保存个人环境任务异常中断：{err}"),
                    format!("Personal env save task panicked: {err}"),
                )
            })?;
            if let Err(err) = save_res {
                let _ = self.inner.vault.delete_secret(&scope, &var_key);
                return Err(err);
            }
            return Ok(AuthSecretStoreAndBindResponse {
                expression: format!("${{env.{var_key}}}"),
                var_key,
                domain,
                env_slug: target_slug,
                secret_ref,
            });
        }

        let ws_id = input
            .workspace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DesktopHostError::invalid_input(
                    "项目域绑定凭据必须提供 `workspace_id`",
                    "`workspace_id` is required when domain is `project`",
                )
            })?;
        let (root_path, record) = self.resolve_workspace_root_and_record(ws_id).await?;
        let read_root = root_path.clone();
        let mut loaded = tokio::task::spawn_blocking(move || workspace_store::load_workspace(&read_root))
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("读取项目失败：{err}"),
                    format!("Failed to load project: {err}"),
                )
            })??;
        let target_slug = input
            .env_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| record.active_env_slug.clone())
            .or_else(|| loaded.project.environments.first().map(|e| e.slug.clone()))
            .unwrap_or_else(|| "local".to_string());
        let project_code = loaded.project.project.code.clone();
        let scope = format!("project/{project_code}/env/{target_slug}");

        let env_pos = loaded
            .project
            .environments
            .iter()
            .position(|e| e.slug == target_slug);
        let existing_vars = env_pos
            .map(|idx| loaded.project.environments[idx].variables.as_slice())
            .unwrap_or(&[]);
        let var_key = pick_non_colliding_env_key(&base_key, existing_vars, &self.inner.vault, &scope);
        let secret_ref =
            simmock_protocol::env_secret_ref("project", Some(&project_code), &target_slug, &var_key);

        self.inner
            .vault
            .set_secret(&scope, &var_key, &input.secret_value)?;

        let new_var = simmock_protocol::EnvVariableSpec {
            key: var_key.clone(),
            default_value: None,
            is_secret: true,
            description: desc,
        };
        if let Some(idx) = env_pos {
            loaded.project.environments[idx].variables.push(new_var);
        } else {
            loaded.project.environments.push(EnvironmentSpec {
                slug: target_slug.clone(),
                name: target_slug.clone(),
                scope: simmock_protocol::EnvironmentScope::Local,
                is_default: target_slug == "local",
                variables: vec![new_var],
            });
        }

        let write_root = root_path.clone();
        let tracker = self.inner.watcher.tracker();
        let project_to_write = loaded.project.clone();
        let save_res = tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace(&write_root, &project_to_write, Some(&tracker))
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存项目环境任务异常中断：{err}"),
                format!("Project env save task panicked: {err}"),
            )
        })?;
        if let Err(err) = save_res {
            let _ = self.inner.vault.delete_secret(&scope, &var_key);
            return Err(err);
        }

        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(&record.id) {
                open.load_result.project = loaded.project;
            }
        }

        Ok(AuthSecretStoreAndBindResponse {
            expression: format!("${{env.{var_key}}}"),
            var_key,
            domain,
            env_slug: target_slug,
            secret_ref,
        })
    }

    /// Executes a Personal Domain Data Bank operation with local runtime capture persistence.
    pub async fn personal_bank_op_run(
        &self,
        set_slug: &str,
        operation_key: &str,
        env_slug: Option<&str>,
        extra_vars: BTreeMap<String, Value>,
    ) -> Result<BankOperationResult, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let local_mock_port = self.unified_gateway_bound_port().await;
        personal_domain::run_personal_bank_operation(
            &storage_root,
            &self.inner.db,
            &self.inner.vault,
            Arc::clone(&self.inner.outbound_policy),
            local_mock_port,
            set_slug,
            operation_key,
            env_slug,
            extra_vars,
        )
        .await
    }

    /// Lists Personal Domain saved requests and collection folders.
    pub async fn personal_request_list(
        &self,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || personal_domain::list_personal_requests(&storage_root))
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("加载个人请求任务异常中断：{err}"),
                    format!("Personal request list task panicked: {err}"),
                )
            })?
    }

    /// Resolves the active canonical `MengDeck` storage root directory path.
    pub async fn resolve_storage_root_path(&self) -> Result<PathBuf, DesktopHostError> {
        self.ensure_storage_root().await
    }

    /// Validates and saves a Personal Domain saved request (including `pre_steps`/`post_steps`).
    pub async fn personal_request_save(
        &self,
        request: SavedRequestSpec,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || {
            personal_domain::save_personal_request(&storage_root, request)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存个人请求任务异常中断：{err}"),
                format!("Personal request save task panicked: {err}"),
            )
        })?
    }

    /// Validates and atomically saves the entire Personal Domain request tree and folders.
    pub async fn personal_request_save_all(
        &self,
        requests: Vec<SavedRequestSpec>,
        directories: Vec<String>,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || {
            personal_domain::save_personal_requests(&storage_root, &requests, &directories)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存个人请求集合任务异常中断：{err}"),
                format!("Personal request collection save task panicked: {err}"),
            )
        })?
    }

    /// Deletes a Personal Domain saved request by `id`.
    pub async fn personal_request_delete(&self, id: &str) -> Result<bool, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let owned = id.to_string();
        tokio::task::spawn_blocking(move || {
            personal_domain::delete_personal_request(&storage_root, &owned)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("删除个人请求任务异常中断：{err}"),
                format!("Personal request delete task panicked: {err}"),
            )
        })?
    }

    /// Saves Personal Domain request directories manifest (`requests/collection.json`).
    pub async fn personal_request_save_directories(
        &self,
        directories: Vec<String>,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || {
            personal_domain::save_personal_request_directories(&storage_root, directories)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存个人请求目录任务异常中断：{err}"),
                format!("Personal request directories save task panicked: {err}"),
            )
        })?
    }

    /// Batch-saves Personal Domain requests (updating `sort_order` / `directory_path`) and
    /// `directories` without deleting unlisted or corrupted `.req.json` files.
    pub async fn personal_request_save_batch(
        &self,
        requests: Vec<SavedRequestSpec>,
        directories: Vec<String>,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || {
            personal_domain::save_personal_request_batch(&storage_root, requests, directories)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("批量保存个人请求任务异常中断：{err}"),
                format!("Personal request batch save task panicked: {err}"),
            )
        })?
    }

    /// Creates a Personal Domain request directory under `requests/`.
    pub async fn personal_request_directory_create(
        &self,
        path: &str,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let owned = path.to_string();
        tokio::task::spawn_blocking(move || {
            personal_domain::create_personal_request_directory(&storage_root, &owned)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("创建个人请求目录任务异常中断：{err}"),
                format!("Personal request directory create task panicked: {err}"),
            )
        })?
    }

    /// Renames a Personal Domain request directory and rewrites `directory_path` on its requests.
    pub async fn personal_request_directory_rename(
        &self,
        old_path: &str,
        new_path: &str,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let old_owned = old_path.to_string();
        let new_owned = new_path.to_string();
        tokio::task::spawn_blocking(move || {
            personal_domain::rename_personal_request_directory(&storage_root, &old_owned, &new_owned)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("重命名个人请求目录任务异常中断：{err}"),
                format!("Personal request directory rename task panicked: {err}"),
            )
        })?
    }

    /// Deletes a Personal Domain request directory (optionally deleting its managed `.req.json`
    /// files or moving them to the parent/root directory).
    pub async fn personal_request_directory_delete(
        &self,
        path: &str,
        delete_requests: bool,
    ) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        let owned = path.to_string();
        tokio::task::spawn_blocking(move || {
            personal_domain::delete_personal_request_directory(&storage_root, &owned, delete_requests)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("删除个人请求目录任务异常中断：{err}"),
                format!("Personal request directory delete task panicked: {err}"),
            )
        })?
    }

    /// Computes the canonical SHA-256 hash of Personal Domain files on disk.
    pub async fn personal_space_canonical_hash(&self) -> Result<String, DesktopHostError> {
        let storage_root = self.ensure_storage_root().await?;
        tokio::task::spawn_blocking(move || {
            personal_domain::compute_personal_space_canonical_hash(&storage_root)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("计算个人空间哈希任务异常中断：{err}"),
                format!("Personal space hash task panicked: {err}"),
            )
        })?
    }

    // =========================================================================
    // Team Server Auth (PKCE / Password / Token), Profiles & Cloud/Personal Sync
    // =========================================================================

    /// Lists all configured Team Server profiles (never returns plaintext tokens).
    pub async fn server_profile_list(&self) -> Result<Vec<ServerProfileSummary>, DesktopHostError> {
        self.inner
            .server_auth
            .list_profiles(&self.inner.db, &self.inner.vault)
            .await
    }

    /// Activates an existing Team Server profile by ID.
    pub async fn server_profile_activate(
        &self,
        profile_id: &str,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        self.inner
            .server_auth
            .activate_profile(&self.inner.db, &self.inner.vault, profile_id)
            .await
    }

    /// Logs out a Team Server profile, removing its Keychain token and SQLite record.
    pub async fn server_profile_logout(&self, profile_id: &str) -> Result<bool, DesktopHostError> {
        self.inner
            .server_auth
            .logout_profile(&self.inner.db, &self.inner.vault, profile_id)
            .await
    }

    /// Starts a PKCE loopback browser authorization session on `127.0.0.1:0`.
    pub async fn server_auth_start_pkce(
        &self,
        req: PkceStartRequest,
    ) -> Result<PkceStartResult, DesktopHostError> {
        self.ensure_not_shutdown()?;
        self.inner
            .server_auth
            .start_pkce(self.inner.db.clone(), self.inner.vault.clone(), req)
            .await
    }

    /// Cancels an active PKCE loopback session and releases its listener port.
    pub async fn server_auth_cancel_pkce(&self, session_id: &str) -> Result<bool, DesktopHostError> {
        self.inner.server_auth.cancel_pkce(session_id).await
    }

    /// Returns live or terminal status for a PKCE loopback session.
    #[must_use]
    pub fn server_auth_pkce_status(&self, session_id: &str) -> Option<PkceSessionStatus> {
        self.inner.server_auth.pkce_status(session_id)
    }

    /// Logs in with username/password against `POST /api/auth/desktop/login`.
    pub async fn server_auth_login_password(
        &self,
        req: PasswordLoginRequest,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        self.inner
            .server_auth
            .login_password(&self.inner.db, &self.inner.vault, req)
            .await
    }

    /// Verifies and stores a manual `smu_` or `smp_` token strictly in Keychain.
    pub async fn server_auth_login_token(
        &self,
        req: TokenLoginRequest,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        self.inner
            .server_auth
            .login_token(&self.inner.db, &self.inner.vault, req)
            .await
    }

    /// Lists cloud projects visible to the active Team Server profile (`GET /api/projects`).
    pub async fn cloud_project_list(&self) -> Result<CloudProjectListResponse, DesktopHostError> {
        self.cloud_project_list_with_policy(true).await
    }

    pub async fn cloud_project_list_with_policy(
        &self,
        allow_interaction: bool,
    ) -> Result<CloudProjectListResponse, DesktopHostError> {
        self.inner
            .server_auth
            .cloud_project_list_with_policy(&self.inner.db, &self.inner.vault, allow_interaction)
            .await
    }

    /// Pulls a remote project into `<storage_root>/projects/` (handling cross-Server collisions),
    /// materializing asset blobs, and refreshes the unified gateway mount, standalone listener,
    /// and any matching open workspace runtime state.
    pub async fn cloud_project_pull(
        &self,
        project_code: &str,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        let pulled = self
            .inner
            .server_auth
            .cloud_project_pull(
                &self.inner.db,
                &self.inner.vault,
                &storage_root,
                project_code,
            )
            .await?;
        if pulled.record.enabled {
            let mount_res = {
                let mut gw_guard = self.inner.unified_gateway.lock().await;
                if let Some(gw) = gw_guard.as_mut() {
                    self.mount_project_on_gateway(gw, &storage_root, &pulled.record)
                        .await
                } else {
                    Ok(())
                }
            };
            if let Err(err) = mount_res {
                self.set_project_error(&pulled.record.id, Some(err));
            } else {
                self.set_project_error(&pulled.record.id, None);
            }
        }

        // Restart an active standalone listener for this project so it serves the refreshed files.
        let old_listener = {
            let mut guard = self.inner.standalone_listeners.lock().await;
            guard.remove(&pulled.record.id)
        };
        if let Some(old_listener) = old_listener {
            let listener_port = old_listener.port;
            let listener_keep_prefix = old_listener.keep_prefix;
            old_listener.shutdown().await;
            if pulled.record.enabled {
                let restart_res: Result<(), DesktopHostError> = async {
                    let (project_root, loaded) = self
                        .load_mock_project_dir(&storage_root, &pulled.record)
                        .await?;
                    let entry = gateway_manager::start_standalone_listener(
                        pulled.record.project_code.clone(),
                        project_root,
                        &loaded,
                        listener_port,
                        listener_keep_prefix,
                        Arc::clone(&self.inner.outbound_policy),
                        Arc::new(self.inner.vault.clone()),
                    )
                    .await?;
                    let mut guard = self.inner.standalone_listeners.lock().await;
                    guard.insert(pulled.record.id.clone(), entry);
                    Ok(())
                }
                .await;
                if let Err(err) = restart_res {
                    self.set_project_error(&pulled.record.id, Some(err));
                }
            }
        }

        // Refresh any open workspace whose root matches the pulled project directory so the
        // in-memory envelope/snapshot reflects the freshly materialized files.
        self.refresh_open_workspace_for_pulled_project(&storage_root, &pulled.record)
            .await;

        Ok(self.build_mock_project_summary(pulled.record).await)
    }

    /// Reloads an open workspace in-place when its canonical root matches the pulled project dir.
    async fn refresh_open_workspace_for_pulled_project(
        &self,
        storage_root: &Path,
        record: &MockProjectRecord,
    ) {
        let pulled_root = storage_root.join(&record.relative_path);
        let Some(target_canonical) = std::fs::canonicalize(&pulled_root).ok() else {
            return;
        };
        let matches: Vec<(String, PathBuf, WorkspaceRecord)> = {
            let guard = self.inner.open_workspaces.read().await;
            guard
                .iter()
                .filter_map(|(workspace_id, open)| {
                    let open_canonical = std::fs::canonicalize(&open.root_path).ok()?;
                    if open_canonical == target_canonical {
                        Some((
                            workspace_id.clone(),
                            open.root_path.clone(),
                            open.record.clone(),
                        ))
                    } else {
                        None
                    }
                })
                .collect()
        };
        if matches.is_empty() {
            return;
        }
        for (workspace_id, root_path, mut fallback_record) in matches {
            let load_path = root_path.clone();
            let load_result = match tokio::task::spawn_blocking(move || {
                workspace_store::load_workspace(&load_path)
            })
            .await
            {
                Ok(Ok(result)) => result,
                _ => continue,
            };
            let persisted = match self
                .inner
                .db
                .update_workspace_project_meta(
                    &workspace_id,
                    &load_result.project.project.code,
                    &load_result.project.project.name,
                )
                .await
            {
                Ok(rec) => rec,
                Err(_) => {
                    fallback_record.project_code = load_result.project.project.code.clone();
                    fallback_record.name = load_result.project.project.name.clone();
                    fallback_record.updated_at = now_utc_rfc3339();
                    fallback_record
                }
            };
            let _ = self
                .inner
                .db
                .rebuild_search_index_with_requests(
                    &persisted.id,
                    &load_result.project,
                    &load_result.requests,
                )
                .await;
            {
                let mut guard = self.inner.open_workspaces.write().await;
                if let Some(open) = guard.get_mut(&workspace_id) {
                    open.record = persisted;
                    open.load_result = load_result.clone();
                } else {
                    continue;
                }
            }
            let _ = self
                .hot_reload_running_mock(&workspace_id, &root_path, &load_result, None)
                .await;
        }
    }

    /// Publishes an unbound local project or pushes updates for a bound project to the active Server.
    pub async fn local_project_publish(
        &self,
        project_id: &str,
    ) -> Result<MockProjectSummary, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        let record = self
            .inner
            .server_auth
            .local_project_publish(&self.inner.db, &self.inner.vault, &storage_root, project_id)
            .await?;
        Ok(self.build_mock_project_summary(record).await)
    }

    /// Pulls remote Personal Space and applies conflict-free 3-way merge to disk.
    pub async fn personal_sync_apply_pull(
        &self,
    ) -> Result<PersonalSyncApplyPullResponse, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        self.inner
            .server_auth
            .personal_sync_apply_pull(&self.inner.db, &self.inner.vault, &storage_root)
            .await
    }

    /// Pulls the remote Personal Space and computes a 3-way `SyncPlan` against local disk.
    pub async fn personal_sync_pull_plan(
        &self,
    ) -> Result<PersonalSyncPlanResponse, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        self.inner
            .server_auth
            .personal_sync_pull_plan(&self.inner.db, &self.inner.vault, &storage_root)
            .await
    }

    /// Validates zero secrets, clears `binary_file_path`, pushes Personal Space, and merges response.
    pub async fn personal_sync_commit_push(
        &self,
        req: PersonalSyncPushRequest,
    ) -> Result<PersonalSyncPushOutcome, DesktopHostError> {
        self.ensure_not_shutdown()?;
        let storage_root = self.ensure_storage_root().await?;
        self.inner
            .server_auth
            .personal_sync_commit_push(&self.inner.db, &self.inner.vault, &storage_root, req)
            .await
    }

    // =========================================================================
    // Shutdown & Lifecycle Cleanup
    // =========================================================================

    /// Stops all filesystem watchers, shuts down every active mock server and traffic task,
    /// clears open workspace state, and closes the SQLite [`RuntimeDb`] pool.
    pub async fn shutdown_all(&self) {
        self.inner.is_shutdown.store(true, Ordering::SeqCst);
        self.inner.server_auth.shutdown().await;
        let _ = self.inner.watcher_shutdown_tx.send(true);
        self.inner.watcher.stop_all();

        let drained_ws: Vec<ActiveWsSession> = self
            .inner
            .active_ws_sessions
            .lock()
            .map(|mut map| map.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for session in drained_ws {
            let _ = session.handle.close().await;
        }
        if let Ok(mut cancels) = self.inner.active_debug_cancels.lock() {
            for (_, tx) in cancels.drain() {
                let _ = tx.send(());
            }
        }

        let watcher_handle = {
            let mut guard = self.inner.watcher_task.lock().await;
            guard.take()
        };
        if let Some(mut handle) = watcher_handle {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }

        let drained_slots: Vec<(String, WorkspaceMockSlot)> = {
            let mut guard = self
                .inner
                .running_mocks
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.drain().collect()
        };
        for (workspace_id, ws_slot) in drained_slots {
            let mut slot_guard = ws_slot.lock().await;
            let removed = slot_guard.take();
            {
                let mut idx = self
                    .inner
                    .mock_status_index
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                idx.remove(&workspace_id);
            }
            if let Some(entry) = removed {
                stop_mock_entry(entry).await;
            }
        }
        {
            let mut idx = self
                .inner
                .mock_status_index
                .write()
                .unwrap_or_else(|p| p.into_inner());
            idx.clear();
        }

        let drained_gw = {
            let mut guard = self.inner.unified_gateway.lock().await;
            guard.take()
        };
        if let Some(gw) = drained_gw {
            gw.handle.shutdown().await;
        }

        let drained_standalone: Vec<StandaloneListenerEntry> = {
            let mut guard = self.inner.standalone_listeners.lock().await;
            guard.drain().map(|(_, entry)| entry).collect()
        };
        for entry in drained_standalone {
            entry.shutdown().await;
        }

        {
            let mut open = self.inner.open_workspaces.write().await;
            open.clear();
        }

        self.inner.db.close().await;
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    fn ensure_not_shutdown(&self) -> Result<(), DesktopHostError> {
        if self.inner.is_shutdown.load(Ordering::SeqCst) {
            return Err(runtime_shutdown_error());
        }
        Ok(())
    }

    fn get_or_create_mock_slot(&self, workspace_id: &str) -> WorkspaceMockSlot {
        {
            let guard = self
                .inner
                .running_mocks
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = guard.get(workspace_id) {
                return Arc::clone(slot);
            }
        }
        let mut guard = self
            .inner
            .running_mocks
            .write()
            .unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            guard
                .entry(workspace_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(None))),
        )
    }

    fn find_mock_slot(&self, workspace_id: &str) -> Option<WorkspaceMockSlot> {
        let guard = self
            .inner
            .running_mocks
            .read()
            .unwrap_or_else(|p| p.into_inner());
        guard.get(workspace_id).cloned()
    }

    fn prune_idle_mock_slot(&self, workspace_id: &str) {
        let mut guard = self
            .inner
            .running_mocks
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let can_remove = guard.get(workspace_id).is_some_and(|slot| {
            Arc::strong_count(slot) == 1
                && slot.try_lock().is_ok_and(|inner| inner.is_none())
        });
        if can_remove {
            guard.remove(workspace_id);
        }
    }

    fn mock_status_for(&self, workspace_id: &str) -> Option<MockServerStatus> {
        let guard = self
            .inner
            .mock_status_index
            .read()
            .unwrap_or_else(|p| p.into_inner());
        guard.get(workspace_id).map(MockStatusMeta::to_status)
    }

    async fn resolve_workspace_root_and_record(
        &self,
        workspace_id: &str,
    ) -> Result<(PathBuf, WorkspaceRecord), DesktopHostError> {
        {
            let guard = self.inner.open_workspaces.read().await;
            if let Some(open) = guard.get(workspace_id) {
                return Ok((open.root_path.clone(), open.record.clone()));
            }
        }

        let record = self
            .inner
            .db
            .get_workspace(workspace_id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("工作区 `{workspace_id}`"),
                    format!("Workspace `{}`", sanitize_ascii(workspace_id)),
                )
            })?;
        Ok((PathBuf::from(&record.root_path), record))
    }

    async fn get_or_load_open_workspace(
        &self,
        workspace_id: &str,
    ) -> Result<OpenWorkspaceStateSnapshot, DesktopHostError> {
        {
            let guard = self.inner.open_workspaces.read().await;
            if let Some(open) = guard.get(workspace_id) {
                return Ok(OpenWorkspaceStateSnapshot {
                    record: open.record.clone(),
                    root_path: open.root_path.clone(),
                    load_result: open.load_result.clone(),
                });
            }
        }

        let record = self
            .inner
            .db
            .get_workspace(workspace_id)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("工作区 `{workspace_id}`"),
                    format!("Workspace `{}`", sanitize_ascii(workspace_id)),
                )
            })?;

        let root_path = PathBuf::from(&record.root_path);
        let snap = self.open_workspace(&root_path).await?;
        Ok(OpenWorkspaceStateSnapshot {
            record: snap.record,
            root_path,
            load_result: WorkspaceLoadResult {
                project: snap.project,
                parse_errors: snap.parse_errors,
                proto_sources: snap.proto_sources,
                layout: snap.layout,
                requests: snap.requests,
                request_directories: snap.request_directories,
                standalone_port: snap.standalone_port,
                standalone_keep_prefix: snap.standalone_keep_prefix,
            },
        })
    }

    async fn hot_reload_running_mock(
        &self,
        workspace_id: &str,
        project_root: &Path,
        loaded: &WorkspaceLoadResult,
        active_env_slug: Option<String>,
    ) -> Result<bool, DesktopHostError> {
        let mut any_reloaded = false;
        let project = &loaded.project;
        let proto_sources = &loaded.proto_sources;

        if let Some(ws_slot) = self.find_mock_slot(workspace_id) {
            let mut slot_guard = ws_slot.lock().await;
            if let Some(entry) = slot_guard.as_mut() {
                entry
                    .handle
                    .reload_project(project.clone(), proto_sources.clone())
                    .await
                    .map_err(DesktopHostError::from)?;
                let mut idx = self
                    .inner
                    .mock_status_index
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(meta) = idx.get_mut(workspace_id) {
                    meta.project_code = project.project.code.clone();
                    meta.name = project.project.name.clone();
                }
                any_reloaded = true;
            }
        }

        // Hot-reload unified multi-project gateway if this project is currently mounted.
        {
            let mut gw_guard = self.inner.unified_gateway.lock().await;
            if let Some(gw) = gw_guard.as_mut() {
                if let Some(route_slug) = gw.mounted_by_id.get(workspace_id).cloned() {
                    let snapshot = gateway_manager::build_project_runtime_snapshot(
                        project_root.to_path_buf(),
                        loaded,
                        active_env_slug.clone(),
                        Arc::new(self.inner.vault.clone()),
                    );
                    gw.handle
                        .upsert_project(
                            route_slug,
                            project.project.base_path.clone(),
                            snapshot,
                        )
                        .await
                        .map_err(DesktopHostError::from)?;
                    any_reloaded = true;
                }
            }
        }

        // Hot-reload standalone listener for this project if active.
        {
            let mut st_guard = self.inner.standalone_listeners.lock().await;
            if let Some(entry) = st_guard.get_mut(workspace_id) {
                match &entry.backend {
                    gateway_manager::StandaloneBackend::PrefixKept(handle) => {
                        let snapshot = gateway_manager::build_project_runtime_snapshot(
                            project_root.to_path_buf(),
                            loaded,
                            active_env_slug,
                            Arc::new(self.inner.vault.clone()),
                        );
                        handle
                            .upsert_project(
                                entry.project_code.clone(),
                                project.project.base_path.clone(),
                                snapshot,
                            )
                            .await
                            .map_err(DesktopHostError::from)?;
                    }
                    gateway_manager::StandaloneBackend::PrefixStripped { backend, .. } => {
                        backend
                            .reload_project(project.clone(), proto_sources.clone())
                            .await
                            .map_err(DesktopHostError::from)?;
                    }
                }
                any_reloaded = true;
            }
        }

        Ok(any_reloaded)
    }

    async fn handle_external_workspace_change(&self, event: WorkspaceChangedEvent) {
        if self.inner.is_shutdown.load(Ordering::SeqCst) {
            return;
        }

        let existing = {
            let guard = self.inner.open_workspaces.read().await;
            guard
                .get(&event.workspace_id)
                .map(|open| (open.root_path.clone(), open.record.clone()))
        };
        let Some((root_path, mut record)) = existing else {
            return;
        };

        let load_path = root_path.clone();
        let load_res =
            tokio::task::spawn_blocking(move || workspace_store::load_workspace(&load_path)).await;

        let load_result = match load_res {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                let _ = self.inner.reload_tx.send(WorkspaceReloadNotification {
                    workspace_id: event.workspace_id,
                    root_path: root_path.to_string_lossy().into_owned(),
                    changed_relative_paths: event.changed_relative_paths,
                    parse_errors: Vec::new(),
                    mock_reloaded: false,
                    reloaded_at_utc: now_utc_rfc3339(),
                    reload_error: Some(err),
                });
                return;
            }
            Err(join_err) => {
                let _ = self.inner.reload_tx.send(WorkspaceReloadNotification {
                    workspace_id: event.workspace_id,
                    root_path: root_path.to_string_lossy().into_owned(),
                    changed_relative_paths: event.changed_relative_paths,
                    parse_errors: Vec::new(),
                    mock_reloaded: false,
                    reloaded_at_utc: now_utc_rfc3339(),
                    reload_error: Some(DesktopHostError::internal(
                        format!("工作区热重载任务异常中断：{join_err}"),
                        format!("Workspace hot-reload task failed: {join_err}"),
                    )),
                });
                return;
            }
        };

        let persisted = match self
            .inner
            .db
            .update_workspace_project_meta(
                &record.id,
                &load_result.project.project.code,
                &load_result.project.project.name,
            )
            .await
        {
            Ok(rec) => rec,
            Err(_) => {
                record.project_code = load_result.project.project.code.clone();
                record.name = load_result.project.project.name.clone();
                record.updated_at = now_utc_rfc3339();
                record
            }
        };
        let _ = self
            .inner
            .db
            .rebuild_search_index_with_requests(
                &persisted.id,
                &load_result.project,
                &load_result.requests,
            )
            .await;

        let active_env_slug = persisted.active_env_slug.clone();
        {
            let mut guard = self.inner.open_workspaces.write().await;
            if let Some(open) = guard.get_mut(&event.workspace_id) {
                open.record = persisted;
                open.load_result = load_result.clone();
            } else {
                // Workspace was closed while reloading.
                return;
            }
        }

        let needs_mock_reload = event.changed_relative_paths.is_empty()
            || event
                .changed_relative_paths
                .iter()
                .any(|p| !p.starts_with("requests/"));

        let (mock_reloaded, reload_error) = if needs_mock_reload {
            match self
                .hot_reload_running_mock(
                    &event.workspace_id,
                    &root_path,
                    &load_result,
                    active_env_slug,
                )
                .await
            {
                Ok(reloaded) => (reloaded, None),
                Err(err) => (false, Some(err)),
            }
        } else {
            (false, None)
        };

        let _ = self.inner.reload_tx.send(WorkspaceReloadNotification {
            workspace_id: event.workspace_id,
            root_path: root_path.to_string_lossy().into_owned(),
            changed_relative_paths: event.changed_relative_paths,
            parse_errors: load_result.parse_errors,
            mock_reloaded,
            reloaded_at_utc: now_utc_rfc3339(),
            reload_error,
        });
    }

    fn build_bank_manager(
        &self,
        workspace_root: &Path,
        local_mock_port: Option<u16>,
    ) -> BankConnectorManager {
        let cfg = BankConnectorConfig::new(
            Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>,
            Arc::new(self.inner.vault.clone()),
        )
        .with_caller(OutboundCaller::RunnerStep)
        .with_local_mock_port(local_mock_port)
        .with_sqlite_root(Some(workspace_root.to_path_buf()));
        BankConnectorManager::new(cfg)
    }

    fn new_template_engine(
        &self,
        locale: Option<&str>,
        local_mock_port: Option<u16>,
    ) -> TemplateEngine {
        let mut engine = TemplateEngine::new();
        if let Some(loc) = locale.filter(|l| !l.trim().is_empty()) {
            engine = engine.with_locale(loc);
        }
        let policy = Arc::clone(&self.inner.outbound_policy) as Arc<dyn OutboundPolicy>;
        let http_client = RunnerHttpClient::new(Arc::clone(&policy), OutboundCaller::TemplateHttpFn)
            .with_local_mock_port(local_mock_port);
        let guarded = GuardedHttpClient::new(
            policy,
            Arc::new(RunnerHttpTransport::new(http_client)),
            OutboundCaller::TemplateHttpFn,
        )
        .with_local_mock_port(local_mock_port);
        engine.with_http_client(guarded)
    }

    async fn build_step_execution_envelope(
        &self,
        is_personal: bool,
        workspace_id: Option<&str>,
    ) -> Result<
        (
            SimMockProjectEnvelope,
            String,
            PathBuf,
            BTreeMap<String, String>,
        ),
        DesktopHostError,
    > {
        if !is_personal {
            if let Some(ws_id) = workspace_id.map(str::trim).filter(|s| !s.is_empty()) {
                let state = self.get_or_load_open_workspace(ws_id).await?;
                let mut proj = state.load_result.project.clone();
                let domain_key = format!("project:{ws_id}");
                let overrides =
                    personal_domain::load_runtime_var_overrides(&self.inner.db, &domain_key)
                        .await?;
                personal_domain::apply_runtime_var_overrides_to_sets(
                    &mut proj.bank.sets,
                    &overrides,
                );
                return Ok((
                    proj,
                    domain_key,
                    state.root_path,
                    state.load_result.proto_sources,
                ));
            }
        }
        let storage_root = self.ensure_storage_root().await?;
        let load_root = storage_root.clone();
        let (envs, bank) = tokio::task::spawn_blocking(move || {
            let _ = workspace_store::ensure_global_bank_set_file(&load_root, None);
            let canonical = workspace_store::canonicalize_workspace_root(&load_root)?;
            let mut parse_errors = Vec::new();
            let envs = workspace_store::load_split_environments(&canonical, &mut parse_errors)?;
            let bank = workspace_store::load_split_bank(&canonical, &mut parse_errors)?;
            Ok::<_, DesktopHostError>((envs, bank))
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("加载个人域步骤环境失败：{err}"),
                format!("Failed to load personal domain step envelope: {err}"),
            )
        })??;
        let mut proj = workspace_store::create_default_project("personal", "Personal", 9000);
        proj.environments = envs;
        proj.bank = bank;
        let overrides =
            personal_domain::load_runtime_var_overrides(&self.inner.db, "personal").await?;
        personal_domain::apply_runtime_var_overrides_to_sets(&mut proj.bank.sets, &overrides);
        Ok((proj, "personal".to_string(), storage_root, BTreeMap::new()))
    }

    async fn resolve_debug_vars(
        &self,
        workspace_id: Option<&str>,
        env_slug_override: Option<&str>,
        extra_vars: &BTreeMap<String, Value>,
    ) -> Result<ResolvedDebugVars, DesktopHostError> {
        self.resolve_debug_vars_for_domain(None, workspace_id, env_slug_override, extra_vars)
            .await
    }

    async fn resolve_debug_vars_for_domain(
        &self,
        domain: Option<&str>,
        workspace_id: Option<&str>,
        env_slug_override: Option<&str>,
        extra_vars: &BTreeMap<String, Value>,
    ) -> Result<ResolvedDebugVars, DesktopHostError> {
        let mut vars = BTreeMap::new();
        let mut env_map = serde_json::Map::new();
        let mut set_slugs = std::collections::HashSet::new();
        let mut secrets = Vec::new();
        let mut locale = None;

        let is_personal = domain
            .map(|d| d.trim().eq_ignore_ascii_case("personal"))
            .unwrap_or_else(|| {
                workspace_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
            });

        if is_personal {
            if let Ok(storage_root) = self.ensure_storage_root().await {
                let root_for_load = storage_root.clone();
                let loaded_opt = tokio::task::spawn_blocking(move || {
                    let canonical = workspace_store::canonicalize_workspace_root(&root_for_load).ok()?;
                    let mut parse_errors = Vec::new();
                    let envs =
                        workspace_store::load_split_environments(&canonical, &mut parse_errors).ok()?;
                    let bank = workspace_store::load_split_bank(&canonical, &mut parse_errors).ok()?;
                    Some((envs, bank))
                })
                .await
                .ok()
                .flatten();

                if let Some((envs, bank)) = loaded_opt {
                    let mut bank_sets = bank.sets;
                    let overrides = personal_domain::load_runtime_var_overrides(
                        &self.inner.db,
                        personal_domain::SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL,
                    )
                    .await?;
                    personal_domain::apply_runtime_var_overrides_to_sets(&mut bank_sets, &overrides);

                    for set in &bank_sets {
                        set_slugs.insert(set.slug.clone());
                    }
                    for set in &bank_sets {
                        let mut set_map = serde_json::Map::new();
                        for bank_var in &set.variables {
                            let key = bank_var.key.trim();
                            let symbol = if bank_var.name.trim().is_empty() {
                                key
                            } else {
                                bank_var.name.trim()
                            };
                            if symbol.is_empty() {
                                continue;
                            }
                            if bank_var.is_secret {
                                let canonical_ref = simmock_protocol::bank_set_secret_ref(
                                    "personal",
                                    None,
                                    &set.slug,
                                    key,
                                );
                                let mut candidates = vec![canonical_ref];
                                if symbol != key {
                                    candidates.push(simmock_protocol::bank_set_secret_ref(
                                        "personal",
                                        None,
                                        &set.slug,
                                        symbol,
                                    ));
                                }
                                for candidate in candidates {
                                    if let Some(val) = self
                                        .inner
                                        .vault
                                        .get_secret(&candidate)
                                        .await
                                        .map_err(DesktopHostError::from)?
                                    {
                                        if val.is_empty() {
                                            continue;
                                        }
                                        secrets.push(val.clone());
                                        let jv = Value::String(val);
                                        set_map.insert(symbol.to_string(), jv.clone());
                                        if set.slug == "global" && !set_slugs.contains(symbol) {
                                            vars.insert(symbol.to_string(), jv);
                                        }
                                        break;
                                    }
                                }
                            } else if let Some(val) = &bank_var.value {
                                let jv = Value::String(val.clone());
                                set_map.insert(symbol.to_string(), jv.clone());
                                if set.slug == "global" && !set_slugs.contains(symbol) {
                                    vars.insert(symbol.to_string(), jv);
                                }
                            }
                        }
                        vars.insert(set.slug.clone(), Value::Object(set_map));
                    }

                    let selected_env = env_slug_override
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|slug| envs.iter().find(|e| e.slug == slug))
                        .or_else(|| envs.iter().find(|e| e.is_default))
                        .or_else(|| envs.first());
                    let active_slug = selected_env
                        .map(|e| e.slug.as_str())
                        .or_else(|| env_slug_override.map(str::trim).filter(|s| !s.is_empty()))
                        .unwrap_or("");
                    if let Some(env) = selected_env {
                        for env_var in &env.variables {
                            if env_var.is_secret {
                                let canonical_ref = simmock_protocol::env_secret_ref(
                                    "personal",
                                    None,
                                    &env.slug,
                                    &env_var.key,
                                );
                                if let Some(val) = self
                                    .inner
                                    .vault
                                    .get_secret(&canonical_ref)
                                    .await
                                    .map_err(DesktopHostError::from)?
                                {
                                    if !val.is_empty() {
                                        secrets.push(val.clone());
                                    }
                                    let jv = Value::String(val);
                                    env_map.insert(env_var.key.clone(), jv.clone());
                                    if !set_slugs.contains(&env_var.key) {
                                        vars.insert(env_var.key.clone(), jv);
                                    }
                                }
                            } else if let Some(val) = &env_var.default_value {
                                let jv = Value::String(val.clone());
                                env_map.insert(env_var.key.clone(), jv.clone());
                                if !set_slugs.contains(&env_var.key) {
                                    vars.insert(env_var.key.clone(), jv);
                                }
                            }
                        }
                    }
                    let env_overrides = personal_domain::load_runtime_env_overrides(
                        &self.inner.db,
                        "personal",
                        active_slug,
                    )
                    .await?;
                    for (k, v) in env_overrides {
                        let jv = Value::String(v);
                        env_map.insert(k.clone(), jv.clone());
                        if !set_slugs.contains(&k) {
                            vars.insert(k, jv);
                        }
                    }
                }
            }
        } else if let Some(ws_id) = workspace_id {
            let state = self.get_or_load_open_workspace(ws_id).await?;
            let project = &state.load_result.project;
            let project_code = project.project.code.as_str();
            locale = Some(project.project.faker_locale.clone());

            // 1. Multi-set Data Bank variables (`vars.<set_slug>.<name>`) with local runtime
            //    captured overrides overlaid in memory (Mock gateway never reads these overrides).
            let mut bank_sets = project.bank.sets.clone();
            let runtime_key = personal_domain::runtime_var_overrides_project_key(ws_id);
            let overrides =
                personal_domain::load_runtime_var_overrides(&self.inner.db, &runtime_key).await?;
            personal_domain::apply_runtime_var_overrides_to_sets(&mut bank_sets, &overrides);

            for set in &bank_sets {
                set_slugs.insert(set.slug.clone());
            }

            for set in &bank_sets {
                let mut set_map = serde_json::Map::new();
                for bank_var in &set.variables {
                    let key = bank_var.key.trim();
                    let symbol = if bank_var.name.trim().is_empty() {
                        key
                    } else {
                        bank_var.name.trim()
                    };
                    if symbol.is_empty() {
                        continue;
                    }
                    if bank_var.is_secret {
                        let mut candidates = Vec::with_capacity(2);
                        if !key.is_empty() {
                            candidates.push(simmock_protocol::bank_set_secret_ref(
                                "project",
                                Some(project_code),
                                &set.slug,
                                key,
                            ));
                        }
                        if symbol != key {
                            candidates.push(simmock_protocol::bank_set_secret_ref(
                                "project",
                                Some(project_code),
                                &set.slug,
                                symbol,
                            ));
                        }
                        for candidate in candidates {
                            if let Some(val) = self
                                .inner
                                .vault
                                .get_secret(&candidate)
                                .await
                                .map_err(DesktopHostError::from)?
                            {
                                if val.is_empty() {
                                    continue;
                                }
                                secrets.push(val.clone());
                                let jv = Value::String(val);
                                set_map.insert(symbol.to_string(), jv.clone());
                                if set.slug == "global" && !set_slugs.contains(symbol) {
                                    vars.insert(symbol.to_string(), jv);
                                }
                                break;
                            }
                        }
                    } else if let Some(val) = &bank_var.value {
                        let jv = Value::String(val.clone());
                        set_map.insert(symbol.to_string(), jv.clone());
                        if set.slug == "global" && !set_slugs.contains(symbol) {
                            vars.insert(symbol.to_string(), jv);
                        }
                    }
                }
                vars.insert(set.slug.clone(), Value::Object(set_map));
            }

            // 2. Active environment variables -> top-level `env.*` (plus non-colliding flat
            //    compatibility slots under `vars.*`).
            let target_slug = env_slug_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(state.record.active_env_slug.as_deref());
            let mut resolved_env_slug = target_slug.unwrap_or("").to_string();
            if let Some(env) = select_environment(project, target_slug) {
                resolved_env_slug = env.slug.clone();
                for env_var in &env.variables {
                    if env_var.is_secret {
                        let canonical_ref = simmock_protocol::env_secret_ref(
                            "project",
                            Some(project_code),
                            &env.slug,
                            &env_var.key,
                        );
                        if let Some(val) = self
                            .inner
                            .vault
                            .get_secret(&canonical_ref)
                            .await
                            .map_err(DesktopHostError::from)?
                        {
                            if !val.is_empty() {
                                secrets.push(val.clone());
                            }
                            let jv = Value::String(val);
                            env_map.insert(env_var.key.clone(), jv.clone());
                            if !set_slugs.contains(&env_var.key) {
                                vars.insert(env_var.key.clone(), jv);
                            }
                        }
                    } else if let Some(val) = &env_var.default_value {
                        let jv = Value::String(val.clone());
                        env_map.insert(env_var.key.clone(), jv.clone());
                        if !set_slugs.contains(&env_var.key) {
                            vars.insert(env_var.key.clone(), jv);
                        }
                    }
                }
            }
            let env_overrides = personal_domain::load_runtime_env_overrides(
                &self.inner.db,
                &runtime_key,
                &resolved_env_slug,
            )
            .await?;
            for (k, v) in env_overrides {
                let jv = Value::String(v);
                env_map.insert(k.clone(), jv.clone());
                if !set_slugs.contains(&k) {
                    vars.insert(k, jv);
                }
            }
        }

        // 3. Explicit per-call extra_vars (highest precedence)
        for (k, v) in extra_vars {
            if !set_slugs.contains(k) {
                vars.insert(k.clone(), v.clone());
            }
        }

        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();

        Ok(ResolvedDebugVars {
            vars,
            env: env_map,
            secrets,
            locale,
        })
    }

    async fn resolve_sync_token(&self, token_secret_ref: &str) -> Result<String, DesktopHostError> {
        let trimmed = token_secret_ref.trim();
        if trimmed.is_empty() || trimmed == "active-profile" {
            let (_url, token) = self
                .inner
                .server_auth
                .active_profile_url_and_token(&self.inner.db, &self.inner.vault)
                .await?;
            return Ok(token);
        }
        self.inner
            .vault
            .require_secret(trimmed)
            .await
            .map_err(DesktopHostError::from)
    }

    async fn validate_sync_endpoint(
        &self,
        workspace_id: &str,
        server_url: &str,
        project_id: &str,
    ) -> Result<(Url, String), DesktopHostError> {
        let trimmed_url = server_url.trim();
        let parsed = Url::parse(trimmed_url).map_err(|err| {
            DesktopHostError::invalid_input(
                format!("远端 SimMock Server 地址无效：{err}"),
                format!("Invalid remote SimMock Server URL: {err}"),
            )
        })?;

        if let Ok(Some(ws_rec)) = self.inner.db.get_workspace(workspace_id).await {
            if let Some(bound_raw) = ws_rec
                .remote_server_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let req_norm = parsed.as_str().trim_end_matches('/');
                let bound_norm = Url::parse(bound_raw)
                    .map(|u| u.as_str().trim_end_matches('/').to_string())
                    .unwrap_or_else(|_| bound_raw.trim_end_matches('/').to_string());
                if !req_norm.eq_ignore_ascii_case(&bound_norm) {
                    return Err(DesktopHostError::new(
                        "desktop.remote_server_mismatch",
                        format!(
                            "目标服务端地址 `{req_norm}` 与项目已绑定的 `{bound_norm}` 不一致，已阻止跨服同步"
                        ),
                        format!(
                            "Target server URL `{}` does not match bound `{}`; cross-server sync blocked",
                            sanitize_ascii(req_norm),
                            sanitize_ascii(&bound_norm)
                        ),
                    ));
                }
            }
        }

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(DesktopHostError::invalid_input(
                format!("远端同步仅支持 http/https 协议，收到 `{}`", parsed.scheme()),
                format!(
                    "Remote sync only supports http/https schemes, got `{}`",
                    sanitize_ascii(parsed.scheme())
                ),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(DesktopHostError::new(
                "protocol.secret_plaintext_forbidden",
                "远端同步地址禁止内联用户名或密码凭据，请使用钥匙串令牌引用",
                "Remote sync URL must not contain inline credentials; use a keyring token reference",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(DesktopHostError::invalid_input(
                "远端同步基础地址不能包含查询参数或片段",
                "Remote sync base URL must not contain query parameters or fragments",
            ));
        }
        if parsed.host_str().is_none() {
            return Err(DesktopHostError::invalid_input(
                "远端同步地址缺少主机名",
                "Remote sync URL is missing a host",
            ));
        }

        let clean_project_id = project_id.trim();
        if clean_project_id.is_empty()
            || clean_project_id.contains('/')
            || clean_project_id.contains('\\')
            || clean_project_id.contains('?')
            || clean_project_id.contains('#')
            || clean_project_id.contains("..")
            || clean_project_id.chars().any(char::is_control)
        {
            return Err(DesktopHostError::invalid_input(
                "远端同步项目 ID 非法，不能包含路径分隔符、控制字符或 `..`",
                "Invalid remote sync project_id: path separators, control characters, and `..` are forbidden",
            ));
        }

        let outbound_ctx = OutboundContext {
            caller: Some(OutboundCaller::RunnerStep),
            local_mock_port: self.running_mock_port(workspace_id),
            hop_count: 0,
        };
        self.inner
            .outbound_policy
            .check_url(&parsed, &outbound_ctx)
            .await
            .map_err(|blocked| DesktopHostError::from(blocked.error))?;

        Ok((parsed, clean_project_id.to_string()))
    }
}

struct OpenWorkspaceStateSnapshot {
    record: WorkspaceRecord,
    root_path: PathBuf,
    load_result: WorkspaceLoadResult,
}

struct ResolvedDebugVars {
    vars: BTreeMap<String, Value>,
    env: serde_json::Map<String, Value>,
    secrets: Vec<String>,
    locale: Option<String>,
}

async fn run_watcher_reload_loop(
    runtime: DesktopHostRuntime,
    mut watcher_rx: broadcast::Receiver<WorkspaceChangedEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = watcher_rx.recv() => {
                match recv {
                    Ok(event) => {
                        runtime.handle_external_workspace_change(event).await;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn run_traffic_consumer(
    workspace_id: String,
    db: RuntimeDb,
    traffic_broadcast: broadcast::Sender<WorkspaceTrafficNotification>,
    request_count: Arc<AtomicU64>,
    mut traffic_rx: mpsc::Receiver<MockTrafficEvent>,
) {
    while let Some(raw_event) = traffic_rx.recv().await {
        let count = request_count.fetch_add(1, Ordering::Relaxed) + 1;
        let scrubbed_event = scrub_traffic_event(&raw_event);
        let _ = db
            .insert_request_log(
                &workspace_id,
                &scrubbed_event,
                DEFAULT_LOG_MAX_ROWS,
                DEFAULT_LOG_RETENTION_DAYS,
            )
            .await;
        let _ = traffic_broadcast.send(WorkspaceTrafficNotification {
            workspace_id: workspace_id.clone(),
            event: scrubbed_event,
            request_count: count,
        });
    }
}

async fn stop_mock_entry(mut entry: RunningMockEntry) {
    entry.handle.shutdown().await;
    if tokio::time::timeout(TRAFFIC_TASK_DRAIN_TIMEOUT, &mut entry.traffic_task)
        .await
        .is_err()
    {
        entry.traffic_task.abort();
    }
}

async fn compile_proto_registry_blocking(
    proto_sources: BTreeMap<String, String>,
) -> Result<DynamicProtoRegistry, DesktopHostError> {
    tokio::task::spawn_blocking(move || {
        let entry_keys: Vec<&str> = proto_sources.keys().map(String::as_str).collect();
        DynamicProtoRegistry::from_proto_sources(&entry_keys, &proto_sources)
    })
    .await
    .map_err(|err| {
        DesktopHostError::internal(
            format!("Proto 描述符编译任务异常中断：{err}"),
            format!("Proto descriptor compilation task failed: {err}"),
        )
    })?
    .map_err(DesktopHostError::from)
}

fn build_sync_http_client() -> Result<reqwest::Client, DesktopHostError> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(REMOTE_SYNC_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| {
            DesktopHostError::internal(
                format!("初始化远端同步 HTTP 客户端失败：{err}"),
                format!("Failed to initialize remote sync HTTP client: {err}"),
            )
        })
}

fn extract_project_envelope_from_sync_json(
    raw: Value,
) -> Result<SimMockProjectEnvelope, DesktopHostError> {
    if raw.get("format").and_then(Value::as_str) == Some(PROJECT_FORMAT) {
        validate_project_json_secrets(&raw).map_err(DesktopHostError::from)?;
        return serde_json::from_value(raw).map_err(|err| {
            DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!("解析远端 SimMock 项目契约失败：{err}"),
                format!("Failed to deserialize remote SimMock project envelope: {err}"),
            )
        });
    }

    if let Some(inner) = raw.get("project").filter(|v| v.is_object()) {
        if inner.get("format").and_then(Value::as_str) == Some(PROJECT_FORMAT) {
            validate_project_json_secrets(inner).map_err(DesktopHostError::from)?;
            return serde_json::from_value(inner.clone()).map_err(|err| {
                DesktopHostError::new(
                    "desktop.sync_invalid_payload",
                    format!("解析远端包裹的项目契约失败：{err}"),
                    format!("Failed to deserialize wrapped remote project envelope: {err}"),
                )
            });
        }
    }

    Err(DesktopHostError::new(
        "desktop.sync_invalid_payload",
        format!("远端响应缺少合法的 `{PROJECT_FORMAT}` 项目契约结构"),
        format!("Remote response does not contain a valid `{PROJECT_FORMAT}` project envelope"),
    ))
}

fn runtime_shutdown_error() -> DesktopHostError {
    DesktopHostError::new(
        "desktop.runtime_shutdown",
        "桌面宿主运行时已关闭，拒绝启动新的 Mock 实例",
        "Desktop host runtime has shut down; refusing to start a new mock instance",
    )
}

fn build_sync_endpoint_url(
    base_url: &Url,
    clean_project_id: &str,
    action: &str,
) -> Result<Url, DesktopHostError> {
    let mut url = base_url.clone();
    {
        let mut segments = url.path_segments_mut().map_err(|()| {
            DesktopHostError::invalid_input(
                "远端 SimMock Server 地址不支持路径段拼接",
                "Remote SimMock Server URL does not support path segments",
            )
        })?;
        segments.pop_if_empty();
        segments.push("api");
        segments.push("projects");
        segments.push(clean_project_id);
        segments.push("sync");
        segments.push(action);
    }
    Ok(url)
}

async fn read_bounded_sync_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
    zh_err_ctx: &str,
    en_err_ctx: &str,
) -> Result<Vec<u8>, DesktopHostError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes as u64 {
            return Err(DesktopHostError::new(
                "desktop.sync_response_too_large",
                format!(
                    "远端同步响应体过大（{content_length} 字节，超出上限 {max_bytes} 字节）"
                ),
                format!(
                    "Remote sync response body exceeds maximum size ({content_length} bytes > {max_bytes} bytes)"
                ),
            ));
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| DesktopHostError::io(zh_err_ctx, en_err_ctx, err))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DesktopHostError::new(
                "desktop.sync_response_too_large",
                format!("远端同步响应体超出最大允许体积（{max_bytes} 字节）"),
                format!("Remote sync response body exceeded maximum allowed size ({max_bytes} bytes)"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn compute_project_entity_hashes(
    project: &SimMockProjectEnvelope,
    include_local_envs: bool,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let mut hashes = BTreeMap::new();
    for dir in &project.directories {
        hashes.insert(
            format!("dir:{dir}"),
            canonical_sha256(dir).map_err(DesktopHostError::from)?,
        );
    }
    for env in &project.environments {
        if !include_local_envs && env.scope == EnvironmentScope::Local {
            continue;
        }
        hashes.insert(
            format!("env:{}", env.slug),
            environment_canonical_sha256(env).map_err(DesktopHostError::from)?,
        );
    }
    for ds in &project.bank.datasources {
        hashes.insert(
            format!("bank_ds:{}", ds.key),
            bank_datasource_canonical_sha256(ds).map_err(DesktopHostError::from)?,
        );
    }
    for set in &project.bank.sets {
        hashes.insert(
            format!("bank_set:{}", set.slug),
            bank_set_canonical_sha256(set).map_err(DesktopHostError::from)?,
        );
    }
    for api in &project.apis {
        let key = format!(
            "api:{}:{}:{}",
            protocol_wire_name(api.protocol),
            api.method,
            api.path
        );
        hashes.insert(
            key,
            api_canonical_sha256(api).map_err(DesktopHostError::from)?,
        );
    }
    for scenario in &project.scenarios {
        hashes.insert(
            format!("scenario:{}", scenario.id),
            scenario_canonical_sha256(scenario).map_err(DesktopHostError::from)?,
        );
    }
    for plan in &project.load_plans {
        hashes.insert(
            format!("load_plan:{}", plan.id),
            load_plan_canonical_sha256(plan).map_err(DesktopHostError::from)?,
        );
    }
    for asset in &project.assets_manifest {
        hashes.insert(
            format!("asset:{}", asset.asset_key),
            canonical_sha256(asset).map_err(DesktopHostError::from)?,
        );
    }
    Ok(hashes)
}

fn protocol_wire_name(protocol: ProtocolKind) -> &'static str {
    match protocol {
        ProtocolKind::Http => "http",
        ProtocolKind::Graphql => "graphql",
        ProtocolKind::Sse => "sse",
        ProtocolKind::Websocket => "websocket",
        ProtocolKind::Grpc => "grpc",
    }
}

fn default_env_slug(project: &SimMockProjectEnvelope) -> Option<String> {
    project
        .environments
        .iter()
        .find(|e| e.is_default)
        .or_else(|| project.environments.first())
        .map(|e| e.slug.clone())
}

fn select_environment<'a>(
    project: &'a SimMockProjectEnvelope,
    preferred_slug: Option<&str>,
) -> Option<&'a EnvironmentSpec> {
    preferred_slug
        .and_then(|slug| project.environments.iter().find(|e| e.slug == slug))
        .or_else(|| project.environments.iter().find(|e| e.is_default))
        .or_else(|| project.environments.first())
}

fn resolve_export_base_url(
    project: &SimMockProjectEnvelope,
    active_env_slug: Option<&str>,
    effective_port: u16,
) -> String {
    if let Some(env) = select_environment(project, active_env_slug) {
        if let Some(var) = env
            .variables
            .iter()
            .find(|v| !v.is_secret && v.key.eq_ignore_ascii_case("BASE_URL"))
        {
            if let Some(val) = var.default_value.as_deref().filter(|s| !s.trim().is_empty()) {
                return val.trim().to_string();
            }
        }
    }
    format!("http://127.0.0.1:{effective_port}")
}

fn api_matches_key(api: &ApiSpec, target_key: &str) -> bool {
    let trimmed = target_key.trim();
    let canonical = format!("{}:{}", api.method.to_ascii_uppercase(), api.path);
    if canonical == trimmed {
        return true;
    }
    let with_proto = format!(
        "{}:{}:{}",
        protocol_wire_name(api.protocol),
        api.method.to_ascii_uppercase(),
        api.path
    );
    if with_proto == trimmed {
        return true;
    }
    if let Some((method, path)) = trimmed.split_once(':') {
        if api.method.eq_ignore_ascii_case(method) && api.path == path {
            return true;
        }
    }
    false
}

fn is_port_in_use_error(err_en: &str, bind_addr: SocketAddr) -> bool {
    let lower = err_en.to_ascii_lowercase();
    if lower.contains("already in use")
        || lower.contains("eaddrinuse")
        || lower.contains("os error 48")
        || lower.contains("os error 98")
        || lower.contains("os error 10048")
    {
        return true;
    }
    matches!(
        std::net::TcpListener::bind(bind_addr),
        Err(io_err) if io_err.kind() == std::io::ErrorKind::AddrInUse
    )
}

fn is_connection_refused_error(err: &DesktopHostError) -> bool {
    if err.code != "runner.connect_failed" {
        return false;
    }
    let check = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("connection refused")
            || lower.contains("os error 61")
            || lower.contains("os error 111")
            || lower.contains("os error 10061")
            || lower.contains("econnrefused")
            || lower.contains("actively refused")
            || raw.contains("积极拒绝")
    };
    check(&err.message_en)
        || check(&err.message_zh)
        || err.details.as_deref().is_some_and(check)
}

fn url_targets_local_port(raw_target: &str, expected_port: u16) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return false;
    }
    let parsed = url::Url::parse(trimmed)
        .or_else(|_| url::Url::parse(&format!("http://{trimmed}")));
    let Ok(url) = parsed else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let is_local = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1" | "0.0.0.0"
    );
    is_local && url.port_or_known_default() == Some(expected_port)
}

fn maybe_rewrite_mock_not_running_error(
    err: DesktopHostError,
    target_url: &str,
    expected_mock_port: Option<u16>,
    running_mock_port: Option<u16>,
) -> DesktopHostError {
    if running_mock_port.is_some() {
        return err;
    }
    let Some(port) = expected_mock_port.filter(|&p| p > 0) else {
        return err;
    };
    if is_connection_refused_error(&err) && url_targets_local_port(target_url, port) {
        return DesktopHostError::new(
            "desktop.mock_not_running",
            format!(
                "当前请求指向本地 Mock 服务（127.0.0.1:{port}），但 Mock 服务尚未启动，请先开启 Mock 服务后重试"
            ),
            format!(
                "This request targets the local Mock server (127.0.0.1:{port}), which is not running. Please start the Mock server and try again"
            ),
        );
    }
    err
}

#[cfg(test)]
fn build_expanded_tpl_ctx(
    engine: &mut TemplateEngine,
    vars: &BTreeMap<String, Value>,
) -> Result<Value, DesktopHostError> {
    build_expanded_tpl_ctx_with_env(engine, vars, &serde_json::Map::new())
}

fn redact_captured_mutations(
    mutations: &[simmock_runner::CapturedVarMutation],
    sets: &[simmock_protocol::BankVariableSetSpec],
    secrets: &[String],
) -> Vec<simmock_runner::CapturedVarMutation> {
    mutations
        .iter()
        .map(|m| {
            let is_secret_var = sets
                .iter()
                .find(|s| s.slug == m.target_set_slug)
                .is_some_and(|s| {
                    s.variables
                        .iter()
                        .any(|v| (v.name == m.key || v.key == m.key) && v.is_secret)
                })
                || simmock_protocol::is_secret_variable_name(&m.key);
            let value = if is_secret_var {
                Value::String("[REDACTED]".to_string())
            } else {
                match &m.value {
                    Value::String(s) => Value::String(scrub_explicit_secrets(s, secrets)),
                    other => other.clone(),
                }
            };
            simmock_runner::CapturedVarMutation {
                target_set_slug: m.target_set_slug.clone(),
                key: m.key.clone(),
                value,
            }
        })
        .collect()
}

fn build_expanded_tpl_ctx_with_env(
    engine: &mut TemplateEngine,
    vars: &BTreeMap<String, Value>,
    env: &serde_json::Map<String, Value>,
) -> Result<Value, DesktopHostError> {
    let ctx = json!({ "vars": vars, "env": env });
    engine
        .expand_context_vars(&ctx, VarExpandOptions::default())
        .map_err(DesktopHostError::from)
}

fn render_template_field(
    engine: &mut TemplateEngine,
    label_zh: &str,
    label_en: &str,
    input: &str,
    ctx: &Value,
) -> Result<String, DesktopHostError> {
    if input.contains("${") {
        engine.render_text(input, ctx).map_err(|err| {
            DesktopHostError::new(
                err.code,
                format!("{label_zh} 渲染失败：{}", err.zh),
                format!("Failed to render {label_en}: {}", err.en),
            )
        })
    } else {
        Ok(input.to_string())
    }
}

fn render_template_map_fields(
    engine: &mut TemplateEngine,
    key_label_zh: &str,
    key_label_en: &str,
    val_label_zh: &str,
    val_label_en: &str,
    entries: &BTreeMap<String, String>,
    ctx: &Value,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let mut rendered = BTreeMap::new();
    for (k, v) in entries {
        let rendered_key = render_template_field(
            engine,
            &format!("{key_label_zh} \"{k}\""),
            &format!("{key_label_en} \"{k}\""),
            k,
            ctx,
        )?;
        let key_trimmed = rendered_key.trim();
        if key_trimmed.is_empty() {
            continue;
        }
        rendered.insert(
            rendered_key,
            render_template_field(
                engine,
                &format!("{val_label_zh} \"{k}\""),
                &format!("{val_label_en} \"{k}\""),
                v,
                ctx,
            )?,
        );
    }
    Ok(rendered)
}

#[cfg(test)]
fn render_template_map_if_needed(
    engine: &mut TemplateEngine,
    entries: &BTreeMap<String, String>,
    ctx: &Value,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    render_template_map_fields(
        engine,
        "请求头键名",
        "request header name",
        "请求头值",
        "request header value",
        entries,
        ctx,
    )
}

fn json_contains_template_expr(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${"),
        Value::Array(items) => items.iter().any(json_contains_template_expr),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains("${") || json_contains_template_expr(v)),
        _ => false,
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if EXACT_SENSITIVE_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    SENSITIVE_HEADER_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

struct DebugCancelGuard {
    runtime: DesktopHostRuntime,
    request_id: String,
}

impl Drop for DebugCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.runtime.inner.active_debug_cancels.lock() {
            map.remove(&self.request_id);
        }
    }
}

fn truncate_utf8_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn scrub_headers_with_secrets(
    headers: &BTreeMap<String, String>,
    secrets: &[String],
) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            let safe_val = if is_sensitive_header_name(k) {
                "[REDACTED]".to_string()
            } else {
                scrub_explicit_secrets(v, secrets)
            };
            (k.clone(), safe_val)
        })
        .collect()
}

fn has_header_ci(headers: &BTreeMap<String, String>, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

fn default_content_type_for_body_mode(mode: RequestBodyMode) -> Option<String> {
    match mode {
        RequestBodyMode::Json => Some("application/json".to_string()),
        RequestBodyMode::Text => Some("text/plain; charset=utf-8".to_string()),
        RequestBodyMode::Xml => Some("application/xml".to_string()),
        RequestBodyMode::Html => Some("text/html; charset=utf-8".to_string()),
        RequestBodyMode::Javascript => Some("application/javascript".to_string()),
        RequestBodyMode::Urlencoded => Some("application/x-www-form-urlencoded".to_string()),
        RequestBodyMode::Raw => Some("text/plain".to_string()),
        RequestBodyMode::Binary => Some("application/octet-stream".to_string()),
        RequestBodyMode::None | RequestBodyMode::Multipart => None,
    }
}

fn infer_mime_from_path(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "json" => "application/json",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "xml" => "application/xml",
        "csv" => "text/csv; charset=utf-8",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn is_binary_content_type(ct: Option<&str>) -> bool {
    let Some(raw) = ct else { return false };
    let mime = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    mime.starts_with("image/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || mime == "application/pdf"
        || mime == "application/octet-stream"
        || mime == "application/zip"
        || mime == "application/gzip"
}

fn encode_path_segment(raw: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(raw.len());
    for &byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn substitute_url_path_params(url: &str, path_params: &BTreeMap<String, String>) -> String {
    if path_params.is_empty() {
        return url.to_string();
    }
    let (before_hash, hash_suffix) = match url.find('#') {
        Some(i) => (&url[..i], &url[i..]),
        None => (url, ""),
    };
    let (before_query, query_suffix) = match before_hash.find('?') {
        Some(i) => (&before_hash[..i], &before_hash[i..]),
        None => (before_hash, ""),
    };

    // Preserve scheme + authority so `:port` or `${vars.base_url}` host prefixes are untouched.
    let path_start = if let Some(scheme_idx) = before_query.find("://") {
        let after_scheme = scheme_idx + 3;
        match before_query[after_scheme..].find('/') {
            Some(rel) => after_scheme + rel,
            None => before_query.len(),
        }
    } else if before_query.starts_with('/') {
        0
    } else if before_query.starts_with("${") {
        match before_query.find('}') {
            Some(close_idx) => match before_query[close_idx + 1..].find('/') {
                Some(rel) => close_idx + 1 + rel,
                None => before_query.len(),
            },
            None => before_query.len(),
        }
    } else {
        0
    };

    let prefix = &before_query[..path_start];
    let path_part = &before_query[path_start..];
    let replaced_segments: Vec<String> = path_part
        .split('/')
        .map(|seg| {
            if let Some(name) = seg.strip_prefix(':') {
                if let Some(val) = path_params.get(name) {
                    return encode_path_segment(val);
                }
            } else if seg.starts_with('{') && seg.ends_with('}') && !seg.starts_with("${") {
                let inner = &seg[1..seg.len() - 1];
                if let Some(val) = path_params.get(inner) {
                    return encode_path_segment(val);
                }
            }
            seg.to_string()
        })
        .collect();

    format!("{prefix}{}{query_suffix}{hash_suffix}", replaced_segments.join("/"))
}

fn apply_request_auth(
    auth: &RequestAuthSpec,
    engine: &mut TemplateEngine,
    tpl_ctx: &Value,
    rendered_url: &mut String,
    rendered_headers: &mut BTreeMap<String, String>,
    secrets: &mut Vec<String>,
) -> Result<(), DesktopHostError> {
    match auth.kind {
        RequestAuthKind::None => {}
        RequestAuthKind::Bearer => {
            if !has_header_ci(rendered_headers, "authorization") && !auth.token.trim().is_empty() {
                let token = render_template_field(
                    engine,
                    "Auth Bearer Token",
                    "Auth Bearer token",
                    auth.token.trim(),
                    tpl_ctx,
                )?;
                if !token.is_empty() {
                    secrets.push(token.clone());
                    rendered_headers.insert("Authorization".to_string(), format!("Bearer {token}"));
                }
            }
        }
        RequestAuthKind::Basic => {
            if !has_header_ci(rendered_headers, "authorization")
                && (!auth.username.is_empty() || !auth.password.is_empty())
            {
                let user = render_template_field(
                    engine,
                    "Auth Basic 用户名",
                    "Auth Basic username",
                    &auth.username,
                    tpl_ctx,
                )?;
                let pass = render_template_field(
                    engine,
                    "Auth Basic 密码",
                    "Auth Basic password",
                    &auth.password,
                    tpl_ctx,
                )?;
                if !pass.is_empty() {
                    secrets.push(pass.clone());
                }
                let encoded = BASE64.encode(format!("{user}:{pass}").as_bytes());
                secrets.push(encoded.clone());
                rendered_headers.insert("Authorization".to_string(), format!("Basic {encoded}"));
            }
        }
        RequestAuthKind::ApiKey => {
            let raw_key_name = auth.api_key_name.trim();
            if !raw_key_name.is_empty() && !auth.api_key_value.is_empty() {
                let rendered_key_name = render_template_field(
                    engine,
                    "Auth API Key 键名",
                    "Auth API Key name",
                    raw_key_name,
                    tpl_ctx,
                )?;
                let key_name = rendered_key_name.trim();
                let key_val = render_template_field(
                    engine,
                    "Auth API Key 值",
                    "Auth API Key value",
                    &auth.api_key_value,
                    tpl_ctx,
                )?;
                if !key_name.is_empty() && !key_val.is_empty() {
                    secrets.push(key_val.clone());
                    match auth.api_key_in {
                        ApiKeyLocation::Header => {
                            if !has_header_ci(rendered_headers, key_name) {
                                rendered_headers.insert(key_name.to_string(), key_val);
                            }
                        }
                        ApiKeyLocation::Query => {
                            if let Ok(mut parsed) = Url::parse(rendered_url) {
                                parsed.query_pairs_mut().append_pair(key_name, &key_val);
                                *rendered_url = parsed.to_string();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn read_checked_file_bytes(
    raw_path: &str,
    field_label: &str,
    running_total: &mut u64,
) -> Result<(String, Vec<u8>), DesktopHostError> {
    let path = Path::new(raw_path);
    let meta = tokio::fs::metadata(path).await.map_err(|err| {
        DesktopHostError::new(
            "debug.file_not_readable",
            format!("无法读取上传文件 `{field_label}` ({raw_path})：{err}"),
            format!(
                "Upload file `{}` ({}) is not readable: {err}",
                sanitize_ascii(field_label),
                sanitize_ascii(raw_path)
            ),
        )
    })?;
    if !meta.is_file() {
        return Err(DesktopHostError::new(
            "debug.file_not_readable",
            format!("上传路径 `{field_label}` ({raw_path}) 不是普通文件"),
            format!(
                "Upload path `{}` ({}) is not a regular file",
                sanitize_ascii(field_label),
                sanitize_ascii(raw_path)
            ),
        ));
    }
    let next_total = running_total.saturating_add(meta.len());
    if next_total > MAX_DEBUG_UPLOAD_BYTES {
        return Err(DesktopHostError::new(
            "debug.upload_too_large",
            format!("上传文件总大小超出 50 MiB 上限（字段 `{field_label}`）"),
            format!(
                "Total upload size exceeds 50 MiB limit (field `{}`)",
                sanitize_ascii(field_label)
            ),
        ));
    }
    let bytes = tokio::fs::read(path).await.map_err(|err| {
        DesktopHostError::new(
            "debug.file_not_readable",
            format!("读取上传文件 `{field_label}` ({raw_path}) 失败：{err}"),
            format!(
                "Failed to read upload file `{}` ({}): {err}",
                sanitize_ascii(field_label),
                sanitize_ascii(raw_path)
            ),
        )
    })?;
    *running_total = next_total;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    Ok((filename, bytes))
}

async fn read_binary_upload_file(raw_path: &str) -> Result<(String, Vec<u8>), DesktopHostError> {
    let mut total = 0u64;
    let (_filename, bytes) = read_checked_file_bytes(raw_path, "binary", &mut total).await?;
    Ok((infer_mime_from_path(Path::new(raw_path)), bytes))
}

async fn build_multipart_body(
    fields: &[MultipartFieldSpec],
    engine: &mut TemplateEngine,
    tpl_ctx: &Value,
) -> Result<(String, Vec<u8>), DesktopHostError> {
    let mut total_bytes = 0u64;
    let mut parts = Vec::new();
    for field in fields.iter().filter(|f| f.enabled) {
        let raw_key = field.key.trim();
        if raw_key.is_empty() {
            continue;
        }
        let rendered_key = render_template_field(
            engine,
            &format!("Multipart 字段键名 \"{raw_key}\""),
            &format!("multipart field key \"{raw_key}\""),
            raw_key,
            tpl_ctx,
        )?;
        let key = rendered_key.trim();
        if key.is_empty() {
            continue;
        }
        let explicit_ct = (!field.content_type.trim().is_empty())
            .then(|| field.content_type.trim().to_string());
        match field.field_type {
            MultipartFieldKind::Text => {
                let val = render_template_field(
                    engine,
                    &format!("Multipart 字段 \"{raw_key}\" 的值"),
                    &format!("multipart field \"{raw_key}\" value"),
                    &field.value,
                    tpl_ctx,
                )?;
                total_bytes = total_bytes.saturating_add(val.len() as u64);
                if total_bytes > MAX_DEBUG_UPLOAD_BYTES {
                    return Err(DesktopHostError::new(
                        "debug.upload_too_large",
                        "Multipart 请求体总大小超出 50 MiB 上限",
                        "Total multipart payload size exceeds 50 MiB limit",
                    ));
                }
                parts.push(MultipartField {
                    name: key.to_string(),
                    value: MultipartFieldValue::Text { value: val },
                    content_type: explicit_ct,
                });
            }
            MultipartFieldKind::File => {
                let raw_path = field.file_path.trim();
                if raw_path.is_empty() {
                    return Err(DesktopHostError::new(
                        "debug.file_not_readable",
                        format!("Multipart 文件字段 `{key}` 未选择本地文件"),
                        format!(
                            "Multipart file field `{}` has no selected local file",
                            sanitize_ascii(key)
                        ),
                    ));
                }
                let (filename, bytes) =
                    read_checked_file_bytes(raw_path, key, &mut total_bytes).await?;
                let mime = explicit_ct
                    .clone()
                    .unwrap_or_else(|| infer_mime_from_path(Path::new(raw_path)));
                parts.push(MultipartField {
                    name: key.to_string(),
                    value: MultipartFieldValue::File {
                        filename,
                        content_type: Some(mime),
                        bytes,
                    },
                    content_type: explicit_ct,
                });
            }
        }
    }
    let boundary = generate_multipart_boundary();
    Ok(encode_multipart_form_data(&parts, &boundary))
}

fn apply_auto_default_headers(
    headers: &mut BTreeMap<String, String>,
    disabled_auto_headers: &[String],
    auto_decompress: bool,
    inferred_content_type: Option<&str>,
) {
    let is_disabled = |name: &str| {
        disabled_auto_headers
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(name))
    };

    let mut defaults: Vec<(&str, String)> = vec![
        ("SimMock-Request-Id", Uuid::new_v4().to_string()),
        ("User-Agent", DEFAULT_DESKTOP_USER_AGENT.to_string()),
        ("Connection", "keep-alive".to_string()),
        ("Accept", "*/*".to_string()),
        ("Cache-Control", "no-cache".to_string()),
    ];
    if auto_decompress {
        defaults.push(("Accept-Encoding", "gzip, deflate, br".to_string()));
    }
    if let Some(ct) = inferred_content_type {
        defaults.push(("Content-Type", ct.to_string()));
    }

    for (name, val) in defaults {
        if !is_disabled(name) && !has_header_ci(headers, name) {
            headers.insert(name.to_string(), val);
        }
    }
}

fn extract_value_from_response(
    source: &str,
    body_json: &Option<Value>,
    headers: &BTreeMap<String, String>,
    set_cookies: &[String],
) -> Result<String, (String, String)> {
    if let Some(path) = source.strip_prefix("body:") {
        let Some(root) = body_json.as_ref() else {
            return Err((
                "响应体不是有效 JSON，无法按 JSONPath 提取".to_string(),
                "Response body is not valid JSON for JSONPath extraction".to_string(),
            ));
        };
        let mut current = root;
        let trimmed = path.trim().strip_prefix("$.").unwrap_or(path.trim().strip_prefix('$').unwrap_or(path.trim()));
        for segment in trimmed.split('.').filter(|s| !s.is_empty()) {
            let (key, index) = if let (Some(lb), Some(rb)) = (segment.find('['), segment.find(']')) {
                let k = &segment[..lb];
                let idx = segment[lb + 1..rb].parse::<usize>().ok();
                (k, idx)
            } else {
                (segment, None)
            };
            if !key.is_empty() {
                current = current.get(key).ok_or_else(|| {
                    (
                        format!("响应 JSON 中不存在路径 `{source}`"),
                        format!("JSONPath `{}` not found in response body", sanitize_ascii(source)),
                    )
                })?;
            }
            if let Some(i) = index {
                current = current.get(i).ok_or_else(|| {
                    (
                        format!("响应 JSON 数组索引越界 `{source}`"),
                        format!("Array index out of bounds for `{}`", sanitize_ascii(source)),
                    )
                })?;
            }
        }
        return Ok(match current {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
    }

    if let Some(name) = source.strip_prefix("header:") {
        let needle = name.trim().to_ascii_lowercase();
        return headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == needle)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| {
                (
                    format!("响应头中不存在 `{name}`"),
                    format!("Response header `{}` not found", sanitize_ascii(name)),
                )
            });
    }

    if let Some(name) = source.strip_prefix("cookie:") {
        let needle = name.trim();
        for raw in set_cookies {
            if let Some(first_pair) = raw.split(';').next() {
                if let Some((ck, cv)) = first_pair.split_once('=') {
                    if ck.trim() == needle {
                        return Ok(cv.trim().to_string());
                    }
                }
            }
        }
        return Err((
            format!("响应 Cookie 中不存在 `{needle}`"),
            format!("Response cookie `{}` not found", sanitize_ascii(needle)),
        ));
    }

    Err((
        format!("不支持的提取源 `{source}`（请使用 body:$.path、header:name 或 cookie:name）"),
        format!(
            "Unsupported extract source `{}` (use body:$.path, header:name, or cookie:name)",
            sanitize_ascii(source)
        ),
    ))
}

fn scrub_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            let safe_val = if is_sensitive_header_name(k) {
                "[REDACTED]".to_string()
            } else {
                scrub_sensitive_text(v)
            };
            (k.clone(), safe_val)
        })
        .collect()
}

fn scrub_traffic_event(event: &MockTrafficEvent) -> MockTrafficEvent {
    let mut scrubbed = event.clone();
    scrubbed.path = scrub_sensitive_text(&event.path);
    scrubbed.request_headers = scrub_headers(&event.request_headers);
    scrubbed.response_headers = scrub_headers(&event.response_headers);
    scrubbed.request_preview = scrub_sensitive_text(&event.request_preview);
    scrubbed.response_preview = scrub_sensitive_text(&event.response_preview);
    scrubbed
}

fn scrub_explicit_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = scrub_sensitive_text(text);
    for secret in secrets {
        if !secret.is_empty() && out.contains(secret) {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

fn scrub_json_secrets(val: Value, secrets: &[String]) -> Value {
    if secrets.is_empty() {
        return val;
    }
    match val {
        Value::String(s) => Value::String(scrub_explicit_secrets(&s, secrets)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| scrub_json_secrets(item, secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(
                    scrub_explicit_secrets(&k, secrets),
                    scrub_json_secrets(v, secrets),
                );
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn scrub_assertion_outcomes(outcomes: &mut [AssertionOutcome], secrets: &[String]) {
    if secrets.is_empty() {
        return;
    }
    for outcome in outcomes {
        outcome.message_zh = scrub_explicit_secrets(&outcome.message_zh, secrets);
        outcome.message_en = sanitize_ascii(&scrub_explicit_secrets(&outcome.message_en, secrets));
        if let Some(expected) = outcome.expected.take() {
            outcome.expected = Some(scrub_json_secrets(expected, secrets));
        }
        if let Some(actual) = outcome.actual.take() {
            outcome.actual = Some(scrub_json_secrets(actual, secrets));
        }
    }
}

fn scrub_host_error_secrets(mut err: DesktopHostError, secrets: &[String]) -> DesktopHostError {
    if secrets.is_empty() {
        return err;
    }
    err.message_zh = scrub_explicit_secrets(&err.message_zh, secrets);
    err.message_en = sanitize_ascii(&scrub_explicit_secrets(&err.message_en, secrets));
    if let Some(details) = err.details.take() {
        err.details = Some(scrub_explicit_secrets(&details, secrets));
    }
    err
}

fn now_utc_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn sanitize_csv_filename(raw: &str) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(|ch| ch.is_control())
    {
        return Err(DesktopHostError::invalid_input(
            format!("非法的 CSV 文件名 `{raw}`：禁止路径分隔符、`..` 或控制字符"),
            format!(
                "Invalid CSV filename `{}`: path separators, `..`, and control characters are forbidden",
                sanitize_ascii(raw)
            ),
        ));
    }

    let valid_chars = trimmed
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid_chars {
        return Err(DesktopHostError::invalid_input(
            format!("非法的 CSV 文件名 `{raw}`：仅允许字母数字开头及 `[A-Za-z0-9._-]`"),
            format!(
                "Invalid CSV filename `{}`: must start with ASCII alphanumeric and contain only `[A-Za-z0-9._-]`",
                sanitize_ascii(raw)
            ),
        ));
    }

    let normalized = if trimmed.contains('.') {
        if !trimmed.to_ascii_lowercase().ends_with(".csv") || trimmed.len() <= 4 {
            return Err(DesktopHostError::invalid_input(
                format!("CSV 文件名 `{raw}` 必须以 `.csv` 结尾"),
                format!("CSV filename `{}` must end with `.csv`", sanitize_ascii(raw)),
            ));
        }
        trimmed.to_string()
    } else {
        format!("{trimmed}.csv")
    };

    if normalized.len() > 128 {
        return Err(DesktopHostError::invalid_input(
            "CSV 文件名长度不能超过 128 个字符",
            "CSV filename must not exceed 128 characters",
        ));
    }

    Ok(normalized)
}

fn parse_csv_preview(raw: &str, max_rows: usize) -> (Vec<String>, Vec<Vec<String>>, bool) {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut chars = text.chars().peekable();
    let mut headers: Option<Vec<String>> = None;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut has_more_rows = false;

    while chars.peek().is_some() {
        let mut fields: Vec<String> = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let mut at_field_start = true;
        let mut row_had_quotes = false;
        let mut terminated_by_newline = false;

        while let Some(ch) = chars.next() {
            if in_quotes {
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        let _ = chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    field.push(ch);
                }
            } else if at_field_start && ch == '"' {
                in_quotes = true;
                at_field_start = false;
                row_had_quotes = true;
            } else if ch == ',' {
                fields.push(std::mem::take(&mut field));
                at_field_start = true;
            } else if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                fields.push(std::mem::take(&mut field));
                terminated_by_newline = true;
                break;
            } else if ch == '\n' {
                fields.push(std::mem::take(&mut field));
                terminated_by_newline = true;
                break;
            } else {
                at_field_start = false;
                field.push(ch);
            }
        }

        if !terminated_by_newline && (!at_field_start || !fields.is_empty() || row_had_quotes) {
            fields.push(field);
        }

        let is_empty_record =
            fields.is_empty() || (fields.len() == 1 && fields[0].is_empty() && !row_had_quotes);
        if is_empty_record {
            continue;
        }

        if headers.is_none() {
            headers = Some(fields);
        } else if rows.len() < max_rows {
            rows.push(fields);
        } else {
            has_more_rows = true;
            break;
        }
    }

    (headers.unwrap_or_default(), rows, has_more_rows)
}

/// Lightweight cloud-binding and dirty state summary for `mock_project_sync_statuses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockProjectSyncStatus {
    pub id: String,
    pub project_code: String,
    pub local_route_slug: String,
    pub remote_server_url: Option<String>,
    pub remote_project_id: Option<String>,
    pub has_baseline: bool,
    pub synced_entity_count: usize,
    pub is_dirty: bool,
    pub dirty_count: usize,
}

/// Probes and returns an available localhost TCP port starting near `preferred` (default `9000`).
pub fn suggest_available_port_local(preferred: Option<u16>) -> Result<u16, DesktopHostError> {
    let start = preferred.filter(|p| *p > 0).unwrap_or(DEFAULT_UNIFIED_GATEWAY_PORT);
    for offset in 0..=200u16 {
        let Some(candidate) = start.checked_add(offset) else {
            break;
        };
        if std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, candidate)).is_ok() {
            return Ok(candidate);
        }
    }
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| {
        DesktopHostError::io("无法分配可用本地端口", "Failed to probe available local port", err)
    })?;
    Ok(listener.local_addr().map_err(|err| {
        DesktopHostError::io("无法读取探测到的端口", "Failed to read probed local port", err)
    })?.port())
}

fn pick_unique_route_slug<F>(project_code: &str, record_id: &str, is_taken: F) -> String
where
    F: Fn(&str) -> bool,
{
    if !is_taken(project_code) {
        return project_code.to_string();
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(record_id.as_bytes());
    let digest = hasher.finalize();
    let hash4 = format!("{:02x}{:02x}", digest[0], digest[1]);
    let base = format!("{project_code}-{hash4}");
    if !is_taken(&base) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let cand = format!("{base}-{idx}");
        if !is_taken(&cand) {
            return cand;
        }
        idx += 1;
    }
}

/// Request payload for `auth_secret_store_and_bind`.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthSecretStoreAndBindRequest {
    /// `"personal"` or `"project"`.
    pub domain: String,
    /// Owning workspace/project ID (required when `domain == "project"`).
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Target environment slug (defaults to active env for project or `"local"` for personal).
    #[serde(default)]
    pub env_slug: Option<String>,
    /// Preferred variable key (sanitized to uppercase `[A-Z0-9_]`, auto-suffixed on collision).
    pub preferred_key: String,
    /// Plaintext secret stored exclusively in OS Keychain / encrypted vault.
    pub secret_value: String,
    /// Optional description persisted alongside the placeholder entry in env JSON.
    #[serde(default)]
    pub description: Option<String>,
}

/// Response payload for `auth_secret_store_and_bind`.
#[derive(Debug, Clone, Serialize)]
pub struct AuthSecretStoreAndBindResponse {
    pub var_key: String,
    pub expression: String,
    pub domain: String,
    pub env_slug: String,
    pub secret_ref: String,
}

fn sanitize_auth_secret_var_key(raw: &str) -> Result<String, DesktopHostError> {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        return Err(DesktopHostError::invalid_input(
            "凭据变量名不能为空",
            "Secret variable key must not be empty",
        ));
    }
    if trimmed.as_bytes()[0].is_ascii_digit() {
        Ok(format!("AUTH_{trimmed}"))
    } else {
        Ok(trimmed)
    }
}

fn pick_non_colliding_env_key(
    base_key: &str,
    existing_vars: &[simmock_protocol::EnvVariableSpec],
    vault: &KeyringVault,
    scope: &str,
) -> String {
    let existing_keys: BTreeSet<&str> = existing_vars.iter().map(|v| v.key.as_str()).collect();
    if !existing_keys.contains(base_key) && !vault.has_secret(scope, base_key) {
        return base_key.to_string();
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base_key}_{idx}");
        if !existing_keys.contains(candidate.as_str()) && !vault.has_secret(scope, &candidate) {
            return candidate;
        }
        idx += 1;
    }
}

fn cleanup_removed_project_secrets(
    vault: &KeyringVault,
    project_code: &str,
    prev: &SimMockProjectEnvelope,
    next: &SimMockProjectEnvelope,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let next_envs: BTreeMap<&str, BTreeSet<&str>> = next
        .environments
        .iter()
        .map(|e| {
            (
                e.slug.as_str(),
                e.variables
                    .iter()
                    .filter(|v| v.is_secret)
                    .map(|v| v.key.as_str())
                    .collect(),
            )
        })
        .collect();
    for env in &prev.environments {
        let scope = format!("project/{project_code}/env/{}", env.slug);
        match next_envs.get(env.slug.as_str()) {
            None => warnings.extend(vault.delete_scope_secrets(&scope)),
            Some(kept_vars) => {
                for v in &env.variables {
                    if v.is_secret && !kept_vars.contains(v.key.as_str()) {
                        if let Err(err) = vault.delete_secret(&scope, &v.key) {
                            warnings.push(format!("{scope}/{}: {}", v.key, err.message_en));
                        }
                    }
                }
            }
        }
    }

    let next_sets: BTreeMap<&str, BTreeSet<&str>> = next
        .bank
        .sets
        .iter()
        .map(|s| {
            (
                s.slug.as_str(),
                s.variables
                    .iter()
                    .filter(|v| v.is_secret)
                    .map(|v| v.key.as_str())
                    .collect(),
            )
        })
        .collect();
    for set in &prev.bank.sets {
        let scope = format!("project/{project_code}/bank-set/{}", set.slug);
        match next_sets.get(set.slug.as_str()) {
            None => warnings.extend(vault.delete_scope_secrets(&scope)),
            Some(kept_vars) => {
                for v in &set.variables {
                    if v.is_secret && !kept_vars.contains(v.key.as_str()) {
                        if let Err(err) = vault.delete_secret(&scope, &v.key) {
                            warnings.push(format!("{scope}/{}: {}", v.key, err.message_en));
                        }
                    }
                }
            }
        }
    }

    let next_ds: BTreeSet<&str> = next.bank.datasources.iter().map(|d| d.key.as_str()).collect();
    for ds in &prev.bank.datasources {
        if !next_ds.contains(ds.key.as_str()) {
            let scope = format!("project/{project_code}/ds/{}", ds.key);
            warnings.extend(vault.delete_scope_secrets(&scope));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use simmock_matcher::{MatchMode, MatchOperator, MatchType};
    use simmock_protocol::{
        BankOperationSpec, BankOperationType, CaptureRuleSpec, DataSourceSpec, DataSourceType,
        EnvVariableSpec, ExampleStub, GrpcMethodSpec, ScenarioSpec, ScenarioStepKind,
        ScenarioStepSpec, SseEventSpec, SyncAction, SyncConflictStatus, UpstreamProxySpec,
        WsFrameSpec, WsFrameType, WsOnMessageRule, WsRulesSpec,
    };
    use tempfile::TempDir;

    use crate::runtime_db::RequestLogFilter;

    const GREETER_PROTO: &str = r#"
syntax = "proto3";
package demo;

message HelloRequest {
  string name = 1;
}

message HelloReply {
  string message = 1;
}

service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
}
"#;

    async fn setup_runtime() -> (TempDir, DesktopHostRuntime) {
        let dir = TempDir::new().expect("create tempdir");
        let db = RuntimeDb::open(&dir.path().join("app-data").join("runtime.db"))
            .await
            .expect("open runtime db");
        let vault = KeyringVault::encrypted_only(dir.path().join("app-data").join("vault"));
        let runtime = DesktopHostRuntime::with_watcher_debounce(db, vault, 80)
            .expect("create host runtime");
        (dir, runtime)
    }

    fn default_stub(name: &str, status_code: u16, body: &str) -> ExampleStub {
        ExampleStub {
            name: name.to_string(),
            match_headers: BTreeMap::new(),
            match_query: BTreeMap::new(),
            match_body: BTreeMap::new(),
            match_mode: MatchMode::All,
            match_path_params: BTreeMap::new(),
            pre_steps: Vec::new(),
            status_code,
            response_headers: BTreeMap::new(),
            response_body: body.to_string(),
            response_format: "json".to_string(),
            response_delay: 0,
            delay_strategy: "fixed".to_string(),
            delay_min: 0,
            delay_max: 0,
            asset_delivery: "inline".to_string(),
            is_recorded: false,
            sort_order: 0,
            is_default: true,
            sse_events: None,
            ws_rules: None,
        }
    }

    fn build_five_protocol_apis() -> Vec<ApiSpec> {
        let mut http_stub = default_stub(
            "default-order",
            200,
            r#"{"order_id":"ord-100","env":"${env.ENV_TAG}"}"#,
        );
        http_stub
            .response_headers
            .insert("content-type".to_string(), "application/json".to_string());

        let http_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: "/orders".to_string(),
            method: "GET".to_string(),
            path: "/api/orders".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "List Orders".to_string(),
            description: "HTTP mock endpoint".to_string(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![http_stub],
        };

        let mut gql_stub = default_stub(
            "get-user",
            200,
            r#"{"data":{"user":{"id":"u-1","name":"Alice"}}}"#,
        );
        gql_stub
            .response_headers
            .insert("content-type".to_string(), "application/json".to_string());

        let graphql_api = ApiSpec {
            protocol: ProtocolKind::Graphql,
            directory_path: "/graphql".to_string(),
            method: "POST".to_string(),
            path: "/graphql".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "GraphQL Endpoint".to_string(),
            description: "GraphQL mock endpoint".to_string(),
            sort_order: 1,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![gql_stub],
        };

        let mut sse_stub = default_stub("stream-events", 200, "");
        sse_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "tick".to_string(),
                id: Some("1".to_string()),
                delay_ms: 0,
                data: r#"{"step":1}"#.to_string(),
            },
            SseEventSpec {
                event: "done".to_string(),
                id: Some("2".to_string()),
                delay_ms: 0,
                data: r#"{"step":2}"#.to_string(),
            },
        ]);

        let sse_api = ApiSpec {
            protocol: ProtocolKind::Sse,
            directory_path: "/stream".to_string(),
            method: "GET".to_string(),
            path: "/events".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "SSE Stream".to_string(),
            description: "SSE mock endpoint".to_string(),
            sort_order: 2,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![sse_stub],
        };

        let mut ws_stub = default_stub("ws-echo", 101, "");
        ws_stub.ws_rules = Some(WsRulesSpec {
            on_connect: vec![WsFrameSpec {
                frame_type: WsFrameType::Text,
                payload: r#"{"event":"connected"}"#.to_string(),
            }],
            on_message: vec![WsOnMessageRule {
                match_operator: MatchOperator::Contains,
                match_value: "ping".to_string(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Text,
                    payload: r#"{"event":"pong"}"#.to_string(),
                }],
            }],
            interval_push: None,
        });

        let ws_api = ApiSpec {
            protocol: ProtocolKind::Websocket,
            directory_path: "/ws".to_string(),
            method: "GET".to_string(),
            path: "/ws/chat".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "WebSocket Chat".to_string(),
            description: "WS mock endpoint".to_string(),
            sort_order: 3,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ws_stub],
        };

        let grpc_stub = default_stub(
            "say-hello",
            200,
            r#"{"message":"Hello, ${req.body.name}!"}"#,
        );
        let grpc_api = ApiSpec {
            protocol: ProtocolKind::Grpc,
            directory_path: "/grpc".to_string(),
            method: "POST".to_string(),
            path: "/demo.Greeter/SayHello".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Greeter SayHello".to_string(),
            description: "gRPC mock endpoint".to_string(),
            sort_order: 4,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: Some(GrpcMethodSpec {
                proto_asset_key: "proto-greeter".to_string(),
                service: "demo.Greeter".to_string(),
                method_name: "SayHello".to_string(),
                call_type: GrpcCallType::Unary,
                use_reflection: false,
            }),
            assertions: Vec::new(),
            examples: vec![grpc_stub],
        };

        vec![http_api, graphql_api, sse_api, ws_api, grpc_api]
    }

    #[tokio::test]
    async fn single_port_five_protocol_mock_persists_scrubbed_traffic_and_introspects_proto() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("five-proto-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "five-proto", "Five Proto Studio", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        // Place real `.proto` file inside workspace `protos/`.
        fs::create_dir_all(data_dir.join("protos")).expect("create protos dir");
        fs::write(data_dir.join("protos/greeter.proto"), GREETER_PROTO).expect("write proto");

        let mut project = snap.project;
        project.directories = vec![
            "/orders".to_string(),
            "/graphql".to_string(),
            "/stream".to_string(),
            "/ws".to_string(),
            "/grpc".to_string(),
        ];
        project.environments[0].variables.push(EnvVariableSpec {
            key: "ENV_TAG".to_string(),
            default_value: Some("local-dev".to_string()),
            is_secret: false,
            description: "Environment tag".to_string(),
        });
        project.environments[0].variables.push(EnvVariableSpec {
            key: "API_TOKEN".to_string(),
            default_value: None,
            is_secret: true,
            description: "Secret auth token".to_string(),
        });
        project.apis = build_five_protocol_apis();
        project.assets_manifest = vec![AssetManifestEntry {
            asset_key: "proto-greeter".to_string(),
            kind: AssetKind::Proto,
            relative_path: "protos/greeter.proto".to_string(),
            mime_type: "text/plain".to_string(),
            sha256: "0".repeat(64),
            size_bytes: GREETER_PROTO.len() as u64,
        }];

        // Store a secret in KeyringVault to verify debug env resolution + scrubbing.
        runtime
            .vault()
            .set_secret("project/five-proto/env/local-mock", "API_TOKEN", "smp_live_supersecret999")
            .expect("store secret");

        let saved = runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save five-protocol project");
        assert!(saved.proto_sources.contains_key("protos/greeter.proto"));

        // Verify gRPC proto introspection works directly from workspace `.proto`.
        let proto_services = runtime
            .inspect_proto_services(&snap.record.id)
            .await
            .expect("inspect proto services");
        assert_eq!(proto_services.len(), 1);
        assert_eq!(proto_services[0].full_name, "demo.Greeter");
        assert_eq!(proto_services[0].methods.len(), 1);
        assert_eq!(proto_services[0].methods[0].name, "SayHello");
        assert_eq!(proto_services[0].methods[0].call_type, GrpcCallType::Unary);

        // Start single-port mock server on ephemeral port.
        let mut traffic_rx = runtime.subscribe_traffic();
        let status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock server");
        assert!(status.running);
        assert_ne!(status.port, 0);
        let port = status.port;
        assert_eq!(runtime.running_mock_port(&snap.record.id), Some(port));

        // 1. HTTP with secret header resolved from KeyringVault + declarative assertions.
        let mut http_headers = BTreeMap::new();
        http_headers.insert("Authorization".to_string(), "Bearer ${vars.API_TOKEN}".to_string());
        let http_res = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/api/orders"),
                headers: http_headers,
                assertions: vec![
                    AssertionSpec {
                        target: "status".to_string(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(200)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.env".to_string(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("local-dev")),
                    },
                ],
                ..DebugHttpRequest::default()
            })
            .await
            .expect("execute HTTP against local mock");
        assert_eq!(http_res.status, 200);
        assert!(http_res.assertions_passed);
        assert_eq!(
            http_res.body_json,
            Some(json!({ "order_id": "ord-100", "env": "local-dev" }))
        );

        // 2. GraphQL over the exact same port.
        let gql_res = runtime
            .execute_graphql(DebugGraphQlRequest {
                workspace_id: Some(snap.record.id.clone()),
                url: format!("http://127.0.0.1:{port}/graphql"),
                query: "query GetUser { user { id name } }".to_string(),
                operation_name: Some("GetUser".to_string()),
                ..DebugGraphQlRequest::default()
            })
            .await
            .expect("execute GraphQL against local mock");
        assert_eq!(gql_res.status, 200);
        assert_eq!(
            gql_res.data,
            Some(json!({ "user": { "id": "u-1", "name": "Alice" } }))
        );

        // 3. SSE streaming over the exact same port with real-time callback.
        let mut streamed_sse = Vec::new();
        let sse_res = runtime
            .execute_sse(
                DebugSseRequest {
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("http://127.0.0.1:{port}/events"),
                    max_events: Some(2),
                    timeout_ms: Some(3_000),
                    ..DebugSseRequest::default()
                },
                |ev| streamed_sse.push(ev),
            )
            .await
            .expect("execute SSE against local mock");
        assert_eq!(sse_res.status, 200);
        assert_eq!(sse_res.events.len(), 2);
        assert_eq!(streamed_sse.len(), 2);
        assert_eq!(streamed_sse[0].event.as_deref(), Some("tick"));
        assert_eq!(streamed_sse[1].event.as_deref(), Some("done"));

        // 4. WebSocket bidirectional session over the exact same port with real-time frame callback.
        let mut streamed_ws = Vec::new();
        let ws_res = runtime
            .execute_ws(
                DebugWsRequest {
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("ws://127.0.0.1:{port}/ws/chat"),
                    outbound_frames: vec![WsFrameMessage {
                        frame_type: "text".to_string(),
                        payload: "ping-hello".to_string(),
                    }],
                    expected_receive_count: Some(2),
                    timeout_ms: Some(3_000),
                    ..DebugWsRequest::default()
                },
                |frame| streamed_ws.push(frame),
            )
            .await
            .expect("execute WS against local mock");
        assert_eq!(ws_res.status_code, 101);
        assert_eq!(streamed_ws.len(), 2);
        assert!(streamed_ws[0].payload.contains("connected"));
        assert!(streamed_ws[1].payload.contains("pong"));

        // 5. gRPC dynamic HTTP/2 invocation over the exact same port.
        let grpc_res = runtime
            .execute_grpc(
                Some(&snap.record.id),
                DebugGrpcRequest {
                    endpoint: format!("http://127.0.0.1:{port}"),
                    service: "demo.Greeter".to_string(),
                    method_name: "SayHello".to_string(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({ "name": "SimMock" })],
                    timeout_ms: Some(3_000),
                    ..DebugGrpcRequest::default()
                },
            )
            .await
            .expect("execute gRPC against local mock");
        assert_eq!(grpc_res.grpc_status, 0);
        assert_eq!(
            grpc_res.response_messages,
            vec![json!({ "message": "Hello, SimMock!" })]
        );

        // Wait for all 5 live traffic notifications & verify secret scrubbing on broadcast + DB.
        let mut seen_protocols = std::collections::BTreeSet::new();
        for _ in 0..5 {
            let notif = tokio::time::timeout(Duration::from_secs(3), traffic_rx.recv())
                .await
                .expect("traffic notification arrives")
                .expect("traffic channel open");
            assert_eq!(notif.workspace_id, snap.record.id);
            let serialized = serde_json::to_string(&notif).expect("serialize notif");
            assert!(
                !serialized.contains("smp_live_supersecret999"),
                "live traffic notification leaked secret: {serialized}"
            );
            seen_protocols.insert(protocol_wire_name(notif.event.protocol).to_string());
        }
        assert_eq!(seen_protocols.len(), 5, "all 5 protocols must be logged");

        // Verify persisted logs in runtime_db are scrubbed.
        let logs = runtime
            .db()
            .query_request_logs(&snap.record.id, &RequestLogFilter::default())
            .await
            .expect("query request logs");
        assert_eq!(logs.len(), 5);
        // Verify SSE Last-Event-ID resume over the local mock server via debug_execute_sse
        // after the 5-protocol log count assertions so existing assertions remain untouched.
        let mut resume_headers = BTreeMap::new();
        resume_headers.insert("Last-Event-ID".to_string(), "1".to_string());
        let sse_resumed = runtime
            .execute_sse(
                DebugSseRequest {
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("http://127.0.0.1:{port}/events"),
                    headers: resume_headers,
                    max_events: Some(2),
                    timeout_ms: Some(3_000),
                    ..DebugSseRequest::default()
                },
                |_| {},
            )
            .await
            .expect("execute resumed SSE against local mock");
        assert_eq!(sse_resumed.status, 200);
        assert_eq!(sse_resumed.events.len(), 1);
        assert_eq!(sse_resumed.events[0].event.as_deref(), Some("done"));

        let resumed_notif = tokio::time::timeout(Duration::from_secs(3), traffic_rx.recv())
            .await
            .expect("resumed traffic notification arrives")
            .expect("traffic channel open");
        assert_eq!(
            resumed_notif.event.response_preview,
            "sse_stream(1/2 events, resumed_after=1)"
        );

        let mut tail_headers = BTreeMap::new();
        tail_headers.insert("last-event-id".to_string(), "2".to_string());
        let sse_tail = runtime
            .execute_sse(
                DebugSseRequest {
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("http://127.0.0.1:{port}/events"),
                    headers: tail_headers,
                    max_events: Some(2),
                    timeout_ms: Some(3_000),
                    ..DebugSseRequest::default()
                },
                |_| {},
            )
            .await
            .expect("execute tail-resumed SSE against local mock");
        assert_eq!(sse_tail.status, 200);
        assert!(sse_tail.events.is_empty());

        let mut unknown_headers = BTreeMap::new();
        unknown_headers.insert("Last-Event-ID".to_string(), "999".to_string());
        let sse_fallback = runtime
            .execute_sse(
                DebugSseRequest {
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("http://127.0.0.1:{port}/events"),
                    headers: unknown_headers,
                    max_events: Some(2),
                    timeout_ms: Some(3_000),
                    ..DebugSseRequest::default()
                },
                |_| {},
            )
            .await
            .expect("execute unknown-id fallback SSE against local mock");
        assert_eq!(sse_fallback.status, 200);
        assert_eq!(sse_fallback.events.len(), 2);
        assert_eq!(sse_fallback.events[0].event.as_deref(), Some("tick"));
        assert_eq!(sse_fallback.events[1].event.as_deref(), Some("done"));
        let http_log = logs
            .iter()
            .find(|l| l.protocol == "http")
            .expect("http log persisted");
        assert_eq!(
            http_log
                .request_headers
                .get("authorization")
                .map(String::as_str),
            Some("[REDACTED]")
        );
        let all_logs_json = serde_json::to_string(&logs).expect("serialize logs");
        assert!(!all_logs_json.contains("smp_live_supersecret999"));

        // Verify active env switching updates running mock server responses on the same port.
        let mut updated_proj = runtime
            .get_workspace_snapshot(&snap.record.id)
            .await
            .expect("snapshot")
            .project;
        updated_proj.environments.push(EnvironmentSpec {
            slug: "staging".to_string(),
            name: "Staging".to_string(),
            scope: EnvironmentScope::Server,
            is_default: false,
            variables: vec![EnvVariableSpec {
                key: "ENV_TAG".to_string(),
                default_value: Some("staging-env".to_string()),
                is_secret: false,
                description: String::new(),
            }],
        });
        runtime
            .save_workspace_project(&snap.record.id, updated_proj)
            .await
            .expect("save with staging env");
        runtime
            .set_workspace_active_env(&snap.record.id, Some("staging".to_string()))
            .await
            .expect("switch active env");
        assert_eq!(runtime.running_mock_port(&snap.record.id), Some(port));

        let after_env_switch = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/api/orders"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("http after env switch");
        assert_eq!(
            after_env_switch.body_json,
            Some(json!({ "order_id": "ord-100", "env": "staging-env" }))
        );

        // 6. Interactive WebSocket live session: connect -> send -> receive -> disconnect.
        let (live_tx, mut live_rx) = mpsc::channel::<DebugWsLiveEvent>(16);
        let conn = runtime
            .ws_connect(
                DebugWsConnectRequest {
                    session_id: "live-ws-test-1".to_string(),
                    workspace_id: Some(snap.record.id.clone()),
                    url: format!("ws://127.0.0.1:{port}/ws/chat"),
                    timeout_ms: Some(3_000),
                    ..DebugWsConnectRequest::default()
                },
                move |ev| {
                    let _ = live_tx.try_send(ev);
                },
            )
            .await
            .expect("interactive ws_connect succeeds");
        assert_eq!(conn.status_code, 101);
        let welcome_ev = tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
            .await
            .expect("welcome event arrives")
            .expect("channel open");
        assert!(matches!(
            welcome_ev,
            DebugWsLiveEvent::Frame { frame, .. } if frame.payload.contains("connected")
        ));
        let sent_frame = runtime
            .ws_send(DebugWsSendRequest {
                session_id: conn.session_id.clone(),
                workspace_id: Some(snap.record.id.clone()),
                frame: WsFrameMessage {
                    frame_type: "text".to_string(),
                    payload: "ping-interactive".to_string(),
                },
                ..DebugWsSendRequest::default()
            })
            .await
            .expect("interactive ws_send succeeds");
        assert_eq!(sent_frame.payload, "ping-interactive");
        let pong_ev = tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
            .await
            .expect("pong event arrives")
            .expect("channel open");
        assert!(matches!(
            pong_ev,
            DebugWsLiveEvent::Frame { frame, .. } if frame.payload.contains("pong")
        ));
        assert!(runtime
            .ws_disconnect(&conn.session_id)
            .await
            .expect("ws_disconnect succeeds"));
        let err_after_close = runtime
            .ws_send(DebugWsSendRequest {
                session_id: conn.session_id.clone(),
                frame: WsFrameMessage {
                    frame_type: "text".to_string(),
                    payload: "should-fail".to_string(),
                },
                ..DebugWsSendRequest::default()
            })
            .await
            .expect_err("ws_send after disconnect must fail");
        assert_eq!(err_after_close.code, "ws.not_connected");

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn external_file_edit_triggers_watcher_and_hot_reloads_mock_server() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("hot-reload-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "hot-reload", "Hot Reload Studio", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        let mut project = snap.project;
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: "/health".to_string(),
            method: "GET".to_string(),
            path: "/ping".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Ping".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"stage":"initial"}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save initial project");

        let status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let port = status.port;

        // Verify initial response.
        let before = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/ping"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("initial ping");
        assert_eq!(before.body_json, Some(json!({ "stage": "initial" })));

        // Wait past self-write suppression window so external write is detected.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut reload_rx = runtime.subscribe_workspace_reloads();

        // Externally modify the stub template file on disk.
        let stubs_dir = data_dir.join("apis/health");
        let template_path = find_first_template_file(&stubs_dir).expect("template file exists");
        fs::write(&template_path, r#"{"stage":"hot-reloaded"}"#).expect("external edit template");

        let reload_notif = tokio::time::timeout(Duration::from_secs(4), reload_rx.recv())
            .await
            .expect("watcher reload notification arrives")
            .expect("reload channel open");
        assert_eq!(reload_notif.workspace_id, snap.record.id);
        assert!(reload_notif.mock_reloaded);
        assert!(reload_notif.reload_error.is_none());

        // Hit the same port without restarting mock and verify updated response.
        let after = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/ping"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("reloaded ping");
        assert_eq!(after.body_json, Some(json!({ "stage": "hot-reloaded" })));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn debug_http_request_proxy_url_routes_through_configured_proxy() {
        let (_temp, runtime) = setup_runtime().await;
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake proxy");
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();
        let proxy_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut stream, _) = proxy_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or_default().to_string();
            let _ = seen_tx.send(first_line.clone());
            let body = serde_json::json!({ "via_proxy": first_line }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let res = runtime
            .execute_http(DebugHttpRequest {
                method: "GET".to_string(),
                url: "http://example.invalid/via-capture-test".to_string(),
                proxy_url: Some(format!("http://127.0.0.1:{proxy_port}")),
                timeout_ms: Some(3_000),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("execute_http via proxy_url");

        assert_eq!(res.status, 200);
        let first_line = tokio::time::timeout(Duration::from_secs(2), seen_rx)
            .await
            .expect("proxy received request")
            .expect("channel open");
        assert!(
            first_line.starts_with("GET http://example.invalid/via-capture-test HTTP/1."),
            "unexpected proxy request line: {first_line}"
        );
        proxy_task.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn port_conflict_returns_desktop_port_in_use_error() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("conflict-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "conflict", "Conflict Studio", 0)
            .await
            .expect("create workspace");

        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind occupied listener");
        let occupied_port = occupied.local_addr().expect("local addr").port();

        let err = runtime
            .start_mock_server(&snap.record.id, Some(occupied_port))
            .await
            .expect_err("occupied port must fail");
        assert_eq!(err.code, "desktop.port_in_use");
        assert!(err.message_en.contains(&occupied_port.to_string()));
        assert!(runtime.running_mock_port(&snap.record.id).is_none());

        drop(occupied);
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn desktop_local_policy_allows_runner_local_mock_and_blocks_passthrough_self_loop() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("loop-guard-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "loop-guard", "Loop Guard Studio", 0)
            .await
            .expect("create workspace");

        // Start mock first to get an ephemeral bound port.
        let initial_status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let port = initial_status.port;

        // Configure upstream_proxy pointing back at its own local mock port + one matched stub.
        let mut project = snap.project;
        project.project.upstream_proxy = Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "self-upstream".to_string(),
            record_on_miss: false,
        });
        project.environments.push(EnvironmentSpec {
            slug: "self-upstream".to_string(),
            name: "Self Upstream".to_string(),
            scope: EnvironmentScope::Local,
            is_default: false,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some(format!("http://127.0.0.1:{port}")),
                is_secret: false,
                description: "Points back to own mock port".to_string(),
            }],
        });
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/matched".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Matched".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"ok":true}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save self-loop config");

        // Runner calling local mock port MUST succeed!
        let runner_ok = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/matched"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("runner calling local mock must be allowed");
        assert_eq!(runner_ok.status, 200);
        assert_eq!(runner_ok.body_json, Some(json!({ "ok": true })));

        // Unmatched route triggers mock passthrough back to its own port -> MUST be blocked with outbound.self_loop!
        let self_loop_resp = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/unmatched-loop"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("mock returns 502 error response for blocked self-loop");
        assert_eq!(self_loop_resp.status, 502);
        let self_loop_json = self_loop_resp.body_json.as_ref().expect("502 error JSON");
        let self_loop_err = self_loop_json["error"].as_object().expect("error object");
        assert_eq!(self_loop_err.len(), 2, "unexpected keys in {self_loop_json}");
        assert_eq!(self_loop_err["code"], json!(502));
        assert!(self_loop_err["message"].as_str().is_some_and(|m| !m.trim().is_empty()));
        let self_loop_hdr = self_loop_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
            .map(|(_, v)| v.as_str());
        assert_eq!(
            self_loop_hdr,
            Some("outbound.self_loop"),
            "expected outbound.self_loop header in passthrough response, got: {:?}",
            self_loop_resp.headers
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sqlite_data_bank_and_three_phase_scenario_execute_end_to_end() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("bank-scenario-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "bank-scen", "Bank Scenario Studio", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        // Create a real local SQLite file inside the workspace directory.
        let sqlite_file = data_dir.join("datasets/orders.sqlite");
        fs::create_dir_all(sqlite_file.parent().expect("parent")).expect("create datasets dir");
        {
            let opts = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&sqlite_file)
                .create_if_missing(true);
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts)
                .await
                .expect("create test sqlite db");
            sqlx::query(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, code TEXT NOT NULL, qty INTEGER NOT NULL)",
            )
            .execute(&pool)
            .await
            .expect("create table");
            pool.close().await;
        }

        // Configure a mock endpoint + SQLite datasource + setup/main/teardown scenario.
        let mut project = snap.project;
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: "/inventory".to_string(),
            method: "POST".to_string(),
            path: "/inventory/check".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Check Inventory".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub(
                "ok",
                200,
                r#"{"checked_code":"${req.body.code}","status":"available"}"#,
            )],
        });
        project.bank.datasources.push(DataSourceSpec {
            key: "local-sqlite".to_string(),
            name: "Local SQLite".to_string(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Sqlite,
            host: String::new(),
            port: None,
            database_name: "datasets/orders.sqlite".to_string(),
            username: String::new(),
            secret_ref: None,
            is_enabled: true,
        });
        project.bank.sets = vec![simmock_protocol::BankVariableSetSpec {
            slug: "global".to_string(),
            name: "Global".to_string(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![
            BankOperationSpec {
                key: "seed-item".to_string(),
                name: "Seed Item".to_string(),
                datasource_key: "local-sqlite".to_string(),
                op_type: BankOperationType::DbQuery,
                sql_text: Some(
                    "INSERT INTO items (id, code, qty) VALUES (1, ${vars.seed_code}, 42)"
                        .to_string(),
                ),
                redis_command: None,
                redis_args: None,
                http_config: None,
                is_write: true,
                timeout_ms: 3_000,
                max_rows: Some(100),
                capture_rules: Vec::new(),
            },
            BankOperationSpec {
                key: "query-item".to_string(),
                name: "Query Item".to_string(),
                datasource_key: "local-sqlite".to_string(),
                op_type: BankOperationType::DbQuery,
                sql_text: Some(
                    "SELECT code, qty FROM items WHERE code = ${vars.seed_code}".to_string(),
                ),
                redis_command: None,
                redis_args: None,
                http_config: None,
                is_write: false,
                timeout_ms: 3_000,
                max_rows: Some(100),
                capture_rules: vec![CaptureRuleSpec {
                    var: "fetched_qty".to_string(),
                    path: "$.rows[0].qty".to_string(),
                    regex: None,
                    target_set_slug: None,
                }],
            },
            BankOperationSpec {
                key: "cleanup-item".to_string(),
                name: "Cleanup Item".to_string(),
                datasource_key: "local-sqlite".to_string(),
                op_type: BankOperationType::DbQuery,
                sql_text: Some("DELETE FROM items WHERE code = ${vars.seed_code}".to_string()),
                redis_command: None,
                redis_args: None,
                http_config: None,
                is_write: true,
                timeout_ms: 3_000,
                max_rows: Some(100),
                capture_rules: Vec::new(),
            },
            ],
        }];

        project.scenarios.push(ScenarioSpec {
            id: "inventory-e2e".to_string(),
            name: "Inventory Three-Phase E2E".to_string(),
            description: String::new(),
            variables: BTreeMap::from([(
                "seed_code".to_string(),
                Value::String("SKU-DEFAULT".to_string()),
            )]),
            setup_steps: vec![ScenarioStepSpec {
                id: "setup-seed".to_string(),
                kind: ScenarioStepKind::BankOp,
                api_key: None,
                operation_key: Some("seed-item".to_string()),
                override_body: None,
                var_name: None,
                value: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
                target_set_slug: None,
                operation_set_slug: None,
            }],
            main_steps: vec![
                ScenarioStepSpec {
                    id: "main-query".to_string(),
                    kind: ScenarioStepKind::BankOp,
                    api_key: None,
                    operation_key: Some("query-item".to_string()),
                    override_body: None,
                    var_name: None,
                    value: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                    target_set_slug: None,
                    operation_set_slug: None,
                },
                ScenarioStepSpec {
                    id: "main-api".to_string(),
                    kind: ScenarioStepKind::ApiCall,
                    api_key: Some("POST:/inventory/check".to_string()),
                    operation_key: None,
                    override_body: Some(r#"{"code":"${vars.seed_code}"}"#.to_string()),
                    var_name: None,
                    value: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: vec![
                        AssertionSpec {
                            target: "status".to_string(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!(200)),
                        },
                        AssertionSpec {
                            target: "jsonpath:$.checked_code".to_string(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!("SKU-OVERRIDE")),
                        },
                    ],
                    target_set_slug: None,
                    operation_set_slug: None,
                },
            ],
            teardown_steps: vec![ScenarioStepSpec {
                id: "teardown-clean".to_string(),
                kind: ScenarioStepKind::BankOp,
                api_key: None,
                operation_key: Some("cleanup-item".to_string()),
                override_body: None,
                var_name: None,
                value: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
                target_set_slug: None,
                operation_set_slug: None,
            }],
        });

        runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save bank+scenario project");

        // Start mock server and point active env BASE_URL to its bound port.
        let mock_status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let port = mock_status.port;
        let mut updated = runtime
            .get_workspace_snapshot(&snap.record.id)
            .await
            .expect("snapshot")
            .project;
        updated.environments[0].variables[0].default_value =
            Some(format!("http://127.0.0.1:{port}"));
        runtime
            .save_workspace_project(&snap.record.id, updated)
            .await
            .expect("update BASE_URL");

        // 1. Test datasource connectivity.
        let health = runtime
            .test_datasource(&snap.record.id, "local-sqlite")
            .await
            .expect("test sqlite datasource");
        assert!(health.ok);
        assert_eq!(health.db_type, DataSourceType::Sqlite);

        // 2. Direct bank operation execution.
        let direct_vars = BTreeMap::from([(
            "seed_code".to_string(),
            Value::String("SKU-DIRECT".to_string()),
        )]);
        runtime
            .execute_bank_operation(&snap.record.id, "seed-item", direct_vars.clone())
            .await
            .expect("direct seed");
        let query_res = runtime
            .execute_bank_operation(&snap.record.id, "query-item", direct_vars.clone())
            .await
            .expect("direct query");
        assert_eq!(query_res.captured_vars.get("fetched_qty"), Some(&json!(42)));
        runtime
            .execute_bank_operation(&snap.record.id, "cleanup-item", direct_vars)
            .await
            .expect("direct cleanup");

        // 3. Three-phase scenario execution with override_vars & main_bank_op_warnings.
        let bundle = runtime
            .execute_scenario(
                &snap.record.id,
                "inventory-e2e",
                None,
                BTreeMap::from([(
                    "seed_code".to_string(),
                    Value::String("SKU-OVERRIDE".to_string()),
                )]),
            )
            .await
            .expect("execute scenario");
        assert!(bundle.report.passed, "scenario report: {:?}", bundle.report);
        assert_eq!(bundle.report.setup_results.len(), 1);
        assert_eq!(bundle.report.main_results.len(), 2);
        assert_eq!(bundle.report.teardown_results.len(), 1);
        assert_eq!(bundle.report.final_vars.get("fetched_qty"), Some(&json!(42)));
        assert_eq!(bundle.main_bank_op_warnings, vec!["query-item".to_string()]);

        // Verify teardown actually cleaned up the seeded row.
        let verify_cleaned = runtime
            .execute_bank_operation(
                &snap.record.id,
                "query-item",
                BTreeMap::from([(
                    "seed_code".to_string(),
                    Value::String("SKU-OVERRIDE".to_string()),
                )]),
            )
            .await
            .expect("verify cleaned");
        assert!(verify_cleaned.captured_vars.is_empty());

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn import_export_helpers_and_three_way_sync_plan_cover_conflicts_and_dual_track_scope() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("sync-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "sync-demo", "Sync Demo", 9100)
            .await
            .expect("create workspace");

        // 1. Import Postman collection with `pm.*` script -> skipped_scripts report populated.
        let postman_json = r#"{
            "info": { "name": "Orders API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
            "item": [{
                "name": "Create Order",
                "event": [{
                    "listen": "test",
                    "script": { "exec": ["pm.test('status 200', () => pm.response.to.have.status(200));"] }
                }],
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/orders",
                    "body": { "mode": "raw", "raw": "{\"amount\":99}" }
                }
            }]
        }"#;
        let pm_report = runtime
            .import_content(postman_json, None, None)
            .expect("import postman");
        assert_eq!(pm_report.format, ImportFormat::PostmanCollection);
        assert_eq!(pm_report.project.apis.len(), 1);
        assert_eq!(pm_report.skipped_scripts.len(), 1);
        assert!(pm_report.skipped_scripts[0].script.contains("pm.test"));

        // 2. Import cURL command.
        let curl_report = runtime
            .import_content(
                "curl -X GET https://api.example.com/health -H 'Accept: application/json'",
                Some(ImportFormat::Curl),
                None,
            )
            .expect("import curl");
        assert_eq!(curl_report.format, ImportFormat::Curl);
        assert_eq!(curl_report.project.apis.len(), 1);

        // 2b. Import websocat command (explicit & auto-detect).
        let ws_cmd = "websocat 'ws://localhost:8080/ws/chat?token=secret_val&room=vip'";
        let ws_explicit = runtime
            .import_content(ws_cmd, Some(ImportFormat::Websocat), None)
            .expect("import websocat explicit");
        assert_eq!(ws_explicit.format, ImportFormat::Websocat);
        assert_eq!(ws_explicit.project.apis[0].examples[0].delay_strategy, "fixed");
        assert!(!ws_explicit.project.apis[0].examples[0].match_query.contains_key("token"));
        let ws_auto = runtime
            .import_content(ws_cmd, None, None)
            .expect("import websocat auto");
        assert_eq!(ws_auto.format, ImportFormat::Websocat);

        // 3. Helpers: preview_template, templatize_payload, compute_schema_diff.
        let rendered = runtime
            .preview_template(
                r#"{"greeting":"hello ${vars.user}","sum":"${1 + 2}"}"#,
                json!({ "vars": { "user": "SimMock" } }),
            )
            .await
            .expect("preview template");
        assert_eq!(rendered, json!({ "greeting": "hello SimMock", "sum": 3 }));

        let templated = runtime
            .templatize_payload(&json!({ "email": "alice@example.com", "count": 7 }), None)
            .expect("templatize");
        assert!(templated["email"].as_str().unwrap_or("").contains("${"));

        let diff = runtime
            .compute_schema_diff(
                &json!({ "id": "string", "total": "number" }),
                &json!({ "id": "ord-1", "total": "not-a-number" }),
                None,
            )
            .expect("schema diff");
        assert!(!diff.clean);

        // 4. Save project with both local and server environments, then test all exporters.
        let mut base_project = snap.project;
        base_project.environments.push(EnvironmentSpec {
            slug: "team-staging".to_string(),
            name: "Team Staging".to_string(),
            scope: EnvironmentScope::Server,
            is_default: false,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some("https://staging.example.com".to_string()),
                is_secret: false,
                description: String::new(),
            }],
        });
        base_project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: "/orders".to_string(),
            method: "GET".to_string(),
            path: "/orders".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "List Orders".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"items":[]}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, base_project.clone())
            .await
            .expect("save base project");

        let native_out = runtime
            .export_project(&snap.record.id, ExportFormatKind::NativeJson, None)
            .await
            .expect("export native");
        assert!(native_out.contains("simmock-project"));
        let pm_out = runtime
            .export_project(&snap.record.id, ExportFormatKind::PostmanCollection, None)
            .await
            .expect("export postman");
        assert!(pm_out.contains("List Orders"));
        let oa_json = runtime
            .export_project(&snap.record.id, ExportFormatKind::OpenApiJson, None)
            .await
            .expect("export openapi json");
        assert!(oa_json.contains("/orders"));
        let oa_yaml = runtime
            .export_project(&snap.record.id, ExportFormatKind::OpenApiYaml, None)
            .await
            .expect("export openapi yaml");
        assert!(oa_yaml.contains("/orders"));
        let curl_out = runtime
            .export_project(
                &snap.record.id,
                ExportFormatKind::Curl,
                Some("GET:/orders"),
            )
            .await
            .expect("export curl");
        assert!(curl_out.contains("curl"));

        // 5. Three-way sync plan: record base hashes, diverge both local & remote -> Conflict + local env skipped!
        let base_hashes = compute_project_entity_hashes(&base_project, false)
            .expect("compute base hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &base_hashes)
            .await
            .expect("store base sync hashes");

        let mut local_diverged = base_project.clone();
        local_diverged.apis[0].description = "local edit".to_string();
        runtime
            .save_workspace_project(&snap.record.id, local_diverged)
            .await
            .expect("save local edit");

        let mut remote_diverged = base_project.clone();
        remote_diverged.apis[0].description = "remote edit".to_string();
        remote_diverged
            .environments
            .retain(|e| e.scope == EnvironmentScope::Server);

        let plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_diverged, false)
            .await
            .expect("compute sync plan");
        assert_eq!(plan.conflict_count, 1);
        assert_eq!(plan.skipped_local_envs, vec!["local-mock".to_string()]);
        let api_diff = plan
            .items
            .iter()
            .find(|item| item.entity_key == "api:http:GET:/orders")
            .expect("api diff present");
        assert_eq!(api_diff.status, SyncConflictStatus::Conflict);
        assert_eq!(api_diff.action, SyncAction::ResolveConflict);

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn rollback_example_version_restores_stub_and_hot_reloads_mock() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("rollback-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "rollback", "Rollback Studio", 0)
            .await
            .expect("create workspace");

        let original_stub = default_stub("default", 200, r#"{"revision":"original"}"#);
        let mut project = snap.project;
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/status".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Status".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![original_stub.clone()],
        });
        runtime
            .save_workspace_project(&snap.record.id, project.clone())
            .await
            .expect("save original");

        // Save snapshot of the original stub into RuntimeDb.
        let saved_ver = runtime
            .db()
            .save_example_version(
                &snap.record.id,
                "GET:/status",
                "default",
                &original_stub,
                "before edit",
                0,
            )
            .await
            .expect("save snapshot");

        // Start mock and mutate stub to a new revision.
        let status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let port = status.port;

        project.apis[0].examples[0].response_body = r#"{"revision":"broken-edit"}"#.to_string();
        runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save edited");

        let mutated = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/status"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("hit edited mock");
        assert_eq!(mutated.body_json, Some(json!({ "revision": "broken-edit" })));

        // Rollback to saved version and verify mock hot-reloaded immediately!
        let rolled_back = runtime
            .rollback_example_version(&snap.record.id, saved_ver.id)
            .await
            .expect("rollback version");
        assert_eq!(
            rolled_back.project.apis[0].examples[0].response_body,
            r#"{"revision":"original"}"#
        );

        let restored = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/status"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("hit restored mock");
        assert_eq!(restored.body_json, Some(json!({ "revision": "original" })));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn shutdown_all_cleanly_stops_all_mocks_and_watchers() {
        let (temp, runtime) = setup_runtime().await;
        let ws1 = runtime
            .create_workspace(&temp.path().join("ws1"), "ws1", "WS 1", 0)
            .await
            .expect("create ws1");
        let ws2 = runtime
            .create_workspace(&temp.path().join("ws2"), "ws2", "WS 2", 0)
            .await
            .expect("create ws2");

        let s1 = runtime
            .start_mock_server(&ws1.record.id, Some(0))
            .await
            .expect("start mock 1");
        let s2 = runtime
            .start_mock_server(&ws2.record.id, Some(0))
            .await
            .expect("start mock 2");
        assert_eq!(runtime.list_mock_statuses().len(), 2);

        runtime.shutdown_all().await;

        assert!(runtime.list_mock_statuses().is_empty());
        assert!(runtime.running_mock_port(&ws1.record.id).is_none());
        assert!(runtime.running_mock_port(&ws2.record.id).is_none());

        // Both previously bound ports must be released and re-bindable immediately.
        let rebind1 = tokio::net::TcpListener::bind(("127.0.0.1", s1.port)).await;
        let rebind2 = tokio::net::TcpListener::bind(("127.0.0.1", s2.port)).await;
        assert!(rebind1.is_ok(), "port {} should be released", s1.port);
        assert!(rebind2.is_ok(), "port {} should be released", s2.port);
    }

    #[tokio::test]
    async fn sync_remote_pull_and_push_validate_urls_use_keyring_token_and_scrub_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("remote-sync-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "remote-sync", "Remote Sync", 9200)
            .await
            .expect("create workspace");

        runtime
            .vault()
            .set_secret("server-sync", "token", "smp_live_secret_token_xyz")
            .expect("save sync token");

        // Reject inline URL credentials and query/fragment.
        let cred_err = runtime
            .sync_pull_from_server(
                &snap.record.id,
                "http://user:pass@127.0.0.1:8080",
                "proj-1",
                "server-sync/token",
            )
            .await
            .expect_err("inline creds must be rejected");
        assert_eq!(cred_err.code, "protocol.secret_plaintext_forbidden");

        let query_err = runtime
            .sync_pull_from_server(
                &snap.record.id,
                "http://127.0.0.1:8080?token=abc",
                "proj-1",
                "server-sync/token",
            )
            .await
            .expect_err("query params must be rejected");
        assert_eq!(query_err.code, "desktop.invalid_input");

        // Spin up a local stub SimMock Server for pull + push verification.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub server");
        let server_addr = listener.local_addr().expect("addr");
        let remote_project = snap.project.clone();
        let remote_json = serde_json::to_string(&remote_project).expect("serialize remote");

        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 65_536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(
                    req_str.contains("authorization: Bearer smp_live_secret_token_xyz")
                        || req_str.contains("Authorization: Bearer smp_live_secret_token_xyz"),
                    "missing bearer auth header in request: {req_str}"
                );
                let resp_body = if req_str.starts_with("GET /api/projects/proj-1/sync/pull") {
                    remote_json.clone()
                } else if req_str.starts_with("POST /api/projects/proj-1/sync/push") {
                    r#"{"ok":true,"synced":true}"#.to_string()
                } else {
                    r#"{"error":"unexpected"}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let server_url = format!("http://{server_addr}");
        let pulled = runtime
            .sync_pull_from_server(&snap.record.id, &server_url, "proj-1", "server-sync/token")
            .await
            .expect("sync pull succeeds");
        assert_eq!(pulled.project.code, "remote-sync");

        let pushed = runtime
            .sync_push_to_server(
                &snap.record.id,
                &server_url,
                "proj-1",
                "server-sync/token",
                false,
            )
            .await
            .expect("sync push succeeds");
        assert!(pushed.pushed);
        assert_eq!(
            pushed.server_response,
            Some(json!({ "ok": true, "synced": true }))
        );

        server_task.await.expect("stub server finished");
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn debug_http_scrubs_resolved_keyring_secrets_from_errors_and_failed_assertions() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("scrub-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "scrub-demo", "Scrub Demo", 0)
            .await
            .expect("create workspace");

        let mut project = snap.project;
        project.environments[0].variables.push(EnvVariableSpec {
            key: "MY_SECRET".to_string(),
            default_value: None,
            is_secret: true,
            description: "Secret value".to_string(),
        });
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/echo".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Echo".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"value":"other"}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, project)
            .await
            .expect("save project");

        let raw_secret = "TopSecret_Unpatternable_Val_778899";
        runtime
            .vault()
            .set_secret("project/scrub-demo/env/local-mock", "MY_SECRET", raw_secret)
            .expect("set secret");

        // 1. Failing URL error must scrub the exact secret value.
        let err = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: "not-a-valid-url://${vars.MY_SECRET}".to_string(),
                ..DebugHttpRequest::default()
            })
            .await
            .expect_err("invalid url must fail");
        let err_json = serde_json::to_string(&err).expect("serialize err");
        assert!(
            !err_json.contains(raw_secret),
            "error leaked resolved secret: {err_json}"
        );

        // 2. Failed assertion comparing against `${vars.MY_SECRET}` must scrub expected & messages.
        let status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let resp = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{}/echo", status.port),
                assertions: vec![AssertionSpec {
                    target: "jsonpath:$.value".to_string(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(Value::String("${vars.MY_SECRET}".to_string())),
                }],
                ..DebugHttpRequest::default()
            })
            .await
            .expect("http succeeds with failing assertion");
        assert!(!resp.assertions_passed);
        let assertions_json = serde_json::to_string(&resp.assertions).expect("serialize assertions");
        assert!(
            !assertions_json.contains(raw_secret),
            "assertion outcome leaked resolved secret: {assertions_json}"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_pull_rejects_oversized_response_body_and_percent_encodes_project_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("oversized-sync-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "oversized-sync", "Oversized Sync", 0)
            .await
            .expect("create workspace");
        runtime
            .vault()
            .set_secret("server-sync", "token", "smp_oversize_token_123")
            .expect("set token");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub server");
        let server_addr = listener.local_addr().expect("addr");
        let oversize_len = DEFAULT_MAX_RESPONSE_BYTES + 1024;
        let seen_path = Arc::new(tokio::sync::Mutex::new(String::new()));
        let seen_path_clone = Arc::clone(&seen_path);

        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if let Some(first_line) = req_str.lines().next() {
                    *seen_path_clone.lock().await = first_line.to_string();
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversize_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let err = runtime
            .sync_pull_from_server(
                &snap.record.id,
                &format!("http://{server_addr}"),
                "proj 1",
                "server-sync/token",
            )
            .await
            .expect_err("oversized sync body must fail");
        assert_eq!(err.code, "desktop.sync_response_too_large");

        server_task.await.expect("stub server finished");
        let req_line = seen_path.lock().await.clone();
        assert!(
            req_line.starts_with("GET /api/projects/proj%201/sync/pull "),
            "project_id was not percent-encoded: {req_line}"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_push_blocks_remote_modified_and_preserves_managed_datasources_and_local_env_hashes(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("safe-push-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "safe-push", "Safe Push", 0)
            .await
            .expect("create workspace");
        runtime
            .vault()
            .set_secret("server-sync", "token", "smp_push_guard_token_456")
            .expect("set token");

        // Case 1: Remote has a RemoteModified item (pull_count > 0, conflict_count == 0) -> MUST NOT push.
        let mut remote_ahead = snap.project.clone();
        remote_ahead.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/remote-only".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Remote Only".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"remote":true}"#)],
        });
        let base_hashes = compute_project_entity_hashes(&snap.project, true).expect("base hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &base_hashes)
            .await
            .expect("seed base hashes");

        let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub1");
        let addr1 = listener1.local_addr().expect("addr1");
        let remote_ahead_json = serde_json::to_string(&remote_ahead).expect("serialize remote");
        let push_called = Arc::new(AtomicBool::new(false));
        let push_called_c = Arc::clone(&push_called);
        let server1 = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener1.accept().await {
                let mut buf = vec![0u8; 65_536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.contains("/sync/push") {
                    push_called_c.store(true, Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    remote_ahead_json.len(),
                    remote_ahead_json
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let blocked_outcome = runtime
            .sync_push_to_server(
                &snap.record.id,
                &format!("http://{addr1}"),
                "proj-safe",
                "server-sync/token",
                false,
            )
            .await
            .expect("sync push check succeeds");
        assert!(!blocked_outcome.pushed, "must not push when pull_count > 0");
        assert_eq!(blocked_outcome.plan.pull_count, 1);
        assert!(!push_called.load(Ordering::SeqCst));
        server1.await.expect("server1 finished");

        // Case 2: Server has managed_by_server datasource and local has local-mock base hash.
        // Local adds an API and pushes with include_local_envs=false.
        let mut remote_managed = snap.project.clone();
        remote_managed.bank.datasources.push(DataSourceSpec {
            key: "server_preset_pg".to_string(),
            name: "Server Preset PG".to_string(),
            scope: EnvironmentScope::Server,
            managed_by_server: true,
            db_type: DataSourceType::Postgres,
            host: "pg.internal".to_string(),
            port: Some(5432),
            database_name: "prod_ro".to_string(),
            username: "readonly".to_string(),
            secret_ref: Some("server-preset://bank/server_preset_pg".to_string()),
            is_enabled: true,
        });
        let mut local_updated = remote_managed.clone();
        // Simulate local edit that strips the server-managed preset while base matches remote,
        // so `bank_ds:server_preset_pg` is LocalModified (pull_count == 0) and push MUST re-preserve it.
        local_updated.bank.datasources.clear();
        let mut seeded_hashes =
            compute_project_entity_hashes(&remote_managed, true).expect("seeded hashes");
        assert!(seeded_hashes.contains_key("env:local-mock"));
        let prior_local_env_hash = seeded_hashes
            .get("env:local-mock")
            .cloned()
            .expect("prior local env hash");
        // Keep bank matching remote in base so pull_count == 0, while local adds an API.
        local_updated.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "POST".to_string(),
            path: "/local-added".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Local Added".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 201, r#"{"created":true}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, local_updated)
            .await
            .expect("save updated local");
        seeded_hashes.insert("env:local-mock".to_string(), prior_local_env_hash.clone());
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &seeded_hashes)
            .await
            .expect("set seeded hashes");

        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub2");
        let addr2 = listener2.local_addr().expect("addr2");
        let remote_managed_json = serde_json::to_string(&remote_managed).expect("serialize remote");
        let captured_push_body = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_push_body_c = Arc::clone(&captured_push_body);

        let server2 = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 131_072];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp_body = if req_str.starts_with("GET /api/projects/proj-safe/sync/pull") {
                    remote_managed_json.clone()
                } else {
                    if let Some((_, body)) = req_str.split_once("\r\n\r\n") {
                        *captured_push_body_c.lock().await = body.to_string();
                    }
                    r#"{"ok":true}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let mut ws_for_server2 = runtime
            .db()
            .get_workspace(&snap.record.id)
            .await
            .expect("get workspace")
            .expect("workspace exists");
        ws_for_server2.remote_server_url = Some(format!("http://{addr2}"));
        runtime
            .db()
            .upsert_workspace(&ws_for_server2)
            .await
            .expect("rebind remote server URL for case 2");

        let pushed = runtime
            .sync_push_to_server(
                &snap.record.id,
                &format!("http://{addr2}"),
                "proj-safe",
                "server-sync/token",
                false,
            )
            .await
            .expect("sync push succeeds");
        assert!(pushed.pushed);
        assert_eq!(
            pushed.updated_base_hashes.get("env:local-mock"),
            Some(&prior_local_env_hash),
            "prior local env base hash must be preserved when include_local_envs=false"
        );
        server2.await.expect("server2 finished");

        let pushed_json: Value =
            serde_json::from_str(&captured_push_body.lock().await).expect("parse push body");
        let pushed_datasources = pushed_json["project"]["bank"]["datasources"]
            .as_array()
            .expect("datasources array");
        assert!(
            pushed_datasources.iter().any(|ds| {
                ds["key"] == "server_preset_pg" && ds["managed_by_server"] == Value::Bool(true)
            }),
            "server-managed datasource must be preserved in push payload: {pushed_json}"
        );
        let pushed_envs = pushed_json["project"]["environments"]
            .as_array()
            .expect("environments array");
        assert!(
            !pushed_envs.iter().any(|e| e["scope"] == "local"),
            "local envs must be excluded when include_local_envs=false"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn start_mock_server_rejected_after_shutdown() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("shutdown-guard-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "shutdown-guard", "Shutdown Guard", 0)
            .await
            .expect("create workspace");

        runtime.shutdown_all().await;

        let err = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect_err("starting mock after shutdown must fail");
        assert_eq!(err.code, "desktop.runtime_shutdown");
        assert!(runtime.list_mock_statuses().is_empty());
    }

    #[tokio::test]
    async fn save_and_external_reload_preserve_sync_hashes_and_workspace_settings() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("preserve-meta-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "preserve-meta", "Preserve Meta", 0)
            .await
            .expect("create workspace");

        let seeded_hashes =
            compute_project_entity_hashes(&snap.project, true).expect("seed hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &seeded_hashes)
            .await
            .expect("persist sync hashes");
        runtime
            .set_workspace_port_override(&snap.record.id, Some(18999))
            .await
            .expect("set port override");

        // Save project changes — must NOT clobber persisted last_sync_hashes_json or port override.
        let mut updated_project = snap.project.clone();
        updated_project.project.name = "Preserve Meta Updated".to_string();
        let after_save = runtime
            .save_workspace_project(&snap.record.id, updated_project)
            .await
            .expect("save project");
        assert_eq!(after_save.record.name, "Preserve Meta Updated");
        assert_eq!(after_save.record.local_port_override, Some(18999));
        let hashes_after_save = runtime
            .db()
            .get_sync_hashes(&snap.record.id)
            .await
            .expect("hashes after save");
        assert_eq!(hashes_after_save, seeded_hashes);

        // External file edit triggers watcher reload — must also preserve sync hashes & settings.
        let mut reload_rx = runtime.subscribe_workspace_reloads();
        let manifest_path = PathBuf::from(&snap.record.root_path).join("simmock.project.json");
        let raw = fs::read_to_string(&manifest_path).expect("read manifest");
        let modified = raw.replace("Preserve Meta Updated", "Preserve Meta External");
        tokio::time::sleep(Duration::from_millis(650)).await;
        fs::write(&manifest_path, modified).expect("external write");

        let notif = tokio::time::timeout(Duration::from_secs(5), reload_rx.recv())
            .await
            .expect("reload event timeout")
            .expect("reload event");
        assert_eq!(notif.workspace_id, snap.record.id);

        let hashes_after_reload = runtime
            .db()
            .get_sync_hashes(&snap.record.id)
            .await
            .expect("hashes after reload");
        assert_eq!(hashes_after_reload, seeded_hashes);

        let reloaded_snap = runtime
            .get_workspace_snapshot(&snap.record.id)
            .await
            .expect("snapshot after reload");
        assert_eq!(reloaded_snap.record.name, "Preserve Meta External");
        assert_eq!(reloaded_snap.record.local_port_override, Some(18999));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn shutdown_guards_open_create_save_and_save_does_not_resurrect_closed_workspace() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("close-guard-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "close-guard", "Close Guard", 0)
            .await
            .expect("create workspace");

        // Close workspace, then save via workspace_id (resolves from RuntimeDb): must NOT resurrect
        // the closed workspace into open_workspaces without a watcher.
        runtime
            .close_workspace(&snap.record.id)
            .await
            .expect("close workspace");
        let mut edited = snap.project.clone();
        edited.project.name = "Close Guard Saved".to_string();
        let saved = runtime
            .save_workspace_project(&snap.record.id, edited.clone())
            .await
            .expect("save closed workspace");
        assert_eq!(saved.record.name, "Close Guard Saved");

        let listed = runtime.list_workspaces().await.expect("list workspaces");
        let entry = listed
            .iter()
            .find(|w| w.record.id == snap.record.id)
            .expect("workspace listed");
        assert!(
            !entry.is_open,
            "saving a closed workspace must not resurrect it into open_workspaces"
        );

        runtime.shutdown_all().await;

        let err_open = runtime
            .open_workspace(&ws_dir)
            .await
            .expect_err("open after shutdown must fail");
        assert_eq!(err_open.code, "desktop.runtime_shutdown");

        let err_create = runtime
            .create_workspace(&temp.path().join("after-shutdown-ws"), "x", "X", 0)
            .await
            .expect_err("create after shutdown must fail");
        assert_eq!(err_create.code, "desktop.runtime_shutdown");

        let err_save = runtime
            .save_workspace_project(&snap.record.id, edited)
            .await
            .expect_err("save after shutdown must fail");
        assert_eq!(err_save.code, "desktop.runtime_shutdown");
    }

    #[tokio::test]
    async fn remove_workspace_unregisters_stops_mock_and_preserves_disk_files() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("remove-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "remove-test", "Remove Test", 0)
            .await
            .expect("create workspace");
        let ws_id = snap.record.id.clone();

        let status = runtime
            .start_mock_server(&ws_id, Some(0))
            .await
            .expect("start mock server");
        assert!(status.running);
        assert!(runtime.running_mock_port(&ws_id).is_some());

        let removed = runtime
            .remove_workspace(&ws_id)
            .await
            .expect("remove workspace");
        assert!(removed);
        assert!(!runtime
            .remove_workspace(&ws_id)
            .await
            .expect("remove idempotent"));
        assert!(runtime.running_mock_port(&ws_id).is_none());

        let listed = runtime.list_workspaces().await.expect("list workspaces");
        assert!(listed.iter().all(|w| w.record.id != ws_id));

        let actual_root = PathBuf::from(&snap.record.root_path);
        let manifest_path = actual_root.join("simmock.project.json");
        assert!(
            manifest_path.is_file(),
            "remove_workspace must never delete workspace files on disk"
        );

        let reopened = runtime
            .open_workspace(&actual_root)
            .await
            .expect("reopen preserved workspace from disk");
        assert_eq!(reopened.record.project_code, "remove-test");

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn resolve_workspace_root_path_validates_existence() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("reveal-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "reveal-test", "Reveal Test", 0)
            .await
            .expect("create workspace");
        let ws_id = snap.record.id.clone();

        let resolved = runtime
            .resolve_workspace_root_path(&ws_id)
            .await
            .expect("resolve existing workspace dir");
        assert_eq!(resolved, PathBuf::from(&snap.record.root_path));

        let missing_err = runtime
            .resolve_workspace_root_path("non-existent-id")
            .await
            .expect_err("unknown workspace id must fail");
        assert_eq!(missing_err.code, "desktop.not_found");

        std::fs::remove_dir_all(&ws_dir).expect("remove temp workspace dir");
        let deleted_err = runtime
            .resolve_workspace_root_path(&ws_id)
            .await
            .expect_err("deleted workspace dir must fail");
        assert_eq!(deleted_err.code, "desktop.not_found");

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_commit_resolution_pull_commits_disk_and_advances_base_hash() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("sync-commit-pull-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "sync-pull-commit", "Sync Pull Commit", 0)
            .await
            .expect("create workspace");

        let mut base_project = snap.project.clone();
        base_project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/orders".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "List Orders".to_string(),
            description: "initial".to_string(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"ok":true}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, base_project.clone())
            .await
            .expect("save base");

        let base_hashes =
            compute_project_entity_hashes(&base_project, false).expect("base hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &base_hashes)
            .await
            .expect("seed base hashes");

        let mut remote_project = base_project.clone();
        remote_project.apis[0].description = "remote edit".to_string();

        let pre_plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_project, false)
            .await
            .expect("pre plan");
        assert_eq!(pre_plan.pull_count, 1);

        let committed = runtime
            .sync_commit_resolution(SyncResolutionRequest {
                workspace_id: snap.record.id.clone(),
                merged_project: remote_project.clone(),
                remote_project: remote_project.clone(),
                acknowledged_entity_keys: vec!["api:http:GET:/orders".to_string()],
                include_local_envs: false,
                server_url: None,
                project_id: None,
                token_secret_ref: None,
            })
            .await
            .expect("commit pull resolution");
        assert_eq!(committed.project.apis[0].description, "remote edit");

        let clean_plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_project, false)
            .await
            .expect("clean plan");
        assert_eq!(clean_plan.pull_count, 0);
        assert_eq!(clean_plan.conflict_count, 0);
        assert_eq!(clean_plan.push_count, 0);

        let mut local_followup = committed.project.clone();
        local_followup.apis[0].description = "local follow-up".to_string();
        runtime
            .save_workspace_project(&snap.record.id, local_followup)
            .await
            .expect("save local follow-up");

        let post_edit_plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_project, false)
            .await
            .expect("post edit plan");
        assert_eq!(post_edit_plan.push_count, 1);
        assert_eq!(post_edit_plan.conflict_count, 0);
        assert_eq!(post_edit_plan.pull_count, 0);

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_commit_resolution_keep_local_advances_base_hash_for_push_and_catches_later_remote_edit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("sync-commit-keep-local-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "keep-local", "Keep Local", 0)
            .await
            .expect("create workspace");

        runtime
            .vault()
            .set_secret("server-sync", "token", "smp_keep_local_token_123")
            .expect("set token");

        let mut base_project = snap.project.clone();
        base_project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/items".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "List Items".to_string(),
            description: "base".to_string(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"items":[]}"#)],
        });
        runtime
            .save_workspace_project(&snap.record.id, base_project.clone())
            .await
            .expect("save base");

        let base_hashes =
            compute_project_entity_hashes(&base_project, false).expect("base hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &base_hashes)
            .await
            .expect("seed base hashes");

        let mut local_project = base_project.clone();
        local_project.apis[0].description = "local-choice".to_string();
        runtime
            .save_workspace_project(&snap.record.id, local_project.clone())
            .await
            .expect("save local edit");

        let mut remote_h2 = base_project.clone();
        remote_h2.apis[0].description = "remote-H2".to_string();

        let conflict_plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_h2, false)
            .await
            .expect("conflict plan");
        assert_eq!(conflict_plan.conflict_count, 1);

        runtime
            .sync_commit_resolution(SyncResolutionRequest {
                workspace_id: snap.record.id.clone(),
                merged_project: local_project.clone(),
                remote_project: remote_h2.clone(),
                acknowledged_entity_keys: vec!["api:http:GET:/items".to_string()],
                include_local_envs: false,
                server_url: None,
                project_id: None,
                token_secret_ref: None,
            })
            .await
            .expect("commit keep_local resolution");

        // Concurrent remote edit (H4) after committing resolution against H2 MUST still trigger Conflict.
        let mut remote_h4 = base_project.clone();
        remote_h4.apis[0].description = "remote-H4".to_string();
        let h4_plan = runtime
            .compute_sync_plan(&snap.record.id, &remote_h4, false)
            .await
            .expect("h4 plan");
        assert_eq!(h4_plan.conflict_count, 1);

        // Against H2 (no newer remote edit), push succeeds cleanly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("addr");
        let remote_h2_json = serde_json::to_string(&remote_h2).expect("serialize h2");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 65_536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let body = if req_str.starts_with("GET ") {
                    remote_h2_json.clone()
                } else {
                    r#"{"ok":true}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let pushed = runtime
            .sync_push_to_server(
                &snap.record.id,
                &format!("http://{addr}"),
                "proj-keep-local",
                "server-sync/token",
                false,
            )
            .await
            .expect("push after keep_local");
        assert!(pushed.pushed);

        server.await.expect("stub server done");
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_commit_resolution_preserves_remote_server_managed_datasources() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("sync-commit-managed-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "managed-ds", "Managed DS", 0)
            .await
            .expect("create workspace");

        let mut remote_project = snap.project.clone();
        remote_project.bank.datasources.push(DataSourceSpec {
            key: "server_preset_pg".to_string(),
            name: "Server Preset PG".to_string(),
            scope: EnvironmentScope::Server,
            managed_by_server: true,
            db_type: DataSourceType::Postgres,
            host: "pg.internal".to_string(),
            port: Some(5432),
            database_name: "prod_ro".to_string(),
            username: "readonly".to_string(),
            secret_ref: Some("server-preset://bank/server_preset_pg".to_string()),
            is_enabled: true,
        });

        // Client attempts to tamper with and drop the server-managed datasource.
        let mut tampered_merged = snap.project.clone();
        tampered_merged.bank.datasources.push(DataSourceSpec {
            key: "server_preset_pg".to_string(),
            name: "Tampered".to_string(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Postgres,
            host: "evil.local".to_string(),
            port: Some(5432),
            database_name: "evil".to_string(),
            username: "root".to_string(),
            secret_ref: None,
            is_enabled: true,
        });

        let committed = runtime
            .sync_commit_resolution(SyncResolutionRequest {
                workspace_id: snap.record.id.clone(),
                merged_project: tampered_merged,
                remote_project,
                acknowledged_entity_keys: vec!["bank_ds:server_preset_pg".to_string()],
                include_local_envs: false,
                server_url: None,
                project_id: None,
                token_secret_ref: None,
            })
            .await
            .expect("commit resolution preserves managed ds");

        let ds = committed
            .project
            .bank
            .datasources
            .iter()
            .find(|d| d.key == "server_preset_pg")
            .expect("server_preset_pg must exist");
        assert!(ds.managed_by_server);
        assert_eq!(ds.host, "pg.internal");
        assert_eq!(ds.name, "Server Preset PG");

        // When remote removes all managed_by_server datasources, client forged/stale managed copies
        // must also be stripped during commit.
        let mut forged_merged = committed.project.clone();
        forged_merged.bank.datasources.push(DataSourceSpec {
            key: "forged_managed".to_string(),
            name: "Forged Managed".to_string(),
            scope: EnvironmentScope::Server,
            managed_by_server: true,
            db_type: DataSourceType::Mysql,
            host: "forged.local".to_string(),
            port: Some(3306),
            database_name: "db".to_string(),
            username: "root".to_string(),
            secret_ref: None,
            is_enabled: true,
        });
        let stripped = runtime
            .sync_commit_resolution(SyncResolutionRequest {
                workspace_id: snap.record.id.clone(),
                merged_project: forged_merged,
                remote_project: snap.project.clone(),
                acknowledged_entity_keys: vec!["bank_ds:forged_managed".to_string()],
                include_local_envs: false,
                server_url: None,
                project_id: None,
                token_secret_ref: None,
            })
            .await
            .expect("commit resolution strips forged/removed managed ds");
        assert!(
            !stripped
                .project
                .bank
                .datasources
                .iter()
                .any(|d| d.managed_by_server),
            "stale/forged managed_by_server datasources must be stripped when absent remotely"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_commit_resolution_rejects_plaintext_secret_without_mutating_disk_or_hashes() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("sync-commit-secret-guard-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "secret-guard", "Secret Guard", 0)
            .await
            .expect("create workspace");

        let initial_hashes =
            compute_project_entity_hashes(&snap.project, false).expect("initial hashes");
        runtime
            .db()
            .set_sync_hashes(&snap.record.id, &initial_hashes)
            .await
            .expect("seed hashes");

        let mut leaky_merged = snap.project.clone();
        leaky_merged.project.name = "Should Not Persist".to_string();
        leaky_merged.environments[0].variables.push(EnvVariableSpec {
            key: "API_SECRET".to_string(),
            default_value: Some("plaintext-secret-value".to_string()),
            is_secret: true,
            description: String::new(),
        });

        let err = runtime
            .sync_commit_resolution(SyncResolutionRequest {
                workspace_id: snap.record.id.clone(),
                merged_project: leaky_merged,
                remote_project: snap.project.clone(),
                acknowledged_entity_keys: vec!["env:local-mock".to_string()],
                include_local_envs: false,
                server_url: None,
                project_id: None,
                token_secret_ref: None,
            })
            .await
            .expect_err("plaintext secret must be rejected");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");

        let current_snap = runtime
            .get_workspace_snapshot(&snap.record.id)
            .await
            .expect("reload snapshot");
        assert_eq!(current_snap.project.project.name, "Secret Guard");

        let current_hashes = runtime
            .db()
            .get_sync_hashes(&snap.record.id)
            .await
            .expect("reload hashes");
        assert_eq!(current_hashes, initial_hashes);

        runtime.shutdown_all().await;
    }

    fn find_first_template_file(dir: &Path) -> Option<PathBuf> {
        for entry in fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = find_first_template_file(&path) {
                    return Some(found);
                }
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".template."))
            {
                return Some(path);
            }
        }
        None
    }

    #[tokio::test]
    async fn preview_csv_asset_parses_rfc4180_quoted_fields_and_truncates_rows() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("csv-preview-ws");
        let mut snap = runtime
            .create_workspace(&ws_dir, "csv-preview", "CSV Preview", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        let csv_body = "\u{FEFF}id,display_name,note\r\n1,\"Alice, Jr.\",\"quoted \"\"vip\"\"\"\r\n2,Bob,plain\r\n3,Carol,extra\r\n";
        fs::create_dir_all(data_dir.join("datasets")).expect("create datasets dir");
        fs::write(data_dir.join("datasets/users.csv"), csv_body.as_bytes()).expect("write csv");

        snap.project.assets_manifest.push(AssetManifestEntry {
            asset_key: "users_csv".to_string(),
            kind: AssetKind::DatasetCsv,
            relative_path: "datasets/users.csv".to_string(),
            sha256: format!("{:x}", Sha256::digest(csv_body.as_bytes())),
            size_bytes: csv_body.len() as u64,
            mime_type: "text/csv".to_string(),
        });
        runtime
            .save_workspace_project(&snap.record.id, snap.project)
            .await
            .expect("save project with csv manifest");

        let preview = runtime
            .preview_csv_asset(&snap.record.id, "users_csv", Some(2))
            .await
            .expect("preview csv");
        assert_eq!(preview.asset_key, "users_csv");
        assert_eq!(preview.relative_path, "datasets/users.csv");
        assert_eq!(preview.headers, vec!["id", "display_name", "note"]);
        assert_eq!(preview.rows.len(), 2);
        assert_eq!(preview.rows[0], vec!["1", "Alice, Jr.", "quoted \"vip\""]);
        assert_eq!(preview.rows[1], vec!["2", "Bob", "plain"]);
        assert_eq!(preview.total_rows_sampled, 2);
        assert!(preview.truncated);
        assert_eq!(preview.size_bytes, csv_body.len() as u64);

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn preview_csv_asset_rejects_missing_non_csv_and_escaping_paths() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("csv-security-ws");
        let outside_csv = temp.path().join("outside-secret.csv");
        fs::write(&outside_csv, "secret,val\n1,leak\n").expect("write outside csv");

        let mut snap = runtime
            .create_workspace(&ws_dir, "csv-sec", "CSV Security", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        // Non-CSV asset (Proto) must be rejected by preview_csv_asset.
        fs::create_dir_all(data_dir.join("protos")).expect("create protos dir");
        fs::write(data_dir.join("protos/demo.proto"), GREETER_PROTO).expect("write proto");
        snap.project.assets_manifest.push(AssetManifestEntry {
            asset_key: "demo_proto".to_string(),
            kind: AssetKind::Proto,
            relative_path: "protos/demo.proto".to_string(),
            sha256: format!("{:x}", Sha256::digest(GREETER_PROTO.as_bytes())),
            size_bytes: GREETER_PROTO.len() as u64,
            mime_type: "text/plain".to_string(),
        });
        runtime
            .save_workspace_project(&snap.record.id, snap.project)
            .await
            .expect("save proto manifest");

        let missing_err = runtime
            .preview_csv_asset(&snap.record.id, "does_not_exist", None)
            .await
            .expect_err("missing asset must fail");
        assert_eq!(missing_err.code, "desktop.not_found");

        let non_csv_err = runtime
            .preview_csv_asset(&snap.record.id, "demo_proto", None)
            .await
            .expect_err("proto asset must not preview as csv");
        assert_eq!(non_csv_err.code, "desktop.not_found");

        // Traversal path injected directly into open workspace state must be rejected.
        {
            let mut guard = runtime.inner.open_workspaces.write().await;
            let open = guard.get_mut(&snap.record.id).expect("open workspace");
            open.load_result.project.assets_manifest.push(AssetManifestEntry {
                asset_key: "traversal_csv".to_string(),
                kind: AssetKind::DatasetCsv,
                relative_path: "../outside-secret.csv".to_string(),
                sha256: "0".repeat(64),
                size_bytes: 16,
                mime_type: "text/csv".to_string(),
            });
        }
        let traversal_err = runtime
            .preview_csv_asset(&snap.record.id, "traversal_csv", None)
            .await
            .expect_err("traversal relative path must be rejected");
        assert_eq!(traversal_err.code, "desktop.invalid_workspace_path");

        #[cfg(unix)]
        {
            fs::create_dir_all(data_dir.join("datasets")).expect("create datasets dir");
            let link_path = data_dir.join("datasets/escape.csv");
            std::os::unix::fs::symlink(&outside_csv, &link_path).expect("create symlink");
            {
                let mut guard = runtime.inner.open_workspaces.write().await;
                let open = guard.get_mut(&snap.record.id).expect("open workspace");
                open.load_result.project.assets_manifest.push(AssetManifestEntry {
                    asset_key: "symlink_csv".to_string(),
                    kind: AssetKind::DatasetCsv,
                    relative_path: "datasets/escape.csv".to_string(),
                    sha256: "0".repeat(64),
                    size_bytes: 16,
                    mime_type: "text/csv".to_string(),
                });
            }
            let symlink_err = runtime
                .preview_csv_asset(&snap.record.id, "symlink_csv", None)
                .await
                .expect_err("escaping symlink must be rejected");
            assert_eq!(symlink_err.code, "desktop.invalid_workspace_path");
        }

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn save_csv_asset_writes_dataset_suppresses_watcher_and_roundtrips_preview() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("csv-save-ws");
        let mut snap = runtime
            .create_workspace(&ws_dir, "csv-save", "CSV Save", 0)
            .await
            .expect("create workspace");
        let mut reload_rx = runtime.subscribe_workspace_reloads();
        tokio::time::sleep(Duration::from_millis(120)).await;
        while reload_rx.try_recv().is_ok() {}

        let csv_content = "user_id,email\n101,alice@example.com\n102,bob@example.com\n";
        let entry = runtime
            .save_csv_asset(&snap.record.id, "users_csv", "users.csv", csv_content)
            .await
            .expect("save csv asset");

        assert_eq!(entry.asset_key, "users_csv");
        assert_eq!(entry.kind, AssetKind::DatasetCsv);
        assert_eq!(entry.relative_path, "datasets/users.csv");
        assert_eq!(entry.size_bytes, csv_content.len() as u64);
        assert_eq!(entry.mime_type, "text/csv");
        assert_eq!(
            entry.sha256,
            format!("{:x}", Sha256::digest(csv_content.as_bytes()))
        );
        assert_eq!(
            fs::read_to_string(PathBuf::from(&snap.record.root_path).join("datasets/users.csv"))
                .expect("read saved csv"),
            csv_content
        );

        let watcher_event = tokio::time::timeout(Duration::from_millis(260), reload_rx.recv()).await;
        assert!(
            watcher_event.is_err(),
            "save_csv_asset must suppress self-write watcher reload events, got: {watcher_event:?}"
        );

        snap.project.assets_manifest.push(entry);
        runtime
            .save_workspace_project(&snap.record.id, snap.project)
            .await
            .expect("persist manifest");

        let preview = runtime
            .preview_csv_asset(&snap.record.id, "users_csv", None)
            .await
            .expect("roundtrip preview");
        assert_eq!(preview.headers, vec!["user_id", "email"]);
        assert_eq!(
            preview.rows,
            vec![
                vec!["101", "alice@example.com"],
                vec!["102", "bob@example.com"]
            ]
        );
        assert!(!preview.truncated);

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn save_csv_asset_rejects_traversal_oversized_invalid_key_and_shutdown() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("csv-save-guard-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "csv-guard", "CSV Guard", 0)
            .await
            .expect("create workspace");

        let traversal_err = runtime
            .save_csv_asset(&snap.record.id, "evil", "../evil.csv", "a,b\n1,2\n")
            .await
            .expect_err("traversal filename must fail");
        assert_eq!(traversal_err.code, "desktop.invalid_input");

        let bad_ext_err = runtime
            .save_csv_asset(&snap.record.id, "evil", "evil.txt", "a,b\n1,2\n")
            .await
            .expect_err("non-csv extension must fail");
        assert_eq!(bad_ext_err.code, "desktop.invalid_input");

        let bad_key_err = runtime
            .save_csv_asset(&snap.record.id, "../bad", "ok.csv", "a,b\n1,2\n")
            .await
            .expect_err("invalid asset key must fail");
        assert_eq!(bad_key_err.code, "desktop.invalid_input");

        let oversized = "a".repeat(MAX_CSV_ASSET_BYTES + 1);
        let oversized_err = runtime
            .save_csv_asset(&snap.record.id, "big_csv", "big.csv", &oversized)
            .await
            .expect_err("oversized CSV must fail");
        assert_eq!(oversized_err.code, "desktop.invalid_input");

        runtime.shutdown_all().await;

        let shutdown_err = runtime
            .save_csv_asset(&snap.record.id, "after", "after.csv", "a,b\n1,2\n")
            .await
            .expect_err("post-shutdown save must fail");
        assert_eq!(shutdown_err.code, "desktop.runtime_shutdown");
    }

    #[tokio::test]
    async fn preview_csv_asset_handles_multibyte_boundary_and_rejects_malformed_utf8_over_256kib() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("csv-utf8-boundary-ws");
        let mut snap = runtime
            .create_workspace(&ws_dir, "csv-utf8", "CSV UTF8", 0)
            .await
            .expect("create workspace");
        let data_dir = PathBuf::from(&snap.record.root_path);

        fs::create_dir_all(data_dir.join("datasets")).expect("create datasets dir");

        // Build >256 KiB CSV where a 3-byte UTF-8 char ('中', E4 B8 AD) straddles the 256 KiB boundary.
        let mut split_bytes = b"id,label\n".to_vec();
        let row_prefix = b"1,";
        split_bytes.extend_from_slice(row_prefix);
        let pad_len = MAX_CSV_PREVIEW_BYTES - split_bytes.len() - 1;
        split_bytes.extend(std::iter::repeat_n(b'a', pad_len));
        split_bytes.extend_from_slice("中\n2,after\n".as_bytes());
        assert!(split_bytes.len() > MAX_CSV_PREVIEW_BYTES);
        fs::write(data_dir.join("datasets/boundary.csv"), &split_bytes)
            .expect("write boundary csv");

        // Build >256 KiB CSV containing an invalid UTF-8 byte sequence before the boundary.
        let mut malformed_bytes = b"id,label\n1,".to_vec();
        malformed_bytes.push(0xFF);
        malformed_bytes.push(b'\n');
        malformed_bytes.extend(std::iter::repeat_n(b'x', MAX_CSV_PREVIEW_BYTES));
        fs::write(data_dir.join("datasets/malformed.csv"), &malformed_bytes)
            .expect("write malformed csv");

        snap.project.assets_manifest.push(AssetManifestEntry {
            asset_key: "boundary_csv".to_string(),
            kind: AssetKind::DatasetCsv,
            relative_path: "datasets/boundary.csv".to_string(),
            sha256: format!("{:x}", Sha256::digest(&split_bytes)),
            size_bytes: split_bytes.len() as u64,
            mime_type: "text/csv".to_string(),
        });
        snap.project.assets_manifest.push(AssetManifestEntry {
            asset_key: "malformed_csv".to_string(),
            kind: AssetKind::DatasetCsv,
            relative_path: "datasets/malformed.csv".to_string(),
            sha256: format!("{:x}", Sha256::digest(&malformed_bytes)),
            size_bytes: malformed_bytes.len() as u64,
            mime_type: "text/csv".to_string(),
        });
        runtime
            .save_workspace_project(&snap.record.id, snap.project)
            .await
            .expect("save project");

        let preview = runtime
            .preview_csv_asset(&snap.record.id, "boundary_csv", None)
            .await
            .expect("split multibyte boundary must truncate cleanly");
        assert_eq!(preview.headers, vec!["id", "label"]);
        assert!(preview.truncated);

        let err = runtime
            .preview_csv_asset(&snap.record.id, "malformed_csv", None)
            .await
            .expect_err("malformed UTF-8 over 256 KiB must be rejected");
        assert_eq!(err.code, "desktop.invalid_input");

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn save_workspace_requests_persists_indexes_rejects_secrets_and_skips_mock_reload() {
        use crate::workspace_store::{RequestBodyMode, RequestKvItem, SavedRequestSpec};
        use simmock_protocol::WsFrameType;

        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("save-requests-runtime-ws");
        let mut snap = runtime
            .create_workspace(&ws_dir, "save-req", "Save Req WS", 0)
            .await
            .expect("create workspace");

        let mock_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/ping".to_string(),
            match_type: simmock_matcher::MatchType::Exact,
            priority: 10,
            name: "Ping Mock".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ExampleStub {
                name: "ok".to_string(),
                match_headers: BTreeMap::new(),
                match_query: BTreeMap::new(),
                match_body: BTreeMap::new(),
                match_mode: simmock_matcher::MatchMode::All,
                match_path_params: BTreeMap::new(),
                pre_steps: Vec::new(),
                status_code: 200,
                response_headers: BTreeMap::new(),
                response_body: r#"{"pong":true}"#.to_string(),
                response_format: "json".to_string(),
                response_delay: 0,
                delay_strategy: "fixed".to_string(),
                delay_min: 0,
                delay_max: 0,
                asset_delivery: "inline".to_string(),
                is_recorded: false,
                sort_order: 0,
                is_default: true,
                sse_events: None,
                ws_rules: None,
            }],
        };
        snap.project.apis.push(mock_api);
        let snap = runtime
            .save_workspace_project(&snap.record.id, snap.project)
            .await
            .expect("save mock api");

        let started_status = runtime
            .start_mock_server(&snap.record.id, Some(0))
            .await
            .expect("start mock");
        let started_at_before = started_status.started_at_utc.clone();
        let port = started_status.port;

        let req_item = SavedRequestSpec {
            id: "req-billing-1".to_string(),
            name: "Fetch Billing Status".to_string(),
            directory_path: "billing".to_string(),
            sort_order: 1,
            protocol: ProtocolKind::Http,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port}/ping"),
            params: Vec::new(),
            path_params: Vec::new(),
            headers: vec![RequestKvItem {
                key: "Authorization".to_string(),
                value: "Bearer ${vars.TOKEN}".to_string(),
                enabled: true,
                description: String::new(),
            }],
            disabled_auto_headers: Vec::new(),
            body_mode: RequestBodyMode::None,
            body_text: String::new(),
            multipart_fields: Vec::new(),
            binary_file_path: String::new(),
            auth: RequestAuthSpec::default(),
            graphql_query: String::new(),
            graphql_variables: String::new(),
            graphql_operation_name: String::new(),
            grpc_service: String::new(),
            grpc_method: String::new(),
            grpc_call_type: GrpcCallType::Unary,
            grpc_message_json: String::new(),
            grpc_metadata: Vec::new(),
            ws_send_text: String::new(),
            ws_frame_type: WsFrameType::Text,
            assertions: Vec::new(),
            extract_rules: Vec::new(),
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            settings: crate::workspace_store::RequestSettingsSpec::default(),
            description: "Caller request".to_string(),
        };

        let after_req_save = runtime
            .save_workspace_requests(
                &snap.record.id,
                vec![req_item.clone()],
                vec!["billing".to_string()],
            )
            .await
            .expect("save workspace requests");

        assert_eq!(after_req_save.requests, vec![req_item.clone()]);
        assert_eq!(
            after_req_save.request_directories,
            vec!["billing".to_string()]
        );
        assert_eq!(
            after_req_save
                .mock_status
                .as_ref()
                .map(|m| m.started_at_utc.as_str()),
            Some(started_at_before.as_str())
        );

        let search_hits = runtime
            .db()
            .search_entities(&snap.record.id, "Fetch Billing", Some("http"), 20)
            .await
            .expect("search saved request");
        assert!(search_hits
            .iter()
            .any(|h| h.entity_kind == "request" && h.entity_key == "req-billing-1"));

        let debug_res = runtime
            .execute_http(DebugHttpRequest {
                workspace_id: Some(snap.record.id.clone()),
                method: "GET".to_string(),
                url: format!("http://127.0.0.1:{port}/ping"),
                ..DebugHttpRequest::default()
            })
            .await
            .expect("debug execute local mock");
        assert_eq!(debug_res.status, 200);
        assert!(debug_res.body_text.contains("pong"));

        let mut bad_req = req_item.clone();
        bad_req.headers = vec![RequestKvItem {
            key: "Authorization".to_string(),
            value: "Bearer real-plaintext-secret".to_string(),
            enabled: true,
            description: String::new(),
        }];
        let secret_err = runtime
            .save_workspace_requests(&snap.record.id, vec![bad_req], vec!["billing".to_string()])
            .await
            .expect_err("must reject plaintext secret");
        assert_eq!(secret_err.code, "protocol.secret_plaintext_forbidden");

        let reloaded = runtime
            .get_workspace_snapshot(&snap.record.id)
            .await
            .expect("snapshot after rejected save");
        assert_eq!(reloaded.requests, vec![req_item]);

        runtime.shutdown_all().await;
    }

    #[test]
    fn substitute_url_path_params_preserves_ports_and_templates() {
        let mut params = BTreeMap::new();
        params.insert("id".to_string(), "a/b c".to_string());
        params.insert("ver".to_string(), "beta".to_string());

        let url = "https://api.example.com:8443/users/:id/items/{ver}?tab=1#top";
        assert_eq!(
            substitute_url_path_params(url, &params),
            "https://api.example.com:8443/users/a%2Fb%20c/items/beta?tab=1#top"
        );
        let tpl_url = "${vars.base_url}/users/:id";
        assert_eq!(
            substitute_url_path_params(tpl_url, &params),
            "${vars.base_url}/users/a%2Fb%20c"
        );
    }

    #[test]
    fn apply_auto_default_headers_respects_disabled_and_case_insensitive_override() {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/custom+json".to_string());
        apply_auto_default_headers(
            &mut headers,
            &["cache-control".to_string(), "SIMMOCK-REQUEST-ID".to_string()],
            true,
            Some("application/json"),
        );

        assert_eq!(headers.get("content-type").map(String::as_str), Some("application/custom+json"));
        assert!(!headers.contains_key("Content-Type"));
        assert!(!headers.contains_key("Cache-Control"));
        assert!(!headers.contains_key("SimMock-Request-Id"));
        assert_eq!(headers.get("User-Agent").map(String::as_str), Some("MengDeck/1.0.0"));
        assert_eq!(headers.get("Accept-Encoding").map(String::as_str), Some("gzip, deflate, br"));
        assert_eq!(headers.get("Accept").map(String::as_str), Some("*/*"));
    }

    #[tokio::test]
    async fn execute_http_supports_multipart_binary_auth_cancel_extract_and_scrubbed_history() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let temp = tempfile::tempdir().expect("tempdir");
        let db = RuntimeDb::open(&temp.path().join("runtime.db"))
            .await
            .expect("open db");
        let vault = KeyringVault::encrypted_only(temp.path().to_path_buf());
        let runtime = DesktopHostRuntime::new(db, vault).expect("create runtime");

        let upload_file = temp.path().join("sample.txt");
        std::fs::write(&upload_file, "hello-upload").expect("write upload file");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut collected = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut content_len = 0usize;
                    let mut header_end: Option<usize> = None;
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        collected.extend_from_slice(&tmp[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = collected.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let hdr_str = String::from_utf8_lossy(&collected[..pos]);
                                for line in hdr_str.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if collected.len() >= end + content_len {
                                break;
                            }
                        }
                    }
                    let raw = String::from_utf8_lossy(&collected).to_string();
                    if raw.contains("GET /slow ") {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    }
                    if raw.contains("GET /image ") {
                        let png_bytes: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            png_bytes.len()
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        let _ = sock.write_all(png_bytes).await;
                        return;
                    }
                    let body = serde_json::json!({
                        "token": "tok_extracted_123",
                        "echo_has_multipart": raw.to_ascii_lowercase().contains("multipart/form-data"),
                        "echo_has_file": raw.contains("hello-upload"),
                        "echo_has_auth": raw.to_ascii_lowercase().contains("authorization: bearer"),
                        "echo_has_ua": raw.to_ascii_lowercase().contains("user-agent: mengdeck/1.0.0"),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Req: req-xyz\r\nSet-Cookie: sid=s123; Path=/\r\nSet-Cookie: lang=zh; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 1. Multipart + Auth + auto headers + cookies + history scrubbing
        let mp_res = runtime
            .execute_http(DebugHttpRequest {
                method: "POST".to_string(),
                url: format!("http://{addr}/upload"),
                body_mode: Some(RequestBodyMode::Multipart),
                multipart_fields: vec![
                    MultipartFieldSpec {
                        key: "note".to_string(),
                        field_type: MultipartFieldKind::Text,
                        value: "demo".to_string(),
                        ..Default::default()
                    },
                    MultipartFieldSpec {
                        key: "file".to_string(),
                        field_type: MultipartFieldKind::File,
                        file_path: upload_file.to_string_lossy().to_string(),
                        ..Default::default()
                    },
                ],
                auth: Some(RequestAuthSpec {
                    kind: RequestAuthKind::Bearer,
                    token: "super-secret-token-xyz".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .expect("multipart execute succeeds");

        let json_body = mp_res.body_json.expect("json body");
        assert!(
            mp_res.body_base64.is_none(),
            "UTF-8 JSON response must not allocate redundant body_base64"
        );
        assert_eq!(json_body["echo_has_multipart"], true);
        assert_eq!(json_body["echo_has_file"], true);
        assert_eq!(json_body["echo_has_auth"], true);
        assert_eq!(json_body["echo_has_ua"], true);
        assert_eq!(mp_res.set_cookies.len(), 2);
        assert_eq!(
            mp_res.resolved_request.headers.get("Authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        let history = runtime
            .query_debug_history(DebugHistoryQuery::default())
            .await
            .expect("query history");
        assert_eq!(history.len(), 1);
        assert!(!history[0].request_snapshot_json.contains("super-secret-token-xyz"));

        // 2. Binary upload
        let bin_res = runtime
            .execute_http(DebugHttpRequest {
                method: "PUT".to_string(),
                url: format!("http://{addr}/binary"),
                body_mode: Some(RequestBodyMode::Binary),
                binary_file_path: Some(upload_file.to_string_lossy().to_string()),
                ..Default::default()
            })
            .await
            .expect("binary execute succeeds");
        assert_eq!(bin_res.body_json.unwrap()["echo_has_file"], true);
        assert!(bin_res.body_base64.is_none());

        // 2b. Binary image response retains body_base64 for preview/download
        let img_res = runtime
            .execute_http(DebugHttpRequest {
                method: "GET".to_string(),
                url: format!("http://{addr}/image"),
                ..Default::default()
            })
            .await
            .expect("image execute succeeds");
        assert!(
            img_res.body_base64.is_some(),
            "Binary image response must retain body_base64"
        );

        // 3. Missing file error
        let missing_err = runtime
            .execute_http(DebugHttpRequest {
                method: "PUT".to_string(),
                url: format!("http://{addr}/binary"),
                body_mode: Some(RequestBodyMode::Binary),
                binary_file_path: Some(temp.path().join("nope.bin").to_string_lossy().to_string()),
                ..Default::default()
            })
            .await
            .expect_err("missing binary file must fail");
        assert_eq!(missing_err.code, "debug.file_not_readable");

        // 4. Cancel in-flight request
        let rt_bg = runtime.clone();
        let req_id = "cancel-me-1".to_string();
        let slow_handle = tokio::spawn(async move {
            rt_bg
                .execute_http(DebugHttpRequest {
                    request_id: Some("cancel-me-1".to_string()),
                    method: "GET".to_string(),
                    url: format!("http://{addr}/slow"),
                    timeout_ms: Some(10_000),
                    ..Default::default()
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(runtime.cancel_debug_request(&req_id));
        assert!(!runtime.cancel_debug_request(&req_id));
        let cancel_err = slow_handle.await.expect("join").expect_err("must cancel");
        assert_eq!(cancel_err.code, "debug.cancelled");

        // 5. Extract value helpers
        assert_eq!(
            extract_value_from_response(
                "body:$.token",
                &Some(serde_json::json!({"token": "abc"})),
                &BTreeMap::new(),
                &[],
            )
            .unwrap(),
            "abc"
        );
        assert_eq!(
            extract_value_from_response(
                "header:X-Req",
                &None,
                &BTreeMap::from([("x-req".to_string(), "req-xyz".to_string())]),
                &[],
            )
            .unwrap(),
            "req-xyz"
        );
        assert_eq!(
            extract_value_from_response(
                "cookie:sid",
                &None,
                &BTreeMap::new(),
                &["sid=s123; Path=/".to_string()],
            )
            .unwrap(),
            "s123"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn execute_sse_unlimited_stream_cancels_via_request_id_and_preserves_events() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let temp = tempfile::tempdir().expect("tempdir");
        let db = RuntimeDb::open(&temp.path().join("runtime.db"))
            .await
            .expect("open db");
        let vault = KeyringVault::encrypted_only(temp.path().to_path_buf());
        let runtime = DesktopHostRuntime::new(db, vault).expect("create runtime");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: live-sse-1\n\n",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let (ev_tx, mut ev_rx) = mpsc::channel::<SseReceivedEvent>(8);
        let rt_bg = runtime.clone();
        let sse_task = tokio::spawn(async move {
            rt_bg
                .execute_sse(
                    DebugSseRequest {
                        request_id: Some("sse-cancel-test-1".to_string()),
                        url: format!("http://{addr}/stream"),
                        timeout_ms: Some(1_000),
                        unlimited_stream: true,
                        ..DebugSseRequest::default()
                    },
                    move |ev| {
                        let _ = ev_tx.try_send(ev);
                    },
                )
                .await
        });

        let first = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("first SSE event arrives")
            .expect("channel open");
        assert_eq!(first.data, "live-sse-1");

        assert!(runtime.cancel_debug_request("sse-cancel-test-1"));
        let res = tokio::time::timeout(Duration::from_secs(2), sse_task)
            .await
            .expect("SSE cancel returns promptly")
            .expect("task joins")
            .expect("cancelled SSE returns Ok");
        assert!(res.cancelled);
        assert!(!res.timed_out);
        assert_eq!(res.events.len(), 1);
        assert_eq!(res.events[0].data, "live-sse-1");

        runtime.shutdown_all().await;
    }

    #[test]
    fn build_expanded_tpl_ctx_and_map_render_expand_vars_and_dynamic_keys() {
        let mut engine = TemplateEngine::new();
        let mut raw_vars = BTreeMap::new();
        raw_vars.insert("base".to_string(), json!("desk"));
        raw_vars.insert("token".to_string(), json!("${vars.base}-99"));
        raw_vars.insert("hdr_name".to_string(), json!("Custom"));

        let expanded = build_expanded_tpl_ctx(&mut engine, &raw_vars).expect("expand vars");
        assert_eq!(expanded["vars"]["token"], json!("desk-99"));

        let mut headers = BTreeMap::new();
        headers.insert(
            "X-${vars.hdr_name}".to_string(),
            "Bearer ${vars.token}".to_string(),
        );
        let rendered =
            render_template_map_if_needed(&mut engine, &headers, &expanded).expect("render map");
        assert_eq!(
            rendered.get("X-Custom").map(String::as_str),
            Some("Bearer desk-99")
        );

        let mut cycle_vars = BTreeMap::new();
        cycle_vars.insert("a".to_string(), json!("${vars.b}"));
        cycle_vars.insert("b".to_string(), json!("${vars.a}"));
        let err = build_expanded_tpl_ctx(&mut engine, &cycle_vars).expect_err("cycle fails");
        assert_eq!(err.code, "template.var_cycle_detected");

        let mut ns_vars = BTreeMap::new();
        ns_vars.insert("token".to_string(), json!("tok-42"));
        ns_vars.insert("global".to_string(), json!({ "token": "tok-42" }));
        ns_vars.insert("orders".to_string(), json!({ "order_id": "ord-9" }));
        let mut ns_env = serde_json::Map::new();
        ns_env.insert("BASE_URL".to_string(), json!("http://127.0.0.1:9000"));
        let ns_ctx = build_expanded_tpl_ctx_with_env(&mut engine, &ns_vars, &ns_env)
            .expect("expand ns vars and env");
        assert_eq!(
            engine.render_text("${vars.global.token}", &ns_ctx).unwrap(),
            "tok-42"
        );
        assert_eq!(
            engine.render_text("${vars.token}", &ns_ctx).unwrap(),
            "tok-42"
        );
        assert_eq!(
            engine
                .render_text("${default(vars.global.missing, 'fallback')}", &ns_ctx)
                .unwrap(),
            "fallback"
        );
        assert_eq!(
            engine
                .render_text("${vars.orders.order_id}", &ns_ctx)
                .unwrap(),
            "ord-9"
        );
        assert_eq!(
            engine.render_text("${env.BASE_URL}", &ns_ctx).unwrap(),
            "http://127.0.0.1:9000"
        );

        let mut bad_headers = BTreeMap::new();
        bad_headers.insert("${request.method}".to_string(), "123".to_string());
        let hdr_err = render_template_map_if_needed(&mut engine, &bad_headers, &ns_ctx)
            .expect_err("request.method in outbound header key must fail");
        assert_eq!(hdr_err.code, "template.undefined_variable");
        assert!(hdr_err.message_zh.contains("请求头键名"), "zh={}", hdr_err.message_zh);
        assert!(hdr_err.message_zh.contains("`request.method`"), "zh={}", hdr_err.message_zh);
        assert!(hdr_err.message_zh.contains("request.*"), "zh={}", hdr_err.message_zh);
    }

    #[tokio::test]
    async fn workspace_named_folder_dedups_open_reuses_and_handles_multi_workspace() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("workspaces");
        fs::create_dir_all(&ws_dir).expect("mkdir ws_dir");

        // 1. Create under parent directory -> only `Container Demo` created in parent root
        let created = runtime
            .create_workspace(&ws_dir, "container-demo", "Container Demo", 0)
            .await
            .expect("create named workspace");
        let expected_data_dir =
            fs::canonicalize(ws_dir.join("Container Demo")).expect("canon data dir");
        assert_eq!(PathBuf::from(&created.record.root_path), expected_data_dir);

        let entries: Vec<String> = fs::read_dir(&ws_dir)
            .expect("read parent dir")
            .map(|e| e.expect("dir entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["Container Demo".to_string()]);
        assert!(expected_data_dir.join("simmock.project.json").is_file());
        assert!(expected_data_dir.join(".gitignore").is_file());

        // 2. Single workspace: opening via parent or named dir returns the exact same record without dupes
        let opened_parent = runtime
            .open_workspace(&ws_dir)
            .await
            .expect("open via parent");
        let opened_data = runtime
            .open_workspace(&expected_data_dir)
            .await
            .expect("open via named folder");
        assert_eq!(opened_parent.record.id, created.record.id);
        assert_eq!(opened_data.record.id, created.record.id);
        assert_eq!(runtime.list_workspaces().await.expect("list").len(), 1);

        // 3. Re-creating same workspace name fails without overwriting manifest
        let manifest_path = expected_data_dir.join("simmock.project.json");
        let before_manifest = fs::read_to_string(&manifest_path).expect("read manifest before");
        let dup_err = runtime
            .create_workspace(&ws_dir, "overwrite", "Container Demo", 9999)
            .await
            .expect_err("re-create must fail");
        assert_eq!(dup_err.code, "desktop.workspace_already_exists");
        assert_eq!(
            fs::read_to_string(&manifest_path).expect("read manifest after"),
            before_manifest
        );

        // 4. Creating a second workspace under the same parent succeeds; opening parent becomes ambiguous
        let second = runtime
            .create_workspace(&ws_dir, "second-service", "Second Service", 0)
            .await
            .expect("create second workspace in same parent");
        let expected_second_dir =
            fs::canonicalize(ws_dir.join("Second Service")).expect("canon second dir");
        assert_eq!(PathBuf::from(&second.record.root_path), expected_second_dir);
        let ambig_err = runtime
            .open_workspace(&ws_dir)
            .await
            .expect_err("opening parent with two workspaces must be ambiguous");
        assert_eq!(ambig_err.code, "desktop.workspace_selection_ambiguous");
        assert_eq!(
            runtime
                .open_workspace(&expected_second_dir)
                .await
                .expect("open second workspace directly")
                .record
                .id,
            second.record.id
        );

        // 5. Pre-existing empty same-named subdir is reused without nesting
        let reuse_parent = temp.path().join("reuse-empty");
        let reuse_data = reuse_parent.join("Reuse Empty");
        fs::create_dir_all(&reuse_data).expect("mkdir reuse_data");
        let reused = runtime
            .create_workspace(&reuse_parent, "reuse-empty", "Reuse Empty", 0)
            .await
            .expect("reuse empty named folder");
        let expected_reuse_data = fs::canonicalize(&reuse_data).expect("canon reuse_data");
        assert_eq!(PathBuf::from(&reused.record.root_path), expected_reuse_data);
        assert!(!reuse_data.join("Reuse Empty").exists());

        // 6. Passing a directory already named after the workspace also does not nest
        let direct_data = temp.path().join("direct-parent").join("Direct Data");
        fs::create_dir_all(&direct_data).expect("mkdir direct_data");
        let direct = runtime
            .create_workspace(&direct_data, "direct-data", "Direct Data", 0)
            .await
            .expect("create directly inside named folder");
        let expected_direct_data = fs::canonicalize(&direct_data).expect("canon direct_data");
        assert_eq!(PathBuf::from(&direct.record.root_path), expected_direct_data);
        assert!(!direct_data.join("Direct Data").exists());

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn inspect_workspace_folder_reports_existing_workspace_and_keeps_parent_empty() {
        let (temp, runtime) = setup_runtime().await;
        let parent_dir = temp.path().join("parent-workspaces");
        fs::create_dir_all(&parent_dir).expect("mkdir parent_dir");

        let created = runtime
            .create_workspace(&parent_dir, "billing-api", "Billing API", 9321)
            .await
            .expect("create billing workspace");
        let actual_dir = PathBuf::from(&created.record.root_path);

        let child_inspection = runtime
            .inspect_workspace_folder(&actual_dir)
            .await
            .expect("inspect workspace folder");
        assert_eq!(
            child_inspection.status,
            workspace_store::WorkspaceFolderInspectStatus::ExistingWorkspace
        );
        assert_eq!(PathBuf::from(&child_inspection.resolved_path), actual_dir);
        assert_eq!(child_inspection.project_code.as_deref(), Some("billing-api"));
        assert_eq!(child_inspection.name.as_deref(), Some("Billing API"));
        assert_eq!(child_inspection.default_port, Some(9321));

        let parent_inspection = runtime
            .inspect_workspace_folder(&parent_dir)
            .await
            .expect("inspect parent folder");
        assert_eq!(
            parent_inspection.status,
            workspace_store::WorkspaceFolderInspectStatus::EmptyOrNew
        );
        assert!(parent_inspection.project_code.is_none());

        runtime.shutdown_all().await;
    }

    #[test]
    fn maybe_rewrite_mock_not_running_error_matches_local_mock_port_only() {
        let refused = || {
            DesktopHostError::new(
                "runner.connect_failed",
                "网络连接失败：TCP 连接 `127.0.0.1:9000` 失败: Connection refused (os error 61)",
                "Network connection failed: TCP connect to `127.0.0.1:9000` failed: Connection refused (os error 61)",
            )
        };

        for target in [
            "http://127.0.0.1:9000/api/items",
            "http://localhost:9000/api/items",
            "ws://[::1]:9000/ws",
            "127.0.0.1:9000",
        ] {
            let rewritten =
                maybe_rewrite_mock_not_running_error(refused(), target, Some(9000), None);
            assert_eq!(rewritten.code, "desktop.mock_not_running", "target={target}");
            assert!(rewritten.message_zh.contains("127.0.0.1:9000"));
            assert!(rewritten.message_en.contains("127.0.0.1:9000"));
        }

        // Different port -> unchanged
        let diff_port = maybe_rewrite_mock_not_running_error(
            refused(),
            "http://127.0.0.1:8080/api",
            Some(9000),
            None,
        );
        assert_eq!(diff_port.code, "runner.connect_failed");

        // External host with same port -> unchanged
        let external = maybe_rewrite_mock_not_running_error(
            refused(),
            "http://example.com:9000/api",
            Some(9000),
            None,
        );
        assert_eq!(external.code, "runner.connect_failed");

        // Mock already running -> unchanged
        let already_running = maybe_rewrite_mock_not_running_error(
            refused(),
            "http://127.0.0.1:9000/api",
            Some(9000),
            Some(9000),
        );
        assert_eq!(already_running.code, "runner.connect_failed");

        // Non-refused error (timeout/TLS) -> unchanged
        let tls_err = DesktopHostError::new(
            "runner.connect_failed",
            "网络连接失败：TLS 握手失败",
            "Network connection failed: TLS handshake failed",
        );
        let unchanged_tls = maybe_rewrite_mock_not_running_error(
            tls_err,
            "http://127.0.0.1:9000/api",
            Some(9000),
            None,
        );
        assert_eq!(unchanged_tls.code, "runner.connect_failed");
    }

    async fn setup_runtime_with_storage() -> (TempDir, DesktopHostRuntime, PathBuf) {
        let dir = TempDir::new().expect("create tempdir");
        let db = RuntimeDb::open(&dir.path().join("app-data").join("runtime.db"))
            .await
            .expect("open runtime db");
        let vault = KeyringVault::encrypted_only(dir.path().join("app-data").join("vault"));
        let docs_dir = dir.path().join("docs");
        let home_dir = dir.path().join("home");
        fs::create_dir_all(&docs_dir).expect("mkdir docs");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        let storage_mgr = crate::storage_manager::StorageManager::with_default_dirs(
            Some(docs_dir.clone()),
            Some(home_dir),
        );
        let runtime =
            DesktopHostRuntime::with_storage_manager(db, vault, storage_mgr, 80)
                .expect("create host runtime with storage manager");
        let status = runtime
            .storage_get_status()
            .await
            .expect("init storage status");
        assert!(status.initialized);
        (dir, runtime, PathBuf::from(status.root))
    }

    fn pick_free_local_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        listener.local_addr().expect("local addr").port()
    }

    #[allow(clippy::too_many_arguments)]
    fn write_simple_http_mock_project(
        storage_root: &Path,
        rel_dir: &str,
        code: &str,
        base_path: &str,
        api_path: &str,
        response_body: &str,
        standalone_port: Option<u16>,
        standalone_keep_prefix: bool,
    ) -> PathBuf {
        let project_root = storage_root.join(rel_dir);
        let mut project = workspace_store::create_default_project(code, code, 9000);
        project.project.code = code.to_string();
        project.project.base_path = base_path.to_string();
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: api_path.to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: format!("{code} ping"),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, response_body)],
        });
        workspace_store::save_workspace_with_options(
            &project_root,
            &project,
            standalone_port,
            standalone_keep_prefix,
            None,
            false,
        )
        .expect("save mock project");
        project_root
    }

    #[tokio::test]
    async fn unified_gateway_routes_multiple_projects_and_isolates_toggle_and_duplicate_codes() {
        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let proj_a = runtime
            .mock_project_create("proj_a", "Project A", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_a");
        let proj_b = runtime
            .mock_project_create("proj_b", "Project B", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_b");

        write_simple_http_mock_project(
            &storage_root,
            &proj_a.record.relative_path,
            "proj_a",
            "/api",
            "/ping",
            r#"{"project":"a"}"#,
            None,
            true,
        );
        write_simple_http_mock_project(
            &storage_root,
            &proj_b.record.relative_path,
            "proj_b",
            "/api",
            "/ping",
            r#"{"project":"b"}"#,
            None,
            true,
        );

        let port_zero_err = runtime
            .gateway_set_port(0)
            .await
            .expect_err("gateway port 0 must be rejected");
        assert_eq!(port_zero_err.code, "desktop.invalid_input");

        let gw = runtime
            .gateway_start(Some(0))
            .await
            .expect("start unified gateway on ephemeral port");
        let gw_port = gw.bound_port.expect("bound port");
        assert!(gw.running);
        assert_eq!(gw.mounted_projects, vec!["proj_a".to_string(), "proj_b".to_string()]);

        let client = reqwest::Client::new();
        let res_a = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_a/api/ping"))
            .send()
            .await
            .expect("hit proj_a");
        assert_eq!(res_a.status(), 200);
        assert_eq!(
            res_a.json::<Value>().await.unwrap(),
            json!({ "project": "a" })
        );

        let res_b = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_b/api/ping"))
            .send()
            .await
            .expect("hit proj_b");
        assert_eq!(res_b.status(), 200);
        assert_eq!(
            res_b.json::<Value>().await.unwrap(),
            json!({ "project": "b" })
        );

        // Toggle B off -> B returns 404, A remains 200 uninterrupted.
        let toggled_b = runtime
            .mock_project_toggle_gateway(&proj_b.record.id, false)
            .await
            .expect("toggle proj_b off");
        assert!(!toggled_b.record.enabled);
        assert!(!toggled_b.mounted_on_gateway);

        let res_b_after = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_b/api/ping"))
            .send()
            .await
            .expect("hit disabled proj_b");
        assert_eq!(res_b_after.status(), 404);

        let res_a_after = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_a/api/ping"))
            .send()
            .await
            .expect("hit proj_a after B toggled off");
        assert_eq!(res_a_after.status(), 200);

        // Duplicate project_code conflict rejected cleanly without clobbering proj_a.
        let dup_dir = write_simple_http_mock_project(
            &storage_root,
            "projects/proj_a_dup",
            "proj_a",
            "/api",
            "/ping",
            r#"{"project":"dup"}"#,
            None,
            true,
        );
        let dup_rec = runtime
            .db()
            .upsert_mock_project(&crate::runtime_db::MockProjectRecord {
                id: "dup-proj-a".to_string(),
                project_code: "proj_a".to_string(),
                name: "Duplicate A".to_string(),
                relative_path: "projects/proj_a_dup".to_string(),
                storage_root: String::new(),
                local_route_slug: "proj_a_dup".to_string(),
                enabled: false,
                standalone_port: None,
                standalone_keep_prefix: true,
                sort_order: 0,
                remote_server_url: None,
                remote_project_id: None,
                last_sync_hashes_json: "{}".to_string(),
                updated_at: String::new(),
            })
            .await
            .expect("register disabled dup project");
        assert!(dup_dir.is_dir());

        let toggled_dup = runtime
            .mock_project_toggle_gateway(&dup_rec.id, true)
            .await
            .expect("duplicate project_code must coexist via distinct local_route_slug");
        assert!(toggled_dup.mounted_on_gateway);
        assert_eq!(toggled_dup.record.local_route_slug, "proj_a_dup");

        let res_a_still = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_a/api/ping"))
            .send()
            .await
            .expect("proj_a still responds");
        assert_eq!(res_a_still.status(), 200);
        assert_eq!(
            res_a_still.json::<Value>().await.unwrap(),
            json!({ "project": "a" })
        );

        let res_dup = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_a_dup/api/ping"))
            .send()
            .await
            .expect("proj_a_dup responds independently");
        assert_eq!(res_dup.status(), 200);
        assert_eq!(
            res_dup.json::<Value>().await.unwrap(),
            json!({ "project": "dup" })
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn standalone_port_prefix_toggle_preserves_base_path_and_isolates_conflicts() {
        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let proj_a = runtime
            .mock_project_create("proj_a", "Project A", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_a");
        let proj_b = runtime
            .mock_project_create("proj_b", "Project B", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_b");

        let proj_a_root = write_simple_http_mock_project(
            &storage_root,
            &proj_a.record.relative_path,
            "proj_a",
            "/api",
            "/ping",
            r#"{"from":"proj_a"}"#,
            None,
            true,
        );
        write_simple_http_mock_project(
            &storage_root,
            &proj_b.record.relative_path,
            "proj_b",
            "/api",
            "/ping",
            r#"{"from":"proj_b"}"#,
            None,
            true,
        );

        let gw = runtime
            .gateway_start(Some(0))
            .await
            .expect("start unified gateway");
        let gw_port = gw.bound_port.expect("gw bound port");

        // Port 0 rejected for standalone listener.
        let zero_err = runtime
            .mock_project_set_standalone(&proj_a.record.id, Some(0), false)
            .await
            .expect_err("standalone port 0 must fail");
        assert_eq!(zero_err.code, "desktop.invalid_input");

        let standalone_port = pick_free_local_port();
        let updated = runtime
            .mock_project_set_standalone(&proj_a.record.id, Some(standalone_port), false)
            .await
            .expect("bind standalone port with keep_prefix = false");
        assert_eq!(updated.record.standalone_port, Some(standalone_port));
        assert!(!updated.record.standalone_keep_prefix);
        assert_eq!(updated.standalone_bound_port, Some(standalone_port));

        // Verify disk contract preserves pure relative ApiSpec.path and standalone options.
        let reloaded = workspace_store::load_workspace(&proj_a_root).expect("load proj_a");
        assert_eq!(reloaded.standalone_port, Some(standalone_port));
        assert!(!reloaded.standalone_keep_prefix);
        assert_eq!(reloaded.project.apis[0].path, "/ping");

        let client = reqwest::Client::new();
        // keep_prefix = false strips ONLY /mock/proj_a while preserving project.base_path (/api).
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!(
                    "http://127.0.0.1:{standalone_port}/mock/proj_a/api/ping"
                ))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{standalone_port}/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            client
                .get(format!(
                    "http://127.0.0.1:{standalone_port}/mock/proj_a_extra/api/ping"
                ))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // Switch same port to keep_prefix = true -> requires /mock/proj_a prefix.
        let kept = runtime
            .mock_project_set_standalone(&proj_a.record.id, Some(standalone_port), true)
            .await
            .expect("switch standalone listener to keep_prefix = true");
        assert!(kept.record.standalone_keep_prefix);
        assert_eq!(
            client
                .get(format!(
                    "http://127.0.0.1:{standalone_port}/mock/proj_a/api/ping"
                ))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // External port conflict isolates proj_b without interrupting unified gateway or proj_a.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupy port");
        let occupied_port = occupied.local_addr().unwrap().port();
        let conflict_err = runtime
            .mock_project_set_standalone(&proj_b.record.id, Some(occupied_port), false)
            .await
            .expect_err("occupied standalone port must return conflict error");
        assert_eq!(conflict_err.code, "desktop.port_in_use");
        assert!(conflict_err.message_zh.contains(&occupied_port.to_string()));
        drop(occupied);

        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{gw_port}/mock/proj_a/api/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!(
                    "http://127.0.0.1:{standalone_port}/mock/proj_a/api/ping"
                ))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // WorkspaceSnapshot & OpenWorkspaceStateSnapshot expose real standalone_port / keep_prefix.
        let open_snap = runtime
            .open_workspace(&proj_a_root)
            .await
            .expect("open proj_a");
        assert_eq!(open_snap.standalone_port, Some(standalone_port));
        assert!(open_snap.standalone_keep_prefix);

        let loaded_state = runtime
            .get_or_load_open_workspace(&open_snap.record.id)
            .await
            .expect("reload open workspace state");
        assert_eq!(loaded_state.load_result.standalone_port, Some(standalone_port));
        assert!(loaded_state.load_result.standalone_keep_prefix);

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn dual_domain_isolation_and_personal_crud_protect_global_and_secrets() {
        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        // Save a personal-only bank set containing a marker value.
        runtime
            .personal_bank_set_save(simmock_protocol::BankVariableSetSpec {
                slug: "personal_only".to_string(),
                name: "Personal Only".to_string(),
                description: String::new(),
                is_builtin: false,
                variables: vec![simmock_protocol::BankVariableSpec {
                    key: "secret_name".to_string(),
                    name: "secret_name".to_string(),
                    value: Some("PERSONAL-ONLY-VALUE".to_string()),
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                }],
                operations: Vec::new(),
            })
            .await
            .expect("save personal_only set");

        // Built-in global set cannot be deleted.
        let del_global = runtime
            .personal_bank_set_delete("global")
            .await
            .expect_err("deleting global set must fail");
        assert_eq!(del_global.code, "desktop.builtin_bank_set_protected");

        // Plaintext smp_ token rejected in personal bank set.
        let bad_set = runtime
            .personal_bank_set_save(simmock_protocol::BankVariableSetSpec {
                slug: "leak".to_string(),
                name: "Leak".to_string(),
                description: String::new(),
                is_builtin: false,
                variables: vec![simmock_protocol::BankVariableSpec {
                    key: "tok".to_string(),
                    name: "tok".to_string(),
                    value: Some("smp_0123456789abcdef0123456789".to_string()),
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                }],
                operations: Vec::new(),
            })
            .await
            .expect_err("smp_ token in personal bank set must be rejected");
        assert_eq!(bad_set.code, "protocol.secret_plaintext_forbidden");

        // Personal env CRUD works and stays under <storage_root>/environments/.
        runtime
            .personal_env_save(EnvironmentSpec {
                slug: "dev".to_string(),
                name: "Dev".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "API_HOST".to_string(),
                    default_value: Some("http://127.0.0.1:9000".to_string()),
                    is_secret: false,
                    description: String::new(),
                }],
            })
            .await
            .expect("save personal env");
        assert!(storage_root.join("environments/dev.env.json").is_file());
        assert_eq!(runtime.personal_env_list().await.unwrap().environments.len(), 2);

        // Personal request CRUD preserves pre_steps / post_steps under <storage_root>/requests/.
        let req = SavedRequestSpec {
            id: "req-1".to_string(),
            name: "Get Profile".to_string(),
            directory_path: "auth".to_string(),
            sort_order: 0,
            protocol: ProtocolKind::Http,
            method: "GET".to_string(),
            url: "${env.API_HOST}/profile".to_string(),
            params: Vec::new(),
            path_params: Vec::new(),
            headers: Vec::new(),
            disabled_auto_headers: Vec::new(),
            body_mode: RequestBodyMode::None,
            body_text: String::new(),
            multipart_fields: Vec::new(),
            binary_file_path: String::new(),
            auth: RequestAuthSpec::default(),
            graphql_query: String::new(),
            graphql_variables: String::new(),
            graphql_operation_name: String::new(),
            grpc_service: String::new(),
            grpc_method: String::new(),
            grpc_call_type: GrpcCallType::Unary,
            grpc_message_json: String::new(),
            grpc_metadata: Vec::new(),
            ws_send_text: String::new(),
            ws_frame_type: WsFrameType::Text,
            assertions: Vec::new(),
            extract_rules: Vec::new(),
            pre_steps: vec![ScenarioStepSpec {
                id: "pre-1".to_string(),
                kind: ScenarioStepKind::SetVar,
                api_key: None,
                operation_key: None,
                override_body: None,
                var_name: Some("tmp".to_string()),
                value: Some(json!("ok")),
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
                target_set_slug: Some("personal_only".to_string()),
                operation_set_slug: None,
            }],
            post_steps: Vec::new(),
            settings: crate::workspace_store::RequestSettingsSpec::default(),
            description: String::new(),
        };
        let saved_reqs = runtime
            .personal_request_save(req)
            .await
            .expect("save personal request");
        assert_eq!(saved_reqs.requests.len(), 1);
        assert_eq!(saved_reqs.requests[0].pre_steps.len(), 1);
        assert!(runtime.personal_request_delete("req-1").await.unwrap());
        assert!(runtime.personal_request_list().await.unwrap().requests.is_empty());

        // Mock project rule referencing ${vars.personal_only.secret_name} cannot read personal set.
        let proj_iso = runtime
            .mock_project_create("proj_iso", "Iso", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_iso");
        write_simple_http_mock_project(
            &storage_root,
            &proj_iso.record.relative_path,
            "proj_iso",
            "/api",
            "/check",
            r#"{"val":"${default(vars.personal_only, 'MISSING')}"}"#,
            None,
            true,
        );

        let gw = runtime.gateway_start(Some(0)).await.expect("start gateway");
        let gw_port = gw.bound_port.expect("gw port");
        let body: Value = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_iso/api/check"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body, json!({ "val": "MISSING" }));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn writeback_separation_local_runtime_vs_memory_only_mock() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        // Spawn tiny local echo server returning incrementing counter and a secret field.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = listener.local_addr().unwrap().port();
        let hit_counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&hit_counter);
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let c = counter_clone.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = format!(
                        r#"{{"token":"cap-{c}","secret_val":"top-secret-xyz-{c}"}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 1. Personal bank op writeback persists non-secret runtime value WITHOUT dirtying disk hash.
        runtime
            .personal_bank_set_save(simmock_protocol::BankVariableSetSpec {
                slug: "session".to_string(),
                name: "Session".to_string(),
                description: String::new(),
                is_builtin: false,
                variables: vec![
                    simmock_protocol::BankVariableSpec {
                        key: "captured_token".to_string(),
                        name: "captured_token".to_string(),
                        value: Some("initial".to_string()),
                        is_secret: false,
                        source: "manual".to_string(),
                        description: None,
                    },
                    simmock_protocol::BankVariableSpec {
                        key: "captured_secret".to_string(),
                        name: "captured_secret".to_string(),
                        value: None,
                        is_secret: true,
                        source: "manual".to_string(),
                        description: None,
                    },
                ],
                operations: vec![BankOperationSpec {
                    key: "fetch-session".to_string(),
                    name: "Fetch Session".to_string(),
                    op_type: BankOperationType::HttpCall,
                    datasource_key: String::new(),
                    sql_text: None,
                    redis_command: None,
                    redis_args: None,
                    http_config: Some(simmock_protocol::BankHttpConfigSpec {
                        method: "GET".to_string(),
                        url: format!("http://127.0.0.1:{echo_port}/session"),
                        headers: BTreeMap::new(),
                        body: None,
                        timeout_ms: Some(3_000),
                        follow_redirects: false,
                        query: BTreeMap::new(),
                        body_format: None,
                        form_data: Vec::new(),
                        urlencoded: BTreeMap::new(),
                    }),
                    timeout_ms: 3_000,
                    max_rows: None,
                    is_write: false,
                    capture_rules: vec![
                        CaptureRuleSpec {
                            var: "captured_token".to_string(),
                            path: "$.body.token".to_string(),
                            regex: None,
                            target_set_slug: Some("session".to_string()),
                        },
                        CaptureRuleSpec {
                            var: "captured_secret".to_string(),
                            path: "$.body.secret_val".to_string(),
                            regex: None,
                            target_set_slug: Some("session".to_string()),
                        },
                    ],
                }],
            })
            .await
            .expect("save personal session set");

        let before_hash = runtime
            .personal_space_canonical_hash()
            .await
            .expect("hash before run");
        let op_res = runtime
            .personal_bank_op_run("session", "fetch-session", None, BTreeMap::new())
            .await
            .expect("run personal bank http op");
        assert_eq!(op_res.captured_vars.get("captured_token"), Some(&json!("cap-1")));

        let after_hash = runtime
            .personal_space_canonical_hash()
            .await
            .expect("hash after run");
        assert_eq!(
            before_hash, after_hash,
            "personal canonical sync hash must stay unchanged after local runtime capture"
        );

        let sets_after = runtime
            .personal_bank_set_list()
            .await
            .expect("list personal sets");
        let auth_set = sets_after.sets.iter().find(|s| s.slug == "session").unwrap();
        let tok_var = auth_set
            .variables
            .iter()
            .find(|v| v.key == "captured_token")
            .unwrap();
        assert_eq!(tok_var.value.as_deref(), Some("cap-1"));
        assert_eq!(tok_var.source, "extracted");
        let sec_var = auth_set
            .variables
            .iter()
            .find(|v| v.key == "captured_secret")
            .unwrap();
        assert_eq!(sec_var.value, None, "secret captured value must never persist");

        let all_settings = runtime.db().list_app_settings().await.unwrap();
        for row in &all_settings {
            assert!(
                !row.value_json.contains("top-secret-xyz"),
                "SQLite app_settings must never store plaintext secret values"
            );
        }

        // 2. Mock gateway requests strictly run with allow_persistent_writeback = false.
        let proj_mock = runtime
            .mock_project_create("proj_mem", "Mem", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_mem");
        let proj_root = storage_root.join(&proj_mock.record.relative_path);
        let mut project = workspace_store::create_default_project("proj_mem", "Mem", 9000);
        project.project.code = "proj_mem".to_string();
        project.project.base_path = "/api".to_string();
        project.bank.sets.push(simmock_protocol::BankVariableSetSpec {
            slug: "session".to_string(),
            name: "Session".to_string(),
            description: String::new(),
            is_builtin: false,
            variables: vec![simmock_protocol::BankVariableSpec {
                key: "counter".to_string(),
                name: "counter".to_string(),
                value: Some("init".to_string()),
                is_secret: false,
                source: "manual".to_string(),
                description: None,
            }],
            operations: vec![BankOperationSpec {
                key: "bump".to_string(),
                name: "Bump".to_string(),
                op_type: BankOperationType::HttpCall,
                datasource_key: String::new(),
                sql_text: None,
                redis_command: None,
                redis_args: None,
                http_config: Some(simmock_protocol::BankHttpConfigSpec {
                    method: "GET".to_string(),
                    url: format!("http://127.0.0.1:{echo_port}/bump"),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: Some(3_000),
                    follow_redirects: false,
                    query: BTreeMap::new(),
                    body_format: None,
                    form_data: Vec::new(),
                    urlencoded: BTreeMap::new(),
                }),
                timeout_ms: 3_000,
                max_rows: None,
                is_write: false,
                capture_rules: vec![CaptureRuleSpec {
                    var: "counter".to_string(),
                    path: "$.body.token".to_string(),
                    regex: None,
                    target_set_slug: Some("session".to_string()),
                }],
            }],
        });
        let mut bump_stub = default_stub("bump", 200, r#"{"counter":"${vars.session.counter}"}"#);
        bump_stub.pre_steps = vec![ScenarioStepSpec {
            id: "pre-bump".to_string(),
            kind: ScenarioStepKind::BankOp,
            api_key: None,
            operation_key: Some("bump".to_string()),
            override_body: None,
            var_name: None,
            value: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
            target_set_slug: Some("session".to_string()),
            operation_set_slug: None,
        }];
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/bump".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Bump".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![bump_stub],
        });
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/read".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Read".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub(
                "read",
                200,
                r#"{"counter":"${vars.session.counter}"}"#,
            )],
        });
        workspace_store::save_workspace(&proj_root, &project, None).expect("save proj_mem");
        let before_proj_hash =
            simmock_protocol::project_canonical_sha256(&project).expect("project hash before");

        let gw = runtime.gateway_start(Some(0)).await.expect("start gw");
        let gw_port = gw.bound_port.expect("gw port");
        let client = reqwest::Client::new();
        let bump_body: Value = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_mem/api/bump"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        // Mock stub pre_steps execute in-memory per request while never mutating disk files!
        assert_eq!(bump_body, json!({ "counter": "cap-2" }));

        // Project debugger bank op persists captured value to local SQLite runtime state
        // WITHOUT modifying disk files or dirtying the project canonical sync hash,
        // and the live Mock gateway remains strictly isolated on the disk snapshot (`"init"`).
        let proj_ws = runtime
            .open_workspace(&proj_root)
            .await
            .expect("open proj_mem workspace");
        let dbg_op = runtime
            .execute_bank_operation(&proj_ws.record.id, "bump", BTreeMap::new())
            .await
            .expect("execute project bank op in debugger");
        assert_eq!(dbg_op.captured_vars.get("counter"), Some(&json!("cap-3")));

        let dbg_vars = runtime
            .resolve_debug_vars(Some(&proj_ws.record.id), None, &BTreeMap::new())
            .await
            .expect("resolve project debug vars");
        assert_eq!(
            dbg_vars.vars.get("session").and_then(|s| s.get("counter")),
            Some(&json!("cap-3"))
        );

        let read_body: Value = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_mem/api/read"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            read_body,
            json!({ "counter": "init" }),
            "Mock gateway must remain strictly read-only and memory-only across requests"
        );
        let reloaded_disk = workspace_store::load_workspace(&proj_root).expect("reload disk");
        let after_proj_hash =
            simmock_protocol::project_canonical_sha256(&reloaded_disk.project)
                .expect("project hash after");
        assert_eq!(before_proj_hash, after_proj_hash);

        let reloaded_proj = workspace_store::load_workspace(&proj_root)
            .expect("reload proj_mem")
            .project;
        let after_proj_hash =
            simmock_protocol::project_canonical_sha256(&reloaded_proj).expect("project hash after");
        assert_eq!(before_proj_hash, after_proj_hash);

        echo_task.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn standalone_h2_grpc_proxy_and_fail_closed_hop_guard() {
        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let proj = runtime
            .mock_project_create("proj_h2", "H2 gRPC", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_h2");
        let proj_root = storage_root.join(&proj.record.relative_path);
        let mut project = workspace_store::create_default_project("proj_h2", "H2 gRPC", 9000);
        project.project.base_path = "/api".to_string();
        project.assets_manifest.push(AssetManifestEntry {
            asset_key: "proto-greeter".to_string(),
            kind: AssetKind::Proto,
            relative_path: "protos/greeter.proto".to_string(),
            mime_type: "text/plain".to_string(),
            sha256: "0".repeat(64),
            size_bytes: GREETER_PROTO.len() as u64,
        });
        fs::create_dir_all(proj_root.join("protos")).expect("mkdir protos");
        fs::write(proj_root.join("protos/greeter.proto"), GREETER_PROTO).expect("write proto");
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Grpc,
            directory_path: String::new(),
            method: "POST".to_string(),
            path: "/demo.Greeter/SayHello".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "SayHello".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: Some(GrpcMethodSpec {
                proto_asset_key: "proto-greeter".to_string(),
                service: "demo.Greeter".to_string(),
                method_name: "SayHello".to_string(),
                call_type: GrpcCallType::Unary,
                use_reflection: false,
            }),
            assertions: Vec::new(),
            examples: vec![default_stub(
                "ok",
                200,
                r#"{"message":"hi ${req.body.name}"}"#,
            )],
        });
        project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/hop".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Hop Echo".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub(
                "ok",
                200,
                r#"{"hop":"${req.headers['x-simmock-hop']}"}"#,
            )],
        });
        workspace_store::save_workspace(&proj_root, &project, None).expect("save proj_h2");

        let standalone_port = pick_free_local_port();
        runtime
            .mock_project_set_standalone(&proj.record.id, Some(standalone_port), false)
            .await
            .expect("bind standalone h2 proxy");

        let client = reqwest::Client::new();
        // Non-numeric x-simmock-hop must fail closed with 403 outbound.self_loop.
        let bad_hop = client
            .get(format!("http://127.0.0.1:{standalone_port}/api/hop"))
            .header("x-simmock-hop", "abc")
            .send()
            .await
            .expect("send bad hop");
        assert_eq!(bad_hop.status(), 403);
        assert_eq!(
            bad_hop
                .headers()
                .get("x-simmock-error-code")
                .and_then(|v| v.to_str().ok()),
            Some("outbound.self_loop")
        );
        let bad_json: Value = bad_hop.json().await.expect("parse bad hop error");
        assert_eq!(bad_json["error"]["code"], 403);
        assert!(bad_json["error"]["message"].as_str().is_some_and(|m| !m.is_empty()));
        assert_eq!(bad_json["error"].as_object().unwrap().len(), 2);

        // Valid hop count is incremented on forward to backend.
        let ok_hop: Value = client
            .get(format!("http://127.0.0.1:{standalone_port}/api/hop"))
            .header("x-simmock-hop", "2")
            .send()
            .await
            .expect("send hop=2")
            .json()
            .await
            .expect("parse hop echo");
        assert_eq!(ok_hop, json!({ "hop": "3" }));

        // HTTP/2 prior-knowledge gRPC call through keep_prefix = false strips ONLY /mock/proj_h2
        // while preserving /api base_path.
        let grpc_res = runtime
            .execute_grpc(
                None,
                DebugGrpcRequest {
                    endpoint: format!("http://127.0.0.1:{standalone_port}/mock/proj_h2/api"),
                    service: "demo.Greeter".to_string(),
                    method_name: "SayHello".to_string(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({ "name": "MengDeck" })],
                    inline_proto_sources: BTreeMap::from([(
                        "protos/greeter.proto".to_string(),
                        GREETER_PROTO.to_string(),
                    )]),
                    ..DebugGrpcRequest::default()
                },
            )
            .await;
        // Also verify direct HTTP/2 request via hyper h2c client to /mock/proj_h2/api/hop.
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", standalone_port))
            .await
            .expect("connect h2c standalone");
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        )
        .await
        .expect("h2c handshake");
        let h2_driver = tokio::spawn(conn);
        let h2_req = http::Request::builder()
            .version(http::Version::HTTP_2)
            .uri(format!(
                "http://127.0.0.1:{standalone_port}/mock/proj_h2/api/hop"
            ))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("build h2 req");
        let h2_resp = sender.send_request(h2_req).await.expect("send h2 req");
        assert_eq!(h2_resp.status(), 200);
        let h2_bytes = http_body_util::BodyExt::collect(h2_resp.into_body())
            .await
            .expect("collect h2 body")
            .to_bytes();
        let h2_json: Value = serde_json::from_slice(&h2_bytes).expect("parse h2 json");
        assert_eq!(h2_json, json!({ "hop": "1" }));
        h2_driver.abort();

        let grpc_resp = grpc_res.expect("gRPC HTTP/2 call through standalone keep_prefix=false");
        assert_eq!(grpc_resp.grpc_status, 0);
        assert_eq!(
            grpc_resp.response_messages,
            vec![json!({ "message": "hi MengDeck" })]
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn storage_change_root_rebinds_standalone_and_gateway_set_port_keeps_old_on_conflict() {
        let (dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let proj = runtime
            .mock_project_create("proj_mv", "Move", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create proj_mv");
        write_simple_http_mock_project(
            &storage_root,
            &proj.record.relative_path,
            "proj_mv",
            "/api",
            "/ping",
            r#"{"root":"old"}"#,
            None,
            true,
        );

        let standalone_port = pick_free_local_port();
        runtime
            .mock_project_set_standalone(&proj.record.id, Some(standalone_port), false)
            .await
            .expect("bind standalone");

        let client = reqwest::Client::new();
        let old_body: Value = client
            .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(old_body, json!({ "root": "old" }));

        // Relocate root with migrate=true, then mutate ONLY the new root file.
        let new_root = dir.path().join("migrated-mengdeck");
        runtime
            .storage_change_root(&new_root, true)
            .await
            .expect("change storage root with migrate");
        write_simple_http_mock_project(
            &new_root,
            &proj.record.relative_path,
            "proj_mv",
            "/api",
            "/ping",
            r#"{"root":"new"}"#,
            Some(standalone_port),
            false,
        );
        // Trigger standalone rebind via storage_change_root without migrate onto same root?
        // Verify directly by switching to a third migrated root with the updated file.
        let third_root = dir.path().join("migrated-mengdeck-2");
        runtime
            .storage_change_root(&third_root, true)
            .await
            .expect("rebind standalone to third root");
        let new_body: Value = client
            .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            new_body,
            json!({ "root": "new" }),
            "standalone listener must serve from relocated storage root"
        );

        // gateway_set_port conflict must keep old configured port & old gateway alive.
        let gw_port = pick_free_local_port();
        runtime
            .gateway_set_port(gw_port)
            .await
            .expect("persist gw port");
        runtime
            .gateway_start(None)
            .await
            .expect("start unified gateway on configured port");

        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupy port");
        let occupied_port = occupied.local_addr().unwrap().port();
        let conflict = runtime
            .gateway_set_port(occupied_port)
            .await
            .expect_err("occupied gateway port must fail");
        assert_eq!(conflict.code, "desktop.port_in_use");
        drop(occupied);

        let st = runtime.gateway_status().await.expect("gateway status");
        assert!(st.running);
        assert_eq!(st.port, gw_port);
        assert_eq!(st.bound_port, Some(gw_port));
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{gw_port}/mock/proj_mv/api/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // Relocate root while unified gateway IS running -> happy path rebinds both gateway and standalone.
        write_simple_http_mock_project(
            &third_root,
            &proj.record.relative_path,
            "proj_mv",
            "/api",
            "/ping",
            r#"{"root":"gw-new"}"#,
            Some(standalone_port),
            false,
        );
        let fourth_root = dir.path().join("migrated-mengdeck-gw");
        runtime
            .storage_change_root(&fourth_root, true)
            .await
            .expect("storage_change_root while gateway running succeeds");
        let gw_rebound: Value = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/proj_mv/api/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gw_rebound, json!({ "root": "gw-new" }));
        let sa_rebound: Value = client
            .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sa_rebound, json!({ "root": "gw-new" }));

        // Relocate root while unified gateway IS running to an empty root (migrate = false)
        // isolates storage roots: old root projects are NOT mounted and the new root mounts 0.
        let empty_root = dir.path().join("empty-root-missing-proj");
        runtime
            .storage_change_root(&empty_root, false)
            .await
            .expect("switch to isolated empty root succeeds");
        let gw_after = runtime.gateway_status().await.expect("gateway status");
        assert!(gw_after.mounted_projects.is_empty());
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{gw_port}/mock/proj_mv/api/ping"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn personal_bank_set_delete_clears_overrides_and_skips_secret_like_captures() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_dir, runtime, _storage_root) = setup_runtime_with_storage().await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"ok":"safe-val","short_smp":"smp_12345678","pref_smp":"my_smp_0123456789abcdef","bearer":"Bearer abcdefgh1234"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let set_def = simmock_protocol::BankVariableSetSpec {
            slug: "ephemeral_set".to_string(),
            name: "Ephemeral".to_string(),
            description: String::new(),
            is_builtin: false,
            variables: vec![
                simmock_protocol::BankVariableSpec {
                    key: "ok".to_string(),
                    name: "ok".to_string(),
                    value: Some("init".to_string()),
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                },
                simmock_protocol::BankVariableSpec {
                    key: "short_smp".to_string(),
                    name: "short_smp".to_string(),
                    value: None,
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                },
                simmock_protocol::BankVariableSpec {
                    key: "pref_smp".to_string(),
                    name: "pref_smp".to_string(),
                    value: None,
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                },
                simmock_protocol::BankVariableSpec {
                    key: "bearer".to_string(),
                    name: "bearer".to_string(),
                    value: None,
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                },
            ],
            operations: vec![BankOperationSpec {
                key: "pull-all".to_string(),
                name: "Pull All".to_string(),
                op_type: BankOperationType::HttpCall,
                datasource_key: String::new(),
                sql_text: None,
                redis_command: None,
                redis_args: None,
                http_config: Some(simmock_protocol::BankHttpConfigSpec {
                    method: "GET".to_string(),
                    url: format!("http://127.0.0.1:{echo_port}/tokens"),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: Some(3_000),
                    follow_redirects: false,
                    query: BTreeMap::new(),
                    body_format: None,
                    form_data: Vec::new(),
                    urlencoded: BTreeMap::new(),
                }),
                timeout_ms: 3_000,
                max_rows: None,
                is_write: false,
                capture_rules: vec![
                    CaptureRuleSpec {
                        var: "ok".to_string(),
                        path: "$.body.ok".to_string(),
                        regex: None,
                        target_set_slug: Some("ephemeral_set".to_string()),
                    },
                    CaptureRuleSpec {
                        var: "short_smp".to_string(),
                        path: "$.body.short_smp".to_string(),
                        regex: None,
                        target_set_slug: Some("ephemeral_set".to_string()),
                    },
                    CaptureRuleSpec {
                        var: "pref_smp".to_string(),
                        path: "$.body.pref_smp".to_string(),
                        regex: None,
                        target_set_slug: Some("ephemeral_set".to_string()),
                    },
                    CaptureRuleSpec {
                        var: "bearer".to_string(),
                        path: "$.body.bearer".to_string(),
                        regex: None,
                        target_set_slug: Some("ephemeral_set".to_string()),
                    },
                ],
            }],
        };

        runtime
            .personal_bank_set_save(set_def.clone())
            .await
            .expect("save ephemeral_set");
        // Must succeed even though response contains smp_* and Bearer literals (skipped safely).
        runtime
            .personal_bank_op_run("ephemeral_set", "pull-all", None, BTreeMap::new())
            .await
            .expect("op run skips forbidden secret literals without crashing");

        let sets_after_run = runtime.personal_bank_set_list().await.unwrap();
        let eph = sets_after_run
            .sets
            .iter()
            .find(|s| s.slug == "ephemeral_set")
            .unwrap();
        assert_eq!(
            eph.variables.iter().find(|v| v.key == "ok").unwrap().value.as_deref(),
            Some("safe-val")
        );
        for blocked_key in ["short_smp", "pref_smp", "bearer"] {
            assert_eq!(
                eph.variables
                    .iter()
                    .find(|v| v.key == blocked_key)
                    .unwrap()
                    .value,
                None,
                "{blocked_key} must never persist in SQLite runtime overrides"
            );
        }

        // Delete & recreate with same slug must NOT resurrect old runtime override `"safe-val"`.
        assert!(runtime
            .personal_bank_set_delete("ephemeral_set")
            .await
            .expect("delete ephemeral_set"));
        runtime
            .personal_bank_set_save(set_def)
            .await
            .expect("recreate ephemeral_set");
        let sets_recreated = runtime.personal_bank_set_list().await.unwrap();
        let eph2 = sets_recreated
            .sets
            .iter()
            .find(|s| s.slug == "ephemeral_set")
            .unwrap();
        assert_eq!(
            eph2.variables.iter().find(|v| v.key == "ok").unwrap().value.as_deref(),
            Some("init"),
            "deleted set overrides must not resurrect on recreate"
        );

        echo_task.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn mock_project_import_legacy_starts_standalone_and_rolls_back_on_conflict() {
        let (dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let legacy_ok_dir = dir.path().join("legacy-ok");
        let standalone_port = pick_free_local_port();
        write_simple_http_mock_project(
            dir.path(),
            "legacy-ok",
            "legacy_ok",
            "/api",
            "/ping",
            r#"{"legacy":"ok"}"#,
            Some(standalone_port),
            false,
        );

        let imported = runtime
            .mock_project_import_legacy(&legacy_ok_dir)
            .await
            .expect("import legacy project with standalone port");
        assert_eq!(imported.standalone_bound_port, Some(standalone_port));

        let resp: Value = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{standalone_port}/api/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp, json!({ "legacy": "ok" }));

        // Conflict case: occupied standalone port rolls back DB row and copied directory.
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("occupy port");
        let occupied_port = occupied.local_addr().unwrap().port();
        let legacy_bad_dir = dir.path().join("legacy-conflict");
        write_simple_http_mock_project(
            dir.path(),
            "legacy-conflict",
            "legacy_bad",
            "/api",
            "/ping",
            r#"{"legacy":"bad"}"#,
            Some(occupied_port),
            false,
        );
        let err = runtime
            .mock_project_import_legacy(&legacy_bad_dir)
            .await
            .expect_err("legacy import with occupied standalone port must fail");
        assert_eq!(err.code, "desktop.port_in_use");
        drop(occupied);

        let projects = runtime.mock_project_list().await.unwrap();
        assert!(
            projects.iter().all(|p| p.record.project_code != "legacy_bad"),
            "failed legacy import must roll back mock_projects DB row"
        );
        assert!(
            !storage_root.join("projects/legacy_bad").exists(),
            "failed legacy import must remove copied project directory"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn personal_bank_operation_resolves_and_scrubs_bank_set_key_secret() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;
        let secret_val = "sk-personal-bank-set-key-secret-7788";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_port = listener.local_addr().unwrap().port();
        let captured_headers: Arc<tokio::sync::Mutex<(String, String)>> =
            Arc::new(tokio::sync::Mutex::new((String::new(), String::new())));
        let captured_srv = Arc::clone(&captured_headers);
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let captured_conn = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= 8192 {
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&raw);
                    let mut auth = String::new();
                    let mut by_key = String::new();
                    for line in req_text.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            match k.trim().to_ascii_lowercase().as_str() {
                                "authorization" => auth = v.trim().to_string(),
                                "x-key-token" => by_key = v.trim().to_string(),
                                _ => {}
                            }
                        }
                    }
                    *captured_conn.lock().await = (auth.clone(), by_key.clone());
                    let body = json!({ "auth": auth, "by_key": by_key }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let closed_port = pick_free_local_port();
        let set_spec = simmock_protocol::BankVariableSetSpec {
            slug: "auth_ctx".to_string(),
            name: "Auth Context".to_string(),
            description: String::new(),
            is_builtin: false,
            variables: vec![simmock_protocol::BankVariableSpec {
                key: "api_token".to_string(),
                name: "apiToken".to_string(),
                value: None,
                is_secret: true,
                source: "manual".to_string(),
                description: None,
            }],
            operations: vec![
                BankOperationSpec {
                    key: "echo_secret".to_string(),
                    name: "Echo Secret".to_string(),
                    op_type: BankOperationType::HttpCall,
                    datasource_key: String::new(),
                    sql_text: None,
                    redis_command: None,
                    redis_args: None,
                    http_config: Some(simmock_protocol::BankHttpConfigSpec {
                        method: "GET".to_string(),
                        url: format!("http://127.0.0.1:{echo_port}/echo"),
                        headers: BTreeMap::from([
                            (
                                "Authorization".to_string(),
                                "Bearer ${vars.auth_ctx.apiToken}".to_string(),
                            ),
                            (
                                "X-Key-Token".to_string(),
                                "${vars.auth_ctx.api_token}".to_string(),
                            ),
                        ]),
                        body: None,
                        timeout_ms: Some(3_000),
                        follow_redirects: false,
                        query: BTreeMap::new(),
                        body_format: None,
                        form_data: Vec::new(),
                        urlencoded: BTreeMap::new(),
                    }),
                    timeout_ms: 3_000,
                    max_rows: None,
                    is_write: false,
                    capture_rules: Vec::new(),
                },
                BankOperationSpec {
                    key: "fail_with_secret".to_string(),
                    name: "Fail With Secret".to_string(),
                    op_type: BankOperationType::HttpCall,
                    datasource_key: String::new(),
                    sql_text: None,
                    redis_command: None,
                    redis_args: None,
                    http_config: Some(simmock_protocol::BankHttpConfigSpec {
                        method: "GET".to_string(),
                        url: format!(
                            "http://127.0.0.1:{closed_port}/fail?tok=${{vars.auth_ctx.api_token}}"
                        ),
                        headers: BTreeMap::new(),
                        body: None,
                        timeout_ms: Some(1_500),
                        follow_redirects: false,
                        query: BTreeMap::new(),
                        body_format: None,
                        form_data: Vec::new(),
                        urlencoded: BTreeMap::new(),
                    }),
                    timeout_ms: 2_000,
                    max_rows: None,
                    is_write: false,
                    capture_rules: Vec::new(),
                },
            ],
        };
        runtime
            .personal_bank_set_save(set_spec)
            .await
            .expect("save personal set");
        runtime
            .vault()
            .set_secret("bank-set/auth_ctx", "api_token", secret_val)
            .expect("store bank-set secret under var.key");

        let ok_res = personal_domain::run_personal_bank_operation(
            &storage_root,
            runtime.db(),
            runtime.vault(),
            Arc::new(simmock_template::DesktopLocalPolicy::default()),
            None,
            "auth_ctx",
            "echo_secret",
            None,
            BTreeMap::new(),
        )
        .await
        .expect("personal bank op resolves bank-set/<slug>/<var.key>");
        let (seen_auth, seen_by_key) = captured_headers.lock().await.clone();
        assert_eq!(seen_auth, "Bearer sk-personal-bank-set-key-secret-7788");
        assert_eq!(seen_by_key, secret_val);
        let body = &ok_res.http.as_ref().expect("http result").body;
        assert_eq!(body.get("auth").and_then(Value::as_str), Some("[REDACTED]"));
        assert_eq!(body.get("by_key").and_then(Value::as_str), Some("[REDACTED]"));

        let err = personal_domain::run_personal_bank_operation(
            &storage_root,
            runtime.db(),
            runtime.vault(),
            Arc::new(simmock_template::DesktopLocalPolicy::default()),
            None,
            "auth_ctx",
            "fail_with_secret",
            None,
            BTreeMap::new(),
        )
        .await
        .expect_err("closed port call must fail");
        assert!(!err.message_zh.contains(secret_val), "message_zh leaked secret");
        assert!(!err.message_en.contains(secret_val), "message_en leaked secret");
        if let Some(ref details) = err.details {
            assert!(!details.contains(secret_val), "details leaked secret");
        }

        let set_file = fs::read_to_string(storage_root.join("bank/sets/auth_ctx.set.json"))
            .expect("read auth_ctx.set.json");
        assert!(!set_file.contains(secret_val), "disk .set.json leaked secret");
        for row in runtime.db().list_app_settings().await.unwrap() {
            assert!(!row.value_json.contains(secret_val), "SQLite leaked secret");
        }

        echo_task.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn resolve_debug_vars_finds_bank_set_secret_by_var_key_when_name_differs() {
        let (dir, runtime, _storage_root) = setup_runtime_with_storage().await;
        let proj_root = dir.path().join("proj-secret-key");
        let mut project = workspace_store::create_default_project("proj_keysec", "KeySec", 9000);
        project.bank.sets.push(simmock_protocol::BankVariableSetSpec {
            slug: "billing".to_string(),
            name: "Billing".to_string(),
            description: String::new(),
            is_builtin: false,
            variables: vec![simmock_protocol::BankVariableSpec {
                key: "stripe_key".to_string(),
                name: "stripeKey".to_string(),
                value: None,
                is_secret: true,
                source: "manual".to_string(),
                description: None,
            }],
            operations: Vec::new(),
        });
        workspace_store::save_workspace(&proj_root, &project, None).expect("save project");
        let ws = runtime
            .open_workspace(&proj_root)
            .await
            .expect("open workspace");
        runtime
            .vault()
            .set_secret(
                "project/proj-keysec/bank-set/billing",
                "stripe_key",
                "sk_live_key_match_123",
            )
            .expect("store secret by var.key");

        let resolved = runtime
            .resolve_debug_vars(Some(&ws.record.id), None, &BTreeMap::new())
            .await
            .expect("resolve debug vars");
        assert_eq!(
            resolved.vars.get("billing").and_then(|m| m.get("stripeKey")),
            Some(&json!("sk_live_key_match_123"))
        );
        assert!(
            resolved.secrets.contains(&"sk_live_key_match_123".to_string()),
            "resolved secret must be tracked for redaction"
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn resolve_debug_vars_resolves_personal_env_and_global_bank_vars() {
        let (_dir, runtime, _storage_root) = setup_runtime_with_storage().await;
        runtime
            .personal_bank_set_save(simmock_protocol::BankVariableSetSpec {
                slug: "global".to_string(),
                name: "Global".to_string(),
                description: String::new(),
                is_builtin: true,
                variables: vec![simmock_protocol::BankVariableSpec {
                    key: "app_name".to_string(),
                    name: "app_name".to_string(),
                    description: None,
                    value: Some("mengdeck-personal".to_string()),
                    is_secret: false,
                    source: "manual".to_string(),
                }],
                operations: Vec::new(),
            })
            .await
            .expect("save personal global set");

        let with_env = runtime
            .resolve_debug_vars(None, Some("local-default"), &BTreeMap::new())
            .await
            .expect("resolve personal debug vars with env");
        assert_eq!(
            with_env.env.get("BASE_URL"),
            Some(&json!("http://127.0.0.1:9000"))
        );
        assert_eq!(
            with_env.vars.get("app_name"),
            Some(&json!("mengdeck-personal"))
        );

        let without_env = runtime
            .resolve_debug_vars(None, None, &BTreeMap::new())
            .await
            .expect("resolve personal debug vars without env");
        assert_eq!(
            without_env.env.get("BASE_URL"),
            Some(&json!("http://127.0.0.1:9000"))
        );
        assert_eq!(
            without_env.vars.get("app_name"),
            Some(&json!("mengdeck-personal"))
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn gateway_set_port_returns_updated_port_immediately_while_running() {
        let (_dir, runtime, _storage_root) = setup_runtime_with_storage().await;
        let port_a = pick_free_local_port();
        let port_b = pick_free_local_port();

        let started = runtime
            .gateway_start(Some(port_a))
            .await
            .expect("start gateway on port_a");
        assert!(started.running);
        assert_eq!(started.bound_port, Some(port_a));

        let updated = runtime
            .gateway_set_port(port_b)
            .await
            .expect("rebind running gateway to port_b");
        assert!(updated.running);
        assert_eq!(updated.port, port_b);
        assert_eq!(updated.bound_port, Some(port_b));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn save_proto_asset_persists_valid_proto_and_rejects_bad_paths() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("save-proto-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "proto-ws", "Proto WS", 0)
            .await
            .expect("create");

        let saved = runtime
            .save_proto_asset(
                &snap.record.id,
                "greeter-proto",
                "demo/greeter.proto",
                GREETER_PROTO,
            )
            .await
            .expect("save proto");
        assert_eq!(saved.kind, AssetKind::Proto);
        assert_eq!(saved.relative_path, "demo/greeter.proto");
        assert_eq!(
            fs::read_to_string(PathBuf::from(&snap.record.root_path).join("demo/greeter.proto"))
                .expect("read"),
            GREETER_PROTO
        );

        let err_ext = runtime
            .save_proto_asset(&snap.record.id, "bad-ext", "demo/greeter.txt", GREETER_PROTO)
            .await
            .expect_err("non-.proto must fail");
        assert_eq!(err_ext.code, "desktop.invalid_input");

        let err_managed = runtime
            .save_proto_asset(
                &snap.record.id,
                "bad-managed",
                "apis/greeter.proto",
                GREETER_PROTO,
            )
            .await
            .expect_err("managed dir must fail");
        assert_eq!(err_managed.code, "desktop.invalid_workspace_path");

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn storage_switch_without_migrate_isolates_projects_and_personal_sync_baseline() {
        let (_dir, runtime, root_a) = setup_runtime_with_storage().await;
        let mut rx = runtime.subscribe_storage_root_changes();

        // Seed project and personal sync baseline in root_a.
        runtime
            .mock_project_create("alpha_a", "Alpha A", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create alpha_a");
        runtime
            .db()
            .upsert_server_profile(&crate::runtime_db::ServerProfileRecord {
                id: "prof-iso".to_string(),
                name: "Iso Server".to_string(),
                server_url: "https://srv.iso.example".to_string(),
                user_id: Some("u1".to_string()),
                username: Some("u1".to_string()),
                display_name: None,
                avatar_url: None,
                auth_kind: "token".to_string(),
                token_secret_ref: "server-profile/prof-iso".to_string(),
                last_verified_at: None,
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("upsert profile");
        runtime
            .db()
            .upsert_personal_sync_state(&crate::runtime_db::PersonalSyncStateRecord {
                storage_root: root_a.to_string_lossy().into_owned(),
                profile_id: "prof-iso".to_string(),
                last_sync_hashes_json: r#"{"request:r1":"h1"}"#.to_string(),
                last_revision: Some(9),
                last_synced_at: None,
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("seed sync state for root_a");

        let gw = runtime.gateway_start(Some(0)).await.expect("start gw");
        assert_eq!(gw.mounted_projects, vec!["alpha_a".to_string()]);

        // Prepare root_b with its own pre-existing project beta_b.
        let root_b_dir = tempfile::TempDir::new().expect("root_b tempdir");
        let root_b = root_b_dir.path().join("MengDeckB");
        let beta_dir = root_b.join("projects/beta_b");
        let beta_proj = workspace_store::create_default_project("beta-b", "Beta B", 9000);
        workspace_store::save_workspace(&beta_dir, &beta_proj, None).expect("save beta_b");

        let switched = runtime
            .storage_change_root(&root_b, false)
            .await
            .expect("switch to root_b without migrate");
        let evt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("storage:root-changed event")
            .expect("event ok");
        assert_eq!(evt.root, switched.root);

        // Old root_a project is NOT mounted or listed under root_b; beta-b IS rescanned and mounted.
        let list_b = runtime.mock_project_list().await.expect("list root_b");
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_b[0].record.project_code, "beta-b");
        let gw_b = runtime.gateway_status().await.expect("gw status");
        assert_eq!(gw_b.mounted_projects, vec!["beta-b".to_string()]);

        // Personal sync baseline for root_b is empty (never inherits root_a's baseline).
        assert!(runtime
            .db()
            .get_personal_sync_state("prof-iso")
            .await
            .expect("read root_b sync state")
            .is_none());

        // Root A's sync state stays intact when looked up explicitly.
        assert_eq!(
            runtime
                .db()
                .get_personal_sync_state_for_root(&root_a.to_string_lossy(), "prof-iso")
                .await
                .expect("read root_a sync state")
                .and_then(|s| s.last_revision),
            Some(9)
        );

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn debug_http_personal_vars_and_pre_post_steps_execution_and_blocking() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_dir, runtime, storage_root) = setup_runtime_with_storage().await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let server_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let h = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let header_val = raw_req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("x-step-val:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_string())
                        .unwrap_or_default();
                    let body = serde_json::json!({
                        "hit": h,
                        "echo_header": header_val,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 1. Seed personal env + personal bank set.
        runtime
            .personal_env_save(EnvironmentSpec {
                slug: "p-dev".to_string(),
                name: "Personal Dev".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "BASE_URL".to_string(),
                    default_value: Some(format!("http://127.0.0.1:{port}")),
                    is_secret: false,
                    description: String::new(),
                }],
            })
            .await
            .expect("save personal env");
        runtime
            .personal_bank_set_save(simmock_protocol::BankVariableSetSpec {
                slug: "global".to_string(),
                name: "Global".to_string(),
                description: String::new(),
                is_builtin: true,
                variables: vec![simmock_protocol::BankVariableSpec {
                    key: "step_token".to_string(),
                    name: "step_token".to_string(),
                    value: Some("initial".to_string()),
                    is_secret: false,
                    source: "manual".to_string(),
                    description: None,
                }],
                operations: Vec::new(),
            })
            .await
            .expect("save personal global set");
        let disk_before = std::fs::read_to_string(storage_root.join("bank/sets/global.set.json"))
            .expect("read global set before");

        // 2. pre_steps SetVar runs before main HTTP request and feeds header; post_steps writes
        //    to runtime_var_overrides WITHOUT modifying disk .set.json.
        let mut headers = BTreeMap::new();
        headers.insert("X-Step-Val".to_string(), "${vars.global.step_token}".to_string());
        let res = runtime
            .execute_http(DebugHttpRequest {
                domain: Some("personal".to_string()),
                env_slug: Some("p-dev".to_string()),
                method: "GET".to_string(),
                url: "${env.BASE_URL}/echo".to_string(),
                headers,
                pre_steps: vec![ScenarioStepSpec {
                    id: "pre-set".to_string(),
                    kind: ScenarioStepKind::SetVar,
                    api_key: None,
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: Some("step_token".to_string()),
                    value: Some(json!("from-pre-step")),
                    target_set_slug: Some("global".to_string()),
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                }],
                post_steps: vec![ScenarioStepSpec {
                    id: "post-set".to_string(),
                    kind: ScenarioStepKind::SetVar,
                    api_key: None,
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: Some("step_token".to_string()),
                    value: Some(json!("from-post-step")),
                    target_set_slug: Some("global".to_string()),
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                }],
                record_history: false,
                ..DebugHttpRequest::default()
            })
            .await
            .expect("execute_http with pre/post steps");
        assert!(!res.pre_steps_failed);
        assert_eq!(res.status, 200);
        assert_eq!(
            res.body_json.as_ref().and_then(|j| j.get("echo_header")),
            Some(&json!("from-pre-step"))
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(res.pre_step_outcomes.len(), 1);
        assert_eq!(res.post_step_outcomes.len(), 1);
        assert!(!res.persisted_mutations.is_empty());

        let disk_after = std::fs::read_to_string(storage_root.join("bank/sets/global.set.json"))
            .expect("read global set after");
        assert_eq!(disk_before, disk_after, "disk .set.json must stay untouched");

        let resolved_after = runtime
            .resolve_debug_vars_for_domain(Some("personal"), None, Some("p-dev"), &BTreeMap::new())
            .await
            .expect("resolve personal vars after");
        assert_eq!(
            resolved_after.vars.get("global").and_then(|g| g.get("step_token")),
            Some(&json!("from-post-step"))
        );

        // 3. Failing pre_steps immediately blocks main HTTP request (hits stays 1) and returns trace.
        let blocked = runtime
            .execute_http(DebugHttpRequest {
                domain: Some("personal".to_string()),
                env_slug: Some("p-dev".to_string()),
                method: "GET".to_string(),
                url: "${env.BASE_URL}/should-not-hit".to_string(),
                pre_steps: vec![ScenarioStepSpec {
                    id: "bad-bank-op".to_string(),
                    kind: ScenarioStepKind::BankOp,
                    api_key: None,
                    operation_key: Some("nonexistent_op".to_string()),
                    operation_set_slug: None,
                    override_body: None,
                    var_name: None,
                    value: None,
                    target_set_slug: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                }],
                record_history: false,
                ..DebugHttpRequest::default()
            })
            .await
            .expect("blocked result returns Ok with pre_steps_failed=true");
        assert!(blocked.pre_steps_failed);
        assert_eq!(blocked.status, 0);
        assert_eq!(blocked.pre_step_outcomes.len(), 1);
        assert!(!blocked.pre_step_outcomes[0].passed);
        assert!(blocked.error.is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "main HTTP request must NOT fire when pre_steps fail");

        server_task.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn sync_pull_and_push_block_mismatched_remote_server_url_before_http() {
        let (temp, runtime) = setup_runtime().await;
        let ws_dir = temp.path().join("mismatch-sync-ws");
        let snap = runtime
            .create_workspace(&ws_dir, "mismatch-ws", "Mismatch WS", 9211)
            .await
            .expect("create workspace");

        let mut rec = snap.record.clone();
        rec.remote_server_url = Some("https://server-a.example.com".to_string());
        rec.remote_project_id = Some("proj-a".to_string());
        runtime
            .db()
            .upsert_workspace(&rec)
            .await
            .expect("bind remote server A");

        runtime
            .vault()
            .set_secret("server-sync", "token", "smp_mismatch_tok")
            .expect("save token");

        // Bind a local listener to prove zero HTTP calls occur on mismatch.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            loop {
                if listener.accept().await.is_ok() {
                    hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });

        let wrong_url = format!("http://{addr}");
        let pull_err = runtime
            .sync_pull_from_server(&rec.id, &wrong_url, "proj-a", "server-sync/token")
            .await
            .expect_err("pull mismatch must be blocked");
        assert_eq!(pull_err.code, "desktop.remote_server_mismatch");

        let push_err = runtime
            .sync_push_to_server(&rec.id, &wrong_url, "proj-a", "server-sync/token", false)
            .await
            .expect_err("push mismatch must be blocked");
        assert_eq!(push_err.code, "desktop.remote_server_mismatch");

        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        srv.abort();
        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn auth_secret_store_and_bind_avoids_collisions_and_lifecycle_cleans_and_renames() {
        let (temp, runtime) = setup_runtime().await;
        let storage_root = temp.path().join("storage");
        std::fs::create_dir_all(&storage_root).expect("create storage root");
        runtime
            .storage_change_root(&storage_root, false)
            .await
            .expect("set storage root");

        // Personal domain: first bind gets API_TOKEN, second collides -> API_TOKEN_2.
        let r1 = runtime
            .auth_secret_store_and_bind(AuthSecretStoreAndBindRequest {
                domain: "personal".to_string(),
                workspace_id: None,
                env_slug: Some("local".to_string()),
                preferred_key: "api-token".to_string(),
                secret_value: "secret-val-1".to_string(),
                description: Some("First auth token".to_string()),
            })
            .await
            .expect("bind 1");
        assert_eq!(r1.var_key, "API_TOKEN");
        assert_eq!(r1.expression, "${env.API_TOKEN}");
        assert_eq!(r1.secret_ref, "personal/env/local/API_TOKEN");

        let r2 = runtime
            .auth_secret_store_and_bind(AuthSecretStoreAndBindRequest {
                domain: "personal".to_string(),
                workspace_id: None,
                env_slug: Some("local".to_string()),
                preferred_key: "api-token".to_string(),
                secret_value: "secret-val-2".to_string(),
                description: None,
            })
            .await
            .expect("bind 2");
        assert_eq!(r2.var_key, "API_TOKEN_2");
        assert_eq!(r2.expression, "${env.API_TOKEN_2}");

        // Env JSON must contain placeholders ONLY (never plaintext secret values!).
        let env_raw =
            std::fs::read_to_string(storage_root.join("environments/local.env.json"))
                .expect("read personal local env");
        assert!(!env_raw.contains("secret-val-1"));
        assert!(!env_raw.contains("secret-val-2"));

        // Rename personal env slug migrates Keychain slots cleanly.
        let envs = runtime.personal_env_list().await.expect("list envs");
        let mut renamed = envs
            .environments
            .into_iter()
            .find(|e| e.slug == "local")
            .unwrap();
        renamed.slug = "local-renamed".to_string();
        runtime
            .personal_env_save_with_migration(renamed, Some("local".to_string()), None)
            .await
            .expect("rename env");
        assert!(!runtime.vault().has_secret("personal/env/local", "API_TOKEN"));
        assert_eq!(
            runtime
                .vault()
                .get_secret_raw("personal/env/local-renamed", "API_TOKEN")
                .unwrap()
                .as_deref(),
            Some("secret-val-1")
        );

        // Delete personal env cleans Keychain scope.
        assert!(runtime
            .personal_env_delete("local-renamed")
            .await
            .expect("delete renamed env"));
        assert!(!runtime
            .vault()
            .has_secret("personal/env/local-renamed", "API_TOKEN"));

        // Project domain bind + save_workspace_project removes deleted secret var from Keychain.
        let ws_dir = temp.path().join("bind-proj");
        let snap = runtime
            .create_workspace(&ws_dir, "bind-proj", "Bind Proj", 0)
            .await
            .expect("create ws");
        let pr = runtime
            .auth_secret_store_and_bind(AuthSecretStoreAndBindRequest {
                domain: "project".to_string(),
                workspace_id: Some(snap.record.id.clone()),
                env_slug: Some("local".to_string()),
                preferred_key: "BEARER_KEY".to_string(),
                secret_value: "proj-secret-9".to_string(),
                description: None,
            })
            .await
            .expect("project bind");
        assert_eq!(pr.secret_ref, "project/bind-proj/env/local/BEARER_KEY");
        assert!(runtime
            .vault()
            .has_secret("project/bind-proj/env/local", "BEARER_KEY"));

        // Save project with BEARER_KEY removed -> Keychain slot cleaned automatically.
        let mut updated_proj = runtime
            .open_workspace(&ws_dir)
            .await
            .expect("reopen")
            .project;
        for env in &mut updated_proj.environments {
            env.variables.retain(|v| v.key != "BEARER_KEY");
        }
        runtime
            .save_workspace_project(&snap.record.id, updated_proj)
            .await
            .expect("save without BEARER_KEY");
        assert!(!runtime
            .vault()
            .has_secret("project/bind-proj/env/local", "BEARER_KEY"));

        runtime.shutdown_all().await;
    }

    #[tokio::test]
    async fn unified_gateway_hot_reloads_on_save_and_coexists_with_duplicate_project_code() {
        let (temp, runtime) = setup_runtime().await;
        let storage_root = temp.path().join("storage-w22");
        std::fs::create_dir_all(&storage_root).expect("create root");
        runtime
            .storage_change_root(&storage_root, false)
            .await
            .expect("switch root");
        let gw_port = pick_free_local_port();
        runtime
            .gateway_start(Some(gw_port))
            .await
            .expect("start gateway");

        // Create two projects with identical project_code -> distinct local_route_slugs!
        let p1 = runtime
            .mock_project_create(
                "dup-code",
                "Dup One",
                Some("  Order mock service  ".to_string()),
                Some("/api".to_string()),
                None,
                None,
                None,
            )
            .await
            .expect("create p1");
        let p2 = runtime
            .mock_project_create("dup-code", "Dup Two", None, Some("/api".to_string()), None, None, None)
            .await
            .expect("create p2");
        let p1_manifest_raw = std::fs::read_to_string(
            storage_root
                .join(&p1.record.relative_path)
                .join("simmock.project.json"),
        )
        .expect("read p1 manifest");
        let p1_manifest: serde_json::Value =
            serde_json::from_str(&p1_manifest_raw).expect("parse p1 manifest");
        assert_eq!(
            p1_manifest["project"]["description"].as_str(),
            Some("Order mock service")
        );
        let p2_manifest_raw = std::fs::read_to_string(
            storage_root
                .join(&p2.record.relative_path)
                .join("simmock.project.json"),
        )
        .expect("read p2 manifest");
        let p2_manifest: serde_json::Value =
            serde_json::from_str(&p2_manifest_raw).expect("parse p2 manifest");
        assert_eq!(p2_manifest["project"]["description"].as_str(), Some(""));
        assert_eq!(p1.record.local_route_slug, "dup-code");
        assert!(p2.record.local_route_slug.starts_with("dup-code-"));
        assert_ne!(p1.record.local_route_slug, p2.record.local_route_slug);
        assert!(p1.record.standalone_port.is_none());

        // Save p1 with a new stub -> unified gateway returns it immediately WITHOUT restart!
        let mut snap = runtime
            .open_workspace(&storage_root.join(&p1.record.relative_path))
            .await
            .expect("open p1");
        snap.project.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_string(),
            path: "/hello".to_string(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Hello".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![default_stub("ok", 200, r#"{"ver":"v1"}"#)],
        });
        let saved = runtime
            .save_workspace_project(&p1.record.id, snap.project.clone())
            .await
            .expect("save p1");
        assert!(saved.hot_reloaded, "saving mounted project must hot-reload unified gateway");

        let client = reqwest::Client::new();
        let r1 = client
            .get(format!("http://127.0.0.1:{gw_port}/mock/dup-code/api/hello"))
            .send()
            .await
            .expect("hit hot-reloaded p1");
        assert_eq!(r1.status(), 200);
        assert_eq!(r1.json::<Value>().await.unwrap(), json!({ "ver": "v1" }));

        // Reserved `/mock/` api.path must be rejected cleanly on save.
        let mut bad_proj = snap.project.clone();
        bad_proj.apis[0].path = "/mock/evil".to_string();
        let err = runtime
            .save_workspace_project(&p1.record.id, bad_proj)
            .await
            .expect_err("reserved /mock/ prefix must fail");
        assert_eq!(err.code, "desktop.reserved_mock_prefix");

        // Port conflict during mock_project_create preserves the project directory!
        let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupy port");
        let busy_port = occupied.local_addr().unwrap().port();
        let conflict = runtime
            .mock_project_create("kept-dir", "Kept", None, None, None, Some(busy_port), Some(false))
            .await
            .expect_err("busy port returns conflict error");
        assert_eq!(conflict.code, "desktop.port_in_use");
        assert!(storage_root.join("projects/kept-dir/simmock.project.json").exists());
        drop(occupied);

        // Suggest port + sync statuses + delete with files cleanup.
        let suggested = suggest_available_port_local(Some(gw_port)).expect("suggest port");
        assert_ne!(suggested, gw_port);
        let statuses = runtime.mock_project_sync_statuses().await.expect("sync statuses");
        assert_eq!(statuses.len(), 3);
        assert!(runtime.mock_project_delete(&p2.record.id, true).await.expect("delete p2"));
        assert!(!storage_root.join(&p2.record.relative_path).exists());

        runtime.shutdown_all().await;
    }
}
