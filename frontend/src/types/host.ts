// Native Tauri IPC request/response DTOs, error envelopes, and event payloads
// matched 1:1 with `mengdeck/src-tauri/src/` and `simmock-core`.

import type {
  AssertionSpec,
  BankHttpConfigSpec,
  BankOperationSpec,
  BankOperationType,
  BankSpec,
  BankVariableSetSpec,
  BankVariableSpec,
  BilingualError,
  DataSourceType,
  EnvironmentScope,
  EnvironmentSpec,
  ExampleStub,
  GrpcCallType,
  ImportDiagnostic,
  ImportFormat,
  ImportReport,
  JsonValue,
  LoadReportEnvelope,
  MatchOperator,
  ProtocolKind,
  ScenarioStepKind,
  ScenarioStepSpec,
  SimMockProjectEnvelope,
  SkippedScriptReport,
  SyncPlan,
  WsFrameType,
} from './contracts.ts'

export type {
  ApiSpec,
  AssertionSpec,
  AssetKind,
  AssetManifestEntry,
  BankHttpConfigSpec,
  BankOperationSpec,
  BankOperationType,
  BankSpec,
  BankVariableSetSpec,
  BankVariableSpec,
  BilingualError,
  CaptureRuleSpec,
  DataSourceSpec,
  DataSourceType,
  DatasetBindingSpec,
  DatasetSharingMode,
  EnvVariableSpec,
  EnvironmentScope,
  EnvironmentSpec,
  ExampleStub,
  ExtractRuleSpec,
  GrpcCallType,
  GrpcMethodSpec,
  ImportDiagnostic,
  ImportFormat,
  ImportReport,
  ImportStats,
  ImportWarningSeverity,
  JsonValue,
  LatencySummaryMs,
  LoadPlanSpec,
  LoadProfileMode,
  LoadProfileSpec,
  LoadReportEnvelope,
  LoadReportSource,
  LoadReportSummary,
  LoadStageSpec,
  LoadTimeseriesPoint,
  MatchDiagnostics,
  MatchMode,
  MatchOperator,
  MatchType,
  ProjectMeta,
  ProtocolKind,
  ScenarioSpec,
  ScenarioStepKind,
  ScenarioStepSpec,
  SimMockProjectEnvelope,
  SkippedScriptReport,
  SlaOperator,
  SlaResultEntry,
  SlaRuleSpec,
  SseEventSpec,
  SyncAction,
  SyncConflictStatus,
  SyncEntityKind,
  SyncItemDiff,
  SyncPlan,
  UpstreamProxySpec,
  WsFrameSpec,
  WsFrameType,
  WsIntervalPushSpec,
  WsOnMessageRule,
  WsRulesSpec,
} from './contracts.ts'

// =============================================================================
// Host Events & Lifecycle Constants
// =============================================================================

export const EVENT_MOCK_TRAFFIC = 'mock:traffic' as const
export const EVENT_WORKSPACE_CHANGED = 'workspace:changed' as const
export const EVENT_MENU_ACTION = 'desktop:menu-action' as const
export const EVENT_CAPTURE_ENTRY_BATCH = 'capture://entry-batch' as const
export const EVENT_CAPTURE_STATUS_CHANGED = 'capture://status-changed' as const
export const EVENT_CAPTURE_INTERCEPT_PENDING = 'capture://intercept-pending' as const
export const EVENT_CAPTURE_REPLAY_PROGRESS = 'capture://replay-progress' as const
export const EVENT_STORAGE_ROOT_CHANGED = 'storage:root-changed' as const
export const EVENT_APP_UPDATE_PROGRESS = 'app:update-progress' as const

export interface MenuActionEvent {
  action: string
}

export type UnlistenFn = () => void

// =============================================================================
// Structured Bilingual Error (`src-tauri/src/error.rs`)
// =============================================================================

export interface DesktopHostError {
  code: string
  message_zh: string
  message_en: string
  details?: string | null
}

// =============================================================================
// Workspace Store & Persistence (`src-tauri/src/workspace_store.rs`)
// =============================================================================

export type WorkspaceLayoutKind = 'split_directory' | 'monolithic_file'

export interface WorkspaceParseError {
  relative_path: string
  error: DesktopHostError
}

// =============================================================================
// Runtime SQLite Records (`src-tauri/src/runtime_db.rs`)
// =============================================================================

export interface WorkspaceRecord {
  id: string
  root_path: string
  project_code: string
  name: string
  local_port_override: number | null
  active_env_slug: string | null
  last_sync_hashes_json: string
  remote_server_url: string | null
  remote_project_id: string | null
  updated_at: string
}

export interface SearchIndexEntry {
  workspace_id: string
  entity_kind: string
  entity_key: string
  title: string
  subtitle: string
  protocol: string | null
  updated_at: string
}

export interface RequestLogRecord {
  id: string
  workspace_id: string
  port: number
  protocol: string
  method: string
  path: string
  status_code: number
  latency_ms: number
  match_source: string
  matched_api_key: string | null
  matched_example_name: string | null
  request_headers: Record<string, string>
  response_headers: Record<string, string>
  request_preview: string
  response_preview: string
  timestamp_utc: string
}

export interface RequestLogFilter {
  protocol?: string | null
  match_source?: string | null
  search?: string | null
  status_min?: number | null
  status_max?: number | null
  limit?: number | null
  offset?: number | null
}

export interface RequestLogQuery extends RequestLogFilter {
  workspace_id: string
}

export interface ExampleVersionSummary {
  id: number
  workspace_id: string
  api_key: string
  example_name: string
  note: string
  created_at: string
}

export interface ExampleVersionRecord {
  id: number
  workspace_id: string
  api_key: string
  example_name: string
  stub: ExampleStub
  note: string
  created_at: string
}

export interface LoadReportSummaryRow {
  report_id: string
  workspace_id: string
  project_code: string
  plan_id: string
  scenario_id: string
  source: string
  sla_passed: boolean
  avg_rps: number
  peak_rps: number
  p99_ms: number
  error_rate: number
  started_at: string
  ended_at: string
}

export interface MetricDelta {
  baseline: number
  candidate: number
  delta: number
  delta_pct: number | null
}

export interface LoadReportComparison {
  baseline_report_id: string
  candidate_report_id: string
  baseline_sla_passed: boolean
  candidate_sla_passed: boolean
  avg_rps: MetricDelta
  peak_rps: MetricDelta
  latency_avg_ms: MetricDelta
  p50_ms: MetricDelta
  p90_ms: MetricDelta
  p95_ms: MetricDelta
  p99_ms: MetricDelta
  p999_ms: MetricDelta
  error_rate: MetricDelta
}

// =============================================================================
// Workspace Runtime, Mock Server & Live Events (`src-tauri/src/host_runtime.rs`)
// =============================================================================

export interface WorkspaceSummary {
  record: WorkspaceRecord
  is_open: boolean
  mock_running: boolean
  mock_port: number | null
  parse_error_count: number
}

export type RequestBodyMode =
  | 'none'
  | 'json'
  | 'text'
  | 'xml'
  | 'html'
  | 'javascript'
  | 'raw'
  | 'multipart'
  | 'urlencoded'
  | 'binary'

export type MultipartFieldKind = 'text' | 'file'

export interface MultipartFieldSpec {
  key: string
  field_type: MultipartFieldKind
  value: string
  file_path: string
  content_type: string
  enabled: boolean
  description: string
}

export type RequestAuthKind = 'none' | 'bearer' | 'basic' | 'api_key'
export type ApiKeyLocation = 'header' | 'query'

export interface RequestAuthSpec {
  kind: RequestAuthKind
  token: string
  username: string
  password: string
  api_key_name: string
  api_key_value: string
  api_key_in: ApiKeyLocation
}

export interface RequestExtractRuleSpec {
  id: string
  enabled: boolean
  variable_name: string
  source: string
  save_as_secret: boolean
}

export interface RequestSettingsSpec {
  timeout_ms: number | null
  follow_redirects: boolean
  max_redirects: number | null
  max_response_bytes: number | null
  insecure_tls: boolean
  auto_decompress: boolean
  via_capture_proxy?: boolean
}

export interface RequestKvItem {
  key: string
  value: string
  enabled: boolean
  description: string
}

export interface SavedRequestSpec {
  id: string
  name: string
  directory_path: string
  sort_order: number
  protocol: ProtocolKind
  method: string
  url: string
  params: RequestKvItem[]
  path_params?: RequestKvItem[]
  headers: RequestKvItem[]
  disabled_auto_headers?: string[]
  body_mode: RequestBodyMode
  body_text: string
  multipart_fields?: MultipartFieldSpec[]
  binary_file_path?: string
  auth?: RequestAuthSpec
  graphql_query: string
  graphql_variables: string
  graphql_operation_name: string
  grpc_service: string
  grpc_method: string
  grpc_call_type: GrpcCallType
  grpc_message_json: string
  grpc_metadata: RequestKvItem[]
  ws_send_text: string
  ws_frame_type: WsFrameType
  assertions: AssertionSpec[]
  extract_rules?: RequestExtractRuleSpec[]
  pre_steps?: ScenarioStepSpec[]
  post_steps?: ScenarioStepSpec[]
  settings?: RequestSettingsSpec
  description: string
}

export type WorkspaceFolderInspectStatus =
  | 'empty_or_new'
  | 'existing_workspace'
  | 'invalid_manifest'
  | 'not_directory'

export interface WorkspaceFolderInspection {
  status: WorkspaceFolderInspectStatus
  resolved_path: string
  project_code: string | null
  name: string | null
  default_port: number | null
  message_zh: string | null
  message_en: string | null
}

export interface WorkspaceSnapshot {
  record: WorkspaceRecord
  project: SimMockProjectEnvelope
  parse_errors: WorkspaceParseError[]
  proto_sources: Record<string, string>
  layout: WorkspaceLayoutKind
  mock_status: MockServerStatus | null
  requests: SavedRequestSpec[]
  request_directories: string[]
  standalone_port?: number | null
  standalone_keep_prefix?: boolean
  hot_reloaded?: boolean
}

export interface MockServerStatus {
  workspace_id: string
  project_code: string
  name: string
  port: number
  running: boolean
  active_env_slug: string | null
  request_count: number
  started_at_utc: string
}

export type MockMatchSource = 'stub' | 'proxy' | 'miss'

export interface MockTrafficEvent {
  id: string
  port: number
  protocol: ProtocolKind
  method: string
  path: string
  status_code: number
  latency_ms: number
  match_source: MockMatchSource
  matched_api_key: string | null
  matched_example_name: string | null
  request_headers: Record<string, string>
  response_headers: Record<string, string>
  request_preview: string
  response_preview: string
  timestamp_utc: string
}

export interface WorkspaceTrafficNotification {
  workspace_id: string
  event: MockTrafficEvent
  request_count: number
}

export interface WorkspaceReloadNotification {
  workspace_id: string
  root_path: string
  changed_relative_paths: string[]
  parse_errors: WorkspaceParseError[]
  mock_reloaded: boolean
  reloaded_at_utc: string
  reload_error?: DesktopHostError | null
}

export interface CsvAssetPreview {
  asset_key: string
  relative_path: string
  headers: string[]
  rows: string[][]
  total_rows_sampled: number
  truncated: boolean
  size_bytes: number
}

export type ExportFormatKind =
  | 'native_json'
  | 'postman_collection'
  | 'open_api_json'
  | 'open_api_yaml'
  | 'proto'
  | 'curl'

export type ExportFormatInput =
  | ExportFormatKind
  | 'native'
  | 'postman'
  | 'openapi_json'
  | 'openapi_yaml'

export interface ImportOptions {
  project_code?: string | null
  project_name?: string | null
  default_port?: number
  faker_locale?: string
  environment_scope?: EnvironmentScope
}

// =============================================================================
// Multi-Protocol Debug & Matcher Helpers (`host_runtime.rs`, `commands.rs`)
// =============================================================================

export interface HttpTimingBreakdown {
  dns_ms: number
  tcp_ms: number
  tls_ms: number
  ttfb_ms: number
  download_ms: number
  total_ms: number
}

export interface AssertionOutcome {
  target: string
  operator: MatchOperator
  expected?: JsonValue | null
  actual?: JsonValue | null
  passed: boolean
  message_zh: string
  message_en: string
}

export interface ResolvedHttpRequestSnapshot {
  method: string
  url: string
  headers: Record<string, string>
  body_size_bytes: number
  body_preview: string
}

export interface ExtractedVarOutcome {
  variable_name: string
  source: string
  value_preview: string
  save_as_secret: boolean
  applied: boolean
  message_zh: string
  message_en: string
}

export interface ExtractedVarApplyItem {
  variable_name: string
  value: string
  save_as_secret: boolean
  persist_to_env_file?: boolean
}

export interface DebugHistoryRecord {
  id: string
  workspace_id?: string | null
  protocol: string
  method: string
  url: string
  status_code?: number | null
  latency_ms?: number | null
  response_size_bytes?: number | null
  request_snapshot_json: string
  response_snapshot_json: string
  error_json?: string | null
  created_at_utc: string
}

export interface DebugHistoryQuery {
  workspace_id?: string | null
  search?: string | null
  method?: string | null
  limit?: number | null
}

export interface DebugHttpRequest {
  request_id?: string | null
  workspace_id?: string | null
  env_slug?: string | null
  method: string
  url: string
  headers?: Record<string, string>
  body_mode?: RequestBodyMode | null
  body?: string | null
  body_base64?: string | null
  multipart_fields?: MultipartFieldSpec[]
  binary_file_path?: string | null
  auth?: RequestAuthSpec | null
  path_params?: Record<string, string>
  disabled_auto_headers?: string[]
  timeout_ms?: number | null
  follow_redirects?: boolean
  max_redirects?: number | null
  max_response_bytes?: number | null
  insecure_tls?: boolean
  auto_decompress?: boolean
  proxy_url?: string | null
  assertions?: AssertionSpec[]
  extract_rules?: RequestExtractRuleSpec[]
  pre_steps?: ScenarioStepSpec[]
  post_steps?: ScenarioStepSpec[]
  domain?: 'personal' | 'project' | null
  target_set_slug_default?: string | null
  record_history?: boolean
  extra_vars?: Record<string, JsonValue>
}

export interface CapturedVarMutation {
  target_set_slug: string
  key: string
  value: JsonValue
}

export interface DebugHttpResult {
  status: number
  final_url: string
  headers: Record<string, string>
  set_cookies?: string[]
  raw_headers?: Array<[string, string]>
  content_type?: string | null
  decompressed_from?: string | null
  redirect_count?: number
  body_text: string
  body_base64?: string | null
  body_json: JsonValue | null
  body_size_bytes: number
  timings: HttpTimingBreakdown
  assertions: AssertionOutcome[]
  assertions_passed: boolean
  resolved_request?: ResolvedHttpRequestSnapshot
  extracted_vars?: ExtractedVarOutcome[]
  pre_steps_failed?: boolean
  pre_step_outcomes?: StepExecutionOutcome[]
  post_step_outcomes?: StepExecutionOutcome[]
  persisted_mutations?: CapturedVarMutation[]
  error?: DesktopHostError | null
}

export interface DebugGraphQlRequest {
  workspace_id?: string | null
  env_slug?: string | null
  url: string
  query: string
  operation_name?: string | null
  variables?: JsonValue | null
  headers?: Record<string, string>
  timeout_ms?: number | null
  extra_vars?: Record<string, JsonValue>
}

export interface GraphQlClientResponse {
  status: number
  headers: Record<string, string>
  data: JsonValue | null
  errors: JsonValue[]
  extensions: JsonValue | null
  raw_body: string
  timings: HttpTimingBreakdown
}

export type DebugGraphQlResult = GraphQlClientResponse

export interface DebugSseRequest {
  request_id?: string | null
  workspace_id?: string | null
  env_slug?: string | null
  url: string
  method?: string
  headers?: Record<string, string>
  body?: string | null
  timeout_ms?: number | null
  max_events?: number | null
  max_response_bytes?: number | null
  unlimited_stream?: boolean
  extra_vars?: Record<string, JsonValue>
}

export interface SseReceivedEvent {
  event: string | null
  id: string | null
  data: string
  retry_ms: number | null
}

export interface SseStreamResult {
  status: number
  headers: Record<string, string>
  events: SseReceivedEvent[]
  timed_out: boolean
  cancelled?: boolean
  truncated_by_max_events: boolean
  total_ms: number
}

export interface WsFrameMessage {
  frame_type: string
  payload: string
}

export type WsConnectionStatus = 'idle' | 'connecting' | 'connected' | 'closed'

export interface DebugWsConnectRequest {
  session_id: string
  workspace_id?: string | null
  env_slug?: string | null
  url: string
  headers?: Record<string, string>
  subprotocols?: string[]
  timeout_ms?: number | null
  extra_vars?: Record<string, JsonValue>
}

export interface DebugWsConnectResponse {
  session_id: string
  status_code: number
  negotiated_subprotocol: string | null
  response_headers: Record<string, string>
  handshake_ms: number
}

export interface DebugWsSendRequest {
  session_id: string
  workspace_id?: string | null
  env_slug?: string | null
  frame: WsFrameMessage
  extra_vars?: Record<string, JsonValue>
}

export type DebugWsLiveEvent =
  | { kind: 'frame'; session_id: string; frame: WsFrameMessage }
  | {
      kind: 'closed'
      session_id: string
      closed_cleanly: boolean
      code: number | null
      reason: string | null
    }
  | { kind: 'error'; session_id: string; error: DesktopHostError }

export interface DebugWsRequest {
  workspace_id?: string | null
  env_slug?: string | null
  url: string
  headers?: Record<string, string>
  subprotocols?: string[]
  outbound_frames?: WsFrameMessage[]
  expected_receive_count?: number | null
  timeout_ms?: number | null
  extra_vars?: Record<string, JsonValue>
}

export interface WsSessionResult {
  status_code: number
  negotiated_subprotocol: string | null
  response_headers: Record<string, string>
  received_frames: WsFrameMessage[]
  closed_cleanly: boolean
  timed_out: boolean
  total_ms: number
}

export interface DebugGrpcRequest {
  endpoint: string
  service: string
  method_name: string
  call_type?: GrpcCallType
  metadata?: Record<string, string>
  request_messages?: JsonValue[]
  timeout_ms?: number | null
  env_slug?: string | null
  inline_proto_sources?: Record<string, string>
  extra_vars?: Record<string, JsonValue>
}

export interface DebugGrpcCommandRequest extends DebugGrpcRequest {
  workspace_id?: string | null
}

export interface GrpcClientResponse {
  http_status: number
  grpc_status: number
  grpc_status_name: string
  grpc_message: string | null
  response_headers: Record<string, string>
  response_trailers: Record<string, string>
  response_messages: JsonValue[]
  total_ms: number
}

export type DebugGrpcResult = GrpcClientResponse

export interface ProtoMethodSummary {
  name: string
  full_name: string
  input_type: string
  output_type: string
  call_type: GrpcCallType
}

export interface ProtoServiceSummary {
  full_name: string
  name: string
  methods: ProtoMethodSummary[]
}

export type ProtoInspectResult = ProtoServiceSummary[]

export interface TemplateFunctionMeta {
  name: string
  name_en?: string
  category: string
  signature: string
  signature_en?: string
  returns: string
  description: string
  description_en?: string
  example: string
  cn_only?: boolean
  default_args?: string | null
}

export interface TemplatePreviewRequest {
  template_source: string
  context?: JsonValue
}

export type TemplatePreviewResult = JsonValue

export interface TemplatizeOptions {
  max_depth?: number
  min_repeat_len?: number
  key_overlap_threshold?: number
}

export interface TemplatizeRequest {
  input: JsonValue
  options?: TemplatizeOptions | null
}

export type TemplatizeResult = JsonValue

export type SchemaDiffKind = 'missing_field' | 'type_mismatch' | 'extra_field'

export interface SchemaDiffEntry {
  path: string
  kind: SchemaDiffKind
  expected: string
  actual: string
  message_zh: string
  message_en: string
}

export interface SchemaDiffOptions {
  max_depth?: number
  report_extra_fields?: boolean
}

export interface SchemaDiffRequest {
  expected: JsonValue
  actual: JsonValue
  options?: SchemaDiffOptions | null
}

export interface SchemaDiffReport {
  clean: boolean
  diff_count: number
  diffs: SchemaDiffEntry[]
}

export type SchemaDiffResult = SchemaDiffReport

// =============================================================================
// Data Bank & Scenario (`simmock-runner`, `commands.rs`, `host_runtime.rs`)
// =============================================================================

export type SqlDialect = 'mysql' | 'postgres' | 'sqlite'

export interface SqlExecutionResult {
  dialect: SqlDialect
  columns: string[]
  rows: Array<Record<string, JsonValue>>
  row_count: number
  truncated: boolean
  affected_rows: number
  last_insert_id: number | null
  duration_ms: number
}

export interface RedisExecutionResult {
  command: string
  value: JsonValue
  duration_ms: number
}

export interface DataSourceHealthReport {
  datasource_key: string
  db_type: DataSourceType
  ok: boolean
  latency_ms: number
}

export interface BankOperationExecuteRequest {
  workspace_id: string
  operation_key: string
  vars?: Record<string, JsonValue>
}

export interface BankOperationResult {
  operation_key: string
  datasource_key: string
  op_type: BankOperationType
  sql: SqlExecutionResult | null
  redis: RedisExecutionResult | null
  result_json: JsonValue
  captured_vars: Record<string, JsonValue>
  duration_ms: number
}

export type ScenarioPhase = 'setup' | 'main' | 'teardown'

export interface StepExecutionOutcome {
  step_id: string
  phase: ScenarioPhase
  kind: ScenarioStepKind
  target: string
  passed: boolean
  duration_ms: number
  status_code?: number | null
  grpc_status?: number | null
  bytes_sent: number
  bytes_received: number
  assertions: AssertionOutcome[]
  extracted_vars: Record<string, JsonValue>
  error?: BilingualError | null
}

export interface ScenarioExecutionReport {
  scenario_id: string
  scenario_name: string
  env_slug: string
  passed: boolean
  duration_ms: number
  setup_results: StepExecutionOutcome[]
  main_results: StepExecutionOutcome[]
  teardown_results: StepExecutionOutcome[]
  final_vars: Record<string, JsonValue>
  failed_assertions: number
  error?: BilingualError | null
  main_bank_ops: string[]
}

export interface ScenarioExecuteRequest {
  workspace_id: string
  scenario_id: string
  env_slug?: string | null
  override_vars?: Record<string, JsonValue>
}

export interface ScenarioExecutionBundle {
  report: ScenarioExecutionReport
  main_bank_op_warnings: string[]
}

// =============================================================================
// Isolated Load Testing (`src-tauri/src/load_worker.rs`, `simmock-runner`)
// =============================================================================

export interface LoadStartRequest {
  workspace_id: string
  plan_id: string
  env_slug?: string | null
  confirm_non_loopback?: boolean
  request_timeout_ms?: number | null
  extra_vars?: Record<string, JsonValue>
}

export interface LoadStartReceipt {
  run_id: string
  slice_id: string
  workspace_id: string
  plan_id: string
  scenario_id: string
  main_bank_ops_warning: string[]
  started_at_utc: string
}

export interface MetricsTick {
  slice_id: string
  elapsed_ms: number
  active_vus: number
  requests_total: number
  requests_failed: number
  rps: number
  p50_ms: number
  p90_ms: number
  p95_ms: number
  p99_ms: number
  bytes_sent: number
  bytes_received: number
}

export type LoadStreamEvent =
  | {
      type: 'started'
      run_id: string
      slice_id: string
      main_bank_ops_warning: string[]
      started_at_utc: string
    }
  | {
      type: 'tick'
      run_id: string
      tick: MetricsTick
    }
  | {
      type: 'completed'
      run_id: string
      report: LoadReportEnvelope
      main_bank_ops_warning: string[]
    }
  | {
      type: 'stopped'
      run_id: string
      report: LoadReportEnvelope | null
    }
  | {
      type: 'failed'
      run_id: string
      error: DesktopHostError
    }

export interface ActiveLoadRunSummary {
  run_id: string
  slice_id: string
  workspace_id: string
  plan_id: string
  scenario_id: string
  started_at_utc: string
}

// =============================================================================
// Dual-Track Three-Way Sync (`src-tauri/src/host_runtime.rs`)
// =============================================================================

export interface SyncPushOutcome {
  plan: SyncPlan
  pushed: boolean
  updated_base_hashes: Record<string, string>
  server_response?: JsonValue | null
}

export interface SyncResolutionRequest {
  workspace_id: string
  merged_project: SimMockProjectEnvelope
  remote_project: SimMockProjectEnvelope
  acknowledged_entity_keys: string[]
  include_local_envs: boolean
  server_url?: string
  project_id?: string
  token_secret_ref?: string
}

// =============================================================================
// Platform, Dialog & Tray (`src-tauri/src/commands.rs`, `tray.rs`)
// =============================================================================

export type PlatformOs = 'macos' | 'windows' | 'linux'

export interface PlatformInfo {
  os: PlatformOs
  keyring_fallback_active: boolean
  keyring_backend?: string
  keychain_locked?: boolean
}

export type SecretSlotDescriptor =
  | {
      kind: 'env'
      domain: 'personal' | 'project'
      project_code?: string | null
      env_slug: string
      var_key: string
    }
  | {
      kind: 'bank_set'
      domain: 'personal' | 'project'
      project_code?: string | null
      set_slug: string
      var_key: string
    }
  | {
      kind: 'datasource'
      domain: 'personal' | 'project'
      project_code?: string | null
      datasource_key: string
    }
  | {
      kind: 'server_profile'
      profile_id: string
    }

export interface KeyringStatus {
  backend: string
  fallback_active: boolean
  keychain_locked: boolean
  fallback_secret_count: number
  last_os_error: string | null
}

export interface VaultMigrationReport {
  migrated_count: number
  remaining_fallback_count: number
  warnings: string[]
}

export interface AuthSecretStoreAndBindRequest {
  domain: 'personal' | 'project'
  workspace_id?: string | null
  env_slug?: string | null
  preferred_key: string
  secret_value: string
  description?: string | null
}

export interface AuthSecretStoreAndBindResponse {
  var_key: string
  expression: string
  domain: string
  env_slug: string
  secret_ref: string
}

export interface FileFilterArg {
  name: string
  extensions: string[]
}

export interface TrayServiceSummary {
  id: string
  name: string
  port: number
  running: boolean
  request_count: number
}

// =============================================================================
// HTTP/HTTPS Traffic Capture Proxy (`src-tauri/src/capture/`)
// =============================================================================

export type HttpsDecryptMode = 'all' | 'whitelist' | 'http_only'
export type UpstreamProxyMode = 'direct' | 'auto_follow_original' | 'manual'
export type CaTrustState = 'not_exported' | 'untrusted' | 'trusted' | 'unknown'
export type TlsCaptureState = 'plain_http' | 'mitm_decrypted' | 'bypass_tunnel' | 'tls_failed'
export type ThrottleProfile = 'off' | 'fast4g' | 'regular3g' | 'slow3g' | 'high_latency' | 'custom'
export type InterceptPhase = 'request' | 'response'
export type InterceptAction = 'execute' | 'skip' | 'mock_reply' | 'abort'
export type BreakpointScope = 'all' | 'rules_only'
export type RewriteRuleKind = 'map_local_mock' | 'map_local_file' | 'map_remote' | 'rewrite'

export type ClientAppKind = 'local_app' | 'remote_device' | 'replay' | 'unknown'

export type CaptureBookmarkKind = 'host' | 'app'

export interface CaptureBookmark {
  kind: CaptureBookmarkKind
  key: string
  label: string
}

export interface ReverseProxyRule {
  id: string
  name: string
  enabled: boolean
  listen_host: string
  listen_port: number
  target_base_url: string
  listen_tls?: boolean
  tls_host?: string | null
}

export interface UpstreamRouteRule {
  id: string
  name: string
  enabled: boolean
  domains: string[]
  proxy_url?: string | null
}

export interface CaptureSettings {
  port: number
  bind_host: string
  auto_system_proxy: boolean
  takeover_system_socks_proxy?: boolean
  capture_loopback: boolean
  upstream_proxy_mode: UpstreamProxyMode
  manual_upstream_proxy: string | null
  upstream_routing_rules?: UpstreamRouteRule[]
  https_decrypt_mode: HttpsDecryptMode
  decrypt_whitelist: string[]
  decrypt_blacklist: string[]
  bypass_domains: string[]
  always_bypass_upstream_for_local?: boolean
  upstream_bypass_domains?: string[]
  strip_alt_svc_header?: boolean
  capture_raw_tcp_preview?: boolean
  pac_whitelist_domains?: string[]
  reverse_proxy_rules?: ReverseProxyRule[]
  mihomo_controller_enabled?: boolean
  mihomo_controller_url?: string | null
  mihomo_switch_group?: string
  mihomo_capture_proxy_name?: string
  mihomo_fallback_proxy_name?: string
  allow_insecure_upstream: boolean
  auto_bypass_https_when_ca_untrusted: boolean
  breakpoint_timeout_secs: number
  breakpoint_max_body_bytes: number
  replay_skip_breakpoints: boolean
  breakpoint_scope: BreakpointScope
  breakpoint_skip_static_assets: boolean
  memory_window_limit: number
  sqlite_max_entries: number
  body_preview_max_bytes: number
  clear_on_exit: boolean
  redact_sensitive_on_export: boolean
  throttle_profile: ThrottleProfile
  throttle_latency_ms: number
  throttle_download_kbps: number
  throttle_upload_kbps: number
  hidden_hosts: string[]
  identify_client_app?: boolean
  hidden_apps?: string[]
  pinned_bookmarks?: CaptureBookmark[]
}

export interface SysProxySnapshot {
  id: string
  platform: string
  service_or_scope: string
  original_state_json: string
  captured_port: number
  upstream_proxy_url: string | null
  active: boolean
  created_at_utc: string
}

export type CaptureUndoActionKind =
  | 'clear_all'
  | 'delete_entries'
  | 'delete_by_host'
  | 'delete_by_app'
  | 'mark_host_color'
  | 'mark_hosts_color'
  | 'mark_entry_color'
  | 'mark_entries_color'
  | 'clear_all_marks'

export interface CaptureUndoMeta {
  step_id?: number
  action_kind: CaptureUndoActionKind
  affected_count: number
  host: string | null
}

export interface CaptureUndoResult {
  performed: boolean
  step_id?: number | null
  action_kind: CaptureUndoActionKind | null
  affected_count: number
  host: string | null
  entries: CaptureEntrySummary[]
  total_captured: number
  can_undo: boolean
  can_redo: boolean
  next_undo: CaptureUndoMeta | null
  next_redo: CaptureUndoMeta | null
}

export interface DetectedLocalProxyCandidate {
  url: string
  port: number
  label: string
  protocol: string
}

export interface CaptureStatus {
  running: boolean
  port: number
  bind_host: string
  recording_paused: boolean
  system_proxy_enabled: boolean
  active_upstream_proxy: string | null
  upstream_proxy_error?: string | null
  breakpoints_enabled: boolean
  intercept_request_enabled: boolean
  intercept_response_enabled: boolean
  breakpoint_scope: BreakpointScope
  pending_intercept_count: number
  stale_proxy_snapshot: SysProxySnapshot | null
  total_captured: number
  dropped_samples: number
  ca_trust_state: CaTrustState
  https_mitm_active: boolean
  sys_proxy_override_interface: string | null
  tun_detected_upstream_candidates?: DetectedLocalProxyCandidate[]
  proxy_restore_skipped_reason?: string | null
  detected_os_pac_url?: string | null
  active_reverse_proxy_ports?: number[]
  reverse_proxy_errors?: Record<string, string>
  mihomo_controller_active?: boolean
  mihomo_controller_error?: string | null
  can_undo?: boolean
  can_redo?: boolean
  next_undo?: CaptureUndoMeta | null
  next_redo?: CaptureUndoMeta | null
}

export interface MihomoMergeRequest {
  domains: string[]
  process_names?: string[]
  ports?: number[]
  return_listener_port?: number
  fallback_proxy_name?: string
  switch_group_name?: string
  block_quic_udp_443?: boolean
}

export interface MihomoMergeResult {
  yaml: string
  return_upstream_url: string
  switch_group_name: string
  capture_proxy_name: string
  exclude_filter_hint: string
}

export interface MihomoControllerProbeResult {
  reachable: boolean
  group_found: boolean
  current_proxy: string | null
  available_proxies: string[]
  error: string | null
}

export interface CaptureGrpcDecodedFrame {
  index: number
  compressed: boolean
  byte_len: number
  json: JsonValue
  decode_error: string | null
}

export interface CaptureGrpcDecodeResult {
  entry_id: string
  mode: 'schema' | 'wire_blackbox' | string
  service_name: string | null
  method_name: string | null
  input_type: string | null
  output_type: string | null
  grpc_status: string | null
  grpc_message: string | null
  grpc_encoding: string | null
  request_frames: CaptureGrpcDecodedFrame[]
  response_frames: CaptureGrpcDecodedFrame[]
  notice: string | null
}

export interface UpstreamProxyProbeResult {
  proxy_url: string | null
  reachable: boolean
  error: string | null
}

export interface CaptureTiming {
  dns_ms: number
  tcp_ms: number
  tls_ms: number
  ttfb_ms: number
  download_ms: number
  total_ms: number
}

export interface CaptureEntrySummary {
  id: string
  seq_no: number
  scheme: string
  host: string
  port: number
  method: string
  path: string
  query_string: string
  status_code: number | null
  content_type: string
  resource_type: string
  tls_state: TlsCaptureState
  is_replay: boolean
  intercepted_phase: InterceptPhase | null
  error_code: string | null
  request_size: number
  response_size: number
  duration_ms: number
  started_at_ms: number
  req_truncated: boolean
  resp_truncated: boolean
  is_binary: boolean
  matched_rule?: string | null
  ws_frame_count?: number
  client_app_id?: string | null
  client_app_name?: string | null
  client_pid?: number | null
  client_app_kind?: ClientAppKind
  outbound_route?: string | null
}

export interface CapturedWsFrame {
  seq: number
  direction: string
  opcode: string
  payload_preview: string
  size_bytes: number
  is_base64: boolean
  truncated: boolean
  timestamp_ms: number
}

export interface CaptureEntryDetail {
  summary: CaptureEntrySummary
  reason: string
  protocol: string
  client_addr: string
  remote_ip: string
  upstream_proxy_used: string | null
  timing: CaptureTiming
  request_headers: Record<string, string>
  response_headers: Record<string, string>
  request_body_preview: string
  response_body_preview: string
  request_body_is_base64: boolean
  response_body_is_base64: boolean
  error_message: string | null
  ws_frames?: CapturedWsFrame[]
}

export interface CaptureListFilter {
  keyword?: string | null
  is_regex?: boolean
  search_body?: boolean
  protocols?: string[]
  resource_types?: string[]
  methods?: string[]
  status_groups?: string[]
  host_focus?: string | null
  app_focus?: string | null
  only_replayed?: boolean
  only_intercepted?: boolean
  limit?: number | null
  offset?: number | null
}

export interface CaptureBreakpointRule {
  id: string
  name: string
  enabled: boolean
  url_pattern: string
  is_regex: boolean
  methods: string[]
  break_request: boolean
  break_response: boolean
  status_filter: string | null
  sort_order: number
}

export interface PendingIntercept {
  intercept_id: string
  entry_id: string
  rule_id: string
  rule_name: string
  phase: InterceptPhase
  method: string
  url: string
  status_code: number | null
  reason: string
  headers: Record<string, string>
  body_text: string
  is_binary: boolean
  created_at_ms: number
  timeout_secs: number
}

export interface InterceptResolution {
  action: InterceptAction
  method?: string | null
  url?: string | null
  status_code?: number | null
  reason?: string | null
  headers?: Record<string, string> | null
  body_text?: string | null
  body_is_base64?: boolean
}

export interface CaInfo {
  subject: string
  fingerprint_sha256: string
  not_before_utc: string
  not_after_utc: string
  cert_path: string
  exported: boolean
  trust_state: CaTrustState
  spki_sha256_base64?: string
}

export interface CaptureLanInfo {
  lan_ips: string[]
  port: number
  bind_host: string
  lan_enabled: boolean
  cert_page_url: string
  cert_download_url: string
}

export type RewriteAction =
  | { type: 'set_request_header'; key: string; value: string }
  | { type: 'remove_request_header'; key: string }
  | { type: 'set_query_param'; key: string; value: string }
  | { type: 'remove_query_param'; key: string }
  | { type: 'set_response_header'; key: string; value: string }
  | { type: 'remove_response_header'; key: string }
  | { type: 'replace_request_body'; search: string; replacement: string; is_regex: boolean }
  | { type: 'replace_response_body'; search: string; replacement: string; is_regex: boolean }
  | { type: 'set_response_status'; status_code: number }

export interface CaptureRewriteRule {
  id: string
  name: string
  enabled: boolean
  kind: RewriteRuleKind
  url_pattern: string
  is_regex: boolean
  methods: string[]
  target_url: string | null
  local_file_path: string | null
  mock_port: number | null
  mock_path_override: string | null
  actions: RewriteAction[]
  sort_order: number
}

export interface ReplayAdvancedRequest {
  entry_id: string
  count: number
  concurrency: number
  interval_ms: number
  skip_breakpoints: boolean
  per_worker?: boolean
}

export interface ReplayAdvancedReport {
  total: number
  succeeded: number
  failed: number
  min_ms: number
  avg_ms: number
  p95_ms: number
  max_ms: number
  entry_ids: string[]
  cancelled?: boolean
}

export interface ReplayProgressEvent {
  run_id: string
  entry_id: string
  total: number
  completed: number
  succeeded: number
  failed: number
  running: boolean
  cancelled: boolean
}

export interface InterceptPendingEvent {
  added: PendingIntercept | null
  pending_count: number
}

// =============================================================================
// Storage Root, Unified Multi-Project Gateway & Personal Domain
// (`src-tauri/src/{personal_domain,gateway_manager,runtime_db}.rs`)
// =============================================================================

export interface StorageStatus {
  root: string
  initialized: boolean
  used_fallback: boolean
  notice?: DesktopHostError | null
  skipped_symlinks?: string[]
}

export interface UnifiedGatewayStatus {
  running: boolean
  port: number
  bound_port: number | null
  mounted_projects: string[]
  project_errors: Record<string, DesktopHostError>
}

export interface MockProjectRecord {
  id: string
  project_code: string
  name: string
  relative_path: string
  storage_root?: string
  local_route_slug?: string
  enabled: boolean
  standalone_port: number | null
  standalone_keep_prefix: boolean
  sort_order?: number
  remote_server_url: string | null
  remote_project_id: string | null
  last_sync_hashes_json: string
  updated_at: string
}

export interface LegacyBankMigrationReport {
  migrated_vars?: number
  migrated_operations?: number
  rewritten_refs?: number
  [key: string]: unknown
}

export interface MockProjectSummary {
  record: MockProjectRecord
  mounted_on_gateway: boolean
  gateway_port: number | null
  standalone_bound_port: number | null
  last_error?: DesktopHostError | null
  migration_report?: LegacyBankMigrationReport | null
  skipped_symlinks?: string[]
}

export interface MockProjectSyncStatus {
  id: string
  project_code: string
  local_route_slug: string
  remote_server_url: string | null
  remote_project_id: string | null
  has_baseline: boolean
  synced_entity_count: number
  is_dirty: boolean
  dirty_count: number
}

export interface PersonalDatasourcesSnapshot {
  datasources: import('./contracts.ts').DataSourceSpec[]
  parse_errors: DesktopHostError[]
}

export interface MockProjectCreateParams {
  code: string
  name: string
  description?: string | null
  basePath?: string | null
  defaultPort?: number | null
  standalonePort?: number | null
  standaloneKeepPrefix?: boolean | null
}

export interface PersonalEnvsSnapshot {
  environments: EnvironmentSpec[]
  parse_errors: WorkspaceParseError[]
}

export interface PersonalBankSetsSnapshot {
  sets: BankVariableSetSpec[]
  parse_errors: WorkspaceParseError[]
}

export interface PersonalRequestsSnapshot {
  requests: SavedRequestSpec[]
  directories: string[]
  parse_errors?: WorkspaceParseError[]
}

export interface PersonalSpaceEnvelope {
  requests: SavedRequestSpec[]
  environments: EnvironmentSpec[]
  bank: BankSpec
  updated_at: string
}

// =============================================================================
// Team Server Profiles, PKCE Auth, Cloud Projects & Personal Sync
// (`src-tauri/src/server_auth.rs`)
// =============================================================================

export type ServerProfileAuthKind = 'browser_pkce' | 'password' | 'token'

export interface ServerProfileSummary {
  id: string
  name: string
  server_url: string
  profile_slug: string
  user_id: string | null
  username: string | null
  display_name: string | null
  avatar_url: string | null
  auth_kind: ServerProfileAuthKind | string
  token_secret_ref: string
  has_token: boolean
  is_active: boolean
  last_verified_at: string | null
  updated_at: string
}

export interface PkceStartResult {
  session_id: string
  authorize_url: string
  redirect_uri: string
  expires_at: string
}

export type PkceSessionStatus =
  | {
      status: 'pending'
      session_id: string
      authorize_url: string
      redirect_uri: string
      expires_at: string
    }
  | {
      status: 'completed'
      session_id: string
      profile: ServerProfileSummary
    }
  | {
      status: 'cancelled'
      session_id: string
    }
  | {
      status: 'timed_out'
      session_id: string
    }
  | {
      status: 'failed'
      session_id: string
      error: DesktopHostError
    }

export interface PkceStartRequest {
  server_url: string
  profile_name?: string | null
  token_name?: string | null
  expires_in_days?: number | null
  allow_insecure_http?: boolean
  locale?: 'zh-CN' | 'en-US' | string | null
}

export interface PasswordLoginRequest {
  server_url: string
  username: string
  password: string
  profile_name?: string | null
  token_name?: string | null
  expires_in_days?: number | null
  allow_insecure_http?: boolean
}

export interface TokenLoginRequest {
  server_url: string
  token: string
  profile_name?: string | null
  project_code?: string | null
  allow_insecure_http?: boolean
}

export interface CloudProjectItem {
  id: string
  code: string
  name: string
  description: string
  base_path: string
  default_port: number | null
  is_public: boolean
  my_role: string | null
  updated_at: string | null
}

export interface CloudProjectListResponse {
  items: CloudProjectItem[]
  total: number
  page: number
  page_size: number
}

export interface PersonalSyncPlanResponse {
  profile_id: string
  server_url: string
  plan: SyncPlan
  local_space: PersonalSpaceEnvelope
  remote_space: PersonalSpaceEnvelope
  base_hashes: Record<string, string>
  remote_base_hashes: Record<string, string>
  remote_revision: string
}

export type PersonalMergeAction = 'take_remote' | 'take_local' | 'skip' | 'needs_resolution'

export interface PersonalSyncApplyPullResponse {
  profile_id: string
  server_url: string
  applied: boolean
  conflicts: string[]
  actions: Record<string, PersonalMergeAction>
  applied_upserts: string[]
  applied_deletes: string[]
  base_hashes: Record<string, string>
  revision?: string | null
  space?: PersonalSpaceEnvelope | null
}

export interface PersonalSyncPushRequest {
  conflict_strategy?: string | null
  resolutions?: Record<string, string> | null
  expected_revision?: string | null
  confirm_deletes?: boolean | null
  confirm_replace?: boolean | null
}

export interface PersonalSyncPushOutcome {
  synced: boolean
  conflict: boolean
  conflict_count: number
  pull_count: number
  confirm_required?: boolean
  confirm_code?: string | null
  pending_delete_keys?: string[]
  plan?: SyncPlan | null
  space?: PersonalSpaceEnvelope | null
  base_hashes: Record<string, string>
  revision?: string | null
  error?: DesktopHostError | null
}

export interface PersonalRequestImportReport {
  collection_name: string
  requests: SavedRequestSpec[]
  directories: string[]
  diagnostics: ImportDiagnostic[]
  skipped_scripts: SkippedScriptReport[]
  skipped_items: number
}

// =============================================================================
// App Version Metadata & Auto-Updater (`src-tauri/src/updater.rs`)
// =============================================================================

export interface UpdaterSettings {
  auto_check_on_startup: boolean
  skipped_version: string | null
  last_checked_at: string | null
}

export interface UpdaterSettingsPatch {
  auto_check_on_startup?: boolean | null
  skipped_version?: string | null
  clear_skipped_version?: boolean | null
}

export interface AppVersionInfo {
  version: string
  target_os: string
  target_arch: string
  repo_url: string
  releases_url: string
  updater_configured: boolean
  auto_check_on_startup: boolean
  skipped_version: string | null
  last_checked_at: string | null
}

export type UpdateCheckStatus = 'up_to_date' | 'available' | 'available_skipped'

export interface UpdateCheckResult {
  status: UpdateCheckStatus
  current_version: string
  latest_version: string | null
  pub_date: string | null
  release_notes: string | null
  release_url: string | null
  checked_at: string
}

export interface UpdateProgressEvent {
  phase: 'downloading' | 'installing' | 'restarting'
  downloaded_bytes: number
  total_bytes: number | null
  percent: number | null
}
