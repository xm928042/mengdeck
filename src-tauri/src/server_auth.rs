//! Team Server authentication (PKCE loopback, password, manual token), multi-Server profiles,
//! cloud project pull/publish with cross-Server collision isolation, and Personal Space 3-way sync.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use simmock_protocol::{
    api_canonical_sha256, bank_datasource_canonical_sha256, bank_set_canonical_sha256,
    canonical_sha256, compute_personal_sync_plan, environment_canonical_sha256,
    load_plan_canonical_sha256, plan_personal_three_way_actions, sanitize_personal_space_for_sync,
    saved_request_canonical_sha256, scenario_canonical_sha256, validate_personal_space_secrets,
    validate_project_json_secrets, validate_project_secrets, EnvironmentScope, EnvironmentSpec,
    PersonalChange, PersonalIncrementalPushRequest, PersonalMergeAction, PersonalMergeInput,
    PersonalSpaceEnvelope, ProtocolKind, RequestAuthKind as ProtocolRequestAuthKind,
    SavedRequestSpec as ProtocolSavedRequestSpec, SimMockProjectEnvelope, SyncPlan, PROJECT_FORMAT,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

use crate::error::{sanitize_ascii, scrub_sensitive_text, DesktopHostError};
use crate::keyring::{self, KeyringVault};
use crate::runtime_db::{
    MockProjectRecord, PersonalSyncStateRecord, RuntimeDb, ServerProfileRecord,
    SETTING_ACTIVE_SERVER_PROFILE_ID,
};
use crate::workspace_store::{
    self, ApiKeyLocation, RequestAuthKind, RequestAuthSpec, RequestBodyMode, RequestKvItem,
    SavedRequestSpec,
};

/// Default timeout for a PKCE browser loopback authorization session (10 minutes).
pub const DEFAULT_PKCE_TIMEOUT: Duration = Duration::from_secs(600);

/// Default user-visible token name sent to Team Server during desktop sign-in.
pub const DEFAULT_AUTH_TOKEN_NAME: &str = "MengDeck Desktop";

/// Default desktop user-token lifetime in days.
pub const DEFAULT_TOKEN_EXPIRES_DAYS: i64 = 90;

const MAX_CALLBACK_HEAD_BYTES: usize = 16 * 1024;
const MAX_CALLBACK_CONCURRENCY: usize = 8;
const MAX_PKCE_CODE_LEN: usize = 256;
const MAX_PKCE_ERROR_LEN: usize = 128;
const MAX_PKCE_ERROR_DESC_LEN: usize = 256;
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AUTH_RESPONSE_BYTES: usize = 1_048_576;
const MAX_SYNC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECENT_PKCE_STATUSES: usize = 64;
const SETTING_PERSONAL_SYNC_REVISION_PREFIX: &str = "personal_sync_revision:";

/// Sanitized Team Server profile returned across IPC (never contains plaintext tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfileSummary {
    pub id: String,
    pub name: String,
    pub server_url: String,
    pub profile_slug: String,
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    /// One of `"browser_pkce"`, `"password"`, or `"token"`.
    pub auth_kind: String,
    /// Opaque OS Keychain reference (`server-profile/<profile_id>`).
    pub token_secret_ref: String,
    pub has_token: bool,
    pub is_active: bool,
    pub last_verified_at: Option<String>,
    pub updated_at: String,
}

/// Immediate response returned when starting a PKCE loopback login session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceStartResult {
    pub session_id: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub expires_at: String,
}

/// Live or terminal status of a PKCE loopback authorization session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PkceSessionStatus {
    Pending {
        session_id: String,
        authorize_url: String,
        redirect_uri: String,
        expires_at: String,
    },
    Completed {
        session_id: String,
        profile: ServerProfileSummary,
    },
    Cancelled {
        session_id: String,
    },
    TimedOut {
        session_id: String,
    },
    Failed {
        session_id: String,
        error: DesktopHostError,
    },
}

/// Request payload for `server_auth_start_pkce`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PkceStartRequest {
    pub server_url: String,
    pub profile_name: Option<String>,
    pub token_name: Option<String>,
    pub expires_in_days: Option<i64>,
    pub allow_insecure_http: bool,
}

/// Request payload for `server_auth_login_password`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordLoginRequest {
    pub server_url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub token_name: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

/// Request payload for `server_auth_login_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenLoginRequest {
    pub server_url: String,
    pub token: String,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub project_code: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

/// Summary row for a cloud project returned by `GET /api/projects`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudProjectItem {
    pub id: String,
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub base_path: String,
    #[serde(default)]
    pub default_port: Option<u16>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub my_role: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Paginated response returned by `cloud_project_list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudProjectListResponse {
    pub items: Vec<CloudProjectItem>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

/// Result returned by `personal_sync_pull_plan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalSyncPlanResponse {
    pub profile_id: String,
    pub server_url: String,
    pub plan: SyncPlan,
    pub local_space: PersonalSpaceEnvelope,
    pub remote_space: PersonalSpaceEnvelope,
    pub base_hashes: BTreeMap<String, String>,
    pub remote_base_hashes: BTreeMap<String, String>,
    pub remote_revision: String,
}

/// Result returned by `personal_sync_apply_pull`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalSyncApplyPullResponse {
    pub profile_id: String,
    pub server_url: String,
    pub applied: bool,
    pub conflicts: Vec<String>,
    pub actions: BTreeMap<String, PersonalMergeAction>,
    #[serde(default)]
    pub applied_upserts: Vec<String>,
    #[serde(default)]
    pub applied_deletes: Vec<String>,
    pub base_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<PersonalSpaceEnvelope>,
}

/// Request payload for `personal_sync_commit_push`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersonalSyncPushRequest {
    pub conflict_strategy: Option<String>,
    pub resolutions: Option<BTreeMap<String, String>>,
    pub expected_revision: Option<String>,
    pub confirm_deletes: bool,
    pub confirm_replace: bool,
}

/// Result returned by `personal_sync_commit_push`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalSyncPushOutcome {
    pub synced: bool,
    pub conflict: bool,
    pub conflict_count: usize,
    pub pull_count: usize,
    #[serde(default)]
    pub confirm_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_delete_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<SyncPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<PersonalSpaceEnvelope>,
    pub base_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DesktopHostError>,
}

/// Internal result returned by [`ServerAuthManager::cloud_project_pull`] for gateway refresh.
pub struct CloudPulledProject {
    pub record: MockProjectRecord,
    pub base_hashes: BTreeMap<String, String>,
    pub project_revision: Option<String>,
    pub server_response: Option<Value>,
}

#[derive(Debug, Clone, Default)]
struct RemoteUserInfo {
    id: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
    avatar_url: Option<String>,
}

struct ActivePkceSession {
    cancel_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

/// Manages active PKCE loopback listeners and Team Server auth/sync HTTP calls.
#[derive(Clone)]
pub struct ServerAuthManager {
    client: reqwest::Client,
    pkce_timeout: Duration,
    sessions: Arc<Mutex<HashMap<String, ActivePkceSession>>>,
    statuses: Arc<Mutex<HashMap<String, PkceSessionStatus>>>,
}

impl Default for ServerAuthManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerAuthManager {
    /// Creates a new [`ServerAuthManager`] with the default 10-minute PKCE timeout.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(default_auth_http_client(), DEFAULT_PKCE_TIMEOUT)
    }

    /// Creates a [`ServerAuthManager`] with an explicit HTTP client and PKCE timeout (for tests).
    #[must_use]
    pub fn with_config(client: reqwest::Client, pkce_timeout: Duration) -> Self {
        Self {
            client,
            pkce_timeout,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            statuses: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Starts a PKCE loopback authorization session bound on `127.0.0.1:0`.
    pub async fn start_pkce(
        &self,
        db: RuntimeDb,
        vault: KeyringVault,
        req: PkceStartRequest,
    ) -> Result<PkceStartResult, DesktopHostError> {
        let server_url = normalize_server_url_with_policy(&req.server_url, req.allow_insecure_http)?;
        let token_name = normalize_token_name(req.token_name.as_deref())?;
        let expires_in_days = normalize_expires_in_days(req.expires_in_days)?;
        let profile_name = req
            .profile_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            DesktopHostError::io(
                "无法绑定本地 PKCE 回调端口",
                "Failed to bind local PKCE callback port",
                err,
            )
        })?;
        let port = listener
            .local_addr()
            .map_err(|err| {
                DesktopHostError::io(
                    "无法读取本地 PKCE 回调端口",
                    "Failed to inspect local PKCE callback port",
                    err,
                )
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let code_verifier = generate_pkce_verifier();
        let code_challenge = compute_pkce_s256_challenge(&code_verifier);
        let state = generate_oauth_state();
        let authorize_url = build_authorize_url(
            &server_url,
            &redirect_uri,
            &code_challenge,
            &state,
            &token_name,
            expires_in_days,
        )?;
        let session_id = Uuid::new_v4().to_string();
        let expires_at_dt = Utc::now()
            + chrono::Duration::milliseconds(
                i64::try_from(self.pkce_timeout.as_millis()).unwrap_or(600_000),
            );
        let expires_at = expires_at_dt.to_rfc3339_opts(SecondsFormat::Micros, true);

        let pending = PkceSessionStatus::Pending {
            session_id: session_id.clone(),
            authorize_url: authorize_url.clone(),
            redirect_uri: redirect_uri.clone(),
            expires_at: expires_at.clone(),
        };
        set_session_status(&self.statuses, &session_id, pending);

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let ctx = PkceLoopContext {
            session_id: session_id.clone(),
            server_url,
            profile_name,
            redirect_uri: redirect_uri.clone(),
            code_verifier,
            expected_state: state,
            timeout: self.pkce_timeout,
            client: self.client.clone(),
            db,
            vault,
            statuses: Arc::clone(&self.statuses),
            sessions: Arc::clone(&self.sessions),
        };
        let task = tokio::spawn(run_pkce_loopback_task(listener, cancel_rx, ctx));

        if let Ok(mut guard) = self.sessions.lock() {
            guard.insert(
                session_id.clone(),
                ActivePkceSession {
                    cancel_tx: Some(cancel_tx),
                    task: Some(task),
                },
            );
        }

        Ok(PkceStartResult {
            session_id,
            authorize_url,
            redirect_uri,
            expires_at,
        })
    }

    /// Returns the live or terminal status for a PKCE session ID.
    #[must_use]
    pub fn pkce_status(&self, session_id: &str) -> Option<PkceSessionStatus> {
        self.statuses
            .lock()
            .ok()
            .and_then(|map| map.get(session_id.trim()).cloned())
    }

    /// Cancels an active PKCE loopback session and waits for its listener port to be released.
    pub async fn cancel_pkce(&self, session_id: &str) -> Result<bool, DesktopHostError> {
        let trimmed = session_id.trim();
        let entry = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(trimmed));
        let Some(mut active) = entry else {
            return Ok(false);
        };
        if let Some(tx) = active.cancel_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut handle) = active.task.take() {
            if tokio::time::timeout(Duration::from_secs(1), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
        set_session_status(
            &self.statuses,
            trimmed,
            PkceSessionStatus::Cancelled {
                session_id: trimmed.to_string(),
            },
        );
        Ok(true)
    }

    /// Cancels all active PKCE loopback listeners during host shutdown.
    pub async fn shutdown(&self) {
        let drained: Vec<(String, ActivePkceSession)> = self
            .sessions
            .lock()
            .map(|mut map| map.drain().collect())
            .unwrap_or_default();
        for (id, mut active) in drained {
            if let Some(tx) = active.cancel_tx.take() {
                let _ = tx.send(());
            }
            if let Some(mut handle) = active.task.take() {
                if tokio::time::timeout(Duration::from_millis(500), &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                    let _ = handle.await;
                }
            }
            set_session_status(
                &self.statuses,
                &id,
                PkceSessionStatus::Cancelled {
                    session_id: id.clone(),
                },
            );
        }
    }

    /// Authenticates against `POST /api/auth/desktop/login` and stores `smu_` strictly in Keychain.
    pub async fn login_password(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        req: PasswordLoginRequest,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        let server_url = normalize_server_url_with_policy(&req.server_url, req.allow_insecure_http)?;
        let username = req.username.trim();
        if username.is_empty() || req.password.is_empty() {
            return Err(DesktopHostError::invalid_input(
                "用户名和密码不能为空",
                "Username and password must not be empty",
            ));
        }
        let token_name = normalize_token_name(req.token_name.as_deref())?;
        let expires_in_days = normalize_expires_in_days(req.expires_in_days)?;
        let profile_name = req
            .profile_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut secrets = vec![req.password.clone()];
        let endpoint = build_api_url(&server_url, &["api", "auth", "desktop", "login"])?;
        let body = json!({
            "username": username,
            "password": req.password,
            "token_name": token_name,
            "expires_in_days": expires_in_days,
        });

        let payload = self
            .send_json_request(
                reqwest::Method::POST,
                endpoint,
                None,
                Some(&body),
                MAX_AUTH_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let token = extract_required_token(&payload, &secrets)?;
        secrets.push(token.clone());
        let user = extract_remote_user_info(payload.get("user"));

        let record = persist_authenticated_profile(
            db,
            vault,
            &server_url,
            profile_name.as_deref(),
            "password",
            &token,
            user,
        )
        .await
        .map_err(|err| scrub_error_values(err, &secrets))?;

        Ok(build_profile_summary(record, vault, true))
    }

    /// Verifies and stores a manual `smu_` or `smp_` token strictly in Keychain.
    pub async fn login_token(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        req: TokenLoginRequest,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        let server_url = normalize_server_url_with_policy(&req.server_url, req.allow_insecure_http)?;
        let token = req.token.trim().to_string();
        if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DesktopHostError::invalid_input(
                "访问令牌不能为空且不能包含空白或控制字符",
                "Access token must be non-empty without whitespace or control characters",
            ));
        }
        let profile_name = req
            .profile_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut secrets = vec![token.clone()];

        let user = if token.starts_with("smu_") {
            let endpoint = build_api_url(&server_url, &["api", "auth", "me"])?;
            let payload = self
                .send_json_request(
                    reqwest::Method::GET,
                    endpoint,
                    Some(&token),
                    None,
                    MAX_AUTH_RESPONSE_BYTES,
                    &mut secrets,
                )
                .await?;
            extract_remote_user_info(payload.get("user"))
        } else if token.starts_with("smp_") {
            let project_code = req
                .project_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DesktopHostError::new(
                        "desktop.smp_project_code_required",
                        "项目令牌 `smp_` 校验时必须提供对应的 `project_code`",
                        "Project token `smp_` requires `project_code` for verification",
                    )
                })?;
            validate_path_segment("project_code", project_code)?;
            let endpoint = build_api_url(
                &server_url,
                &["api", "projects", project_code, "sync", "pull"],
            )?;
            let _ = self
                .send_json_request(
                    reqwest::Method::GET,
                    endpoint,
                    Some(&token),
                    None,
                    MAX_SYNC_RESPONSE_BYTES,
                    &mut secrets,
                )
                .await?;
            RemoteUserInfo {
                username: Some(format!("project:{project_code}")),
                display_name: Some(format!("Project Token ({project_code})")),
                ..RemoteUserInfo::default()
            }
        } else {
            return Err(DesktopHostError::new(
                "desktop.invalid_token_format",
                "仅支持 `smu_` 用户令牌或 `smp_` 项目令牌",
                "Only `smu_` user tokens or `smp_` project tokens are supported",
            ));
        };

        let record = persist_authenticated_profile(
            db,
            vault,
            &server_url,
            profile_name.as_deref(),
            "token",
            &token,
            user,
        )
        .await
        .map_err(|err| scrub_error_values(err, &secrets))?;

        Ok(build_profile_summary(record, vault, true))
    }

    /// Lists all configured server profiles (zero plaintext tokens).
    pub async fn list_profiles(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
    ) -> Result<Vec<ServerProfileSummary>, DesktopHostError> {
        let active_id = get_active_profile_id(db).await?;
        let profiles = db.list_server_profiles().await?;
        Ok(profiles
            .into_iter()
            .map(|rec| {
                let is_active = active_id.as_deref() == Some(rec.id.as_str());
                build_profile_summary(rec, vault, is_active)
            })
            .collect())
    }

    /// Activates an existing server profile by ID.
    pub async fn activate_profile(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        profile_id: &str,
    ) -> Result<ServerProfileSummary, DesktopHostError> {
        let trimmed = profile_id.trim();
        let rec = db
            .get_server_profile(trimmed)
            .await?
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("服务端配置 `{trimmed}`"),
                    format!("Server profile `{}`", sanitize_ascii(trimmed)),
                )
            })?;
        set_active_profile_id(db, &rec.id).await?;
        Ok(build_profile_summary(rec, vault, true))
    }

    /// Logs out a server profile, removing its Keychain token, revision setting, and SQLite metadata.
    pub async fn logout_profile(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        profile_id: &str,
    ) -> Result<bool, DesktopHostError> {
        let trimmed = profile_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        vault.delete_server_profile_token(trimmed)?;
        db.delete_app_setting(&personal_sync_revision_key(trimmed))
            .await?;
        let deleted = db.delete_server_profile(trimmed).await?;
        if get_active_profile_id(db).await?.as_deref() == Some(trimmed) {
            db.delete_app_setting(SETTING_ACTIVE_SERVER_PROFILE_ID)
                .await?;
        }
        Ok(deleted)
    }

    /// Lists remote projects visible to the active profile (`GET /api/projects`).
    pub async fn cloud_project_list(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
    ) -> Result<CloudProjectListResponse, DesktopHostError> {
        self.cloud_project_list_with_policy(db, vault, true).await
    }

    /// Lists remote projects while respecting `allow_interaction` when accessing OS keychain.
    pub async fn cloud_project_list_with_policy(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        allow_interaction: bool,
    ) -> Result<CloudProjectListResponse, DesktopHostError> {
        let (profile, token) =
            require_active_profile_and_token_with_policy(db, vault, allow_interaction).await?;
        let mut secrets = vec![token.clone()];
        let endpoint = build_api_url(&profile.server_url, &["api", "projects"])?;
        let payload = self
            .send_json_request(
                reqwest::Method::GET,
                endpoint,
                Some(&token),
                None,
                MAX_AUTH_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let items_val = payload
            .get("items")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let items: Vec<CloudProjectItem> = serde_json::from_value(items_val).map_err(|err| {
            DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!("解析云端项目列表失败：{err}"),
                format!("Failed to parse cloud project list: {err}"),
            )
        })?;
        let total = payload
            .get("total")
            .and_then(Value::as_i64)
            .unwrap_or(items.len() as i64);
        let page = payload.get("page").and_then(Value::as_i64).unwrap_or(1);
        let page_size = payload
            .get("page_size")
            .and_then(Value::as_i64)
            .unwrap_or(items.len() as i64);
        Ok(CloudProjectListResponse {
            items,
            total,
            page,
            page_size,
        })
    }

    /// Returns `(normalized_server_url, token)` for the currently active Server profile so the
    /// unified project sync center can reuse the active `smu_` token cleanly.
    pub(crate) async fn active_profile_url_and_token(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
    ) -> Result<(String, String), DesktopHostError> {
        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        Ok((active_url, token))
    }

    /// Pulls a remote project from the active Server into `<storage_root>/projects/`.
    ///
    /// Enforces the cross-Server collision rule: if another `mock_projects` row already occupies
    /// `project_code` with a different (or unbound) `remote_server_url`, stores the pulled project
    /// at `projects/<project_code>__<profile_slug>/`.
    pub async fn cloud_project_pull(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
        project_code: &str,
    ) -> Result<CloudPulledProject, DesktopHostError> {
        let clean_code = validate_path_segment("project_code", project_code)?;
        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        let profile_slug = compute_profile_slug(&profile.name, &active_url, &profile.id);
        let mut secrets = vec![token.clone()];

        let endpoint = build_api_url(
            &active_url,
            &["api", "projects", &clean_code, "sync", "pull"],
        )?;
        let payload = self
            .send_json_request(
                reqwest::Method::GET,
                endpoint,
                Some(&token),
                None,
                MAX_SYNC_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let (remote_project, server_base_hashes, project_revision, remote_project_id) =
            extract_project_pull_payload(payload)?;
        validate_project_secrets(&remote_project).map_err(DesktopHostError::from)?;
        let pulled_code = validate_path_segment("project.code", &remote_project.project.code)?;
        if !pulled_code.eq_ignore_ascii_case(&clean_code) {
            return Err(DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!(
                    "远端返回的项目编码 `{pulled_code}` 与请求的项目 `{clean_code}` 不一致"
                ),
                format!(
                    "Remote returned project code `{}` which does not match requested `{}`",
                    sanitize_ascii(&pulled_code),
                    sanitize_ascii(&clean_code)
                ),
            ));
        }
        let validated_remote_id = match remote_project_id {
            Some(ref id) => Some(validate_path_segment("project_id", id)?),
            None => None,
        };

        let existing_projects = db.list_mock_projects().await?;
        let same_binding = existing_projects.iter().find(|p| {
            p.project_code.eq_ignore_ascii_case(&clean_code)
                && p.remote_server_url
                    .as_deref()
                    .and_then(|u| normalize_server_url_with_policy(u, true).ok())
                    .as_deref()
                    == Some(active_url.as_str())
        });

        let (record_id, relative_path, enabled, standalone_port, standalone_keep_prefix, existing_remote_id) =
            if let Some(existing) = same_binding {
                let existing_root = storage_root.join(&existing.relative_path);
                if existing_root.join("simmock.project.json").is_file() {
                    let check_root = existing_root.clone();
                    if let Ok(Ok(local_loaded)) = tokio::task::spawn_blocking(move || {
                        workspace_store::load_workspace(&check_root)
                    })
                    .await
                    {
                        let base_hashes: BTreeMap<String, String> =
                            serde_json::from_str(&existing.last_sync_hashes_json)
                                .unwrap_or_default();
                        if !base_hashes.is_empty() {
                            if let Ok(local_hashes) =
                                compute_project_entity_hashes(&local_loaded.project, false)
                            {
                                let has_local_edits = base_hashes
                                    .iter()
                                    .any(|(k, base_h)| {
                                        local_hashes.get(k).map(String::as_str) != Some(base_h.as_str())
                                    })
                                    || local_hashes.keys().any(|k| !base_hashes.contains_key(k));
                                if has_local_edits {
                                    return Err(DesktopHostError::new(
                                        "desktop.sync_conflict_pending",
                                        format!(
                                            "本地项目 `{}` 存在未推送修改，已暂停覆盖拉取，请在同步中心裁决冲突后继续",
                                            existing.project_code
                                        ),
                                        format!(
                                            "Local project `{}` has unpushed modifications; refusing to overwrite on pull — resolve in Sync Center",
                                            sanitize_ascii(&existing.project_code)
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                (
                    existing.id.clone(),
                    existing.relative_path.clone(),
                    existing.enabled,
                    existing.standalone_port,
                    existing.standalone_keep_prefix,
                    existing.remote_project_id.clone(),
                )
            } else {
                let rel = pick_cloud_project_relative_path(
                    storage_root,
                    &existing_projects,
                    &clean_code,
                    &active_url,
                    &profile_slug,
                );
                (
                    Uuid::new_v4().to_string(),
                    rel,
                    true,
                    None,
                    true,
                    None,
                )
            };

        let project_root = storage_root.join(&relative_path);
        let save_root = project_root.clone();
        let save_project = remote_project.clone();
        tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace_with_options(
                &save_root,
                &save_project,
                standalone_port,
                standalone_keep_prefix,
                None,
                false,
            )?;
            workspace_store::ensure_global_bank_set_file(&save_root, None)?;
            Ok::<_, DesktopHostError>(())
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存云端项目文件任务异常中断：{err}"),
                format!("Cloud project write task panicked: {err}"),
            )
        })??;

        let effective_base_hashes = match server_base_hashes {
            Some(map) => map,
            None => compute_project_entity_hashes(&remote_project, true)?,
        };
        let hashes_json = serde_json::to_string(&effective_base_hashes).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化同步基线哈希失败：{err}"),
                format!("Failed to serialize sync base hashes: {err}"),
            )
        })?;

        let record = MockProjectRecord {
            id: record_id,
            project_code: remote_project.project.code.clone(),
            name: remote_project.project.name.clone(),
            relative_path,
            storage_root: storage_root.to_string_lossy().into_owned(),
            local_route_slug: remote_project.project.code.clone(),
            enabled,
            standalone_port,
            standalone_keep_prefix,
            sort_order: 0,
            remote_server_url: Some(active_url),
            remote_project_id: validated_remote_id.or(existing_remote_id),
            last_sync_hashes_json: hashes_json,
            updated_at: now_utc_rfc3339(),
        };
        let persisted = db.upsert_mock_project(&record).await?;

        Ok(CloudPulledProject {
            record: persisted,
            base_hashes: effective_base_hashes,
            project_revision,
            server_response: None,
        })
    }

    /// Publishes an unbound local project or pushes updates for a bound project to the active Server.
    ///
    /// Strictly rejects pushing a project bound to a different `remote_server_url`.
    pub async fn local_project_publish(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
        project_id: &str,
    ) -> Result<MockProjectRecord, DesktopHostError> {
        let trimmed_id = project_id.trim();
        let record = db.get_mock_project(trimmed_id).await?.ok_or_else(|| {
            DesktopHostError::not_found(
                format!("Mock 项目 `{trimmed_id}`"),
                format!("Mock project `{}`", sanitize_ascii(trimmed_id)),
            )
        })?;

        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        let mut secrets = vec![token.clone()];

        // Strict cross-Server guard BEFORE any network call!
        if let Some(ref bound_raw) = record.remote_server_url {
            let bound_url = normalize_server_url_with_policy(bound_raw, true)?;
            if bound_url != active_url {
                return Err(DesktopHostError::new(
                    "desktop.sync_server_mismatch",
                    format!(
                        "项目 `{}` 已绑定至 `{bound_url}`，禁止推送到当前活跃服务端 `{active_url}`",
                        record.project_code
                    ),
                    format!(
                        "Project `{}` is bound to `{bound_url}`; refusing to push to active server `{active_url}`",
                        sanitize_ascii(&record.project_code)
                    ),
                ));
            }
        }

        let project_root = storage_root.join(&record.relative_path);
        let load_path = project_root.clone();
        let loaded = tokio::task::spawn_blocking(move || workspace_store::load_workspace(&load_path))
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("读取本地项目任务异常中断：{err}"),
                    format!("Local project load task panicked: {err}"),
                )
            })??;
        if let Some(first_err) = loaded.parse_errors.first() {
            return Err(first_err.error.clone());
        }
        let envelope = loaded.project;
        validate_project_secrets(&envelope).map_err(DesktopHostError::from)?;
        let base_hashes: BTreeMap<String, String> =
            serde_json::from_str(&record.last_sync_hashes_json).map_err(|err| {
                DesktopHostError::new(
                    "desktop.sync_corrupt_baseline",
                    format!("同步基线哈希损坏，无法安全推送：{err}"),
                    format!("Corrupt sync baseline hashes; refusing to push: {err}"),
                )
            })?;

        let has_remote_binding = record.remote_server_url.is_some()
            || record
                .remote_project_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if has_remote_binding && base_hashes.is_empty() {
            return Err(DesktopHostError::new(
                "desktop.sync_baseline_missing",
                "该项目已关联远端项目但本地缺少同步基线哈希，已拒绝自动强推（force_local）。请先从服务端拉取基线或显式确认替换。",
                "This project is already linked to a remote project but local sync baseline hashes are empty; refusing to auto force-push (`force_local`). Pull the baseline from the server first or explicitly confirm replacement.",
            ));
        }

        let (target_ref, remote_project_id, is_initial_publish, mut working_record) =
            if !has_remote_binding {
                let create_url = build_api_url(&active_url, &["api", "projects"])?;
                let create_body = json!({
                    "code": envelope.project.code,
                    "name": envelope.project.name,
                    "description": envelope.project.description,
                    "faker_locale": envelope.project.faker_locale,
                    "base_path": envelope.project.base_path,
                    "default_port": envelope.project.default_port,
                });
                let created = self
                    .send_json_request(
                        reqwest::Method::POST,
                        create_url,
                        Some(&token),
                        Some(&create_body),
                        MAX_AUTH_RESPONSE_BYTES,
                        &mut secrets,
                    )
                    .await?;
                let created_id = created
                    .get("project")
                    .and_then(|p| p.get("id"))
                    .or_else(|| created.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| validate_path_segment("project.id", s))
                    .transpose()?;
                let created_code = created
                    .get("project")
                    .and_then(|p| p.get("code"))
                    .or_else(|| created.get("code"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| validate_path_segment("project.code", s))
                    .transpose()?
                    .unwrap_or(validate_path_segment("project.code", &envelope.project.code)?);
                let target = created_id.clone().unwrap_or(created_code);
                let target = validate_path_segment("target_ref", &target)?;

                // Persist binding immediately after remote creation so retrying a failed push
                // updates the bound project instead of colliding with duplicate `project_code`.
                let bound_record = db
                    .upsert_mock_project(&MockProjectRecord {
                        remote_server_url: Some(active_url.clone()),
                        remote_project_id: created_id.clone(),
                        updated_at: now_utc_rfc3339(),
                        ..record.clone()
                    })
                    .await?;
                (target, created_id, true, bound_record)
            } else {
                let raw_target = record
                    .remote_project_id
                    .clone()
                    .unwrap_or_else(|| record.project_code.clone());
                let target = validate_path_segment("target_ref", &raw_target)?;
                (target, record.remote_project_id.clone(), false, record)
            };

        let mut push_body = json!({
            "project": envelope,
            "base_hashes": base_hashes,
            "include_local_envs": true,
        });
        if is_initial_publish {
            if let Some(obj) = push_body.as_object_mut() {
                // Only send `"force_local"` on a confirmed brand-new remote project created in
                // this call (where `remote_project_id` was empty beforehand), so it overrides the
                // empty `global` bank set auto-seeded by `POST /api/projects`. Linked projects
                // with empty `base_hashes` are rejected above before any HTTP push is issued.
                obj.insert("conflict_strategy".to_string(), json!("force_local"));
            }
        }

        let push_url = build_api_url(
            &active_url,
            &["api", "projects", &target_ref, "sync", "push"],
        )?;
        let push_resp = self
            .send_json_request(
                reqwest::Method::POST,
                push_url,
                Some(&token),
                Some(&push_body),
                MAX_SYNC_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let updated_hashes = push_resp
            .get("base_hashes")
            .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
            .map(Ok)
            .unwrap_or_else(|| compute_project_entity_hashes(&envelope, true))?;
        let hashes_json = serde_json::to_string(&updated_hashes).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化同步基线哈希失败：{err}"),
                format!("Failed to serialize sync base hashes: {err}"),
            )
        })?;

        working_record.remote_server_url = Some(active_url);
        working_record.remote_project_id = remote_project_id;
        working_record.last_sync_hashes_json = hashes_json;
        working_record.updated_at = now_utc_rfc3339();
        db.upsert_mock_project(&working_record).await
    }

    /// Pulls the remote Personal Space and computes a 3-way `SyncPlan` against local disk.
    pub async fn personal_sync_pull_plan(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
    ) -> Result<PersonalSyncPlanResponse, DesktopHostError> {
        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        let mut secrets = vec![token.clone()];

        let root = storage_root.to_path_buf();
        let (local_space, _raw_reqs) =
            tokio::task::spawn_blocking(move || load_personal_space_strict(&root))
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("加载本地个人空间任务异常中断：{err}"),
                        format!("Local personal space load task panicked: {err}"),
                    )
                })??;
        let mut local_for_plan = local_space;
        sanitize_personal_space_for_sync(&mut local_for_plan);

        let endpoint = build_api_url(&active_url, &["api", "personal", "sync"])?;
        let payload = self
            .send_json_request(
                reqwest::Method::GET,
                endpoint,
                Some(&token),
                None,
                MAX_SYNC_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let (remote_space, remote_base_hashes, remote_revision) =
            extract_personal_pull_payload(payload)?;
        validate_personal_space_secrets(&remote_space).map_err(DesktopHostError::from)?;

        let base_hashes = load_personal_base_hashes(db, &profile.id).await?;
        let plan = compute_personal_sync_plan(&base_hashes, &local_for_plan, &remote_space)
            .map_err(DesktopHostError::from)?;

        Ok(PersonalSyncPlanResponse {
            profile_id: profile.id,
            server_url: active_url,
            plan,
            local_space: local_for_plan,
            remote_space,
            base_hashes,
            remote_base_hashes,
            remote_revision,
        })
    }

    /// Pulls remote Personal Space (`GET /api/personal/sync`), runs 3-way merge using Core
    /// `plan_personal_three_way_actions`, protects `scope='local'` environments & unpushed local
    /// files, deletes ONLY explicitly tombstoned `deleted_entity_keys`, and persists atomically
    /// when conflict-free (otherwise returning conflicts without advancing baseline).
    pub async fn personal_sync_apply_pull(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
    ) -> Result<PersonalSyncApplyPullResponse, DesktopHostError> {
        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        let mut secrets = vec![token.clone()];

        let root = storage_root.to_path_buf();
        let (local_space, existing_reqs) =
            tokio::task::spawn_blocking(move || load_personal_space_strict(&root))
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("加载本地个人空间任务异常中断：{err}"),
                        format!("Local personal space load task panicked: {err}"),
                    )
                })??;
        let mut local_syncable = local_space.clone();
        let local_only_envs: Vec<EnvironmentSpec> = local_syncable
            .environments
            .iter()
            .filter(|e| e.scope == EnvironmentScope::Local)
            .cloned()
            .collect();
        local_syncable
            .environments
            .retain(|e| e.scope != EnvironmentScope::Local);
        sanitize_personal_space_for_sync(&mut local_syncable);

        let endpoint = build_api_url(&active_url, &["api", "personal", "sync"])?;
        let payload = self
            .send_json_request(
                reqwest::Method::GET,
                endpoint,
                Some(&token),
                None,
                MAX_SYNC_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        let remote_deleted: BTreeSet<String> = payload
            .get("deleted_entity_keys")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let (mut remote_space, _remote_base_hashes, remote_revision) =
            extract_personal_pull_payload(payload)?;
        validate_personal_space_secrets(&remote_space).map_err(DesktopHostError::from)?;
        remote_space
            .environments
            .retain(|e| e.scope != EnvironmentScope::Local);
        sanitize_personal_space_for_sync(&mut remote_space);

        let base_hashes = load_personal_base_hashes(db, &profile.id).await?;
        let local_hashes = compute_personal_entity_hashes(&local_syncable)?;
        let remote_hashes = compute_personal_entity_hashes(&remote_space)?;

        let actions = plan_personal_three_way_actions(&PersonalMergeInput {
            base: base_hashes.clone(),
            local: local_hashes.clone(),
            remote: remote_hashes.clone(),
            remote_deleted: remote_deleted.clone(),
        });

        let conflicts: Vec<String> = actions
            .iter()
            .filter(|(_, act)| **act == PersonalMergeAction::NeedsResolution)
            .map(|(k, _)| k.clone())
            .collect();
        if !conflicts.is_empty() {
            return Ok(PersonalSyncApplyPullResponse {
                profile_id: profile.id,
                server_url: active_url,
                applied: false,
                conflicts,
                actions,
                applied_upserts: Vec::new(),
                applied_deletes: Vec::new(),
                base_hashes,
                revision: (!remote_revision.is_empty()).then_some(remote_revision),
                space: None,
            });
        }

        let mut merged_reqs_map: BTreeMap<String, ProtocolSavedRequestSpec> = local_syncable
            .requests
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        let remote_reqs_map: BTreeMap<String, ProtocolSavedRequestSpec> = remote_space
            .requests
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();

        let mut merged_envs_map: BTreeMap<String, EnvironmentSpec> = local_syncable
            .environments
            .iter()
            .map(|e| (e.slug.clone(), e.clone()))
            .collect();
        let remote_envs_map: BTreeMap<String, EnvironmentSpec> = remote_space
            .environments
            .iter()
            .map(|e| (e.slug.clone(), e.clone()))
            .collect();

        let mut merged_ds_map: BTreeMap<String, simmock_protocol::DataSourceSpec> = local_syncable
            .bank
            .datasources
            .iter()
            .map(|d| (d.key.clone(), d.clone()))
            .collect();
        let remote_ds_map: BTreeMap<String, simmock_protocol::DataSourceSpec> = remote_space
            .bank
            .datasources
            .iter()
            .map(|d| (d.key.clone(), d.clone()))
            .collect();

        let mut merged_sets_map: BTreeMap<String, simmock_protocol::BankVariableSetSpec> =
            local_syncable
                .bank
                .sets
                .iter()
                .map(|s| (s.slug.clone(), s.clone()))
                .collect();
        let remote_sets_map: BTreeMap<String, simmock_protocol::BankVariableSetSpec> = remote_space
            .bank
            .sets
            .iter()
            .map(|s| (s.slug.clone(), s.clone()))
            .collect();

        let mut applied_upserts = Vec::new();
        let mut applied_deletes = Vec::new();
        let mut next_base_hashes = base_hashes.clone();

        for (key, act) in &actions {
            match act {
                PersonalMergeAction::TakeRemote => {
                    let is_tombstone = remote_deleted.contains(key);
                    if let Some(id) = key.strip_prefix("request:") {
                        if is_tombstone {
                            merged_reqs_map.remove(id);
                            next_base_hashes.remove(key);
                            applied_deletes.push(key.clone());
                        } else if let Some(r) = remote_reqs_map.get(id) {
                            merged_reqs_map.insert(id.to_string(), r.clone());
                            if let Some(h) = remote_hashes.get(key) {
                                next_base_hashes.insert(key.clone(), h.clone());
                            }
                            applied_upserts.push(key.clone());
                        }
                    } else if let Some(slug) = key.strip_prefix("env:") {
                        if is_tombstone {
                            merged_envs_map.remove(slug);
                            next_base_hashes.remove(key);
                            applied_deletes.push(key.clone());
                        } else if let Some(e) = remote_envs_map.get(slug) {
                            let mut env_copy = e.clone();
                            for v in &mut env_copy.variables {
                                if v.is_secret {
                                    v.default_value = None;
                                }
                            }
                            merged_envs_map.insert(slug.to_string(), env_copy);
                            if let Some(h) = remote_hashes.get(key) {
                                next_base_hashes.insert(key.clone(), h.clone());
                            }
                            applied_upserts.push(key.clone());
                        }
                    } else if let Some(ds_key) = key.strip_prefix("bank_ds:") {
                        if is_tombstone {
                            merged_ds_map.remove(ds_key);
                            next_base_hashes.remove(key);
                            applied_deletes.push(key.clone());
                        } else if let Some(d) = remote_ds_map.get(ds_key) {
                            merged_ds_map.insert(ds_key.to_string(), d.clone());
                            if let Some(h) = remote_hashes.get(key) {
                                next_base_hashes.insert(key.clone(), h.clone());
                            }
                            applied_upserts.push(key.clone());
                        }
                    } else if let Some(slug) = key.strip_prefix("bank_set:") {
                        if is_tombstone {
                            if slug != "global" {
                                merged_sets_map.remove(slug);
                                next_base_hashes.remove(key);
                                applied_deletes.push(key.clone());
                            }
                        } else if let Some(s) = remote_sets_map.get(slug) {
                            let mut set_copy = s.clone();
                            for v in &mut set_copy.variables {
                                if v.is_secret {
                                    v.value = None;
                                }
                            }
                            merged_sets_map.insert(slug.to_string(), set_copy);
                            if let Some(h) = remote_hashes.get(key) {
                                next_base_hashes.insert(key.clone(), h.clone());
                            }
                            applied_upserts.push(key.clone());
                        }
                    }
                }
                PersonalMergeAction::Skip => {
                    if let (Some(lh), Some(rh)) = (local_hashes.get(key), remote_hashes.get(key)) {
                        if lh == rh {
                            next_base_hashes.insert(key.clone(), rh.clone());
                        }
                    }
                }
                PersonalMergeAction::TakeLocal | PersonalMergeAction::NeedsResolution => {}
            }
        }

        for local_env in local_only_envs {
            merged_envs_map.insert(local_env.slug.clone(), local_env);
        }

        let merged_space = PersonalSpaceEnvelope {
            requests: merged_reqs_map.into_values().collect(),
            environments: merged_envs_map.into_values().collect(),
            bank: simmock_protocol::BankSpec {
                datasources: merged_ds_map.into_values().collect(),
                sets: merged_sets_map.into_values().collect(),
            },
            updated_at: remote_space.updated_at.clone(),
        };

        let persist_root = storage_root.to_path_buf();
        let persist_space = merged_space.clone();
        let explicit_deletes = applied_deletes.clone();
        tokio::task::spawn_blocking(move || {
            persist_merged_personal_space_selective(
                &persist_root,
                &persist_space,
                &existing_reqs,
                &explicit_deletes,
            )
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存拉取合并后的个人空间任务异常中断：{err}"),
                format!("Persisting merged personal space panicked: {err}"),
            )
        })??;

        let prev_state = db.get_personal_sync_state(&profile.id).await?;
        let parsed_rev = remote_revision
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| {
                prev_state
                    .as_ref()
                    .and_then(|s| s.last_revision)
                    .map(|r| r.saturating_add(1))
            });
        let now = now_utc_rfc3339();
        let hashes_json = serde_json::to_string(&next_base_hashes).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化个人空间基线哈希失败：{err}"),
                format!("Failed to serialize personal sync base hashes: {err}"),
            )
        })?;
        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
            storage_root: storage_root.to_string_lossy().into_owned(),
            profile_id: profile.id.clone(),
            last_sync_hashes_json: hashes_json,
            last_revision: parsed_rev,
            last_synced_at: Some(now.clone()),
            updated_at: now,
        })
        .await?;
        if !remote_revision.is_empty() {
            save_personal_sync_revision_str(db, &profile.id, &remote_revision).await?;
        }

        Ok(PersonalSyncApplyPullResponse {
            profile_id: profile.id,
            server_url: active_url,
            applied: true,
            conflicts: Vec::new(),
            actions,
            applied_upserts,
            applied_deletes,
            base_hashes: next_base_hashes,
            revision: (!remote_revision.is_empty()).then_some(remote_revision),
            space: Some(merged_space),
        })
    }

    /// Validates zero secrets, verifies `personal_sync_protocol == "incremental-1"` on
    /// `GET /api/health`, filters out `scope='local'` personal envs, computes explicit incremental
    /// `upserts` + `deletes` (gating bulk deletes), submits `PersonalIncrementalPushRequest`, and
    /// safely merges the response without deleting local-only files.
    pub async fn personal_sync_commit_push(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
        req: PersonalSyncPushRequest,
    ) -> Result<PersonalSyncPushOutcome, DesktopHostError> {
        let (profile, token) = require_active_profile_and_token(db, vault).await?;
        let active_url = normalize_server_url_with_policy(&profile.server_url, true)?;
        let mut secrets = vec![token.clone()];

        // Fail closed locally before touching the network: zero plaintext secrets, valid baseline.
        let root = storage_root.to_path_buf();
        let (mut outgoing_space, existing_reqs) =
            tokio::task::spawn_blocking(move || load_personal_space_strict(&root))
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("加载本地个人空间任务异常中断：{err}"),
                        format!("Local personal space load task panicked: {err}"),
                    )
                })??;

        validate_personal_space_secrets(&outgoing_space).map_err(DesktopHostError::from)?;
        let raw_space_val = serde_json::to_value(&outgoing_space).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化个人空间失败：{err}"),
                format!("Failed to serialize personal space: {err}"),
            )
        })?;
        validate_project_json_secrets(&raw_space_val).map_err(DesktopHostError::from)?;

        let local_only_envs: Vec<EnvironmentSpec> = outgoing_space
            .environments
            .iter()
            .filter(|e| e.scope == EnvironmentScope::Local)
            .cloned()
            .collect();
        outgoing_space
            .environments
            .retain(|e| e.scope != EnvironmentScope::Local);
        sanitize_personal_space_for_sync(&mut outgoing_space);

        let base_hashes = load_personal_base_hashes(db, &profile.id).await?;
        let local_hashes = compute_personal_entity_hashes(&outgoing_space)?;

        let mut upserts: Vec<PersonalChange> = Vec::new();
        for r in &outgoing_space.requests {
            let key = format!("request:{}", r.id);
            if base_hashes.get(&key) != local_hashes.get(&key) {
                upserts.push(PersonalChange {
                    entity_key: key,
                    payload: serde_json::to_value(r).unwrap_or(Value::Null),
                });
            }
        }
        for e in &outgoing_space.environments {
            let key = format!("env:{}", e.slug);
            if base_hashes.get(&key) != local_hashes.get(&key) {
                upserts.push(PersonalChange {
                    entity_key: key,
                    payload: serde_json::to_value(e).unwrap_or(Value::Null),
                });
            }
        }
        for ds in &outgoing_space.bank.datasources {
            let key = format!("bank_ds:{}", ds.key);
            if base_hashes.get(&key) != local_hashes.get(&key) {
                upserts.push(PersonalChange {
                    entity_key: key,
                    payload: serde_json::to_value(ds).unwrap_or(Value::Null),
                });
            }
        }
        for set in &outgoing_space.bank.sets {
            let key = format!("bank_set:{}", set.slug);
            if base_hashes.get(&key) != local_hashes.get(&key) {
                upserts.push(PersonalChange {
                    entity_key: key,
                    payload: serde_json::to_value(set).unwrap_or(Value::Null),
                });
            }
        }

        let deletes: Vec<String> = base_hashes
            .keys()
            .filter(|k| !local_hashes.contains_key(*k))
            .cloned()
            .collect();

        if !base_hashes.is_empty()
            && !deletes.is_empty()
            && (deletes.len() >= 5 || deletes.len() * 2 > base_hashes.len())
            && !req.confirm_deletes
        {
            return Ok(PersonalSyncPushOutcome {
                synced: false,
                conflict: false,
                conflict_count: 0,
                pull_count: 0,
                confirm_required: true,
                confirm_code: Some("desktop.sync_confirm_deletes_required".to_string()),
                pending_delete_keys: deletes,
                plan: None,
                space: None,
                base_hashes,
                revision: None,
                error: None,
            });
        }

        let health_endpoint = build_api_url(&active_url, &["api", "health"])?;
        let health_payload = self
            .send_json_request(
                reqwest::Method::GET,
                health_endpoint,
                Some(&token),
                None,
                MAX_AUTH_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;
        let proto = health_payload
            .get("personal_sync_protocol")
            .and_then(Value::as_str)
            .unwrap_or("");
        if proto != "incremental-1" {
            return Err(DesktopHostError::new(
                "desktop.sync_protocol_unsupported",
                "远端 Team Server 尚未支持增量个人同步协议（incremental-1），请先升级 Server",
                "Team Server does not advertise `personal_sync_protocol: incremental-1`; please upgrade Server first",
            ));
        }

        let prev_state = db.get_personal_sync_state(&profile.id).await?;
        let base_revision = prev_state.as_ref().and_then(|s| s.last_revision);
        let inc_req = PersonalIncrementalPushRequest {
            base_revision,
            base_hashes: base_hashes.clone(),
            upserts,
            deletes: deletes.clone(),
            conflict_strategy: req
                .conflict_strategy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            force_full_replace: None,
            confirm_replace: req.confirm_replace.then_some(true),
        };
        let body = serde_json::to_value(&inc_req).map_err(|err| {
            DesktopHostError::internal(
                format!("编码个人空间增量推送报文失败：{err}"),
                format!("Failed to encode incremental personal sync push payload: {err}"),
            )
        })?;

        let endpoint = build_api_url(&active_url, &["api", "personal", "sync", "push"])?;
        let (status, payload) = self
            .send_json_request_raw(
                reqwest::Method::POST,
                endpoint,
                Some(&token),
                Some(&body),
                MAX_SYNC_RESPONSE_BYTES,
                &mut secrets,
            )
            .await?;

        if status == reqwest::StatusCode::CONFLICT {
            let err_obj = extract_server_error(status, &payload, &secrets);
            if err_obj.code == "server.sync_conflict" {
                let plan = payload
                    .get("plan")
                    .and_then(|v| serde_json::from_value::<SyncPlan>(v.clone()).ok());
                let conflict_count = payload
                    .get("conflict_count")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .or_else(|| plan.as_ref().map(|p| p.conflict_count))
                    .unwrap_or(0);
                let pull_count = payload
                    .get("pull_count")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .or_else(|| plan.as_ref().map(|p| p.pull_count))
                    .unwrap_or(0);
                return Ok(PersonalSyncPushOutcome {
                    synced: false,
                    conflict: true,
                    conflict_count,
                    pull_count,
                    confirm_required: false,
                    confirm_code: None,
                    pending_delete_keys: Vec::new(),
                    plan,
                    space: None,
                    base_hashes,
                    revision: None,
                    error: Some(err_obj),
                });
            }
            if matches!(
                err_obj.code.as_str(),
                "server.sync_confirm_deletes_required" | "server.sync_confirm_replace_required"
            ) {
                let pending_delete_keys = extract_pending_delete_keys(&payload);
                let plan = payload
                    .get("plan")
                    .and_then(|v| serde_json::from_value::<SyncPlan>(v.clone()).ok());
                let revision = payload
                    .get("revision")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                return Ok(PersonalSyncPushOutcome {
                    synced: false,
                    conflict: false,
                    conflict_count: 0,
                    pull_count: 0,
                    confirm_required: true,
                    confirm_code: Some(err_obj.code.clone()),
                    pending_delete_keys,
                    plan,
                    space: None,
                    base_hashes,
                    revision,
                    error: Some(err_obj),
                });
            }
            return Err(err_obj);
        }

        if !status.is_success() {
            return Err(extract_server_error(status, &payload, &secrets));
        }

        let space_val = payload.get("space").cloned().ok_or_else(|| {
            DesktopHostError::new(
                "desktop.sync_invalid_payload",
                "个人空间同步响应缺少 `space` 对象",
                "Personal space sync response is missing `space` object",
            )
        })?;
        validate_project_json_secrets(&space_val).map_err(DesktopHostError::from)?;
        let mut merged_space: PersonalSpaceEnvelope =
            serde_json::from_value(space_val).map_err(|err| {
                DesktopHostError::new(
                    "desktop.sync_invalid_payload",
                    format!("解析远端返回的个人空间失败：{err}"),
                    format!("Failed to deserialize returned personal space: {err}"),
                )
            })?;
        validate_personal_space_secrets(&merged_space).map_err(DesktopHostError::from)?;
        merged_space
            .environments
            .retain(|e| e.scope != EnvironmentScope::Local);
        merged_space.environments.extend(local_only_envs);

        let new_base_hashes = parse_remote_personal_base_hashes(&payload)
            .unwrap_or_else(|_| local_hashes.clone());
        let revision = payload.get("revision").and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        });

        let persist_root = storage_root.to_path_buf();
        let persist_space = merged_space.clone();
        let explicit_deletes = deletes;
        tokio::task::spawn_blocking(move || {
            persist_merged_personal_space_selective(
                &persist_root,
                &persist_space,
                &existing_reqs,
                &explicit_deletes,
            )
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存同步后的个人空间任务异常中断：{err}"),
                format!("Persisting synced personal space panicked: {err}"),
            )
        })??;

        let next_rev_counter = revision
            .as_deref()
            .and_then(|r| r.parse::<i64>().ok())
            .unwrap_or_else(|| {
                prev_state
                    .and_then(|s| s.last_revision)
                    .unwrap_or(0)
                    .saturating_add(1)
            });
        let now = now_utc_rfc3339();
        let hashes_json = serde_json::to_string(&new_base_hashes).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化个人空间基线哈希失败：{err}"),
                format!("Failed to serialize personal sync base hashes: {err}"),
            )
        })?;
        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
            storage_root: storage_root.to_string_lossy().into_owned(),
            profile_id: profile.id.clone(),
            last_sync_hashes_json: hashes_json,
            last_revision: Some(next_rev_counter),
            last_synced_at: Some(now.clone()),
            updated_at: now,
        })
        .await?;
        if let Some(ref rev_str) = revision {
            save_personal_sync_revision_str(db, &profile.id, rev_str).await?;
        }

        Ok(PersonalSyncPushOutcome {
            synced: true,
            conflict: false,
            conflict_count: 0,
            pull_count: 0,
            confirm_required: false,
            confirm_code: None,
            pending_delete_keys: Vec::new(),
            plan: None,
            space: Some(merged_space),
            base_hashes: new_base_hashes,
            revision,
            error: None,
        })
    }

    async fn send_json_request(
        &self,
        method: reqwest::Method,
        url: Url,
        bearer_token: Option<&str>,
        json_body: Option<&Value>,
        max_bytes: usize,
        secrets: &mut [String],
    ) -> Result<Value, DesktopHostError> {
        let (status, payload) = self
            .send_json_request_raw(method, url, bearer_token, json_body, max_bytes, secrets)
            .await?;
        if !status.is_success() {
            return Err(extract_server_error(status, &payload, secrets));
        }
        Ok(payload)
    }

    async fn send_json_request_raw(
        &self,
        method: reqwest::Method,
        url: Url,
        bearer_token: Option<&str>,
        json_body: Option<&Value>,
        max_bytes: usize,
        secrets: &mut [String],
    ) -> Result<(reqwest::StatusCode, Value), DesktopHostError> {
        let mut req = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = bearer_token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(body) = json_body {
            req = req.json(body);
        }

        let mut resp = req.send().await.map_err(|err| {
            scrub_error_values(
                DesktopHostError::io(
                    "请求 Team Server 失败",
                    "Failed to contact Team Server",
                    err,
                ),
                secrets,
            )
        })?;
        let status = resp.status();
        if let Some(content_length) = resp.content_length() {
            if content_length > max_bytes as u64 {
                return Err(DesktopHostError::new(
                    "desktop.sync_response_too_large",
                    format!("服务端响应体过大（{content_length} 字节，超出上限 {max_bytes} 字节）"),
                    format!(
                        "Server response body exceeds maximum size ({content_length} > {max_bytes})"
                    ),
                ));
            }
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            scrub_error_values(
                DesktopHostError::io(
                    "读取 Team Server 响应体失败",
                    "Failed to read Team Server response body",
                    err,
                ),
                secrets,
            )
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(DesktopHostError::new(
                    "desktop.sync_response_too_large",
                    format!("服务端响应体超出最大允许体积（{max_bytes} 字节）"),
                    format!("Server response body exceeded maximum allowed size ({max_bytes})"),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        if buf.is_empty() {
            return Ok((status, json!({})));
        }
        let payload = match serde_json::from_slice::<Value>(&buf) {
            Ok(v) => v,
            Err(_) if !status.is_success() => {
                let preview = String::from_utf8_lossy(&buf[..buf.len().min(512)]).into_owned();
                json!({ "raw_error": preview })
            }
            Err(err) => {
                return Err(scrub_error_values(
                    DesktopHostError::new(
                        "desktop.sync_invalid_payload",
                        format!("Team Server 响应不是有效 JSON：{err}"),
                        format!("Team Server response is not valid JSON: {err}"),
                    ),
                    secrets,
                ));
            }
        };
        Ok((status, payload))
    }
}

struct PkceLoopContext {
    session_id: String,
    server_url: String,
    profile_name: Option<String>,
    redirect_uri: String,
    code_verifier: String,
    expected_state: String,
    timeout: Duration,
    client: reqwest::Client,
    db: RuntimeDb,
    vault: KeyringVault,
    statuses: Arc<Mutex<HashMap<String, PkceSessionStatus>>>,
    sessions: Arc<Mutex<HashMap<String, ActivePkceSession>>>,
}

async fn run_pkce_loopback_task(
    listener: TcpListener,
    mut cancel_rx: oneshot::Receiver<()>,
    ctx: PkceLoopContext,
) {
    let deadline = tokio::time::Instant::now() + ctx.timeout;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);

    let ctx = Arc::new(ctx);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CALLBACK_CONCURRENCY));
    let completed = Arc::new(AtomicBool::new(false));
    let (terminal_tx, mut terminal_rx) = tokio::sync::mpsc::channel::<PkceSessionStatus>(4);
    let mut conns = tokio::task::JoinSet::new();

    let terminal_status = loop {
        tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                break PkceSessionStatus::Cancelled { session_id: ctx.session_id.clone() };
            }
            () = &mut sleep => {
                break PkceSessionStatus::TimedOut { session_id: ctx.session_id.clone() };
            }
            Some(status) = terminal_rx.recv() => {
                break status;
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else {
                    continue;
                };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    let _ = write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "text/plain; charset=utf-8",
                        "Too many concurrent callback requests",
                    ).await;
                    continue;
                };
                let conn_ctx = Arc::clone(&ctx);
                let conn_completed = Arc::clone(&completed);
                let conn_tx = terminal_tx.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    handle_pkce_connection(stream, conn_ctx, conn_completed, conn_tx).await;
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    };

    drop(listener);
    if !matches!(terminal_status, PkceSessionStatus::Completed { .. }) {
        conns.abort_all();
    }
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    set_session_status(&ctx.statuses, &ctx.session_id, terminal_status);
    if let Ok(mut guard) = ctx.sessions.lock() {
        guard.remove(&ctx.session_id);
    };
}

async fn handle_pkce_connection(
    mut stream: TcpStream,
    ctx: Arc<PkceLoopContext>,
    completed: Arc<AtomicBool>,
    terminal_tx: tokio::sync::mpsc::Sender<PkceSessionStatus>,
) {
    let head = match tokio::time::timeout(
        CALLBACK_READ_TIMEOUT,
        read_http_request_head_checked(&mut stream),
    )
    .await
    {
        Ok(Ok(Some(raw))) => raw,
        Ok(Err(HeadReadError::TooLarge)) => {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                "Callback request headers exceed maximum allowed size",
            )
            .await;
            let _ = stream.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_millis(200), async {
                let mut drain = [0u8; 2048];
                let mut drained = 0usize;
                while drained < 64 * 1024 {
                    match stream.read(&mut drain).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained += n,
                    }
                }
            })
            .await;
            return;
        }
        Ok(Ok(None)) | Ok(Err(HeadReadError::Io)) | Err(_) => return,
    };

    let Some((method, target)) = parse_request_line(&head) else {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "Invalid HTTP request",
        )
        .await;
        return;
    };

    let Ok(parsed_target) = Url::parse(&format!("http://127.0.0.1{target}")) else {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "Invalid request URI",
        )
        .await;
        return;
    };

    if parsed_target.path() != "/callback" {
        let _ = write_http_response(
            &mut stream,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            "Not Found",
        )
        .await;
        return;
    }

    if method != "GET" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "Method Not Allowed",
        )
        .await;
        return;
    }

    let query = match parse_pkce_callback_query(&parsed_target) {
        Ok(q) => q,
        Err(msg) => {
            let body = render_callback_html(false, "Authorization rejected", msg);
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "text/html; charset=utf-8",
                &body,
            )
            .await;
            return;
        }
    };

    let received_state = query.state.as_deref().unwrap_or("");
    if !constant_time_eq(received_state.as_bytes(), ctx.expected_state.as_bytes()) {
        let body = render_callback_html(
            false,
            "Authorization rejected",
            "State verification failed. You may return to MengDeck and try again.",
        );
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/html; charset=utf-8",
            &body,
        )
        .await;
        // Reject wrong state WITHOUT closing or consuming the valid session!
        return;
    }

    if let Some(raw_err) = query.error.as_deref().filter(|s| !s.trim().is_empty()) {
        if completed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let _ = write_http_response(
                &mut stream,
                409,
                "Conflict",
                "text/plain; charset=utf-8",
                "Authorization session already handled",
            )
            .await;
            return;
        }
        let clean_code = truncate_chars(&scrub_sensitive_text(raw_err.trim()), MAX_PKCE_ERROR_LEN);
        let raw_desc = query
            .error_description
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Authorization denied");
        let clean_desc = truncate_chars(
            &scrub_sensitive_text(raw_desc.trim()),
            MAX_PKCE_ERROR_DESC_LEN,
        );
        let host_err = DesktopHostError::new(
            "desktop.pkce_denied",
            format!("浏览器授权被拒绝：{clean_code}"),
            format!("Browser authorization denied: {clean_code} - {clean_desc}"),
        );
        let html = render_callback_html(false, "Authorization cancelled", &host_err.message_en);
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/html; charset=utf-8",
            &html,
        )
        .await;
        let _ = terminal_tx
            .send(PkceSessionStatus::Failed {
                session_id: ctx.session_id.clone(),
                error: host_err,
            })
            .await;
        return;
    }

    let Some(code) = query.code.as_deref().map(str::trim) else {
        let html = render_callback_html(
            false,
            "Missing authorization code",
            "No authorization code was supplied in the callback.",
        );
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/html; charset=utf-8",
            &html,
        )
        .await;
        return;
    };
    if code.is_empty()
        || code.len() > MAX_PKCE_CODE_LEN
        || code.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        let html = render_callback_html(
            false,
            "Invalid authorization code",
            "Authorization code length or characters are invalid.",
        );
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/html; charset=utf-8",
            &html,
        )
        .await;
        return;
    }

    if completed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        let _ = write_http_response(
            &mut stream,
            409,
            "Conflict",
            "text/plain; charset=utf-8",
            "Authorization session already handled",
        )
        .await;
        return;
    }

    // Valid state + code: perform PKCE exchange and signal loop to close listener immediately.
    let exchange_res = exchange_pkce_code(&ctx, code).await;
    match exchange_res {
        Ok(profile) => {
            let html = render_callback_html(
                true,
                "MengDeck Sign-In Complete",
                "Your desktop app is now connected. You may close this browser tab and return to MengDeck.",
            );
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                &html,
            )
            .await;
            let _ = terminal_tx
                .send(PkceSessionStatus::Completed {
                    session_id: ctx.session_id.clone(),
                    profile,
                })
                .await;
        }
        Err(err) => {
            let html = render_callback_html(false, "Sign-In Failed", &err.message_en);
            let _ = write_http_response(
                &mut stream,
                502,
                "Bad Gateway",
                "text/html; charset=utf-8",
                &html,
            )
            .await;
            let _ = terminal_tx
                .send(PkceSessionStatus::Failed {
                    session_id: ctx.session_id.clone(),
                    error: err,
                })
                .await;
        }
    }
}

#[derive(Default)]
struct PkceCallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn parse_pkce_callback_query(url: &Url) -> Result<PkceCallbackQuery, &'static str> {
    let mut out = PkceCallbackQuery::default();
    for (k, v) in url.query_pairs() {
        let slot = match k.as_ref() {
            "state" => &mut out.state,
            "code" => &mut out.code,
            "error" => &mut out.error,
            "error_description" => &mut out.error_description,
            _ => continue,
        };
        if slot.is_some() {
            return Err("Duplicate callback query parameter rejected.");
        }
        *slot = Some(v.into_owned());
    }
    Ok(out)
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

async fn exchange_pkce_code(
    ctx: &PkceLoopContext,
    code: &str,
) -> Result<ServerProfileSummary, DesktopHostError> {
    let mut secrets = vec![code.to_string(), ctx.code_verifier.clone()];
    let endpoint = build_api_url(&ctx.server_url, &["api", "auth", "desktop", "exchange"])?;
    let body = json!({
        "code": code,
        "code_verifier": ctx.code_verifier,
        "redirect_uri": ctx.redirect_uri,
    });

    let mut resp = ctx
        .client
        .post(endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|err| {
            scrub_error_values(
                DesktopHostError::io(
                    "交换 PKCE 授权码失败",
                    "Failed to exchange PKCE authorization code",
                    err,
                ),
                &secrets,
            )
        })?;

    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        scrub_error_values(
            DesktopHostError::io(
                "读取 PKCE 交换响应失败",
                "Failed to read PKCE exchange response",
                err,
            ),
            &secrets,
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_AUTH_RESPONSE_BYTES {
            return Err(DesktopHostError::new(
                "desktop.sync_response_too_large",
                "PKCE 交换响应体积超出限制",
                "PKCE exchange response exceeded size limit",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let payload: Value = serde_json::from_slice(&buf).unwrap_or_else(|_| {
        json!({ "raw_error": String::from_utf8_lossy(&buf[..buf.len().min(512)]).into_owned() })
    });
    if !status.is_success() {
        return Err(extract_server_error(status, &payload, &secrets));
    }

    let token = extract_required_token(&payload, &secrets)?;
    secrets.push(token.clone());
    let user = extract_remote_user_info(payload.get("user"));

    let record = persist_authenticated_profile(
        &ctx.db,
        &ctx.vault,
        &ctx.server_url,
        ctx.profile_name.as_deref(),
        "browser_pkce",
        &token,
        user,
    )
    .await
    .map_err(|err| scrub_error_values(err, &secrets))?;

    Ok(build_profile_summary(record, &ctx.vault, true))
}

async fn persist_authenticated_profile(
    db: &RuntimeDb,
    vault: &KeyringVault,
    server_url: &str,
    requested_name: Option<&str>,
    auth_kind: &str,
    token: &str,
    user: RemoteUserInfo,
) -> Result<ServerProfileRecord, DesktopHostError> {
    let existing = db.list_server_profiles().await?;
    let reuse_id = existing.iter().find_map(|p| {
        let same_url =
            normalize_server_url_with_policy(&p.server_url, true).ok().as_deref()
                == Some(server_url);
        let same_user = match (user.id.as_deref(), p.user_id.as_deref()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        (same_url && same_user).then(|| p.id.clone())
    });
    let is_reuse = reuse_id.is_some();
    let profile_id = reuse_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let prev_token = if is_reuse {
        keyring::server_profile_secret_ref(&profile_id)
            .ok()
            .and_then(|r| vault.resolve_secret_ref(&r).ok().flatten())
    } else {
        None
    };
    let token_secret_ref = vault.set_server_profile_token(&profile_id, token)?;

    let fallback_name = Url::parse(server_url)
        .ok()
        .and_then(|u| {
            u.host_str().map(|host| match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        })
        .unwrap_or_else(|| "Team Server".to_string());
    let name = requested_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            user.username
                .as_deref()
                .map(|u| format!("{fallback_name} ({u})"))
        })
        .unwrap_or(fallback_name);

    let now = now_utc_rfc3339();
    let record = ServerProfileRecord {
        id: profile_id.clone(),
        name,
        server_url: server_url.to_string(),
        user_id: user.id,
        username: user.username,
        display_name: user.display_name,
        avatar_url: user.avatar_url,
        auth_kind: auth_kind.to_string(),
        token_secret_ref,
        last_verified_at: Some(now.clone()),
        updated_at: now,
    };

    let persisted = match db.upsert_server_profile(&record).await {
        Ok(p) => p,
        Err(err) => {
            if let Some(old_tok) = prev_token {
                let _ = vault.set_server_profile_token(&profile_id, &old_tok);
            } else if !is_reuse {
                let _ = vault.delete_server_profile_token(&profile_id);
            }
            return Err(err);
        }
    };
    set_active_profile_id(db, &persisted.id).await?;
    Ok(persisted)
}

async fn require_active_profile_and_token(
    db: &RuntimeDb,
    vault: &KeyringVault,
) -> Result<(ServerProfileRecord, String), DesktopHostError> {
    require_active_profile_and_token_with_policy(db, vault, true).await
}

async fn require_active_profile_and_token_with_policy(
    db: &RuntimeDb,
    vault: &KeyringVault,
    allow_interaction: bool,
) -> Result<(ServerProfileRecord, String), DesktopHostError> {
    let active_id = get_active_profile_id(db).await?.ok_or_else(|| {
        DesktopHostError::new(
            "desktop.no_active_server_profile",
            "尚未选择活跃的 Team Server 账号配置，请先登录或切换配置",
            "No active Team Server profile selected; please sign in or activate a profile",
        )
    })?;
    let profile = db.get_server_profile(&active_id).await?.ok_or_else(|| {
        DesktopHostError::new(
            "desktop.no_active_server_profile",
            "活跃的 Team Server 配置不存在，请重新登录",
            "Active Team Server profile no longer exists; please sign in again",
        )
    })?;
    let token = vault
        .resolve_secret_ref_with_policy(&profile.token_secret_ref, allow_interaction)?
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            DesktopHostError::new(
                "desktop.server_token_missing",
                "钥匙串中未找到该服务端配置的访问令牌，请重新登录",
                "Access token for the active server profile was not found in keyring; please sign in again",
            )
        })?;
    Ok((profile, token))
}

async fn get_active_profile_id(db: &RuntimeDb) -> Result<Option<String>, DesktopHostError> {
    let Some(rec) = db.get_app_setting(SETTING_ACTIVE_SERVER_PROFILE_ID).await? else {
        return Ok(None);
    };
    let parsed: Option<String> = serde_json::from_str(&rec.value_json).ok();
    Ok(parsed.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }))
}

async fn set_active_profile_id(db: &RuntimeDb, profile_id: &str) -> Result<(), DesktopHostError> {
    let encoded = serde_json::to_string(profile_id.trim()).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化活跃配置 ID 失败：{err}"),
            format!("Failed to encode active profile ID: {err}"),
        )
    })?;
    db.set_app_setting(SETTING_ACTIVE_SERVER_PROFILE_ID, &encoded)
        .await?;
    Ok(())
}

fn personal_sync_revision_key(profile_id: &str) -> String {
    format!("{SETTING_PERSONAL_SYNC_REVISION_PREFIX}{}", profile_id.trim())
}

async fn save_personal_sync_revision_str(
    db: &RuntimeDb,
    profile_id: &str,
    revision: &str,
) -> Result<(), DesktopHostError> {
    let trimmed = revision.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let encoded = serde_json::to_string(trimmed).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化个人空间版本标识失败：{err}"),
            format!("Failed to encode personal sync revision: {err}"),
        )
    })?;
    db.set_app_setting(&personal_sync_revision_key(profile_id), &encoded)
        .await?;
    Ok(())
}

async fn load_personal_base_hashes(
    db: &RuntimeDb,
    profile_id: &str,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let Some(state) = db.get_personal_sync_state(profile_id).await? else {
        return Ok(BTreeMap::new());
    };
    serde_json::from_str(&state.last_sync_hashes_json).map_err(|err| {
        DesktopHostError::new(
            "desktop.sync_corrupt_baseline",
            format!("个人空间同步基线哈希损坏，无法安全同步：{err}"),
            format!("Corrupt personal sync baseline hashes; refusing to sync: {err}"),
        )
    })
}

fn build_profile_summary(
    record: ServerProfileRecord,
    vault: &KeyringVault,
    is_active: bool,
) -> ServerProfileSummary {
    let profile_slug = compute_profile_slug(&record.name, &record.server_url, &record.id);
    let has_token = vault.has_server_profile_token(&record.id);
    ServerProfileSummary {
        id: record.id,
        name: record.name,
        server_url: record.server_url,
        profile_slug,
        user_id: record.user_id,
        username: record.username,
        display_name: record.display_name,
        avatar_url: record.avatar_url,
        auth_kind: record.auth_kind,
        token_secret_ref: record.token_secret_ref,
        has_token,
        is_active,
        last_verified_at: record.last_verified_at,
        updated_at: record.updated_at,
    }
}

/// Normalizes and validates a Team Server base URL (http/https only, no userinfo/query/fragment/tokens;
/// requires `https://` for non-local public hosts).
pub fn normalize_server_url(raw: &str) -> Result<String, DesktopHostError> {
    normalize_server_url_with_policy(raw, false)
}

/// Normalizes and validates a Team Server base URL, optionally permitting plaintext `http://`
/// on non-local public hosts when explicitly opted in by the caller.
pub fn normalize_server_url_with_policy(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DesktopHostError::invalid_input(
            "Team Server 地址不能为空",
            "Team Server URL must not be empty",
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        DesktopHostError::invalid_input(
            format!("Team Server 地址格式无效：{err}"),
            format!("Invalid Team Server URL: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DesktopHostError::invalid_input(
            "Team Server 地址仅支持 http 或 https 协议",
            "Team Server URL must use http or https scheme",
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(DesktopHostError::invalid_input(
            "Team Server 地址缺少主机名",
            "Team Server URL is missing a host",
        ));
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DesktopHostError::new(
            "protocol.secret_plaintext_forbidden",
            "Team Server 地址禁止内联用户名或密码凭据",
            "Team Server URL must not embed inline credentials",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(DesktopHostError::invalid_input(
            "Team Server 基础地址不能包含查询参数或锚点片段",
            "Team Server base URL must not include query parameters or fragments",
        ));
    }
    if trimmed.contains("smp_") || trimmed.contains("smu_") {
        return Err(DesktopHostError::new(
            "protocol.secret_leak_detected",
            "Team Server 地址禁止包含明文令牌",
            "Team Server URL must not contain plaintext tokens",
        ));
    }
    if parsed.scheme() == "http" && !allow_insecure_http && !is_local_or_private_host(&host) {
        return Err(DesktopHostError::new(
            "desktop.insecure_http_forbidden",
            "公网 Team Server 必须使用 HTTPS（若确需明文 HTTP，请显式开启 allow_insecure_http）",
            "Public Team Server URL must use https:// unless allow_insecure_http is explicitly enabled",
        ));
    }
    let mut normalized = parsed.as_str().to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

fn is_local_or_private_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local")
        }
        url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_private(),
        url::Host::Ipv6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                mapped.is_loopback() || mapped.is_private()
            } else {
                ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    }
}

/// Computes a safe lowercase ASCII slug for cross-Server project collision directories.
#[must_use]
pub fn compute_profile_slug(name: &str, server_url: &str, profile_id: &str) -> String {
    let from_name = slugify_ascii(name);
    if !from_name.is_empty() {
        return from_name;
    }
    if let Ok(parsed) = Url::parse(server_url) {
        if let Some(host) = parsed.host_str() {
            let candidate = match parsed.port() {
                Some(port) => format!("{host}-{port}"),
                None => host.to_string(),
            };
            let slug = slugify_ascii(&candidate);
            if !slug.is_empty() {
                return slug;
            }
        }
    }
    let fallback = slugify_ascii(profile_id);
    if !fallback.is_empty() {
        fallback.chars().take(12).collect()
    } else {
        "server".to_string()
    }
}

fn slugify_ascii(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn validate_path_segment(label: &str, raw: &str) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_control)
    {
        return Err(DesktopHostError::invalid_input(
            format!("参数 `{label}` 非法，不能包含路径分隔符、`..` 或控制字符"),
            format!("Invalid `{label}`: path separators, `..`, and control characters are forbidden"),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_token_name(opt: Option<&str>) -> Result<String, DesktopHostError> {
    let name = opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_AUTH_TOKEN_NAME);
    if name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(DesktopHostError::invalid_input(
            "token_name 长度不能超过 80 且不能包含控制字符",
            "token_name must be at most 80 characters without control characters",
        ));
    }
    Ok(name.to_string())
}

fn normalize_expires_in_days(opt: Option<i64>) -> Result<i64, DesktopHostError> {
    let days = opt.unwrap_or(DEFAULT_TOKEN_EXPIRES_DAYS);
    if !(1..=365).contains(&days) {
        return Err(DesktopHostError::invalid_input(
            "expires_in_days 必须在 1..=365 之间",
            "expires_in_days must be between 1 and 365",
        ));
    }
    Ok(days)
}

fn generate_pkce_verifier() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn compute_pkce_s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn generate_oauth_state() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ab ^ bb);
    }
    diff == 0
}

fn build_authorize_url(
    server_url: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
    token_name: &str,
    expires_in_days: i64,
) -> Result<String, DesktopHostError> {
    let mut url = Url::parse(server_url).map_err(|err| {
        DesktopHostError::invalid_input(
            format!("Team Server 地址无效：{err}"),
            format!("Invalid Team Server URL: {err}"),
        )
    })?;
    {
        let mut segs = url.path_segments_mut().map_err(|()| {
            DesktopHostError::invalid_input(
                "Team Server 地址不支持路径拼接",
                "Team Server URL does not support path segments",
            )
        })?;
        segs.pop_if_empty();
        segs.push("desktop-auth");
    }
    url.query_pairs_mut()
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("token_name", token_name)
        .append_pair("expires_in_days", &expires_in_days.to_string());
    Ok(url.into())
}

fn build_api_url(base_url: &str, segments: &[&str]) -> Result<Url, DesktopHostError> {
    let mut url = Url::parse(base_url).map_err(|err| {
        DesktopHostError::invalid_input(
            format!("Team Server 地址无效：{err}"),
            format!("Invalid Team Server URL: {err}"),
        )
    })?;
    {
        let mut path_segs = url.path_segments_mut().map_err(|()| {
            DesktopHostError::invalid_input(
                "Team Server 地址不支持路径拼接",
                "Team Server URL does not support path segments",
            )
        })?;
        path_segs.pop_if_empty();
        for seg in segments {
            path_segs.push(seg);
        }
    }
    Ok(url)
}

fn set_session_status(
    statuses: &Arc<Mutex<HashMap<String, PkceSessionStatus>>>,
    session_id: &str,
    status: PkceSessionStatus,
) {
    if let Ok(mut guard) = statuses.lock() {
        if guard.len() >= MAX_RECENT_PKCE_STATUSES && !guard.contains_key(session_id) {
            if let Some(evict_key) = guard
                .iter()
                .find(|(_, st)| !matches!(st, PkceSessionStatus::Pending { .. }))
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
        guard.insert(session_id.to_string(), status);
    }
}

enum HeadReadError {
    TooLarge,
    Io,
}

async fn read_http_request_head_checked(
    stream: &mut TcpStream,
) -> Result<Option<String>, HeadReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|_| HeadReadError::Io)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if buf.len() >= MAX_CALLBACK_HEAD_BYTES {
            return Err(HeadReadError::TooLarge);
        }
    }
}

fn parse_request_line(head: &str) -> Option<(&str, &str)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let _version = parts.next()?;
    if !target.starts_with('/') {
        return None;
    }
    Some((method, target))
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_callback_html(ok: bool, title: &str, message: &str) -> String {
    let accent = if ok { "#10b981" } else { "#ef4444" };
    let esc_title = html_escape(title);
    let esc_msg = html_escape(message);
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{esc_title} — MengDeck</title>\
         <style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
         background:#17181b;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}}\
         .card{{max-width:420px;padding:32px;border-radius:12px;border:1px solid #2d3139;background:#1f2127;\
         text-align:center;}}h1{{font-size:20px;margin:0 0 12px;color:{accent};}}\
         p{{font-size:14px;line-height:1.6;color:#cbd5e1;margin:0;}}</style></head>\
         <body><div class=\"card\"><h1>{esc_title}</h1><p>{esc_msg}</p></div></body></html>"
    )
}

fn extract_required_token(payload: &Value, secrets: &[String]) -> Result<String, DesktopHostError> {
    payload
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            scrub_error_values(
                DesktopHostError::new(
                    "desktop.auth_invalid_response",
                    "服务端登录响应缺少访问令牌",
                    "Server auth response is missing an access token",
                ),
                secrets,
            )
        })
}

fn extract_remote_user_info(user_val: Option<&Value>) -> RemoteUserInfo {
    let Some(obj) = user_val.and_then(Value::as_object) else {
        return RemoteUserInfo::default();
    };
    let get_str = |k: &str| {
        obj.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    RemoteUserInfo {
        id: get_str("id"),
        username: get_str("username"),
        display_name: get_str("display_name"),
        avatar_url: get_str("avatar_url"),
    }
}

fn extract_pending_delete_keys(payload: &Value) -> Vec<String> {
    let arr = payload
        .get("pending_delete_keys")
        .or_else(|| payload.get("error").and_then(|e| e.get("pending_delete_keys")))
        .or_else(|| {
            payload
                .get("details")
                .and_then(|d| d.get("pending_delete_keys"))
        })
        .and_then(Value::as_array);
    arr.map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn extract_server_error(
    status: reqwest::StatusCode,
    payload: &Value,
    secrets: &[String],
) -> DesktopHostError {
    let err_obj = payload.get("error").and_then(Value::as_object);
    let code = err_obj
        .and_then(|o| o.get("code"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("desktop.sync_remote_error");
    let msg_zh = err_obj
        .and_then(|o| o.get("message_zh"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let preview = payload
                .get("raw_error")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("远端服务端返回 HTTP {} {}", status.as_u16(), preview)
        });
    let msg_en = err_obj
        .and_then(|o| o.get("message_en"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let preview = payload
                .get("raw_error")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("Remote server returned HTTP {} {}", status.as_u16(), preview)
        });
    scrub_error_values(DesktopHostError::new(code, msg_zh, msg_en), secrets)
}

fn scrub_error_values(mut err: DesktopHostError, secrets: &[String]) -> DesktopHostError {
    for secret in secrets {
        if !secret.is_empty() {
            err.message_zh = err.message_zh.replace(secret, "[REDACTED]");
            err.message_en = err.message_en.replace(secret, "[REDACTED]");
            if let Some(ref mut d) = err.details {
                *d = d.replace(secret, "[REDACTED]");
            }
        }
    }
    err.message_zh = scrub_sensitive_text(&err.message_zh);
    err.message_en = sanitize_ascii(&scrub_sensitive_text(&err.message_en));
    err
}

type ParsedProjectPullPayload = (
    SimMockProjectEnvelope,
    Option<BTreeMap<String, String>>,
    Option<String>,
    Option<String>,
);

fn extract_project_pull_payload(raw: Value) -> Result<ParsedProjectPullPayload, DesktopHostError> {
    let base_hashes = raw
        .get("base_hashes")
        .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok());
    let project_revision = raw
        .get("project_revision")
        .and_then(Value::as_str)
        .map(str::to_string);
    let remote_project_id = raw
        .get("project_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let envelope = if raw.get("format").and_then(Value::as_str) == Some(PROJECT_FORMAT) {
        validate_project_json_secrets(&raw).map_err(DesktopHostError::from)?;
        serde_json::from_value(raw).map_err(|err| {
            DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!("解析远端项目契约失败：{err}"),
                format!("Failed to deserialize remote project envelope: {err}"),
            )
        })?
    } else if let Some(inner) = raw.get("project").filter(|v| v.is_object()) {
        if inner.get("format").and_then(Value::as_str) != Some(PROJECT_FORMAT) {
            return Err(DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!("远端响应缺少合法的 `{PROJECT_FORMAT}` 项目契约"),
                format!("Remote response is missing valid `{PROJECT_FORMAT}` envelope"),
            ));
        }
        validate_project_json_secrets(inner).map_err(DesktopHostError::from)?;
        serde_json::from_value(inner.clone()).map_err(|err| {
            DesktopHostError::new(
                "desktop.sync_invalid_payload",
                format!("解析远端包裹的项目契约失败：{err}"),
                format!("Failed to deserialize wrapped remote project envelope: {err}"),
            )
        })?
    } else {
        return Err(DesktopHostError::new(
            "desktop.sync_invalid_payload",
            format!("远端响应缺少合法的 `{PROJECT_FORMAT}` 项目契约"),
            format!("Remote response is missing valid `{PROJECT_FORMAT}` envelope"),
        ));
    };

    Ok((envelope, base_hashes, project_revision, remote_project_id))
}

fn parse_remote_personal_base_hashes(
    payload: &Value,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let Some(val) = payload.get("base_hashes") else {
        return Ok(BTreeMap::new());
    };
    if !val.is_object() {
        return Err(DesktopHostError::new(
            "desktop.sync_invalid_payload",
            "远端个人空间同步响应的 `base_hashes` 必须为字符串映射对象",
            "Remote personal sync response `base_hashes` must be a string map object",
        ));
    }
    serde_json::from_value::<BTreeMap<String, String>>(val.clone()).map_err(|err| {
        DesktopHostError::new(
            "desktop.sync_invalid_payload",
            format!("解析远端个人空间同步响应的 `base_hashes` 失败：{err}"),
            format!("Failed to parse remote personal sync `base_hashes`: {err}"),
        )
    })
}

fn extract_personal_pull_payload(
    raw: Value,
) -> Result<(PersonalSpaceEnvelope, BTreeMap<String, String>, String), DesktopHostError> {
    let space_val = raw.get("space").cloned().ok_or_else(|| {
        DesktopHostError::new(
            "desktop.sync_invalid_payload",
            "远端个人空间同步响应缺少 `space` 对象",
            "Remote personal sync response is missing `space` object",
        )
    })?;
    validate_project_json_secrets(&space_val).map_err(DesktopHostError::from)?;
    let space: PersonalSpaceEnvelope = serde_json::from_value(space_val).map_err(|err| {
        DesktopHostError::new(
            "desktop.sync_invalid_payload",
            format!("解析远端个人空间契约失败：{err}"),
            format!("Failed to deserialize remote personal space envelope: {err}"),
        )
    })?;
    let base_hashes = parse_remote_personal_base_hashes(&raw)?;
    let revision = raw
        .get("revision")
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default();
    Ok((space, base_hashes, revision))
}

fn pick_cloud_project_relative_path(
    storage_root: &Path,
    existing_projects: &[MockProjectRecord],
    project_code: &str,
    _active_url: &str,
    profile_slug: &str,
) -> String {
    let safe_code = workspace_store::sanitize_workspace_dir_name(project_code, project_code);
    let safe_slug = slugify_ascii(profile_slug);
    let safe_slug = if safe_slug.is_empty() {
        "server"
    } else {
        safe_slug.as_str()
    };

    let code_occupied = existing_projects
        .iter()
        .any(|p| p.project_code.eq_ignore_ascii_case(project_code));
    let plain_rel = format!("projects/{safe_code}");
    let plain_taken = existing_projects
        .iter()
        .any(|p| p.relative_path == plain_rel)
        || storage_root.join(&plain_rel).exists();

    let base_dir = if code_occupied || plain_taken {
        format!("{safe_code}__{safe_slug}")
    } else {
        safe_code
    };

    let mut candidate = base_dir.clone();
    let mut suffix = 2usize;
    loop {
        let rel = format!("projects/{candidate}");
        let taken = existing_projects.iter().any(|p| p.relative_path == rel)
            || storage_root.join(&rel).exists();
        if !taken {
            return rel;
        }
        candidate = format!("{base_dir}-{suffix}");
        suffix += 1;
    }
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
        let proto = match api.protocol {
            ProtocolKind::Http => "http",
            ProtocolKind::Graphql => "graphql",
            ProtocolKind::Sse => "sse",
            ProtocolKind::Websocket => "websocket",
            ProtocolKind::Grpc => "grpc",
        };
        hashes.insert(
            format!("api:{proto}:{}:{}", api.method, api.path),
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

fn load_personal_space_strict(
    storage_root: &Path,
) -> Result<(PersonalSpaceEnvelope, Vec<SavedRequestSpec>), DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let mut parse_errors = Vec::new();
    let environments =
        workspace_store::load_split_environments(&canonical_root, &mut parse_errors)?;
    let bank = workspace_store::load_split_bank(&canonical_root, &mut parse_errors)?;
    let (requests, _dirs) =
        workspace_store::load_split_requests(&canonical_root, &mut parse_errors)?;

    if let Some(first_err) = parse_errors.first() {
        return Err(first_err.error.clone());
    }

    let proto_requests = requests
        .iter()
        .map(SavedRequestSpec::to_protocol_saved_request)
        .collect();
    let space = PersonalSpaceEnvelope {
        requests: proto_requests,
        environments,
        bank,
        updated_at: String::new(),
    };
    Ok((space, requests))
}

fn compute_personal_entity_hashes(
    space: &PersonalSpaceEnvelope,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let mut hashes = BTreeMap::new();
    for req in &space.requests {
        let mut clean = req.clone();
        clean.binary_file_path = None;
        hashes.insert(
            format!("request:{}", req.id),
            saved_request_canonical_sha256(&clean).map_err(DesktopHostError::from)?,
        );
    }
    for env in &space.environments {
        if env.scope == EnvironmentScope::Local {
            continue;
        }
        hashes.insert(
            format!("env:{}", env.slug),
            environment_canonical_sha256(env).map_err(DesktopHostError::from)?,
        );
    }
    for ds in &space.bank.datasources {
        hashes.insert(
            format!("bank_ds:{}", ds.key),
            bank_datasource_canonical_sha256(ds).map_err(DesktopHostError::from)?,
        );
    }
    for set in &space.bank.sets {
        hashes.insert(
            format!("bank_set:{}", set.slug),
            bank_set_canonical_sha256(set).map_err(DesktopHostError::from)?,
        );
    }
    Ok(hashes)
}

fn persist_merged_personal_space_selective(
    storage_root: &Path,
    merged: &PersonalSpaceEnvelope,
    existing_requests: &[SavedRequestSpec],
    explicit_delete_keys: &[String],
) -> Result<(), DesktopHostError> {
    validate_personal_space_secrets(merged).map_err(DesktopHostError::from)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let delete_set: BTreeSet<&str> = explicit_delete_keys.iter().map(String::as_str).collect();

    let existing_by_id: HashMap<&str, &SavedRequestSpec> = existing_requests
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    for proto_req in &merged.requests {
        let req = desktop_saved_request_from_protocol(
            proto_req,
            existing_by_id.get(proto_req.id.as_str()).copied(),
        );
        workspace_store::save_single_request_file(&canonical_root, &req, None)?;
    }
    for key in &delete_set {
        if let Some(id) = key.strip_prefix("request:") {
            let _ = workspace_store::delete_single_request_by_id(&canonical_root, id, None);
        }
    }

    let env_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "environments")?;
    workspace_store::ensure_dir_all_tracked(&env_dir, None)?;
    for env in &merged.environments {
        persist_personal_env_preserving_scope(&canonical_root, env)?;
    }
    for key in &delete_set {
        if let Some(slug) = key.strip_prefix("env:") {
            if let Ok(path) = workspace_store::resolve_safe_workspace_path(
                &canonical_root,
                &format!("environments/{slug}.env.json"),
            ) {
                let is_local = fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<EnvironmentSpec>(&s).ok())
                    .is_some_and(|e| e.scope == EnvironmentScope::Local);
                if !is_local && path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    let ds_val = serde_json::to_value(&merged.bank.datasources).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化数据源列表失败：{err}"),
            format!("Failed to serialize bank datasources: {err}"),
        )
    })?;
    let wrapped_ds = json!({ "bank": { "datasources": ds_val } });
    validate_project_json_secrets(&wrapped_ds).map_err(DesktopHostError::from)?;
    workspace_store::validate_no_smp_tokens_in_json(&wrapped_ds, "bank/datasources.json")?;
    let bank_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank")?;
    workspace_store::ensure_dir_all_tracked(&bank_dir, None)?;
    let ds_path =
        workspace_store::resolve_safe_workspace_path(&canonical_root, "bank/datasources.json")?;
    workspace_store::atomic_write_bytes(
        &ds_path,
        workspace_store::to_pretty_json_deterministic(&merged.bank.datasources)?.as_bytes(),
        None,
    )?;

    workspace_store::ensure_global_bank_set_file(&canonical_root, None)?;
    for set in &merged.bank.sets {
        let mut to_save = set.clone();
        if to_save.slug == "global" {
            to_save.is_builtin = true;
        }
        workspace_store::save_bank_variable_set(&canonical_root, &to_save, None)?;
    }
    for key in &delete_set {
        if let Some(slug) = key.strip_prefix("bank_set:") {
            if slug != "global" {
                let _ = workspace_store::delete_bank_variable_set(&canonical_root, slug, None);
            }
        }
    }

    Ok(())
}

#[allow(dead_code)]
fn persist_merged_personal_space(
    storage_root: &Path,
    merged: &PersonalSpaceEnvelope,
    existing_requests: &[SavedRequestSpec],
) -> Result<(), DesktopHostError> {
    validate_personal_space_secrets(merged).map_err(DesktopHostError::from)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;

    // 1. Saved requests: preserve device-local `binary_file_path` and desktop-only fields.
    let existing_by_id: HashMap<&str, &SavedRequestSpec> = existing_requests
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let mut merged_reqs = Vec::with_capacity(merged.requests.len());
    let mut dirs_set = BTreeSet::new();
    for proto_req in &merged.requests {
        let req = desktop_saved_request_from_protocol(
            proto_req,
            existing_by_id.get(proto_req.id.as_str()).copied(),
        );
        let dir = req.directory_path.trim();
        if !dir.is_empty() {
            dirs_set.insert(dir.to_string());
        }
        merged_reqs.push(req);
    }
    let directories: Vec<String> = dirs_set.into_iter().collect();
    workspace_store::save_workspace_requests(
        &canonical_root,
        &merged_reqs,
        &directories,
        None,
        false,
    )?;

    // 2. Environments: preserve exact `scope` (`local` / `server`), remove deleted files.
    let env_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "environments")?;
    workspace_store::ensure_dir_all_tracked(&env_dir, None)?;
    let keep_env_slugs: BTreeSet<&str> = merged
        .environments
        .iter()
        .map(|e| e.slug.as_str())
        .collect();
    if let Ok(entries) = fs::read_dir(&env_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if let Some(slug) = file_name.strip_suffix(".env.json") {
                if !keep_env_slugs.contains(slug) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    for env in &merged.environments {
        persist_personal_env_preserving_scope(&canonical_root, env)?;
    }

    // 3. Bank datasources (`bank/datasources.json`).
    let ds_val = serde_json::to_value(&merged.bank.datasources).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化数据源列表失败：{err}"),
            format!("Failed to serialize bank datasources: {err}"),
        )
    })?;
    let wrapped_ds = json!({ "bank": { "datasources": ds_val } });
    validate_project_json_secrets(&wrapped_ds).map_err(DesktopHostError::from)?;
    workspace_store::validate_no_smp_tokens_in_json(&wrapped_ds, "bank/datasources.json")?;
    let bank_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank")?;
    workspace_store::ensure_dir_all_tracked(&bank_dir, None)?;
    let ds_path =
        workspace_store::resolve_safe_workspace_path(&canonical_root, "bank/datasources.json")?;
    workspace_store::atomic_write_bytes(
        &ds_path,
        workspace_store::to_pretty_json_deterministic(&merged.bank.datasources)?.as_bytes(),
        None,
    )?;

    // 4. Bank variable sets (protect built-in `global`, remove deleted non-builtin sets).
    workspace_store::ensure_global_bank_set_file(&canonical_root, None)?;
    let keep_set_slugs: BTreeSet<&str> = merged.bank.sets.iter().map(|s| s.slug.as_str()).collect();
    let sets_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank/sets")?;
    if let Ok(entries) = fs::read_dir(&sets_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if let Some(slug) = file_name.strip_suffix(".set.json") {
                if slug != "global" && !keep_set_slugs.contains(slug) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    for set in &merged.bank.sets {
        let mut to_save = set.clone();
        if to_save.slug == "global" {
            to_save.is_builtin = true;
        }
        workspace_store::save_bank_variable_set(&canonical_root, &to_save, None)?;
    }

    Ok(())
}

fn persist_personal_env_preserving_scope(
    canonical_root: &Path,
    env: &EnvironmentSpec,
) -> Result<(), DesktopHostError> {
    workspace_store::validate_single_environment_secrets(env)?;
    let raw_val = serde_json::to_value(env).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化个人环境失败：{err}"),
            format!("Failed to serialize personal environment: {err}"),
        )
    })?;
    let rel = format!("environments/{}.env.json", env.slug);
    workspace_store::validate_no_smp_tokens_in_json(&raw_val, &rel)?;
    let path = workspace_store::resolve_safe_workspace_path(canonical_root, &rel)?;
    workspace_store::atomic_write_bytes(
        &path,
        workspace_store::to_pretty_json_deterministic(env)?.as_bytes(),
        None,
    )?;
    Ok(())
}

fn desktop_saved_request_from_protocol(
    proto: &ProtocolSavedRequestSpec,
    existing: Option<&SavedRequestSpec>,
) -> SavedRequestSpec {
    let body_mode = match proto.body_mode.as_str() {
        "json" => RequestBodyMode::Json,
        "raw" => match existing.map(|r| r.body_mode) {
            Some(
                prev @ (RequestBodyMode::Text
                | RequestBodyMode::Xml
                | RequestBodyMode::Html
                | RequestBodyMode::Javascript
                | RequestBodyMode::Raw),
            ) => prev,
            _ => RequestBodyMode::Raw,
        },
        "multipart" => RequestBodyMode::Multipart,
        "form" => RequestBodyMode::Urlencoded,
        "binary" => RequestBodyMode::Binary,
        _ => RequestBodyMode::None,
    };
    let auth_kind = match proto.auth.kind {
        ProtocolRequestAuthKind::None => RequestAuthKind::None,
        ProtocolRequestAuthKind::Bearer => RequestAuthKind::Bearer,
        ProtocolRequestAuthKind::Basic => RequestAuthKind::Basic,
        ProtocolRequestAuthKind::ApiKey => RequestAuthKind::ApiKey,
    };
    let api_key_in = match proto.auth.api_key_in.as_deref() {
        Some("query") => ApiKeyLocation::Query,
        _ => ApiKeyLocation::Header,
    };
    let headers = merge_request_kv_items(
        &proto.headers,
        existing.map(|r| r.headers.as_slice()).unwrap_or(&[]),
    );
    let params = merge_request_kv_items(
        &proto.query,
        existing.map(|r| r.params.as_slice()).unwrap_or(&[]),
    );

    SavedRequestSpec {
        id: proto.id.clone(),
        name: proto.name.clone(),
        directory_path: proto.folder_path.clone(),
        sort_order: proto.sort_order,
        protocol: proto.protocol,
        method: proto.method.clone(),
        url: proto.url.clone(),
        params,
        path_params: if !proto.path_params.is_empty() {
            proto
                .path_params
                .iter()
                .map(|(k, v)| RequestKvItem {
                    key: k.clone(),
                    value: v.clone(),
                    enabled: true,
                    description: String::new(),
                })
                .collect()
        } else {
            existing
                .map(|r| r.path_params.clone())
                .unwrap_or_default()
        },
        headers,
        disabled_auto_headers: existing
            .map(|r| r.disabled_auto_headers.clone())
            .unwrap_or_default(),
        body_mode,
        body_text: proto.body.clone().unwrap_or_default(),
        multipart_fields: if !proto.multipart_fields.is_empty() {
            proto
                .multipart_fields
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect()
        } else {
            existing
                .map(|r| r.multipart_fields.clone())
                .unwrap_or_default()
        },
        binary_file_path: existing
            .map(|r| r.binary_file_path.clone())
            .unwrap_or_default(),
        auth: RequestAuthSpec {
            kind: auth_kind,
            token: proto.auth.token.clone().unwrap_or_default(),
            username: proto.auth.username.clone().unwrap_or_default(),
            password: proto.auth.password.clone().unwrap_or_default(),
            api_key_name: proto.auth.api_key_name.clone().unwrap_or_default(),
            api_key_value: proto.auth.api_key_value.clone().unwrap_or_default(),
            api_key_in,
        },
        graphql_query: proto
            .graphql_query
            .clone()
            .or_else(|| existing.map(|r| r.graphql_query.clone()))
            .unwrap_or_default(),
        graphql_variables: proto
            .graphql_variables
            .as_ref()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
            })
            .or_else(|| existing.map(|r| r.graphql_variables.clone()))
            .unwrap_or_default(),
        graphql_operation_name: existing
            .map(|r| r.graphql_operation_name.clone())
            .unwrap_or_default(),
        grpc_service: existing
            .map(|r| r.grpc_service.clone())
            .unwrap_or_default(),
        grpc_method: existing
            .map(|r| r.grpc_method.clone())
            .unwrap_or_default(),
        grpc_call_type: existing
            .map(|r| r.grpc_call_type)
            .unwrap_or(simmock_protocol::GrpcCallType::Unary),
        grpc_message_json: proto
            .grpc_message_json
            .clone()
            .or_else(|| existing.map(|r| r.grpc_message_json.clone()))
            .unwrap_or_default(),
        grpc_metadata: if !proto.grpc_metadata.is_empty() {
            proto
                .grpc_metadata
                .iter()
                .map(|(k, v)| RequestKvItem {
                    key: k.clone(),
                    value: v.clone(),
                    enabled: true,
                    description: String::new(),
                })
                .collect()
        } else {
            existing
                .map(|r| r.grpc_metadata.clone())
                .unwrap_or_default()
        },
        ws_send_text: proto
            .ws_send_text
            .clone()
            .or_else(|| existing.map(|r| r.ws_send_text.clone()))
            .unwrap_or_default(),
        ws_frame_type: existing
            .map(|r| r.ws_frame_type)
            .unwrap_or(simmock_protocol::WsFrameType::Text),
        assertions: proto.assertions.clone(),
        extract_rules: if !proto.extract_rules.is_empty() {
            proto
                .extract_rules
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect()
        } else {
            existing
                .map(|r| r.extract_rules.clone())
                .unwrap_or_default()
        },
        pre_steps: proto.pre_steps.clone(),
        post_steps: proto.post_steps.clone(),
        settings: proto
            .settings
            .as_ref()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .or_else(|| existing.map(|r| r.settings.clone()))
            .unwrap_or_default(),
        description: proto.description.clone(),
    }
}

fn merge_request_kv_items(
    proto_map: &BTreeMap<String, String>,
    existing: &[RequestKvItem],
) -> Vec<RequestKvItem> {
    let mut existing_enabled: HashMap<&str, VecDeque<&RequestKvItem>> = HashMap::new();
    let mut disabled = Vec::new();
    for item in existing {
        if item.enabled {
            existing_enabled
                .entry(item.key.as_str())
                .or_default()
                .push_back(item);
        } else {
            disabled.push(item.clone());
        }
    }

    let mut out = Vec::with_capacity(proto_map.len() + disabled.len());
    for (k, v) in proto_map {
        let description = existing_enabled
            .get_mut(k.as_str())
            .and_then(VecDeque::pop_front)
            .map(|prev| prev.description.clone())
            .unwrap_or_default();
        out.push(RequestKvItem {
            key: k.clone(),
            value: v.clone(),
            enabled: true,
            description,
        });
    }
    out.extend(disabled);
    out
}

fn default_auth_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn now_utc_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper::{Method, Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use simmock_protocol::{
        BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, GrpcCallType, ProjectMeta,
        ProtocolKind, SimMockProjectEnvelope, WsFrameType, PROJECT_FORMAT,
    };
    use tempfile::TempDir;

    use crate::capture::capture_store::CaptureStore;
    use crate::runtime_db::{MockProjectRecord, RuntimeDb};
    use crate::workspace_store::{self, RequestSettingsSpec};

    async fn setup_test_env() -> (TempDir, RuntimeDb, KeyringVault, PathBuf) {
        let dir = TempDir::new().expect("tempdir");
        let db = RuntimeDb::open(&dir.path().join("runtime.db"))
            .await
            .expect("open db");
        let vault = KeyringVault::encrypted_only(dir.path().join("vault"));
        let storage_root = dir.path().join("MengDeck");
        fs::create_dir_all(storage_root.join("requests")).expect("requests");
        fs::create_dir_all(storage_root.join("environments")).expect("environments");
        fs::create_dir_all(storage_root.join("bank/sets")).expect("bank/sets");
        fs::create_dir_all(storage_root.join("projects")).expect("projects");
        db.set_storage_root(&storage_root)
            .await
            .expect("set storage root");
        (dir, db, vault, storage_root)
    }

    async fn spawn_fake_server<F, Fut>(handler: F) -> (String, JoinHandle<()>)
    where
        F: Fn(Method, String, Option<String>, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (StatusCode, Value)> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let handler = Arc::clone(&handler);
                                async move {
                                    let method = req.method().clone();
                                    let uri = req.uri().to_string();
                                    let auth = req
                                        .headers()
                                        .get(hyper::header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_string);
                                    let body = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|c| c.to_bytes().to_vec())
                                        .unwrap_or_default();
                                    let (status, payload) = handler(method, uri, auth, body).await;
                                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(bytes)))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), task)
    }

    fn sample_project_envelope(code: &str, name: &str) -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-27T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: code.to_string(),
                name: name.to_string(),
                description: String::new(),
                faker_locale: "zh_CN".to_string(),
                base_path: format!("/{code}"),
                default_port: 8080,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "dev".to_string(),
                name: "Dev".to_string(),
                scope: EnvironmentScope::Server,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "BASE_URL".to_string(),
                    default_value: Some("http://127.0.0.1:8080".to_string()),
                    is_secret: false,
                    description: String::new(),
                }],
            }],
            bank: BankSpec::default(),
            apis: Vec::new(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        }
    }

    fn assert_sqlite_has_no_token(dir: &Path, secret_token: &str) {
        let bytes = fs::read(dir.join("runtime.db")).expect("read runtime.db");
        let needle = secret_token.as_bytes();
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "runtime.db leaked plaintext token"
        );
    }

    #[test]
    fn normalize_server_url_and_profile_slug_enforce_strict_hygiene() {
        assert_eq!(
            normalize_server_url("https://team.example.com/sub/").expect("ok"),
            "https://team.example.com/sub"
        );
        // Loopback & RFC1918 / .local allow plaintext http://.
        for ok_http in [
            "http://127.0.0.1:8080/",
            "http://localhost:8080",
            "http://[::1]:8080",
            "http://10.0.0.5:8080",
            "http://172.16.1.2:8080",
            "http://192.168.1.10:8080",
            "http://devbox.local:8080",
        ] {
            assert!(
                normalize_server_url(ok_http).is_ok(),
                "expected local/LAN http URL allowed: {ok_http}"
            );
        }
        // Public hosts (and 172.32.x outside RFC1918) require https:// unless opted in.
        for blocked_http in ["http://team.example.com", "http://172.32.0.1:8080"] {
            let err = normalize_server_url(blocked_http).expect_err("public http must fail");
            assert_eq!(err.code, "desktop.insecure_http_forbidden");
            assert!(normalize_server_url_with_policy(blocked_http, true).is_ok());
        }
        assert!(normalize_server_url("ftp://team.example.com").is_err());
        assert!(normalize_server_url("https://user:pass@team.example.com").is_err());
        assert!(normalize_server_url("https://team.example.com?token=abc").is_err());
        assert!(normalize_server_url("https://team.example.com#frag").is_err());
        assert!(normalize_server_url("https://team.example.com/smu_leak").is_err());
        assert_eq!(
            compute_profile_slug("Server Beta!", "http://127.0.0.1:8080", "abc-123"),
            "server-beta"
        );
        assert_eq!(
            compute_profile_slug("   ", "http://127.0.0.1:8080", "abc-123"),
            "127-0-0-1-8080"
        );
    }

    #[tokio::test]
    async fn pkce_loopback_happy_path_exchanges_and_stores_smu_in_keychain_only() {
        let (dir, db, vault, _) = setup_test_env().await;
        let issued_token = "smu_pkce_super_secret_token_001";
        let exchange_hits = Arc::new(AtomicUsize::new(0));
        let last_challenge_match = Arc::new(Mutex::new(false));
        let challenge_from_url = Arc::new(Mutex::new(String::new()));

        let hits_clone = Arc::clone(&exchange_hits);
        let match_clone = Arc::clone(&last_challenge_match);
        let ch_clone = Arc::clone(&challenge_from_url);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, body| {
            let hits = Arc::clone(&hits_clone);
            let matched = Arc::clone(&match_clone);
            let ch = Arc::clone(&ch_clone);
            async move {
                if method == Method::POST && uri == "/api/auth/desktop/exchange" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_slice(&body).expect("json");
                    assert_eq!(v["code"], "auth_code_ok_123");
                    let verifier = v["code_verifier"].as_str().expect("verifier");
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    let expected = ch.lock().expect("lock").clone();
                    *matched.lock().expect("lock") = computed == expected;
                    return (
                        StatusCode::OK,
                        json!({
                            "token": issued_token,
                            "token_id": "tok-1",
                            "token_prefix": "smu_pkce",
                            "expires_at": "2027-03-27T00:00:00Z",
                            "user": {
                                "id": "user-pkce-1",
                                "username": "alice",
                                "display_name": "Alice Dev",
                                "avatar_object_id": null
                            }
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({"error": "not found"}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        let started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: server_url.clone(),
                    profile_name: Some("Team Alpha".to_string()),
                    token_name: Some("My MacBook".to_string()),
                    expires_in_days: Some(30),
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("start pkce");

        let auth_url = Url::parse(&started.authorize_url).expect("parse authorize_url");
        assert_eq!(auth_url.path(), "/desktop-auth");
        let params: BTreeMap<String, String> = auth_url.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let challenge = params.get("code_challenge").expect("code_challenge").clone();
        assert!(challenge.len() >= 43);
        let state = params.get("state").expect("state").clone();
        *challenge_from_url.lock().expect("lock") = challenge;

        let callback_url = format!("{}?code=auth_code_ok_123&state={state}", started.redirect_uri);
        let cb_resp = reqwest::Client::new()
            .get(&callback_url)
            .send()
            .await
            .expect("callback GET");
        assert_eq!(cb_resp.status(), StatusCode::OK);
        let html = cb_resp.text().await.expect("html");
        assert!(html.contains("MengDeck"));
        assert!(!html.contains(issued_token));

        let status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(st) = mgr.pkce_status(&started.session_id) {
                    if !matches!(st, PkceSessionStatus::Pending { .. }) {
                        return st;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("pkce completion timeout");

        let profile = match status {
            PkceSessionStatus::Completed { profile, .. } => profile,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(profile.auth_kind, "browser_pkce");
        assert_eq!(profile.username.as_deref(), Some("alice"));
        assert_eq!(
            profile.token_secret_ref,
            format!("server-profile/{}", profile.id)
        );
        assert!(profile.has_token);
        assert!(profile.is_active);
        assert_eq!(exchange_hits.load(Ordering::SeqCst), 1);
        assert!(*last_challenge_match.lock().expect("lock"));

        assert_eq!(
            vault
                .resolve_secret_ref(&profile.token_secret_ref)
                .expect("resolve"),
            Some(issued_token.to_string())
        );
        let stored_row = db
            .get_server_profile(&profile.id)
            .await
            .expect("get row")
            .expect("row exists");
        assert!(!serde_json::to_string(&stored_row)
            .unwrap()
            .contains(issued_token));
        assert_sqlite_has_no_token(dir.path(), issued_token);

        server_task.abort();
    }

    #[tokio::test]
    async fn pkce_rejects_mismatched_state_without_closing_session_then_accepts_valid_callback() {
        let (_dir, db, vault, _) = setup_test_env().await;
        let (server_url, server_task) = spawn_fake_server(|method, uri, _auth, _body| async move {
            if method == Method::POST && uri == "/api/auth/desktop/exchange" {
                return (
                    StatusCode::OK,
                    json!({
                        "token": "smu_valid_after_bad_state_999",
                        "user": { "id": "u-1", "username": "bob" }
                    }),
                );
            }
            (StatusCode::NOT_FOUND, json!({}))
        })
        .await;

        let mgr = ServerAuthManager::new();
        let started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url,
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start pkce");

        let auth_url = Url::parse(&started.authorize_url).expect("url");
        let params: BTreeMap<String, String> = auth_url.query_pairs().into_owned().collect();
        let real_state = params["state"].clone();

        let http = reqwest::Client::new();
        let fav_url = started.redirect_uri.replace("/callback", "/favicon.ico");
        let fav_resp = http.get(&fav_url).send().await.expect("favicon");
        assert_eq!(fav_resp.status(), StatusCode::NOT_FOUND);

        let bad_resp = http
            .get(format!(
                "{}?code=evil&state=wrong_state_value",
                started.redirect_uri
            ))
            .send()
            .await
            .expect("bad state");
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Duplicate `state` / `code` params rejected with 400 without closing session.
        let dup_state = http
            .get(format!(
                "{}?code=ok&state={real_state}&state=evil",
                started.redirect_uri
            ))
            .send()
            .await
            .expect("dup state");
        assert_eq!(dup_state.status(), StatusCode::BAD_REQUEST);
        let dup_code = http
            .get(format!(
                "{}?code=ok&code=evil&state={real_state}",
                started.redirect_uri
            ))
            .send()
            .await
            .expect("dup code");
        assert_eq!(dup_code.status(), StatusCode::BAD_REQUEST);

        // Oversized `code` rejected with 400 without closing session.
        let long_code = "a".repeat(300);
        let too_long_code = http
            .get(format!(
                "{}?code={long_code}&state={real_state}",
                started.redirect_uri
            ))
            .send()
            .await
            .expect("oversized code");
        assert_eq!(too_long_code.status(), StatusCode::BAD_REQUEST);

        // Oversized headers return 431 without closing session.
        let port = Url::parse(&started.redirect_uri)
            .expect("url")
            .port()
            .expect("port");
        {
            let mut raw_sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect oversized");
            let giant_hdr = format!(
                "GET /callback HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Big: {}\r\n\r\n",
                "x".repeat(MAX_CALLBACK_HEAD_BYTES + 128)
            );
            let _ = raw_sock.write_all(giant_hdr.as_bytes()).await;
            let mut resp_buf = [0u8; 256];
            let n = raw_sock.read(&mut resp_buf).await.unwrap_or(0);
            let resp_head = String::from_utf8_lossy(&resp_buf[..n]);
            assert!(
                resp_head.starts_with("HTTP/1.1 431"),
                "expected 431 for oversized headers, got {resp_head:?}"
            );
        }

        // A stalled slow client socket must NOT block the real callback.
        let stalled_sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect stalled");
        assert!(matches!(
            mgr.pkce_status(&started.session_id),
            Some(PkceSessionStatus::Pending { .. })
        ));

        let ok_resp = http
            .get(format!(
                "{}?code=good_code&state={real_state}",
                started.redirect_uri
            ))
            .send()
            .await
            .expect("good state");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        drop(stalled_sock);

        let completed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(st) = mgr.pkce_status(&started.session_id) {
                    if !matches!(st, PkceSessionStatus::Pending { .. }) {
                        return st;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("complete");
        assert!(matches!(completed, PkceSessionStatus::Completed { .. }));

        server_task.abort();
    }

    #[tokio::test]
    async fn pkce_cancel_and_timeout_release_listener_port_cleanly() {
        let (_dir, db, vault, _) = setup_test_env().await;

        let mgr =
            ServerAuthManager::with_config(default_auth_http_client(), Duration::from_secs(60));
        let started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: "http://127.0.0.1:19999".to_string(),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start pkce");
        let port = Url::parse(&started.redirect_uri)
            .expect("url")
            .port()
            .expect("port");
        assert!(mgr.cancel_pkce(&started.session_id).await.expect("cancel"));
        assert!(matches!(
            mgr.pkce_status(&started.session_id),
            Some(PkceSessionStatus::Cancelled { .. })
        ));
        let rebind = TcpListener::bind(("127.0.0.1", port)).await;
        assert!(
            rebind.is_ok(),
            "cancelled PKCE listener port must be immediately reusable"
        );
        drop(rebind);

        let short_mgr =
            ServerAuthManager::with_config(default_auth_http_client(), Duration::from_millis(120));
        let started_t = short_mgr
            .start_pkce(
                db,
                vault,
                PkceStartRequest {
                    server_url: "http://127.0.0.1:19999".to_string(),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start pkce short timeout");
        let t_port = Url::parse(&started_t.redirect_uri)
            .expect("url")
            .port()
            .expect("port");
        let final_st = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(st) = short_mgr.pkce_status(&started_t.session_id) {
                    if !matches!(st, PkceSessionStatus::Pending { .. }) {
                        return st;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("timeout status");
        assert!(matches!(final_st, PkceSessionStatus::TimedOut { .. }));
        let rebind_t = TcpListener::bind(("127.0.0.1", t_port)).await;
        assert!(
            rebind_t.is_ok(),
            "timed-out PKCE listener port must be released"
        );
    }

    #[tokio::test]
    async fn password_login_stores_smu_in_keychain_and_surfaces_password_change_required() {
        let (dir, db, vault, _) = setup_test_env().await;
        let issued_token = "smu_password_login_secret_777";
        let (server_url, server_task) =
            spawn_fake_server(move |method, uri, _auth, body| async move {
                if method == Method::POST && uri == "/api/auth/desktop/login" {
                    let v: Value = serde_json::from_slice(&body).expect("json");
                    if v["username"] == "mustchange" {
                        return (
                            StatusCode::FORBIDDEN,
                            json!({
                                "error": {
                                    "code": "auth.password_change_required",
                                    "message_zh": "当前账号需先修改初始密码",
                                    "message_en": "Password change is required before signing in"
                                }
                            }),
                        );
                    }
                    return (
                        StatusCode::OK,
                        json!({
                            "token": issued_token,
                            "token_id": "tok-pw",
                            "token_prefix": "smu_pass",
                            "user": { "id": "u-pw", "username": "carol", "display_name": "Carol" }
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            })
            .await;

        let mgr = ServerAuthManager::new();
        let err = mgr
            .login_password(
                &db,
                &vault,
                PasswordLoginRequest {
                    server_url: server_url.clone(),
                    username: "mustchange".to_string(),
                    password: "InitialPassword!123".to_string(),
                    profile_name: None,
                    token_name: None,
                    expires_in_days: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect_err("must surface 403 password change required");
        assert_eq!(err.code, "auth.password_change_required");
        assert!(!err.message_en.contains("InitialPassword!123"));
        assert!(!err.message_zh.contains("InitialPassword!123"));

        let profile = mgr
            .login_password(
                &db,
                &vault,
                PasswordLoginRequest {
                    server_url,
                    username: "carol".to_string(),
                    password: "StrongPassword!456".to_string(),
                    profile_name: Some("Prod Server".to_string()),
                    token_name: Some("Desktop".to_string()),
                    expires_in_days: Some(30),
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("password login");
        assert_eq!(profile.auth_kind, "password");
        assert_eq!(profile.username.as_deref(), Some("carol"));
        assert!(profile.is_active);
        assert_eq!(
            vault.resolve_secret_ref(&profile.token_secret_ref).unwrap(),
            Some(issued_token.to_string())
        );
        assert_sqlite_has_no_token(dir.path(), issued_token);
        assert_sqlite_has_no_token(dir.path(), "StrongPassword!456");

        server_task.abort();
    }

    #[tokio::test]
    async fn manual_smu_and_smp_token_login_and_logout_clears_keychain() {
        let (_dir, db, vault, _) = setup_test_env().await;
        let smu_tok = "smu_manual_verify_12345";
        let smp_tok = "smp_manual_project_67890";
        let (server_url, server_task) =
            spawn_fake_server(move |method, uri, auth, _body| async move {
                match (method, uri.as_str(), auth.as_deref()) {
                    (Method::GET, "/api/auth/me", Some(h)) if h == format!("Bearer {smu_tok}") => (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-tok", "username": "dave" } }),
                    ),
                    (Method::GET, "/api/auth/me", Some(h)) if h == format!("Bearer {smp_tok}") => (
                        StatusCode::FORBIDDEN,
                        json!({ "error": { "code": "auth.user_token_required", "message_zh": "仅限用户令牌", "message_en": "User token required" } }),
                    ),
                    (Method::GET, "/api/projects/orders/sync/pull", Some(h))
                        if h == format!("Bearer {smp_tok}") =>
                    {
                        (
                            StatusCode::OK,
                            json!({ "project": sample_project_envelope("orders", "Orders"), "base_hashes": {} }),
                        )
                    }
                    (Method::GET, "/api/projects", Some(h)) if h == format!("Bearer {smp_tok}") => (
                        StatusCode::FORBIDDEN,
                        json!({ "error": { "code": "auth.user_token_required", "message_zh": "项目令牌不支持列出全部项目", "message_en": "Project token cannot list all projects" } }),
                    ),
                    _ => (
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": { "code": "auth.invalid_token", "message_zh": "无效令牌", "message_en": "Invalid token" } }),
                    ),
                }
            })
            .await;

        let mgr = ServerAuthManager::new();
        let smu_profile = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url: server_url.clone(),
                    token: smu_tok.to_string(),
                    profile_name: Some("Token User".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("smu login");
        assert_eq!(smu_profile.auth_kind, "token");
        assert_eq!(smu_profile.username.as_deref(), Some("dave"));
        assert!(vault.has_server_profile_token(&smu_profile.id));

        let smp_profile = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url: server_url.clone(),
                    token: smp_tok.to_string(),
                    profile_name: Some("Orders Bot".to_string()),
                    project_code: Some("orders".to_string()),
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("smp login");
        assert!(vault.has_server_profile_token(&smp_profile.id));

        let list_err = mgr
            .cloud_project_list(&db, &vault)
            .await
            .expect_err("smp cannot list projects");
        assert_eq!(list_err.code, "auth.user_token_required");

        assert!(mgr
            .logout_profile(&db, &vault, &smp_profile.id)
            .await
            .expect("logout"));
        assert!(!vault.has_server_profile_token(&smp_profile.id));
        assert!(db
            .get_server_profile(&smp_profile.id)
            .await
            .unwrap()
            .is_none());

        server_task.abort();
    }

    #[tokio::test]
    async fn cross_server_project_code_collision_uses_profile_slug_and_blocks_wrong_server_push() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let (server_a, task_a) = spawn_fake_server(|method, uri, _auth, _body| async move {
            if method == Method::GET && uri == "/api/auth/me" {
                return (
                    StatusCode::OK,
                    json!({ "user": { "id": "ua", "username": "alice" } }),
                );
            }
            if method == Method::GET && uri == "/api/projects/orders/sync/pull" {
                let proj = sample_project_envelope("orders", "Orders A");
                let hashes = compute_project_entity_hashes(&proj, true).expect("hashes");
                return (
                    StatusCode::OK,
                    json!({
                        "project": proj,
                        "base_hashes": hashes,
                        "project_revision": "rev-a"
                    }),
                );
            }
            (StatusCode::NOT_FOUND, json!({}))
        })
        .await;
        let push_b_hits = Arc::new(AtomicUsize::new(0));
        let create_b_hits = Arc::new(AtomicUsize::new(0));
        let push_b_hits_clone = Arc::clone(&push_b_hits);
        let create_b_hits_clone = Arc::clone(&create_b_hits);
        let (server_b, task_b) = spawn_fake_server(move |method, uri, _auth, body| {
            let hits = Arc::clone(&push_b_hits_clone);
            let creates = Arc::clone(&create_b_hits_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "ub", "username": "bob" } }),
                    );
                }
                if method == Method::GET && uri == "/api/projects/orders/sync/pull" {
                    let proj = sample_project_envelope("orders", "Orders B");
                    let hashes = compute_project_entity_hashes(&proj, true).expect("hashes");
                    return (
                        StatusCode::OK,
                        json!({
                            "project": proj,
                            "base_hashes": hashes,
                            "project_revision": "rev-b"
                        }),
                    );
                }
                if method == Method::POST && uri == "/api/projects" {
                    creates.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    return (
                        StatusCode::CREATED,
                        json!({ "project": { "id": "proj-local-uuid", "code": v["code"] } }),
                    );
                }
                if method == Method::POST && uri.contains("/sync/push") {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    if let Some(strategy) = v.get("conflict_strategy").and_then(Value::as_str) {
                        if !matches!(strategy, "fail" | "local" | "force_local") {
                            return (
                                StatusCode::BAD_REQUEST,
                                json!({
                                    "error": {
                                        "code": "server.validation_failed",
                                        "message_zh": "conflict_strategy 仅支持 fail、local 或 force_local",
                                        "message_en": "`conflict_strategy` must be one of fail, local, or force_local"
                                    }
                                }),
                            );
                        }
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    return (
                        StatusCode::OK,
                        json!({ "ok": true, "base_hashes": {}, "project_revision": "rev-b2" }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        let prof_a = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url: server_a.clone(),
                    token: "smu_server_a_token".to_string(),
                    profile_name: Some("Server Alpha".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("login a");
        let pulled_a = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "orders")
            .await
            .expect("pull a");
        assert_eq!(pulled_a.record.relative_path, "projects/orders");
        assert_eq!(
            pulled_a.record.remote_server_url.as_deref(),
            Some(server_a.as_str())
        );

        let prof_b = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url: server_b.clone(),
                    token: "smu_server_b_token".to_string(),
                    profile_name: Some("Server Beta".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("login b");
        let pulled_b = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "orders")
            .await
            .expect("pull b");
        assert_eq!(
            pulled_b.record.relative_path,
            format!("projects/orders__{}", prof_b.profile_slug)
        );
        assert_ne!(pulled_a.record.relative_path, pulled_b.record.relative_path);
        assert_eq!(
            pulled_b.record.remote_server_url.as_deref(),
            Some(server_b.as_str())
        );

        mgr.activate_profile(&db, &vault, &prof_a.id)
            .await
            .expect("activate a");
        let mismatch_err = mgr
            .local_project_publish(&db, &vault, &storage_root, &pulled_b.record.id)
            .await
            .expect_err("cross-server push must be blocked");
        assert_eq!(mismatch_err.code, "desktop.sync_server_mismatch");
        assert_eq!(push_b_hits.load(Ordering::SeqCst), 0);

        mgr.activate_profile(&db, &vault, &prof_b.id)
            .await
            .expect("activate b");
        let pushed_b = mgr
            .local_project_publish(&db, &vault, &storage_root, &pulled_b.record.id)
            .await
            .expect("push b to server b");
        assert_eq!(
            pushed_b.remote_server_url.as_deref(),
            Some(server_b.as_str())
        );
        assert_eq!(push_b_hits.load(Ordering::SeqCst), 1);

        // Publish an unbound local project -> calls POST /api/projects then pushes and binds.
        let local_dir = storage_root.join("projects/billing");
        workspace_store::save_workspace_with_options(
            &local_dir,
            &sample_project_envelope("billing", "Billing"),
            None,
            true,
            None,
            false,
        )
        .expect("save billing");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-billing".to_string(),
                project_code: "billing".to_string(),
                name: "Billing".to_string(),
                relative_path: "projects/billing".to_string(),
                storage_root: storage_root.to_string_lossy().into_owned(),
                local_route_slug: "billing".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
                sort_order: 0,
                remote_server_url: None,
                remote_project_id: None,
                last_sync_hashes_json: "{}".to_string(),
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("insert billing");
        let published = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect("publish unbound billing");
        assert_eq!(create_b_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_b_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            published.remote_server_url.as_deref(),
            Some(server_b.as_str())
        );
        assert_eq!(
            published.remote_project_id.as_deref(),
            Some("proj-local-uuid")
        );

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn personal_sync_blocks_plaintext_auth_clears_binary_path_preserves_scope_and_handles_conflict()
    {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let _capture_store = CaptureStore::init(db.pool().clone())
            .await
            .expect("capture store");
        let capture_count_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM capture_entries")
                .fetch_one(db.pool())
                .await
                .unwrap_or(0);

        let remote_state: Arc<Mutex<PersonalSpaceEnvelope>> =
            Arc::new(Mutex::new(PersonalSpaceEnvelope {
                requests: Vec::new(),
                environments: vec![EnvironmentSpec {
                    slug: "cloud-staging".to_string(),
                    name: "Cloud Staging".to_string(),
                    scope: EnvironmentScope::Server,
                    is_default: false,
                    variables: vec![EnvVariableSpec {
                        key: "API_HOST".to_string(),
                        default_value: Some("https://staging.example.com".to_string()),
                        is_secret: false,
                        description: String::new(),
                    }],
                }],
                bank: BankSpec::default(),
                updated_at: "2026-12-27T00:00:00Z".to_string(),
            }));
        let captured_push_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let force_conflict = Arc::new(Mutex::new(false));

        let rs_clone = Arc::clone(&remote_state);
        let push_clone = Arc::clone(&captured_push_body);
        let conflict_clone = Arc::clone(&force_conflict);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, body| {
            let rs = Arc::clone(&rs_clone);
            let push = Arc::clone(&push_clone);
            let conflict = Arc::clone(&conflict_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-ps", "username": "eve" } }),
                    );
                }
                if method == Method::GET && uri == "/api/health" {
                    return (
                        StatusCode::OK,
                        json!({ "ok": true, "personal_sync_protocol": "incremental-1" }),
                    );
                }
                if method == Method::GET && uri == "/api/personal/sync" {
                    let space = rs.lock().expect("lock").clone();
                    let plan =
                        compute_personal_sync_plan(&BTreeMap::new(), &space, &space).unwrap();
                    let mut base_hashes = BTreeMap::new();
                    for item in plan.items {
                        if let Some(h) = item.local_hash {
                            base_hashes.insert(item.entity_key, h);
                        }
                    }
                    return (
                        StatusCode::OK,
                        json!({ "space": space, "base_hashes": base_hashes, "revision": "sha256-rev-1" }),
                    );
                }
                if method == Method::POST && uri == "/api/personal/sync/push" {
                    let payload: Value = serde_json::from_slice(&body).expect("push json");
                    *push.lock().expect("lock") = Some(payload.clone());
                    let strategy = payload
                        .get("conflict_strategy")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if *conflict.lock().expect("lock") && strategy != "prefer_local" {
                        let remote_sp = rs.lock().expect("lock").clone();
                        let mut local_sp = remote_sp.clone();
                        if let Some(upserts) = payload.get("upserts").and_then(Value::as_array) {
                            for ch in upserts {
                                if let Some(key) = ch.get("entity_key").and_then(Value::as_str) {
                                    if key.starts_with("request:") {
                                        let r: ProtocolSavedRequestSpec =
                                            serde_json::from_value(ch["payload"].clone()).unwrap();
                                        local_sp.requests.retain(|x| x.id != r.id);
                                        local_sp.requests.push(r);
                                    }
                                }
                            }
                        }
                        let plan =
                            compute_personal_sync_plan(&BTreeMap::new(), &local_sp, &remote_sp)
                                .unwrap();
                        return (
                            StatusCode::CONFLICT,
                            json!({
                                "error": {
                                    "code": "server.sync_conflict",
                                    "message_zh": "检测到冲突",
                                    "message_en": "Sync conflict detected"
                                },
                                "conflict_count": plan.conflict_count,
                                "pull_count": plan.pull_count,
                                "plan": plan
                            }),
                        );
                    }
                    let mut pushed_space = rs.lock().expect("lock").clone();
                    if let Some(upserts) = payload.get("upserts").and_then(Value::as_array) {
                        for ch in upserts {
                            let key = ch.get("entity_key").and_then(Value::as_str).unwrap_or("");
                            if key.starts_with("request:") {
                                let r: ProtocolSavedRequestSpec =
                                    serde_json::from_value(ch["payload"].clone()).unwrap();
                                pushed_space.requests.retain(|x| x.id != r.id);
                                pushed_space.requests.push(r);
                            } else if key.starts_with("env:") {
                                let e: EnvironmentSpec =
                                    serde_json::from_value(ch["payload"].clone()).unwrap();
                                pushed_space.environments.retain(|x| x.slug != e.slug);
                                pushed_space.environments.push(e);
                            } else if key.starts_with("bank_set:") {
                                let s: simmock_protocol::BankVariableSetSpec =
                                    serde_json::from_value(ch["payload"].clone()).unwrap();
                                pushed_space.bank.sets.retain(|x| x.slug != s.slug);
                                pushed_space.bank.sets.push(s);
                            }
                        }
                    }
                    *rs.lock().expect("lock") = pushed_space.clone();
                    let plan =
                        compute_personal_sync_plan(&BTreeMap::new(), &pushed_space, &pushed_space)
                            .unwrap();
                    let mut base_hashes = BTreeMap::new();
                    for item in plan.items {
                        if let Some(h) = item.local_hash {
                            base_hashes.insert(item.entity_key, h);
                        }
                    }
                    return (
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "synced": true,
                            "space": pushed_space,
                            "base_hashes": base_hashes,
                            "revision": "2"
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url,
                token: "smu_personal_tok_1".to_string(),
                profile_name: Some("Personal Server".to_string()),
                project_code: None,
                allow_insecure_http: false,
            },
        )
        .await
        .expect("login");

        let bad_req = workspace_store::SavedRequestSpec {
            id: "req-secret".to_string(),
            name: "Bad Auth".to_string(),
            directory_path: String::new(),
            sort_order: 0,
            protocol: ProtocolKind::Http,
            method: "GET".to_string(),
            url: "https://api.example.com/me".to_string(),
            params: Vec::new(),
            path_params: Vec::new(),
            headers: Vec::new(),
            disabled_auto_headers: Vec::new(),
            body_mode: RequestBodyMode::None,
            body_text: String::new(),
            multipart_fields: Vec::new(),
            binary_file_path: "/Users/alice/private/cert.bin".to_string(),
            auth: RequestAuthSpec {
                kind: RequestAuthKind::Bearer,
                token: "raw_hardcoded_bearer_secret".to_string(),
                ..RequestAuthSpec::default()
            },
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
            settings: RequestSettingsSpec::default(),
            description: String::new(),
        };
        let bad_path = storage_root.join("requests/bad-auth.req.json");
        fs::write(&bad_path, serde_json::to_vec_pretty(&bad_req).unwrap()).expect("write bad req");
        let block_err = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest::default(),
            )
            .await
            .expect_err("plaintext RequestAuthSpec must block personal sync");
        assert_eq!(block_err.code, "protocol.secret_plaintext_forbidden");
        assert!(captured_push_body.lock().unwrap().is_none());
        fs::remove_file(&bad_path).expect("remove bad req");

        let clean_req = workspace_store::SavedRequestSpec {
            id: "req-upload".to_string(),
            name: "Upload File".to_string(),
            body_mode: RequestBodyMode::Xml,
            body_text: "<root/>".to_string(),
            headers: vec![
                RequestKvItem {
                    key: "X-Custom".to_string(),
                    value: "v1".to_string(),
                    enabled: true,
                    description: "Custom header note".to_string(),
                },
                RequestKvItem {
                    key: "X-Debug-Disabled".to_string(),
                    value: "off".to_string(),
                    enabled: false,
                    description: "Keep disabled".to_string(),
                },
            ],
            params: vec![
                RequestKvItem {
                    key: "page".to_string(),
                    value: "1".to_string(),
                    enabled: true,
                    description: "Page number".to_string(),
                },
                RequestKvItem {
                    key: "dry_run".to_string(),
                    value: "true".to_string(),
                    enabled: false,
                    description: "Disabled flag".to_string(),
                },
            ],
            auth: RequestAuthSpec {
                kind: RequestAuthKind::Bearer,
                token: "${env.API_TOKEN}".to_string(),
                ..RequestAuthSpec::default()
            },
            ..bad_req
        };
        workspace_store::save_workspace_requests(&storage_root, &[clean_req], &[], None, false)
            .expect("save clean req");
        crate::personal_domain::save_personal_env(
            &storage_root,
            EnvironmentSpec {
                slug: "my-local".to_string(),
                name: "My Local".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: Vec::new(),
            },
        )
        .expect("save local env");

        let plan_resp = mgr
            .personal_sync_pull_plan(&db, &vault, &storage_root)
            .await
            .expect("pull plan");
        assert_eq!(plan_resp.remote_revision, "sha256-rev-1");
        assert!(plan_resp
            .plan
            .items
            .iter()
            .any(|i| i.entity_key == "request:req-upload"));
        assert!(plan_resp
            .plan
            .items
            .iter()
            .any(|i| i.entity_key == "env:cloud-staging"));

        *force_conflict.lock().expect("lock") = true;
        let conflict_out = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest::default(),
            )
            .await
            .expect("409 returns structured outcome");
        assert!(!conflict_out.synced);
        assert!(conflict_out.conflict);
        assert!(conflict_out.plan.is_some());

        let ok_out = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    conflict_strategy: Some("prefer_local".to_string()),
                    resolutions: None,
                    expected_revision: Some("sha256-rev-1".to_string()),
                    confirm_deletes: false,
                    confirm_replace: false,
                },
            )
            .await
            .expect("push with prefer_local");
        assert!(ok_out.synced);
        assert!(!ok_out.conflict);

        let sent = captured_push_body.lock().unwrap().clone().expect("sent");
        let upserts = sent["upserts"].as_array().expect("incremental upserts array");
        assert!(sent.get("space").is_none(), "incremental push must not send full space blob");
        let req_upsert = upserts
            .iter()
            .find(|u| u["entity_key"] == "request:req-upload")
            .expect("req-upload upserted");
        assert!(
            req_upsert["payload"].get("binary_file_path").is_none()
                || req_upsert["payload"]["binary_file_path"].is_null()
        );
        assert!(
            !upserts.iter().any(|u| u["entity_key"] == "env:my-local"),
            "scope='local' personal env must NEVER be uploaded"
        );

        let local_after = crate::personal_domain::list_personal_requests(&storage_root)
            .expect("list after sync");
        assert_eq!(local_after.requests.len(), 1);
        let merged_req = &local_after.requests[0];
        assert_eq!(merged_req.binary_file_path, "/Users/alice/private/cert.bin");
        assert_eq!(merged_req.body_mode, RequestBodyMode::Xml);
        let hdr_enabled = merged_req
            .headers
            .iter()
            .find(|h| h.key == "X-Custom")
            .expect("enabled header preserved");
        assert!(hdr_enabled.enabled);
        assert_eq!(hdr_enabled.description, "Custom header note");
        let hdr_disabled = merged_req
            .headers
            .iter()
            .find(|h| h.key == "X-Debug-Disabled")
            .expect("disabled header preserved");
        assert!(!hdr_disabled.enabled);
        assert_eq!(hdr_disabled.description, "Keep disabled");
        let prm_enabled = merged_req
            .params
            .iter()
            .find(|p| p.key == "page")
            .expect("enabled param preserved");
        assert!(prm_enabled.enabled);
        assert_eq!(prm_enabled.description, "Page number");
        let prm_disabled = merged_req
            .params
            .iter()
            .find(|p| p.key == "dry_run")
            .expect("disabled param preserved");
        assert!(!prm_disabled.enabled);
        assert_eq!(prm_disabled.description, "Disabled flag");

        let capture_count_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM capture_entries")
                .fetch_one(db.pool())
                .await
                .unwrap_or(0);
        assert_eq!(capture_count_before, capture_count_after);

        server_task.abort();
    }

    #[tokio::test]
    async fn initial_project_publish_retries_with_force_local_without_recreating_remote_project() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let create_hits = Arc::new(AtomicUsize::new(0));
        let push_hits = Arc::new(AtomicUsize::new(0));
        let seen_strategies: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));

        let create_clone = Arc::clone(&create_hits);
        let push_clone = Arc::clone(&push_hits);
        let strat_clone = Arc::clone(&seen_strategies);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, body| {
            let creates = Arc::clone(&create_clone);
            let pushes = Arc::clone(&push_clone);
            let strats = Arc::clone(&strat_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-pub", "username": "publisher" } }),
                    );
                }
                if method == Method::POST && uri == "/api/projects" {
                    creates.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    return (
                        StatusCode::CREATED,
                        json!({ "project": { "id": "proj-retry-uuid", "code": v["code"] } }),
                    );
                }
                if method == Method::POST && uri == "/api/projects/proj-retry-uuid/sync/push" {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let strategy = v
                        .get("conflict_strategy")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(ref s) = strategy {
                        if !matches!(s.as_str(), "fail" | "local" | "force_local") {
                            return (
                                StatusCode::BAD_REQUEST,
                                json!({
                                    "error": {
                                        "code": "server.validation_failed",
                                        "message_zh": "conflict_strategy 仅支持 fail、local 或 force_local",
                                        "message_en": "`conflict_strategy` must be one of fail, local, or force_local"
                                    }
                                }),
                            );
                        }
                    }
                    let base_empty = v
                        .get("base_hashes")
                        .and_then(Value::as_object)
                        .is_none_or(|m| m.is_empty());
                    if base_empty && strategy.as_deref() != Some("force_local") {
                        return (
                            StatusCode::CONFLICT,
                            json!({
                                "error": {
                                    "code": "server.sync_conflict",
                                    "message_zh": "与服务端自动初始化的 global 变量集冲突",
                                    "message_en": "Conflict with auto-seeded global bank set"
                                }
                            }),
                        );
                    }
                    let attempt = pushes.fetch_add(1, Ordering::SeqCst);
                    strats.lock().expect("lock").push(strategy);
                    if attempt == 0 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            json!({
                                "error": {
                                    "code": "server.transient_error",
                                    "message_zh": "临时写入失败",
                                    "message_en": "Transient write failure"
                                }
                            }),
                        );
                    }
                    let env_obj: SimMockProjectEnvelope =
                        serde_json::from_value(v["project"].clone()).expect("project");
                    let hashes = compute_project_entity_hashes(&env_obj, true).expect("hashes");
                    return (
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "base_hashes": hashes,
                            "project_revision": format!("rev-{}", attempt + 1)
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url: server_url.clone(),
                token: "smu_retry_publish_token".to_string(),
                profile_name: Some("Retry Server".to_string()),
                project_code: None,
                allow_insecure_http: false,
            },
        )
        .await
        .expect("login");

        let local_dir = storage_root.join("projects/retry-proj");
        workspace_store::save_workspace_with_options(
            &local_dir,
            &sample_project_envelope("retry-proj", "Retry Proj"),
            None,
            true,
            None,
            false,
        )
        .expect("save retry-proj");
        workspace_store::ensure_global_bank_set_file(&local_dir, None).expect("global set");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-retry-proj".to_string(),
                project_code: "retry-proj".to_string(),
                name: "Retry Proj".to_string(),
                relative_path: "projects/retry-proj".to_string(),
                storage_root: storage_root.to_string_lossy().into_owned(),
                local_route_slug: "retry-proj".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
                sort_order: 0,
                remote_server_url: None,
                remote_project_id: None,
                last_sync_hashes_json: "{}".to_string(),
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("insert retry-proj");

        // 1. First publish: POST /api/projects succeeds, first /sync/push returns HTTP 500.
        let first_err = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect_err("first push fails with 500");
        assert_eq!(first_err.code, "server.transient_error");
        assert_eq!(create_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_hits.load(Ordering::SeqCst), 1);
        let mid_rec = db
            .get_mock_project(&local_rec.id)
            .await
            .expect("get mid")
            .expect("exists");
        assert_eq!(mid_rec.remote_server_url.as_deref(), Some(server_url.as_str()));
        assert_eq!(mid_rec.remote_project_id.as_deref(), Some("proj-retry-uuid"));
        assert_eq!(mid_rec.last_sync_hashes_json, "{}");

        // 2. Retry publish when `remote_project_id` is non-empty and `base_hashes` is empty:
        //    must NOT recreate project, must NOT auto-send `force_local`, and must fail closed
        //    with `desktop.sync_baseline_missing`.
        let retry_err = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect_err("linked project with empty base_hashes must refuse auto force_local");
        assert_eq!(retry_err.code, "desktop.sync_baseline_missing");
        assert_eq!(create_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_hits.load(Ordering::SeqCst), 1);

        // 3. Once a non-empty baseline exists, publish proceeds without `force_local` so real
        //    server conflict detection remains enabled.
        let initial_hashes = compute_project_entity_hashes(
            &sample_project_envelope("retry-proj", "Retry Proj"),
            true,
        )
        .expect("hashes");
        db.upsert_mock_project(&MockProjectRecord {
            last_sync_hashes_json: serde_json::to_string(&initial_hashes).expect("json"),
            ..mid_rec
        })
        .await
        .expect("seed baseline");
        let published = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect("publish with non-empty baseline succeeds");
        assert_eq!(create_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_hits.load(Ordering::SeqCst), 2);
        let persisted_hashes: BTreeMap<String, String> =
            serde_json::from_str(&published.last_sync_hashes_json).expect("parse hashes");
        assert!(persisted_hashes.contains_key("bank_set:global"));

        let recorded = seen_strategies.lock().expect("lock").clone();
        assert_eq!(
            recorded,
            vec![Some("force_local".to_string()), None]
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn local_project_publish_rejects_corrupt_sync_baseline_without_pushing() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let create_hits = Arc::new(AtomicUsize::new(0));
        let push_hits = Arc::new(AtomicUsize::new(0));

        let create_clone = Arc::clone(&create_hits);
        let push_clone = Arc::clone(&push_hits);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, _body| {
            let creates = Arc::clone(&create_clone);
            let pushes = Arc::clone(&push_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-corrupt", "username": "publisher" } }),
                    );
                }
                if method == Method::POST && uri == "/api/projects" {
                    creates.fetch_add(1, Ordering::SeqCst);
                    return (
                        StatusCode::CREATED,
                        json!({ "project": { "id": "proj-should-not-create", "code": "corrupt-proj" } }),
                    );
                }
                if uri.ends_with("/sync/push") {
                    pushes.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::OK, json!({ "ok": true }));
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url: server_url.clone(),
                token: "smu_corrupt_baseline_token".to_string(),
                profile_name: Some("Corrupt Baseline Server".to_string()),
                project_code: None,
                allow_insecure_http: false,
            },
        )
        .await
        .expect("login");

        let local_dir = storage_root.join("projects/corrupt-proj");
        workspace_store::save_workspace_with_options(
            &local_dir,
            &sample_project_envelope("corrupt-proj", "Corrupt Proj"),
            None,
            true,
            None,
            false,
        )
        .expect("save corrupt-proj");
        workspace_store::ensure_global_bank_set_file(&local_dir, None).expect("global set");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-corrupt-proj".to_string(),
                project_code: "corrupt-proj".to_string(),
                name: "Corrupt Proj".to_string(),
                relative_path: "projects/corrupt-proj".to_string(),
                storage_root: storage_root.to_string_lossy().into_owned(),
                local_route_slug: "corrupt-proj".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
                sort_order: 0,
                remote_server_url: Some(server_url),
                remote_project_id: Some("remote-corrupt-uuid".to_string()),
                last_sync_hashes_json: "{}".to_string(),
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("insert corrupt-proj");

        // Bypass write-time normalization to simulate a corrupted persisted SQLite baseline.
        sqlx::query("UPDATE workspaces SET last_sync_hashes_json = ? WHERE id = ?")
            .bind("{corrupt-json")
            .bind(&local_rec.id)
            .execute(db.pool())
            .await
            .expect("corrupt baseline row");

        let err = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect_err("corrupt baseline must fail closed");
        assert_eq!(err.code, "desktop.sync_corrupt_baseline");
        assert_eq!(create_hits.load(Ordering::SeqCst), 0);
        assert_eq!(push_hits.load(Ordering::SeqCst), 0);

        server_task.abort();
    }

    #[tokio::test]
    async fn corrupt_personal_sync_base_hashes_fail_closed() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        fs::create_dir_all(storage_root.join("requests")).expect("requests dir");
        fs::create_dir_all(storage_root.join("environments")).expect("envs dir");
        let push_hits = Arc::new(AtomicUsize::new(0));
        let push_hits_srv = Arc::clone(&push_hits);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, _body| {
            let push_hits_srv = Arc::clone(&push_hits_srv);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({
                            "id": "u-personal-corrupt",
                            "username": "alice",
                            "display_name": "Alice"
                        }),
                    );
                }
                if method == Method::POST && uri == "/api/personal/sync/push" {
                    push_hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        let profile = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url,
                    token: "smu_personal_corrupt_tok".to_string(),
                    profile_name: Some("Personal Corrupt Server".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("login");

        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
            storage_root: String::new(),
            profile_id: profile.id.clone(),
            last_sync_hashes_json: "{}".to_string(),
            last_revision: Some(1),
            last_synced_at: Some(now_utc_rfc3339()),
            updated_at: now_utc_rfc3339(),
        })
        .await
        .expect("insert baseline personal sync state");
        // Bypass write-time normalization to simulate a corrupted persisted SQLite baseline.
        sqlx::query("UPDATE personal_sync_state SET last_sync_hashes_json = ? WHERE profile_id = ?")
            .bind("{corrupt-json")
            .bind(&profile.id)
            .execute(db.pool())
            .await
            .expect("corrupt personal sync state row");

        let push_err = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest::default(),
            )
            .await
            .expect_err("corrupt personal base_hashes must fail closed on push");
        assert_eq!(push_err.code, "desktop.sync_corrupt_baseline");
        assert_eq!(push_hits.load(Ordering::SeqCst), 0);

        sqlx::query("UPDATE personal_sync_state SET last_sync_hashes_json = ? WHERE profile_id = ?")
            .bind(r#"{"env:local": 123}"#)
            .bind(&profile.id)
            .execute(db.pool())
            .await
            .expect("set non-string personal sync state row");
        let non_str_err = load_personal_base_hashes(&db, &profile.id)
            .await
            .expect_err("non-string personal base_hashes must fail closed");
        assert_eq!(non_str_err.code, "desktop.sync_corrupt_baseline");

        for bad_hashes in [json!([]), json!(null), json!("bad"), json!({"req:1": 42})] {
            let pull_err = extract_personal_pull_payload(json!({
                "space": {
                    "requests": [],
                    "environments": [],
                    "bank": {},
                    "updated_at": ""
                },
                "base_hashes": bad_hashes,
                "revision": "rev-1"
            }))
            .expect_err("corrupt remote personal base_hashes must fail closed");
            assert_eq!(pull_err.code, "desktop.sync_invalid_payload");
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn local_project_publish_with_remote_id_and_empty_baseline_refuses_force_local() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let create_hits = Arc::new(AtomicUsize::new(0));
        let push_hits = Arc::new(AtomicUsize::new(0));

        let create_clone = Arc::clone(&create_hits);
        let push_clone = Arc::clone(&push_hits);
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, _body| {
            let creates = Arc::clone(&create_clone);
            let pushes = Arc::clone(&push_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-guard", "username": "guard" } }),
                    );
                }
                if method == Method::POST && uri == "/api/projects" {
                    creates.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::CREATED, json!({ "project": { "id": "unexpected" } }));
                }
                if method == Method::POST && uri.ends_with("/sync/push") {
                    pushes.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::OK, json!({ "ok": true }));
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url: server_url.clone(),
                token: "smu_guard_token".to_string(),
                profile_name: Some("Guard Server".to_string()),
                project_code: None,
                allow_insecure_http: false,
            },
        )
        .await
        .expect("login");

        let local_dir = storage_root.join("projects/linked-empty");
        workspace_store::save_workspace_with_options(
            &local_dir,
            &sample_project_envelope("linked-empty", "Linked Empty"),
            None,
            true,
            None,
            false,
        )
        .expect("save linked-empty");
        let rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-linked-empty".to_string(),
                project_code: "linked-empty".to_string(),
                name: "Linked Empty".to_string(),
                relative_path: "projects/linked-empty".to_string(),
                storage_root: storage_root.to_string_lossy().into_owned(),
                local_route_slug: "linked-empty".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
                sort_order: 0,
                remote_server_url: Some(server_url),
                remote_project_id: Some("remote-existing-uuid".to_string()),
                last_sync_hashes_json: "{}".to_string(),
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("insert linked-empty");

        let err = mgr
            .local_project_publish(&db, &vault, &storage_root, &rec.id)
            .await
            .expect_err("must reject empty baseline for existing remote project");
        assert_eq!(err.code, "desktop.sync_baseline_missing");
        assert_eq!(create_hits.load(Ordering::SeqCst), 0);
        assert_eq!(push_hits.load(Ordering::SeqCst), 0);

        server_task.abort();
    }

    #[tokio::test]
    async fn personal_sync_commit_push_parses_409_confirm_deletes_and_forwards_flags() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_bodies);

        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, body| {
            let bodies = Arc::clone(&seen_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-del", "username": "deleter" } }),
                    );
                }
                if method == Method::GET && uri == "/api/health" {
                    return (
                        StatusCode::OK,
                        json!({ "ok": true, "personal_sync_protocol": "incremental-1" }),
                    );
                }
                if method == Method::POST && uri == "/api/personal/sync/push" {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let confirmed_replace = v
                        .get("confirm_replace")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let count = {
                        let mut guard = bodies.lock().expect("lock");
                        guard.push(v.clone());
                        guard.len()
                    };
                    if count == 1 {
                        return (
                            StatusCode::CONFLICT,
                            json!({
                                "error": {
                                    "code": "server.sync_confirm_deletes_required",
                                    "message_zh": "需要确认删除云端实体",
                                    "message_en": "Confirmation required before deleting remote entities"
                                },
                                "pending_delete_keys": ["request:a", "env:old"]
                            }),
                        );
                    }
                    if count == 2 {
                        return (
                            StatusCode::CONFLICT,
                            json!({
                                "error": {
                                    "code": "server.sync_confirm_replace_required",
                                    "message_zh": "需要确认替换云端空间",
                                    "message_en": "Confirmation required before replacing remote space",
                                    "pending_delete_keys": ["bank_set:legacy"]
                                }
                            }),
                        );
                    }
                    assert!(confirmed_replace);
                    return (
                        StatusCode::OK,
                        json!({
                            "space": {
                                "requests": [],
                                "environments": [],
                                "bank": { "datasources": [], "sets": [] },
                                "updated_at": "2026-12-28T00:00:00Z"
                            },
                            "base_hashes": { "bank_set:global": "abc" },
                            "revision": "rev-after-confirm"
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url,
                token: "smu_confirm_token".to_string(),
                profile_name: Some("Confirm Server".to_string()),
                project_code: None,
                allow_insecure_http: false,
            },
        )
        .await
        .expect("login");

        let out1 = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    conflict_strategy: Some("fail".to_string()),
                    ..PersonalSyncPushRequest::default()
                },
            )
            .await
            .expect("409 confirm_deletes returns structured outcome");
        assert!(!out1.synced);
        assert!(out1.confirm_required);
        assert_eq!(
            out1.confirm_code.as_deref(),
            Some("server.sync_confirm_deletes_required")
        );
        assert_eq!(out1.pending_delete_keys, vec!["request:a", "env:old"]);

        let out2 = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    conflict_strategy: Some("fail".to_string()),
                    confirm_deletes: true,
                    ..PersonalSyncPushRequest::default()
                },
            )
            .await
            .expect("409 confirm_replace returns structured outcome");
        assert!(!out2.synced);
        assert!(out2.confirm_required);
        assert_eq!(
            out2.confirm_code.as_deref(),
            Some("server.sync_confirm_replace_required")
        );
        assert_eq!(out2.pending_delete_keys, vec!["bank_set:legacy"]);

        let out3 = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    conflict_strategy: Some("fail".to_string()),
                    confirm_replace: true,
                    ..PersonalSyncPushRequest::default()
                },
            )
            .await
            .expect("confirmed replace succeeds");
        assert!(out3.synced);
        assert!(!out3.confirm_required);
        assert_eq!(out3.revision.as_deref(), Some("rev-after-confirm"));

        let recorded = seen_bodies.lock().expect("lock").clone();
        assert_eq!(recorded.len(), 3);
        assert!(recorded[0].get("confirm_replace").is_none());
        assert!(recorded[1].get("confirm_replace").is_none());
        assert_eq!(recorded[2]["confirm_replace"], json!(true));
        assert!(recorded[0].get("upserts").is_some());
        assert!(recorded[0].get("deletes").is_some());

        server_task.abort();
    }

    #[tokio::test]
    async fn personal_sync_apply_pull_protects_local_scope_keeps_unpushed_and_handles_tombstones_and_conflicts()
    {
        let (_dir, db, vault, storage_root) = setup_test_env().await;

        // Seed local personal env (scope=local must NEVER be overwritten/deleted),
        // an unpushed local request, a previously synced request (to be deleted by tombstone),
        // and a previously synced request (whose local binary_file_path must survive pull update).
        crate::personal_domain::save_personal_env(
            &storage_root,
            EnvironmentSpec {
                slug: "machine-private".to_string(),
                name: "Private Local".to_string(),
                scope: EnvironmentScope::Local,
                is_default: false,
                variables: vec![EnvVariableSpec {
                    key: "LOCAL_PORT".to_string(),
                    default_value: Some("9999".to_string()),
                    is_secret: false,
                    description: String::new(),
                }],
            },
        )
        .expect("save local env");

        let make_req = |id: &str, name: &str, method: &str, url: &str, bin: &str| {
            workspace_store::SavedRequestSpec {
                id: id.to_string(),
                name: name.to_string(),
                directory_path: String::new(),
                sort_order: 0,
                protocol: ProtocolKind::Http,
                method: method.to_string(),
                url: url.to_string(),
                params: Vec::new(),
                path_params: Vec::new(),
                headers: Vec::new(),
                disabled_auto_headers: Vec::new(),
                body_mode: RequestBodyMode::None,
                body_text: String::new(),
                multipart_fields: Vec::new(),
                binary_file_path: bin.to_string(),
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
                settings: RequestSettingsSpec::default(),
                description: String::new(),
            }
        };
        let unpushed_req =
            make_req("req-local-new", "Local Only", "GET", "http://127.0.0.1:8080/local", "");
        let to_tombstone_req =
            make_req("req-tombstone", "Old Synced", "GET", "https://api.example.com/old", "");
        let to_update_req = make_req(
            "req-update",
            "Update V1",
            "POST",
            "https://api.example.com/gql",
            "/local/private/upload.bin",
        );
        workspace_store::save_workspace_requests(
            &storage_root,
            &[unpushed_req.clone(), to_tombstone_req.clone(), to_update_req.clone()],
            &[],
            None,
            false,
        )
        .expect("save initial local reqs");

        // Compute base hashes matching the two previously-synced requests.
        let (local_initial, _) = load_personal_space_strict(&storage_root).expect("load local");
        let mut initial_clean = local_initial.clone();
        initial_clean
            .requests
            .retain(|r| r.id == "req-tombstone" || r.id == "req-update");
        initial_clean
            .environments
            .retain(|e| e.scope != EnvironmentScope::Local);
        sanitize_personal_space_for_sync(&mut initial_clean);
        let base_hashes = compute_personal_entity_hashes(&initial_clean).expect("base hashes");

        let mut remote_update = initial_clean
            .requests
            .iter()
            .find(|r| r.id == "req-update")
            .cloned()
            .unwrap();
        remote_update.name = "Update V2".to_string();
        remote_update.graphql_query = Some("query { viewer { id } }".to_string());
        remote_update.graphql_variables = Some(json!({ "a": 1 }));

        let remote_space = Arc::new(Mutex::new(PersonalSpaceEnvelope {
            requests: vec![remote_update.clone()],
            environments: vec![EnvironmentSpec {
                slug: "cloud-dev".to_string(),
                name: "Cloud Dev".to_string(),
                scope: EnvironmentScope::Server,
                is_default: false,
                variables: vec![EnvVariableSpec {
                    key: "API_TOKEN".to_string(),
                    default_value: Some("SHOULD_NOT_BE_WRITTEN".to_string()),
                    is_secret: true,
                    description: String::new(),
                }],
            }],
            bank: BankSpec::default(),
            updated_at: "2026-12-28T01:00:00Z".to_string(),
        }));
        let remote_deleted = Arc::new(Mutex::new(vec!["request:req-tombstone".to_string()]));
        let rs_clone = Arc::clone(&remote_space);
        let del_clone = Arc::clone(&remote_deleted);

        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, _body| {
            let rs = Arc::clone(&rs_clone);
            let del = Arc::clone(&del_clone);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-pull", "username": "puller" } }),
                    );
                }
                if method == Method::GET && uri == "/api/personal/sync" {
                    let mut space = rs.lock().expect("lock").clone();
                    // Strip secret value so remote passes zero-secret validation.
                    for e in &mut space.environments {
                        for v in &mut e.variables {
                            if v.is_secret {
                                v.default_value = None;
                            }
                        }
                    }
                    let tombstones = del.lock().expect("lock").clone();
                    return (
                        StatusCode::OK,
                        json!({
                            "space": space,
                            "base_hashes": {},
                            "deleted_entity_keys": tombstones,
                            "revision": 7
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        let profile = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url,
                    token: "smu_pull_apply_tok".to_string(),
                    profile_name: Some("Pull Server".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("login");

        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
            storage_root: storage_root.to_string_lossy().into_owned(),
            profile_id: profile.id.clone(),
            last_sync_hashes_json: serde_json::to_string(&base_hashes).unwrap(),
            last_revision: Some(3),
            last_synced_at: Some(now_utc_rfc3339()),
            updated_at: now_utc_rfc3339(),
        })
        .await
        .expect("seed baseline");

        let pulled = mgr
            .personal_sync_apply_pull(&db, &vault, &storage_root)
            .await
            .expect("apply pull succeeds");
        assert!(pulled.applied);
        assert!(pulled.conflicts.is_empty());
        assert_eq!(pulled.revision.as_deref(), Some("7"));
        assert!(pulled
            .applied_deletes
            .contains(&"request:req-tombstone".to_string()));
        assert!(pulled
            .applied_upserts
            .contains(&"request:req-update".to_string()));
        assert!(pulled.applied_upserts.contains(&"env:cloud-dev".to_string()));

        // Verify disk state: local env kept, unpushed request kept, tombstone deleted,
        // binary_file_path preserved and non-HTTP graphql fields applied!
        let reqs_after = crate::personal_domain::list_personal_requests(&storage_root)
            .expect("list requests")
            .requests;
        assert!(reqs_after.iter().any(|r| r.id == "req-local-new"));
        assert!(!reqs_after.iter().any(|r| r.id == "req-tombstone"));
        let updated = reqs_after
            .iter()
            .find(|r| r.id == "req-update")
            .expect("req-update kept");
        assert_eq!(updated.name, "Update V2");
        assert_eq!(updated.binary_file_path, "/local/private/upload.bin");
        assert_eq!(updated.graphql_query, "query { viewer { id } }");
        assert_eq!(
            serde_json::from_str::<Value>(&updated.graphql_variables).unwrap(),
            json!({ "a": 1 })
        );

        let envs_after = crate::personal_domain::list_personal_envs(&storage_root)
            .expect("list envs")
            .environments;
        assert!(envs_after
            .iter()
            .any(|e| e.slug == "machine-private" && e.scope == EnvironmentScope::Local));
        let cloud_dev = envs_after
            .iter()
            .find(|e| e.slug == "cloud-dev")
            .expect("cloud-dev applied");
        assert_eq!(cloud_dev.variables[0].default_value, None);

        let st_after = db
            .get_personal_sync_state(&profile.id)
            .await
            .expect("get state")
            .expect("state exists");
        assert_eq!(st_after.last_revision, Some(7));

        // Now diverge both local and remote on req-update -> conflict, baseline must NOT advance!
        let mut local_div = updated.clone();
        local_div.name = "Update Local Edit".to_string();
        workspace_store::save_single_request_file(&storage_root, &local_div, None)
            .expect("save local edit");
        {
            let mut guard = remote_space.lock().expect("lock");
            guard.requests[0].name = "Update Remote Edit".to_string();
        }
        remote_deleted.lock().expect("lock").clear();

        let conflict = mgr
            .personal_sync_apply_pull(&db, &vault, &storage_root)
            .await
            .expect("conflict pull returns structured response");
        assert!(!conflict.applied);
        assert!(conflict.conflicts.contains(&"request:req-update".to_string()));
        let st_conflict = db
            .get_personal_sync_state(&profile.id)
            .await
            .expect("get state")
            .expect("state exists");
        assert_eq!(st_conflict.last_sync_hashes_json, st_after.last_sync_hashes_json);
        let reqs_still = crate::personal_domain::list_personal_requests(&storage_root)
            .expect("list requests")
            .requests;
        assert_eq!(
            reqs_still.iter().find(|r| r.id == "req-update").unwrap().name,
            "Update Local Edit"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn personal_sync_incremental_push_checks_health_protocol_and_gates_bulk_deletes() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let proto_flag = Arc::new(Mutex::new(Some("legacy-0".to_string())));
        let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
        let pf = Arc::clone(&proto_flag);
        let cap = Arc::clone(&captured);

        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, body| {
            let pf = Arc::clone(&pf);
            let cap = Arc::clone(&cap);
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        json!({ "user": { "id": "u-inc", "username": "inc" } }),
                    );
                }
                if method == Method::GET && uri == "/api/health" {
                    let p = pf.lock().expect("lock").clone();
                    return match p {
                        Some(val) => (
                            StatusCode::OK,
                            json!({ "ok": true, "personal_sync_protocol": val }),
                        ),
                        None => (StatusCode::OK, json!({ "ok": true })),
                    };
                }
                if method == Method::POST && uri == "/api/personal/sync/push" {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    cap.lock().expect("lock").push(v);
                    return (
                        StatusCode::OK,
                        json!({
                            "space": {
                                "requests": [],
                                "environments": [],
                                "bank": { "datasources": [], "sets": [] },
                                "updated_at": "2026-12-28T02:00:00Z"
                            },
                            "base_hashes": {},
                            "revision": 5
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        let profile = mgr
            .login_token(
                &db,
                &vault,
                TokenLoginRequest {
                    server_url,
                    token: "smu_inc_tok".to_string(),
                    profile_name: Some("Inc Server".to_string()),
                    project_code: None,
                    allow_insecure_http: false,
                },
            )
            .await
            .expect("login");

        // Old or missing protocol header must abort before pushing.
        let err = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest::default(),
            )
            .await
            .expect_err("old protocol must be rejected");
        assert_eq!(err.code, "desktop.sync_protocol_unsupported");
        assert!(captured.lock().unwrap().is_empty());

        *proto_flag.lock().expect("lock") = Some("incremental-1".to_string());

        // Seed baseline with 2 synced requests, keep neither locally -> 100% delete triggers local gate!
        let mut base = BTreeMap::new();
        base.insert("request:del-1".to_string(), "hash1".to_string());
        base.insert("request:del-2".to_string(), "hash2".to_string());
        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
            storage_root: storage_root.to_string_lossy().into_owned(),
            profile_id: profile.id.clone(),
            last_sync_hashes_json: serde_json::to_string(&base).unwrap(),
            last_revision: Some(4),
            last_synced_at: Some(now_utc_rfc3339()),
            updated_at: now_utc_rfc3339(),
        })
        .await
        .expect("seed base");

        let gated = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest::default(),
            )
            .await
            .expect("bulk delete gated locally");
        assert!(!gated.synced);
        assert!(gated.confirm_required);
        assert_eq!(
            gated.confirm_code.as_deref(),
            Some("desktop.sync_confirm_deletes_required")
        );
        assert_eq!(gated.pending_delete_keys.len(), 2);
        assert!(captured.lock().unwrap().is_empty());

        // Confirming deletes proceeds and sends exact incremental deletes + base_revision.
        let ok = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    confirm_deletes: true,
                    ..PersonalSyncPushRequest::default()
                },
            )
            .await
            .expect("confirmed incremental push succeeds");
        assert!(ok.synced);
        let sent = captured.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["base_revision"], json!(4));
        assert!(sent[0].get("space").is_none());
        let dels = sent[0]["deletes"].as_array().unwrap();
        assert_eq!(dels.len(), 2);

        server_task.abort();
    }
}
