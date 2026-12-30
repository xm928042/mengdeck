//! Team Server authentication (PKCE loopback, password, manual token), multi-Server profiles,
//! cloud project pull/publish with cross-Server collision isolation, and Personal Space 3-way sync.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Component, Path};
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
    load_plan_canonical_sha256, sanitize_personal_space_for_sync, scenario_canonical_sha256,
    validate_personal_space_secrets, validate_project_json_secrets, validate_project_secrets,
    AssetManifestEntry, EnvironmentScope, EnvironmentSpec, PersonalSpaceEnvelope, ProtocolKind,
    RequestAuthKind as ProtocolRequestAuthKind, SavedRequestSpec as ProtocolSavedRequestSpec,
    SimMockProjectEnvelope, SyncPlan, PROJECT_FORMAT,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

use crate::error::{sanitize_ascii, scrub_sensitive_text, DesktopHostError};
use crate::keyring::{self, KeyringVault};
use crate::menu::UiLocale;
use crate::runtime_db::{
    MockProjectRecord, PersonalSyncStateRecord, RuntimeDb, ServerProfileRecord,
    SETTING_ACTIVE_SERVER_PROFILE_ID,
};
use crate::watcher::SelfWriteTracker;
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
/// Maximum asset blob size accepted for desktop materialization/upload (aligned with Server, 32 MiB).
pub(crate) const MAX_ASSET_BLOB_BYTES: usize = workspace_store::MAX_ASSET_BLOB_BYTES;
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
    pub locale: Option<String>,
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

/// Request payload for `personal_sync_commit_push`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersonalSyncPushRequest {
    pub conflict_strategy: Option<String>,
    pub resolutions: Option<BTreeMap<String, String>>,
    pub expected_revision: Option<String>,
}

/// Result returned by `personal_sync_commit_push`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalSyncPushOutcome {
    pub synced: bool,
    pub conflict: bool,
    pub conflict_count: usize,
    pub pull_count: usize,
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
        let locale = parse_optional_ui_locale(req.locale.as_deref());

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
            locale,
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
        self.cloud_project_pull_with_tracker(db, vault, storage_root, project_code, None)
            .await
    }

    /// Pulls a remote project and materializes all content-addressed asset blobs, optionally
    /// suppressing filesystem watcher feedback via `tracker`.
    pub async fn cloud_project_pull_with_tracker(
        &self,
        db: &RuntimeDb,
        vault: &KeyringVault,
        storage_root: &Path,
        project_code: &str,
        tracker: Option<&SelfWriteTracker>,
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

        // Reject manifest paths/SHA digests that could overwrite managed workspace files or
        // escape the project root BEFORE touching disk or issuing any blob request.
        prevalidate_asset_manifest_entries(&remote_project.assets_manifest)?;

        let existing_projects = db.list_mock_projects().await?;
        let same_binding = existing_projects.iter().find(|p| {
            p.project_code.eq_ignore_ascii_case(&clean_code)
                && p.remote_server_url
                    .as_deref()
                    .and_then(|u| normalize_server_url_with_policy(u, true).ok())
                    .as_deref()
                    == Some(active_url.as_str())
        });

        let (
            record_id,
            relative_path,
            enabled,
            standalone_port,
            standalone_keep_prefix,
            existing_remote_id,
        ) = if let Some(existing) = same_binding {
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
            (Uuid::new_v4().to_string(), rel, true, None, true, None)
        };

        let project_root = storage_root.join(&relative_path);

        // Preserve local-only entities (scenarios / load plans / local-scoped envs) when
        // re-pulling an existing bound project so a server without those fields never wipes them.
        let mut project_to_save = remote_project.clone();
        if same_binding.is_some() && project_root.join("simmock.project.json").is_file() {
            let existing_root = project_root.clone();
            let local_project = tokio::task::spawn_blocking(move || {
                workspace_store::load_workspace(&existing_root)
                    .ok()
                    .map(|loaded| loaded.project)
            })
            .await
            .unwrap_or(None);
            if let Some(local_project) = local_project {
                if project_to_save.scenarios.is_empty() && !local_project.scenarios.is_empty() {
                    project_to_save.scenarios = local_project.scenarios;
                }
                if project_to_save.load_plans.is_empty() && !local_project.load_plans.is_empty() {
                    project_to_save.load_plans = local_project.load_plans;
                }
                for env in local_project.environments {
                    if env.scope == EnvironmentScope::Local
                        && !project_to_save
                            .environments
                            .iter()
                            .any(|existing| existing.slug == env.slug)
                    {
                        project_to_save.environments.push(env);
                    }
                }
            }
        }

        let save_root = project_root.clone();
        let save_project = project_to_save;
        let save_tracker = tracker.cloned();
        tokio::task::spawn_blocking(move || {
            workspace_store::save_workspace_with_options(
                &save_root,
                &save_project,
                standalone_port,
                standalone_keep_prefix,
                save_tracker.as_ref(),
            )?;
            workspace_store::ensure_global_bank_set_file(&save_root, save_tracker.as_ref())?;
            Ok::<_, DesktopHostError>(())
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存云端项目文件任务异常中断：{err}"),
                format!("Cloud project write task panicked: {err}"),
            )
        })??;

        // Download every missing/changed content-addressed asset blob before recording the DB
        // binding; a failed download leaves retryable on-disk files (matching SHA-256s are skipped).
        let project_ref = validated_remote_id.as_deref().unwrap_or(&clean_code);
        if let Err(err) = download_and_materialize_project_assets(
            &self.client,
            active_url.as_str(),
            project_ref,
            &token,
            &project_root,
            &remote_project.assets_manifest,
            tracker,
            &mut secrets,
        )
        .await
        {
            return Err(scrub_error_values(err, &secrets));
        }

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
            enabled,
            standalone_port,
            standalone_keep_prefix,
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

        let (target_ref, remote_project_id, is_initial_publish, mut working_record) =
            if record.remote_server_url.is_none() {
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

        let publish_manifest = envelope.assets_manifest.clone();
        let mut push_body = json!({
            "project": envelope,
            "base_hashes": base_hashes,
            "include_local_envs": true,
        });
        if is_initial_publish || base_hashes.is_empty() {
            if let Some(obj) = push_body.as_object_mut() {
                // `simmock-server` accepts only `"fail" | "local" | "force_local"`.
                // Sending `"force_local"` whenever `base_hashes` is empty handles both the first
                // publish and any retry after a failed initial `POST /sync/push`, overriding the
                // auto-seeded empty `global` bank set created by `POST /api/projects`. Real server
                // projects always return non-empty `base_hashes` (at least `bank_set:global`) after
                // any completed pull/push, so subsequent syncs preserve conflict detection.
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

        let missing_asset_blobs = extract_missing_asset_blobs(&push_resp);

        // Persist the bound record and refreshed base hashes BEFORE uploading blobs so a retry
        // after a transient blob-upload failure resumes idempotently instead of re-triggering
        // a sync conflict.
        working_record.remote_server_url = Some(active_url.clone());
        working_record.remote_project_id = remote_project_id;
        working_record.last_sync_hashes_json = hashes_json;
        working_record.updated_at = now_utc_rfc3339();
        let persisted = db.upsert_mock_project(&working_record).await?;

        if !missing_asset_blobs.is_empty() {
            if let Err(err) = upload_missing_project_asset_blobs(
                &self.client,
                active_url.as_str(),
                &target_ref,
                &token,
                &project_root,
                &publish_manifest,
                &missing_asset_blobs,
                &mut secrets,
            )
            .await
            {
                return Err(scrub_error_values(err, &secrets));
            }
        }

        Ok(persisted)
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

    /// Validates zero secrets, clears `binary_file_path`, pushes Personal Space, and merges response.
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

        // Hard zero-secret gate BEFORE clearing fields or sending anything over HTTP!
        validate_personal_space_secrets(&outgoing_space).map_err(DesktopHostError::from)?;
        let raw_space_val = serde_json::to_value(&outgoing_space).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化个人空间失败：{err}"),
                format!("Failed to serialize personal space: {err}"),
            )
        })?;
        validate_project_json_secrets(&raw_space_val).map_err(DesktopHostError::from)?;

        // Clear device-local `binary_file_path` on wire while preserving env `scope`!
        sanitize_personal_space_for_sync(&mut outgoing_space);

        let base_hashes = load_personal_base_hashes(db, &profile.id).await?;
        let expected_rev = match req.expected_revision {
            Some(r) if !r.trim().is_empty() => Some(r.trim().to_string()),
            _ => load_personal_sync_revision_str(db, &profile.id).await?,
        };

        let mut body = serde_json::Map::new();
        body.insert(
            "space".to_string(),
            serde_json::to_value(&outgoing_space).map_err(|err| {
                DesktopHostError::internal(
                    format!("编码个人空间推送报文失败：{err}"),
                    format!("Failed to encode personal space push payload: {err}"),
                )
            })?,
        );
        body.insert(
            "base_hashes".to_string(),
            serde_json::to_value(&base_hashes).map_err(|err| {
                DesktopHostError::internal(
                    format!("序列化个人空间基线哈希失败：{err}"),
                    format!("Failed to encode personal sync base hashes: {err}"),
                )
            })?,
        );
        if let Some(strategy) = req
            .conflict_strategy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("conflict_strategy".to_string(), json!(strategy));
        }
        if let Some(resolutions) = req.resolutions.filter(|m| !m.is_empty()) {
            body.insert(
                "resolutions".to_string(),
                serde_json::to_value(resolutions).unwrap_or_else(|_| json!({})),
            );
        }
        if let Some(rev) = expected_rev {
            body.insert("expected_revision".to_string(), json!(rev));
        }

        let endpoint = build_api_url(&active_url, &["api", "personal", "sync", "push"])?;
        let (status, payload) = self
            .send_json_request_raw(
                reqwest::Method::POST,
                endpoint,
                Some(&token),
                Some(&Value::Object(body)),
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
                    plan,
                    space: None,
                    base_hashes,
                    revision: None,
                    error: Some(err_obj),
                });
            }
            return Err(err_obj);
        }

        if !status.is_success() {
            return Err(extract_server_error(status, &payload, &secrets));
        }

        let space_val = payload
            .get("space")
            .cloned()
            .ok_or_else(|| {
                DesktopHostError::new(
                    "desktop.sync_invalid_payload",
                    "个人空间同步响应缺少 `space` 对象",
                    "Personal space sync response is missing `space` object",
                )
            })?;
        validate_project_json_secrets(&space_val).map_err(DesktopHostError::from)?;
        let merged_space: PersonalSpaceEnvelope =
            serde_json::from_value(space_val).map_err(|err| {
                DesktopHostError::new(
                    "desktop.sync_invalid_payload",
                    format!("解析远端返回的个人空间失败：{err}"),
                    format!("Failed to deserialize returned personal space: {err}"),
                )
            })?;
        validate_personal_space_secrets(&merged_space).map_err(DesktopHostError::from)?;

        let new_base_hashes = parse_remote_personal_base_hashes(&payload)?;
        let revision = payload
            .get("revision")
            .and_then(Value::as_str)
            .map(str::to_string);

        // Persist merged personal space to disk while preserving device-local binary_file_path,
        // desktop-only request fields, and environment scopes (NEVER touching Keychain or Capture).
        let persist_root = storage_root.to_path_buf();
        let persist_space = merged_space.clone();
        tokio::task::spawn_blocking(move || {
            persist_merged_personal_space(&persist_root, &persist_space, &existing_reqs)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存同步后的个人空间任务异常中断：{err}"),
                format!("Persisting synced personal space panicked: {err}"),
            )
        })??;

        let prev_state = db.get_personal_sync_state(&profile.id).await?;
        let next_rev_counter = prev_state
            .and_then(|s| s.last_revision)
            .unwrap_or(0)
            .saturating_add(1);
        let now = now_utc_rfc3339();
        let hashes_json = serde_json::to_string(&new_base_hashes).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化个人空间基线哈希失败：{err}"),
                format!("Failed to serialize personal sync base hashes: {err}"),
            )
        })?;
        db.upsert_personal_sync_state(&PersonalSyncStateRecord {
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
    locale: Option<UiLocale>,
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

    let locale = ctx
        .locale
        .or_else(|| parse_accept_language_locale(&head))
        .unwrap_or(UiLocale::EnUs);

    let query = match parse_pkce_callback_query(&parsed_target) {
        Ok(q) => q,
        Err((msg_zh, msg_en)) => {
            let (title, msg) = match locale {
                UiLocale::ZhCn => ("授权请求被拒绝", msg_zh),
                UiLocale::EnUs => ("Authorization Rejected", msg_en),
            };
            let body = render_callback_html(locale, false, title, msg);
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
        let (title, msg) = match locale {
            UiLocale::ZhCn => (
                "授权请求被拒绝",
                "状态校验失败，请返回 MengDeck 重新发起授权。",
            ),
            UiLocale::EnUs => (
                "Authorization Rejected",
                "State verification failed. You may return to MengDeck and try again.",
            ),
        };
        let body = render_callback_html(locale, false, title, msg);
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
        let raw_desc_opt = query
            .error_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (msg_zh, msg_en) = if let Some(raw_desc) = raw_desc_opt {
            let clean_desc =
                truncate_chars(&scrub_sensitive_text(raw_desc), MAX_PKCE_ERROR_DESC_LEN);
            (
                format!("浏览器授权被拒绝：{clean_code} - {clean_desc}"),
                format!("Browser authorization denied: {clean_code} - {clean_desc}"),
            )
        } else {
            (
                format!("浏览器授权被拒绝：{clean_code}"),
                format!("Browser authorization denied: {clean_code} - Authorization denied"),
            )
        };
        let host_err = DesktopHostError::new("desktop.pkce_denied", msg_zh, msg_en);
        let (title, msg) = match locale {
            UiLocale::ZhCn => ("授权已取消", host_err.message_zh.as_str()),
            UiLocale::EnUs => ("Authorization Cancelled", host_err.message_en.as_str()),
        };
        let html = render_callback_html(locale, false, title, msg);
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
        let (title, msg) = match locale {
            UiLocale::ZhCn => (
                "缺少授权码",
                "回调请求中未包含授权码，请返回 MengDeck 重试。",
            ),
            UiLocale::EnUs => (
                "Missing Authorization Code",
                "No authorization code was supplied in the callback.",
            ),
        };
        let html = render_callback_html(locale, false, title, msg);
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
        let (title, msg) = match locale {
            UiLocale::ZhCn => (
                "授权码无效",
                "回调授权码长度或字符格式无效，请返回 MengDeck 重试。",
            ),
            UiLocale::EnUs => (
                "Invalid Authorization Code",
                "Authorization code length or characters are invalid.",
            ),
        };
        let html = render_callback_html(locale, false, title, msg);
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
            let (title, msg) = match locale {
                UiLocale::ZhCn => (
                    "MengDeck 授权登录完成",
                    "桌面端已成功连接。你可以关闭此浏览器标签页并返回 MengDeck。",
                ),
                UiLocale::EnUs => (
                    "MengDeck Sign-In Complete",
                    "Your desktop app is now connected. You may close this browser tab and return to MengDeck.",
                ),
            };
            let html = render_callback_html(locale, true, title, msg);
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
            let (title, msg) = match locale {
                UiLocale::ZhCn => ("授权登录失败", err.message_zh.as_str()),
                UiLocale::EnUs => ("Sign-In Failed", err.message_en.as_str()),
            };
            let html = render_callback_html(locale, false, title, msg);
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

fn parse_pkce_callback_query(url: &Url) -> Result<PkceCallbackQuery, (&'static str, &'static str)> {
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
            return Err((
                "检测到重复的回调查询参数，已拒绝本次请求。",
                "Duplicate callback query parameter rejected.",
            ));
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
    let token = match keyring::server_profile_secret_ref(&profile.id) {
        Ok(canonical) if canonical == profile.token_secret_ref => {
            // Query the canonical `server-profile/<id>` slot directly; skips redundant `refs`
            // fallback probing (each extra candidate would be another OS keychain access).
            vault.resolve_server_profile_token_for_user(&profile.id, allow_interaction)?
        }
        _ => vault.resolve_secret_ref_with_policy(&profile.token_secret_ref, allow_interaction)?,
    };
    let token = token.filter(|t| !t.trim().is_empty()).ok_or_else(|| {
        if !allow_interaction {
            DesktopHostError::new(
                "desktop.server_token_needs_interaction",
                "首次加载云端内容需授权读取系统钥匙串；本地 Mock 与接口调试不受影响，可点击「刷新」授权加载",
                "Keychain approval is required to load cloud content for the first time. Local Mock and API debugging are unaffected; click Refresh to authorize.",
            )
        } else {
            DesktopHostError::new(
                "desktop.server_token_missing",
                "钥匙串中未找到该服务端配置的访问令牌，请重新登录",
                "Access token for the active server profile was not found in keyring; please sign in again",
            )
        }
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

async fn load_personal_sync_revision_str(
    db: &RuntimeDb,
    profile_id: &str,
) -> Result<Option<String>, DesktopHostError> {
    let Some(rec) = db
        .get_app_setting(&personal_sync_revision_key(profile_id))
        .await?
    else {
        return Ok(None);
    };
    Ok(serde_json::from_str::<String>(&rec.value_json)
        .ok()
        .filter(|s| !s.trim().is_empty()))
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
    let has_token = keyring::server_profile_slot(&record.id)
        .map(|(scope, key)| vault.has_secret(&scope, &key))
        .unwrap_or(false);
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

fn parse_optional_ui_locale(raw: Option<&str>) -> Option<UiLocale> {
    let normalized = raw?.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if normalized == "zh"
        || normalized.starts_with("zh-")
        || normalized.starts_with("zh_")
        || normalized == "yue"
        || normalized.starts_with("yue-")
    {
        Some(UiLocale::ZhCn)
    } else if normalized == "en" || normalized.starts_with("en-") || normalized.starts_with("en_") {
        Some(UiLocale::EnUs)
    } else {
        None
    }
}

fn parse_accept_language_locale(head: &str) -> Option<UiLocale> {
    let mut best: Option<(f32, UiLocale)> = None;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("accept-language") {
            continue;
        }
        for item in value.split(',') {
            let mut parts = item.split(';');
            let Some(tag) = parts.next() else {
                continue;
            };
            let Some(locale) = parse_optional_ui_locale(Some(tag)) else {
                continue;
            };
            let mut q = 1.0_f32;
            let mut valid_q = true;
            for param in parts {
                let Some((k, v)) = param.split_once('=') else {
                    continue;
                };
                if k.trim().eq_ignore_ascii_case("q") {
                    match v.trim().parse::<f32>() {
                        Ok(parsed) if !parsed.is_nan() && parsed > 0.0 && parsed <= 1.0 => {
                            q = parsed;
                        }
                        _ => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            }
            if !valid_q {
                continue;
            }
            if best.is_none_or(|(best_q, _)| q > best_q) {
                best = Some((q, locale));
            }
        }
    }
    best.map(|(_, locale)| locale)
}

fn render_callback_html(locale: UiLocale, ok: bool, title: &str, message: &str) -> String {
    let lang_attr = match locale {
        UiLocale::ZhCn => "zh-CN",
        UiLocale::EnUs => "en",
    };
    let accent = if ok { "#10b981" } else { "#ef4444" };
    let esc_title = html_escape(title);
    let esc_msg = html_escape(message);
    let page_title = if title.contains("MengDeck") {
        esc_title.clone()
    } else {
        format!("{esc_title} — MengDeck")
    };
    format!(
        "<!DOCTYPE html><html lang=\"{lang_attr}\"><head><meta charset=\"utf-8\">\
         <title>{page_title}</title>\
         <style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
         background:#17181b;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei','Segoe UI',sans-serif;}}\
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

/// Pre-validated asset manifest entry metadata used by blob download/upload helpers.
struct ValidatedAssetEntry {
    relative_path: String,
    sha256: String,
    asset_key: String,
}

/// Validates that `raw` is a 64-character hex SHA-256 digest and returns it lowercase.
pub(crate) fn validate_sha256_hex_64(raw: &str) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DesktopHostError::invalid_input(
            format!(
                "非法的资源 SHA-256 摘要 `{}`：必须为 64 位十六进制字符串",
                sanitize_ascii(raw)
            ),
            format!(
                "Invalid asset SHA-256 digest `{}`: expected 64 hexadecimal characters",
                sanitize_ascii(raw)
            ),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Pre-validates every asset manifest entry before any disk write or blob transfer.
fn validated_asset_manifest_entries(
    entries: &[AssetManifestEntry],
) -> Result<Vec<ValidatedAssetEntry>, DesktopHostError> {
    let mut validated = Vec::with_capacity(entries.len());
    let mut path_shas: HashMap<String, String> = HashMap::new();
    for entry in entries {
        let clean_path = workspace_store::validate_asset_target_relative_path(&entry.relative_path)?;
        let sha = validate_sha256_hex_64(&entry.sha256)?;
        let clean_key = clean_path
            .components()
            .filter_map(|component| match component {
                Component::Normal(segment) => Some(segment.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
            .to_ascii_lowercase();
        if let Some(prev_sha) = path_shas.insert(clean_key, sha.clone()) {
            if prev_sha != sha {
                return Err(DesktopHostError::invalid_input(
                    format!(
                        "资源清单中路径 `{}` 对应多个不同的 SHA-256 摘要，已拒绝落盘",
                        entry.relative_path
                    ),
                    format!(
                        "Asset manifest path `{}` maps to conflicting SHA-256 digests; refusing to materialize",
                        sanitize_ascii(&entry.relative_path)
                    ),
                ));
            }
        }
        validated.push(ValidatedAssetEntry {
            relative_path: entry.relative_path.clone(),
            sha256: sha,
            asset_key: entry.asset_key.clone(),
        });
    }
    Ok(validated)
}

/// Validates all asset manifest entries for safe target paths, SHA-256 digests, and path conflicts.
pub(crate) fn prevalidate_asset_manifest_entries(
    entries: &[AssetManifestEntry],
) -> Result<(), DesktopHostError> {
    validated_asset_manifest_entries(entries).map(|_| ())
}

/// Extracts `missing_asset_blobs` string digests from a sync push response payload.
pub(crate) fn extract_missing_asset_blobs(payload: &Value) -> Vec<String> {
    payload
        .get("missing_asset_blobs")
        .and_then(Value::as_array)
        .map(|items| {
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

fn parse_error_payload(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|_| {
        json!({
            "raw_error": String::from_utf8_lossy(bytes).into_owned()
        })
    })
}

async fn read_bounded_http_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
    error_code: &str,
    context_zh: &str,
    context_en: &str,
    secrets: &[String],
) -> Result<Vec<u8>, DesktopHostError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes as u64 {
            return Err(DesktopHostError::new(
                error_code,
                format!(
                    "{context_zh}响应体过大（{content_length} 字节，超出上限 {max_bytes} 字节）"
                ),
                format!(
                    "{context_en} response body exceeds maximum size ({content_length} > {max_bytes} bytes)"
                ),
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        scrub_error_values(
            DesktopHostError::io(
                format!("读取{context_zh}响应体失败"),
                format!("Failed to read {context_en} response body"),
                err,
            ),
            secrets,
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DesktopHostError::new(
                error_code,
                format!("{context_zh}响应体超出最大允许体积（{max_bytes} 字节）"),
                format!(
                    "{context_en} response body exceeded maximum allowed size ({max_bytes} bytes)"
                ),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Downloads and atomically materializes every missing/mismatched asset blob into `project_root`.
///
/// Returns the number of asset files written. Already locally present files whose SHA-256
/// matches the manifest are skipped; every blob is verified against its declared SHA-256 before
/// any disk write, so integrity failures never pollute the workspace.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn download_and_materialize_project_assets(
    client: &reqwest::Client,
    base_url: &str,
    project_ref: &str,
    bearer_token: &str,
    project_root: &Path,
    entries: &[AssetManifestEntry],
    tracker: Option<&SelfWriteTracker>,
    secrets: &mut [String],
) -> Result<usize, DesktopHostError> {
    if entries.is_empty() {
        return Ok(0);
    }
    let validated = validated_asset_manifest_entries(entries)?;

    // Batch local SHA-256 existence checks off the async runtime.
    let root_for_check = project_root.to_path_buf();
    let entries_for_check = validated
        .iter()
        .map(|entry| (entry.relative_path.clone(), entry.sha256.clone()))
        .collect::<Vec<_>>();
    let needs_download =
        tokio::task::spawn_blocking(move || -> Result<Vec<bool>, DesktopHostError> {
            if !root_for_check.is_dir() {
                return Ok(vec![true; entries_for_check.len()]);
            }
            let mut flags = Vec::with_capacity(entries_for_check.len());
            for (relative_path, sha256) in &entries_for_check {
                flags.push(!workspace_store::local_asset_matches_sha256(
                    &root_for_check,
                    relative_path,
                    sha256,
                )?);
            }
            Ok(flags)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("检查本地资源文件任务异常中断：{err}"),
                format!("Local asset check task panicked: {err}"),
            )
        })??;

    // Preserve manifest order while deduplicating downloads by SHA-256.
    let mut sha_order: Vec<String> = Vec::new();
    let mut targets_by_sha: HashMap<String, Vec<ValidatedAssetEntry>> = HashMap::new();
    for (entry, need) in validated.into_iter().zip(needs_download) {
        if !need {
            continue;
        }
        if !targets_by_sha.contains_key(&entry.sha256) {
            sha_order.push(entry.sha256.clone());
        }
        targets_by_sha
            .entry(entry.sha256.clone())
            .or_default()
            .push(entry);
    }
    if sha_order.is_empty() {
        return Ok(0);
    }

    let mut written = 0usize;
    for sha256 in sha_order {
        let targets = targets_by_sha.remove(&sha256).unwrap_or_default();
        let Some(first) = targets.first() else {
            return Err(DesktopHostError::internal(
                "资源下载目标列表为空",
                "Empty asset download target list",
            ));
        };
        let blob_url = build_api_url(
            base_url,
            &["api", "projects", project_ref, "assets", "blobs", &sha256],
        )?;
        let resp = client
            .get(blob_url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {bearer_token}"),
            )
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .send()
            .await
            .map_err(|err| {
                scrub_error_values(
                    DesktopHostError::io(
                        "请求 Team Server 下载资源文件失败",
                        "Failed to request asset blob from Team Server",
                        err,
                    ),
                    secrets,
                )
            })?;
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = read_bounded_http_response(
                resp,
                MAX_AUTH_RESPONSE_BYTES,
                "desktop.sync_response_too_large",
                "读取远端资源错误响应",
                "remote asset error response",
                secrets,
            )
            .await
            .unwrap_or_default();
            let payload = parse_error_payload(&err_bytes);
            let base_err = extract_server_error(status, &payload, secrets);
            return Err(scrub_error_values(
                DesktopHostError::new(
                    base_err.code,
                    format!(
                        "下载资源文件 `{}`（{}）失败：{}",
                        first.relative_path, first.asset_key, base_err.message_zh
                    ),
                    format!(
                        "Failed to download asset `{}` ({}): {}",
                        sanitize_ascii(&first.relative_path),
                        sanitize_ascii(&first.asset_key),
                        base_err.message_en
                    ),
                ),
                secrets,
            ));
        }

        let bytes = read_bounded_http_response(
            resp,
            MAX_ASSET_BLOB_BYTES,
            "desktop.sync_asset_too_large",
            "远端资源",
            "Remote asset",
            secrets,
        )
        .await?;

        let actual_sha = format!("{:x}", Sha256::digest(&bytes));
        if actual_sha != sha256 {
            return Err(scrub_error_values(
                DesktopHostError::new(
                    "desktop.sync_asset_integrity_error",
                    format!(
                        "资源文件 `{}`（{}）下载内容 SHA-256 校验失败（期望 {sha256}，实际 {actual_sha}），已拒绝落盘",
                        first.relative_path, first.asset_key
                    ),
                    format!(
                        "Downloaded asset `{}` ({}): SHA-256 mismatch (expected {sha256}, got {actual_sha}); refusing to materialize",
                        sanitize_ascii(&first.relative_path),
                        sanitize_ascii(&first.asset_key)
                    ),
                ),
                secrets,
            ));
        }

        let root_for_write = project_root.to_path_buf();
        let targets_for_write = targets
            .iter()
            .map(|target| target.relative_path.clone())
            .collect::<Vec<_>>();
        let write_tracker = tracker.cloned();
        let count = tokio::task::spawn_blocking(move || -> Result<usize, DesktopHostError> {
            let mut written = 0usize;
            for relative_path in &targets_for_write {
                let target_path =
                    workspace_store::resolve_safe_workspace_path(&root_for_write, relative_path)?;
                if target_path.is_dir() {
                    return Err(DesktopHostError::invalid_input(
                        format!("资源目标路径 `{relative_path}` 是一个目录"),
                        format!(
                            "Asset target path `{}` is a directory",
                            sanitize_ascii(relative_path)
                        ),
                    ));
                }
                workspace_store::atomic_write_bytes(
                    &target_path,
                    &bytes,
                    write_tracker.as_ref(),
                )?;
                written += 1;
            }
            Ok(written)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("写入资源文件任务异常中断：{err}"),
                format!("Asset materialization task panicked: {err}"),
            )
        })??;
        written += count;
    }

    Ok(written)
}

/// Uploads missing content-addressed asset blobs reported by a sync push response.
///
/// Returns the number of blobs uploaded. Local files are validated against the manifest SHA-256
/// before any request is sent.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_missing_project_asset_blobs(
    client: &reqwest::Client,
    base_url: &str,
    project_ref: &str,
    bearer_token: &str,
    project_root: &Path,
    manifest: &[AssetManifestEntry],
    missing_sha256s: &[String],
    secrets: &mut [String],
) -> Result<usize, DesktopHostError> {
    if missing_sha256s.is_empty() {
        return Ok(0);
    }
    let mut seen = BTreeSet::new();
    let mut targets: Vec<(String, AssetManifestEntry)> = Vec::new();
    for raw_sha in missing_sha256s {
        let sha = validate_sha256_hex_64(raw_sha)?;
        if !seen.insert(sha.clone()) {
            continue;
        }
        let entry = manifest
            .iter()
            .find(|entry| entry.sha256.trim().eq_ignore_ascii_case(&sha))
            .cloned()
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("资源清单中 SHA-256 为 `{sha}` 的条目"),
                    format!("Asset manifest entry with SHA-256 `{sha}`"),
                )
            })?;
        targets.push((sha, entry));
    }

    let mut uploaded = 0usize;
    for (sha256, entry) in targets {
        let root_for_read = project_root.to_path_buf();
        let relative_path = entry.relative_path.clone();
        let expected_sha = sha256.clone();
        let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, DesktopHostError> {
            let path = workspace_store::resolve_safe_workspace_path(&root_for_read, &relative_path)?;
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    DesktopHostError::not_found(
                        format!("本地资源文件 `{relative_path}`"),
                        format!("Local asset file `{}`", sanitize_ascii(&relative_path)),
                    )
                } else {
                    DesktopHostError::io(
                        format!("无法检查本地资源文件 `{relative_path}`"),
                        format!(
                            "Failed to inspect local asset file `{}`",
                            sanitize_ascii(&relative_path)
                        ),
                        err,
                    )
                }
            })?;
            if !meta.is_file() {
                return Err(DesktopHostError::invalid_input(
                    format!("本地资源路径 `{relative_path}` 不是普通文件"),
                    format!(
                        "Local asset path `{}` is not a regular file",
                        sanitize_ascii(&relative_path)
                    ),
                ));
            }
            if meta.len() > MAX_ASSET_BLOB_BYTES as u64 {
                return Err(DesktopHostError::invalid_input(
                    format!(
                        "本地资源文件 `{relative_path}` 超出 32 MiB 上传上限（{} 字节）",
                        meta.len()
                    ),
                    format!(
                        "Local asset file `{}` exceeds 32 MiB upload limit ({} bytes)",
                        sanitize_ascii(&relative_path),
                        meta.len()
                    ),
                ));
            }
            let bytes = fs::read(&path).map_err(|err| {
                DesktopHostError::io(
                    format!("读取本地资源文件 `{relative_path}` 失败"),
                    format!(
                        "Failed to read local asset file `{}`",
                        sanitize_ascii(&relative_path)
                    ),
                    err,
                )
            })?;
            let actual_sha = format!("{:x}", Sha256::digest(&bytes));
            if actual_sha != expected_sha {
                return Err(DesktopHostError::new(
                    "desktop.sync_asset_integrity_error",
                    format!(
                        "本地资源文件 `{relative_path}` 的 SHA-256 与清单不一致（期望 {expected_sha}，实际 {actual_sha}），请先保存工作区刷新清单后再同步",
                    ),
                    format!(
                        "Local asset file `{}` SHA-256 does not match manifest (expected {expected_sha}, got {actual_sha}); save the workspace to refresh the manifest before syncing",
                        sanitize_ascii(&relative_path)
                    ),
                ));
            }
            Ok(bytes)
        })
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("读取本地资源文件任务异常中断：{err}"),
                format!("Local asset read task panicked: {err}"),
            )
        })??;

        let mut url = build_api_url(
            base_url,
            &["api", "projects", project_ref, "assets", "blobs", &sha256],
        )?;
        if !entry.mime_type.trim().is_empty() {
            url.query_pairs_mut()
                .append_pair("mime_type", entry.mime_type.trim());
        }
        let resp = client
            .put(url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {bearer_token}"),
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .map_err(|err| {
                scrub_error_values(
                    DesktopHostError::io(
                        "上传资源文件到 Team Server 失败",
                        "Failed to upload asset blob to Team Server",
                        err,
                    ),
                    secrets,
                )
            })?;
        let status = resp.status();
        let body_bytes = read_bounded_http_response(
            resp,
            MAX_AUTH_RESPONSE_BYTES,
            "desktop.sync_response_too_large",
            "远端资源上传",
            "Remote asset upload",
            secrets,
        )
        .await?;
        if !status.is_success() {
            let payload = parse_error_payload(&body_bytes);
            let base_err = extract_server_error(status, &payload, secrets);
            return Err(scrub_error_values(
                DesktopHostError::new(
                    base_err.code,
                    format!(
                        "上传资源文件 `{}`（{}）失败：{}",
                        entry.relative_path, entry.asset_key, base_err.message_zh
                    ),
                    format!(
                        "Failed to upload asset `{}` ({}): {}",
                        sanitize_ascii(&entry.relative_path),
                        sanitize_ascii(&entry.asset_key),
                        base_err.message_en
                    ),
                ),
                secrets,
            ));
        }
        uploaded += 1;
    }

    Ok(uploaded)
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
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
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
    workspace_store::save_workspace_requests(&canonical_root, &merged_reqs, &directories, None)?;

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
        path_params: existing
            .map(|r| r.path_params.clone())
            .unwrap_or_default(),
        headers,
        disabled_auto_headers: existing
            .map(|r| r.disabled_auto_headers.clone())
            .unwrap_or_default(),
        body_mode,
        body_text: proto.body.clone().unwrap_or_default(),
        multipart_fields: existing
            .map(|r| r.multipart_fields.clone())
            .unwrap_or_default(),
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
        graphql_query: existing
            .map(|r| r.graphql_query.clone())
            .unwrap_or_default(),
        graphql_variables: existing
            .map(|r| r.graphql_variables.clone())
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
        grpc_message_json: existing
            .map(|r| r.grpc_message_json.clone())
            .unwrap_or_default(),
        grpc_metadata: existing
            .map(|r| r.grpc_metadata.clone())
            .unwrap_or_default(),
        ws_send_text: existing
            .map(|r| r.ws_send_text.clone())
            .unwrap_or_default(),
        ws_frame_type: existing
            .map(|r| r.ws_frame_type)
            .unwrap_or(simmock_protocol::WsFrameType::Text),
        assertions: proto.assertions.clone(),
        extract_rules: existing
            .map(|r| r.extract_rules.clone())
            .unwrap_or_default(),
        pre_steps: proto.pre_steps.clone(),
        post_steps: proto.post_steps.clone(),
        settings: existing.map(|r| r.settings.clone()).unwrap_or_default(),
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
                    locale: None,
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
        assert!(vault.has_secret("server-profile", &smu_profile.id));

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
        assert!(vault.has_secret("server-profile", &smp_profile.id));

        let list_err = mgr
            .cloud_project_list(&db, &vault)
            .await
            .expect_err("smp cannot list projects");
        assert_eq!(list_err.code, "auth.user_token_required");

        assert!(mgr
            .logout_profile(&db, &vault, &smp_profile.id)
            .await
            .expect("logout"));
        assert!(!vault.has_secret("server-profile", &smp_profile.id));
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
                return (
                    StatusCode::OK,
                    json!({
                        "project": sample_project_envelope("orders", "Orders A"),
                        "base_hashes": {},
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
                    return (
                        StatusCode::OK,
                        json!({
                            "project": sample_project_envelope("orders", "Orders B"),
                            "base_hashes": {},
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
        )
        .expect("save billing");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-billing".to_string(),
                project_code: "billing".to_string(),
                name: "Billing".to_string(),
                relative_path: "projects/billing".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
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
                    let has_resolutions = payload
                        .get("resolutions")
                        .and_then(Value::as_object)
                        .is_some_and(|m| !m.is_empty());
                    if *conflict.lock().expect("lock") && !has_resolutions {
                        let remote_sp = rs.lock().expect("lock").clone();
                        let local_sp: PersonalSpaceEnvelope =
                            serde_json::from_value(payload["space"].clone()).unwrap();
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
                    let pushed_space: PersonalSpaceEnvelope =
                        serde_json::from_value(payload["space"].clone()).unwrap();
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
                            "revision": "sha256-rev-2"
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
        workspace_store::save_workspace_requests(&storage_root, &[clean_req], &[], None)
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

        let mut resolutions = BTreeMap::new();
        resolutions.insert("request:req-upload".to_string(), "local".to_string());
        let ok_out = mgr
            .personal_sync_commit_push(
                &db,
                &vault,
                &storage_root,
                PersonalSyncPushRequest {
                    conflict_strategy: None,
                    resolutions: Some(resolutions),
                    expected_revision: Some("sha256-rev-1".to_string()),
                },
            )
            .await
            .expect("push with resolutions");
        assert!(ok_out.synced);
        assert!(!ok_out.conflict);

        let sent = captured_push_body.lock().unwrap().clone().expect("sent");
        assert!(
            sent["space"]["requests"][0].get("binary_file_path").is_none()
                || sent["space"]["requests"][0]["binary_file_path"].is_null()
        );
        assert_eq!(sent["space"]["environments"][0]["scope"], "local");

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
        )
        .expect("save retry-proj");
        workspace_store::ensure_global_bank_set_file(&local_dir, None).expect("global set");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-retry-proj".to_string(),
                project_code: "retry-proj".to_string(),
                name: "Retry Proj".to_string(),
                relative_path: "projects/retry-proj".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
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

        // 2. Retry publish: must NOT call POST /api/projects again, must still send `force_local`,
        //    and persists non-empty `last_sync_hashes_json`.
        let published = mgr
            .local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect("retry publish succeeds");
        assert_eq!(create_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_hits.load(Ordering::SeqCst), 2);
        let persisted_hashes: BTreeMap<String, String> =
            serde_json::from_str(&published.last_sync_hashes_json).expect("parse hashes");
        assert!(
            !persisted_hashes.is_empty(),
            "last_sync_hashes_json must be non-empty after successful retry publish"
        );
        assert!(persisted_hashes.contains_key("bank_set:global"));

        // 3. Subsequent publish with non-empty `base_hashes` omits `conflict_strategy` so real
        //    server conflict detection remains enabled.
        mgr.local_project_publish(&db, &vault, &storage_root, &local_rec.id)
            .await
            .expect("third publish succeeds");
        assert_eq!(create_hits.load(Ordering::SeqCst), 1);
        assert_eq!(push_hits.load(Ordering::SeqCst), 3);

        let recorded = seen_strategies.lock().expect("lock").clone();
        assert_eq!(
            recorded,
            vec![
                Some("force_local".to_string()),
                Some("force_local".to_string()),
                None,
            ]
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
        )
        .expect("save corrupt-proj");
        workspace_store::ensure_global_bank_set_file(&local_dir, None).expect("global set");
        let local_rec = db
            .upsert_mock_project(&MockProjectRecord {
                id: "local-corrupt-proj".to_string(),
                project_code: "corrupt-proj".to_string(),
                name: "Corrupt Proj".to_string(),
                relative_path: "projects/corrupt-proj".to_string(),
                enabled: true,
                standalone_port: None,
                standalone_keep_prefix: true,
                remote_server_url: Some(server_url),
                remote_project_id: Some("remote-corrupt-uuid".to_string()),
                last_sync_hashes_json: "{}".to_string(),
                updated_at: now_utc_rfc3339(),
            })
            .await
            .expect("insert corrupt-proj");

        // Bypass write-time normalization to simulate a corrupted persisted SQLite baseline.
        sqlx::query("UPDATE mock_projects SET last_sync_hashes_json = ? WHERE id = ?")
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

    #[test]
    fn parse_accept_language_locale_handles_weights_and_edge_cases() {
        let req = |hdr: &str| {
            format!("GET /callback HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Language: {hdr}\r\n\r\n")
        };
        assert_eq!(
            parse_accept_language_locale(&req("zh-CN,zh;q=0.9,en;q=0.8")),
            Some(UiLocale::ZhCn)
        );
        assert_eq!(
            parse_accept_language_locale(&req("en-US;q=0.9,zh-CN;q=0.5")),
            Some(UiLocale::EnUs)
        );
        assert_eq!(
            parse_accept_language_locale(&req("zh-CN;q=0,en;q=0.8")),
            Some(UiLocale::EnUs)
        );
        assert_eq!(
            parse_accept_language_locale(&req("yue-HK;q=0.7,en;q=0.7")),
            Some(UiLocale::ZhCn)
        );
        assert_eq!(
            parse_accept_language_locale(&req("zh-CN;q=bad,en;q=1.5,fr;q=0.9")),
            None
        );
        assert_eq!(
            parse_accept_language_locale("GET /callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            None
        );
        assert_eq!(parse_accept_language_locale(&req("")), None);
    }

    #[tokio::test]
    async fn pkce_callback_html_respects_explicit_locale_and_accept_language() {
        let (_dir, db, vault, _) = setup_test_env().await;
        let issued_token = "smu_i18n_callback_secret_token";
        let (server_url, server_task) = spawn_fake_server(move |method, uri, _auth, _body| async move {
            if method == Method::POST && uri == "/api/auth/desktop/exchange" {
                return (
                    StatusCode::OK,
                    json!({
                        "token": issued_token,
                        "user": { "id": "u-i18n", "username": "zoe" }
                    }),
                );
            }
            (StatusCode::NOT_FOUND, json!({}))
        })
        .await;

        let mgr = ServerAuthManager::new();
        let http = reqwest::Client::new();

        // 1. Explicit zh-CN: state error, error denial, and success page are Chinese.
        let zh_started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: server_url.clone(),
                    locale: Some("zh-CN".to_string()),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start zh pkce");
        let zh_state: String = Url::parse(&zh_started.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let bad_state_html = http
            .get(format!("{}?code=c&state=wrong", zh_started.redirect_uri))
            .header(reqwest::header::ACCEPT_LANGUAGE, "en-US")
            .send()
            .await
            .expect("bad state")
            .text()
            .await
            .expect("html");
        assert!(bad_state_html.contains(r#"<html lang="zh-CN">"#));
        assert!(bad_state_html.contains("授权请求被拒绝"));
        assert!(bad_state_html.contains("状态校验失败"));
        assert!(bad_state_html.contains("<title>授权请求被拒绝 — MengDeck</title>"));

        let zh_ok_resp = http
            .get(format!("{}?code=ok_zh&state={zh_state}", zh_started.redirect_uri))
            .header(reqwest::header::ACCEPT_LANGUAGE, "en-US")
            .send()
            .await
            .expect("zh ok");
        assert_eq!(zh_ok_resp.status(), StatusCode::OK);
        let zh_ok_html = zh_ok_resp.text().await.expect("html");
        assert!(zh_ok_html.contains(r#"<html lang="zh-CN">"#));
        assert!(zh_ok_html.contains("MengDeck 授权登录完成"));
        assert!(zh_ok_html.contains("<title>MengDeck 授权登录完成</title>"));
        assert!(!zh_ok_html.contains(issued_token));

        // 2. Explicit zh-CN error denial callback.
        let zh_deny_started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: server_url.clone(),
                    locale: Some("zh-CN".to_string()),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start zh deny pkce");
        let zh_deny_state: String = Url::parse(&zh_deny_started.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let deny_html = http
            .get(format!(
                "{}?error=access_denied&error_description=user_cancelled&state={zh_deny_state}",
                zh_deny_started.redirect_uri
            ))
            .send()
            .await
            .expect("deny")
            .text()
            .await
            .expect("html");
        assert!(deny_html.contains(r#"<html lang="zh-CN">"#));
        assert!(deny_html.contains("授权已取消"));
        assert!(deny_html.contains("浏览器授权被拒绝：access_denied - user_cancelled"));

        // 3. Explicit en-US overrides Accept-Language: zh-CN.
        let en_started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: server_url.clone(),
                    locale: Some("en-US".to_string()),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start en pkce");
        let en_state: String = Url::parse(&en_started.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let en_ok_html = http
            .get(format!("{}?code=ok_en&state={en_state}", en_started.redirect_uri))
            .header(reqwest::header::ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9")
            .send()
            .await
            .expect("en ok")
            .text()
            .await
            .expect("html");
        assert!(en_ok_html.contains(r#"<html lang="en">"#));
        assert!(en_ok_html.contains("MengDeck Sign-In Complete"));
        assert!(en_ok_html.contains("<title>MengDeck Sign-In Complete</title>"));

        // 4. Explicit zh-CN exchange failure page renders message_zh.
        let (fail_server_url, fail_server_task) =
            spawn_fake_server(move |method, uri, _auth, _body| async move {
                if method == Method::POST && uri == "/api/auth/desktop/exchange" {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": {
                                "code": "auth.invalid_code",
                                "message_zh": "授权码已过期或无效",
                                "message_en": "Authorization code expired or invalid"
                            }
                        }),
                    );
                }
                (StatusCode::NOT_FOUND, json!({}))
            })
            .await;
        let fail_started = mgr
            .start_pkce(
                db.clone(),
                vault.clone(),
                PkceStartRequest {
                    server_url: fail_server_url,
                    locale: Some("zh-CN".to_string()),
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start fail pkce");
        let fail_state: String = Url::parse(&fail_started.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let fail_resp = http
            .get(format!(
                "{}?code=expired&state={fail_state}",
                fail_started.redirect_uri
            ))
            .send()
            .await
            .expect("fail exchange");
        assert_eq!(fail_resp.status(), StatusCode::BAD_GATEWAY);
        let fail_html = fail_resp.text().await.expect("html");
        assert!(fail_html.contains(r#"<html lang="zh-CN">"#));
        assert!(fail_html.contains("授权登录失败"));
        assert!(fail_html.contains("授权码已过期或无效"));

        // 5. No explicit locale falls back to Accept-Language and preserves exact UTF-8 Content-Length.
        let auto_started = mgr
            .start_pkce(
                db,
                vault,
                PkceStartRequest {
                    server_url,
                    locale: None,
                    ..PkceStartRequest::default()
                },
            )
            .await
            .expect("start auto pkce");
        let auto_state: String = Url::parse(&auto_started.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let auto_resp = http
            .get(format!(
                "{}?code=ok_auto&state={auto_state}",
                auto_started.redirect_uri
            ))
            .header(reqwest::header::ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9")
            .send()
            .await
            .expect("auto ok");
        assert_eq!(auto_resp.status(), StatusCode::OK);
        let content_len: usize = auto_resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .expect("content-length")
            .to_str()
            .expect("str")
            .parse()
            .expect("usize");
        let auto_bytes = auto_resp.bytes().await.expect("bytes");
        assert_eq!(content_len, auto_bytes.len());
        let auto_html = String::from_utf8(auto_bytes.to_vec()).expect("utf8");
        assert!(auto_html.contains(r#"<html lang="zh-CN">"#));
        assert!(auto_html.contains("MengDeck 授权登录完成"));
        assert!(!auto_html.contains(issued_token));

        server_task.abort();
        fail_server_task.abort();
    }
    #[tokio::test]
    async fn active_token_policy_noninteractive_never_prompts_and_interactive_denial_is_actionable() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let db = RuntimeDb::open(&dir.path().join("runtime.db")).await.expect("open db");
        let vault = KeyringVault::encrypted_only(dir.path().join("vault"));
        let record = ServerProfileRecord {
            id: "prof-policy-1".to_string(),
            name: "Local Test".to_string(),
            server_url: "http://127.0.0.1:5174".to_string(),
            user_id: Some("u1".to_string()),
            username: Some("admin".to_string()),
            display_name: None,
            avatar_url: None,
            auth_kind: "password".to_string(),
            token_secret_ref: vault.set_server_profile_token("prof-policy-1", "smu_secret_token").unwrap(),
            last_verified_at: None,
            updated_at: now_utc_rfc3339(),
        };
        db.upsert_server_profile(&record).await.expect("insert profile");
        set_active_profile_id(&db, &record.id).await.expect("set active profile");

        let (p, tok) = require_active_profile_and_token_with_policy(&db, &vault, false)
            .await
            .expect("cached token resolves without interaction");
        assert_eq!(p.id, "prof-policy-1");
        assert_eq!(tok, "smu_secret_token");

        // Missing token under non-interactive policy returns needs_interaction code (not token_missing)
        vault.delete_server_profile_token("prof-policy-1").unwrap();
        let err_noninteractive = require_active_profile_and_token_with_policy(&db, &vault, false)
            .await
            .expect_err("missing token non-interactive must return guidance");
        assert_eq!(err_noninteractive.code, "desktop.server_token_needs_interaction");

        // Missing token under interactive policy returns token_missing (prompt to re-login)
        let err_interactive = require_active_profile_and_token_with_policy(&db, &vault, true)
            .await
            .expect_err("missing token interactive must return token_missing");
        assert_eq!(err_interactive.code, "desktop.server_token_missing");
    }

    async fn spawn_raw_fake_server<F, Fut>(handler: F) -> (String, JoinHandle<()>)
    where
        F: Fn(Method, String, Option<String>, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (StatusCode, &'static str, Vec<u8>)> + Send + 'static,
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
                                    let (status, content_type, bytes) =
                                        handler(method, uri, auth, body).await;
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .header("content-type", content_type)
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

    #[tokio::test]
    async fn cloud_project_pull_materializes_nested_assets_is_incremental_and_preserves_local_items()
    {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let common_proto = "syntax = \"proto3\";\npackage demo;\nmessage Meta { string id = 1; }\n";
        let order_proto = "syntax = \"proto3\";\npackage demo.order;\nimport \"demo/common.proto\";\nmessage OrderReq { demo.Meta meta = 1; }\nmessage OrderResp { string status = 1; }\nservice OrderService { rpc CreateOrder(OrderReq) returns (OrderResp); }\n";
        let csv_bytes = b"sku,price\nSKU-1,99\n".to_vec();
        let attach_bytes = b"invoice-binary-content".to_vec();

        let common_sha = format!("{:x}", Sha256::digest(common_proto.as_bytes()));
        let order_sha = format!("{:x}", Sha256::digest(order_proto.as_bytes()));
        let csv_sha = format!("{:x}", Sha256::digest(&csv_bytes));
        let attach_sha = format!("{:x}", Sha256::digest(&attach_bytes));

        let mut remote = sample_project_envelope("ecommerce-demo", "Ecommerce Demo");
        remote.assets_manifest = vec![
            simmock_protocol::AssetManifestEntry {
                asset_key: "common-proto".to_string(),
                kind: simmock_protocol::AssetKind::Proto,
                relative_path: "demo/common.proto".to_string(),
                sha256: common_sha.clone(),
                size_bytes: common_proto.len() as u64,
                mime_type: "text/plain; charset=utf-8".to_string(),
            },
            simmock_protocol::AssetManifestEntry {
                asset_key: "order-proto".to_string(),
                kind: simmock_protocol::AssetKind::Proto,
                relative_path: "demo/order/order_service.proto".to_string(),
                sha256: order_sha.clone(),
                size_bytes: order_proto.len() as u64,
                mime_type: "text/plain; charset=utf-8".to_string(),
            },
            simmock_protocol::AssetManifestEntry {
                asset_key: "products-csv".to_string(),
                kind: simmock_protocol::AssetKind::DatasetCsv,
                relative_path: "data/products.csv".to_string(),
                sha256: csv_sha.clone(),
                size_bytes: csv_bytes.len() as u64,
                mime_type: "text/csv; charset=utf-8".to_string(),
            },
            simmock_protocol::AssetManifestEntry {
                asset_key: "invoice-file".to_string(),
                kind: simmock_protocol::AssetKind::MockAttachment,
                relative_path: "files/invoice.txt".to_string(),
                sha256: attach_sha.clone(),
                size_bytes: attach_bytes.len() as u64,
                mime_type: "application/octet-stream".to_string(),
            },
        ];

        let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
        blobs.insert(common_sha.clone(), common_proto.as_bytes().to_vec());
        blobs.insert(order_sha.clone(), order_proto.as_bytes().to_vec());
        blobs.insert(csv_sha.clone(), csv_bytes.clone());
        blobs.insert(attach_sha.clone(), attach_bytes.clone());
        let blobs = Arc::new(blobs);
        let blob_hits = Arc::new(AtomicUsize::new(0));
        let remote_val = serde_json::to_value(&remote).expect("serialize remote");

        let blobs_clone = Arc::clone(&blobs);
        let hits_clone = Arc::clone(&blob_hits);
        let (server_url, server_task) = spawn_raw_fake_server(move |method, uri, auth, _body| {
            let blobs = Arc::clone(&blobs_clone);
            let hits = Arc::clone(&hits_clone);
            let remote_val = remote_val.clone();
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({ "user": { "id": "u1", "username": "dev" } }))
                            .unwrap(),
                    );
                }
                if method == Method::GET && uri == "/api/projects/ecommerce-demo/sync/pull" {
                    assert_eq!(auth.as_deref(), Some("Bearer smu_pull_asset_tok"));
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({ "project": remote_val })).unwrap(),
                    );
                }
                if method == Method::GET
                    && uri.starts_with("/api/projects/ecommerce-demo/assets/blobs/")
                {
                    assert_eq!(auth.as_deref(), Some("Bearer smu_pull_asset_tok"));
                    hits.fetch_add(1, Ordering::SeqCst);
                    let sha = uri
                        .rsplit('/')
                        .next()
                        .unwrap_or_default();
                    if let Some(data) = blobs.get(sha) {
                        return (StatusCode::OK, "application/octet-stream", data.clone());
                    }
                    return (
                        StatusCode::NOT_FOUND,
                        "application/json",
                        serde_json::to_vec(&json!({ "error": { "code": "server.not_found", "message_zh": "不存在", "message_en": "missing" } })).unwrap(),
                    );
                }
                (StatusCode::NOT_FOUND, "application/json", b"{}".to_vec())
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url,
                token: "smu_pull_asset_tok".to_string(),
                profile_name: Some("Asset Pull Test".to_string()),
                project_code: None,
                allow_insecure_http: true,
            },
        )
        .await
        .expect("login");

        let pulled = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "ecommerce-demo")
            .await
            .expect("first pull");
        assert_eq!(blob_hits.load(Ordering::SeqCst), 4);

        let proj_root = storage_root.join(&pulled.record.relative_path);
        let loaded = workspace_store::load_workspace(&proj_root).expect("load pulled workspace");
        assert!(
            loaded.parse_errors.is_empty(),
            "expected zero parse_errors, got: {:?}",
            loaded.parse_errors
        );
        assert_eq!(loaded.proto_sources.len(), 2);
        assert_eq!(
            fs::read(proj_root.join("data/products.csv")).expect("csv"),
            csv_bytes
        );
        assert_eq!(
            fs::read(proj_root.join("files/invoice.txt")).expect("attach"),
            attach_bytes
        );

        // Compile pulled multi-file protos (including nested `import "demo/common.proto"`).
        let registry = simmock_runner::grpc::DynamicProtoRegistry::from_proto_sources(
            &["demo/order/order_service.proto"],
            &loaded.proto_sources,
        )
        .expect("compile pulled protos");
        assert!(registry
            .resolve_method("demo.order.OrderService", Some("CreateOrder"))
            .is_ok());

        // Add local-only scenario, load plan, and local environment, then re-pull.
        let mut with_local = loaded.project.clone();
        with_local.environments.push(EnvironmentSpec {
            slug: "my-local".to_string(),
            name: "My Local".to_string(),
            scope: EnvironmentScope::Local,
            is_default: false,
            variables: Vec::new(),
        });
        with_local.scenarios.push(simmock_protocol::ScenarioSpec {
            id: "local-sc".to_string(),
            name: "Local Scenario".to_string(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: Vec::new(),
            teardown_steps: Vec::new(),
        });
        with_local.load_plans.push(simmock_protocol::LoadPlanSpec {
            id: "local-lp".to_string(),
            name: "Local Load".to_string(),
            scenario_id: "local-sc".to_string(),
            target_env_slug: "my-local".to_string(),
            profile: simmock_protocol::LoadProfileSpec {
                mode: simmock_protocol::LoadProfileMode::Ramping,
                max_vus: 1,
                target_rps: Some(1),
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        });
        workspace_store::save_workspace(&proj_root, &with_local, None).expect("save local items");

        mgr.cloud_project_pull(&db, &vault, &storage_root, "ecommerce-demo")
            .await
            .expect("second pull");
        assert_eq!(
            blob_hits.load(Ordering::SeqCst),
            4,
            "matching SHA-256 blobs must not be re-downloaded"
        );
        let reloaded = workspace_store::load_workspace(&proj_root).expect("reload");
        assert!(reloaded.project.scenarios.iter().any(|s| s.id == "local-sc"));
        assert!(reloaded.project.load_plans.iter().any(|p| p.id == "local-lp"));
        assert!(reloaded
            .project
            .environments
            .iter()
            .any(|e| e.slug == "my-local" && e.scope == EnvironmentScope::Local));

        server_task.abort();
    }

    #[tokio::test]
    async fn cloud_project_pull_rejects_corrupt_missing_and_managed_assets_safely() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let token = "smu_secret_err_check_999";
        let expected_sha = format!("{:x}", Sha256::digest(b"valid-proto"));

        let mode = Arc::new(Mutex::new("tampered"));
        let mode_clone = Arc::clone(&mode);
        let sha_clone = expected_sha.clone();
        let (server_url, server_task) = spawn_raw_fake_server(move |method, uri, _auth, _body| {
            let mode = Arc::clone(&mode_clone);
            let expected_sha = sha_clone.clone();
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({ "user": { "id": "u1", "username": "dev" } }))
                            .unwrap(),
                    );
                }
                if method == Method::GET && uri.ends_with("/sync/pull") {
                    let cur = *mode.lock().unwrap();
                    let rel = if cur == "managed" {
                        "simmock.project.json"
                    } else {
                        "demo/bad.proto"
                    };
                    let mut proj = sample_project_envelope("bad-proj", "Bad Proj");
                    proj.assets_manifest = vec![simmock_protocol::AssetManifestEntry {
                        asset_key: "bad-proto".to_string(),
                        kind: simmock_protocol::AssetKind::Proto,
                        relative_path: rel.to_string(),
                        sha256: expected_sha,
                        size_bytes: 11,
                        mime_type: "text/plain".to_string(),
                    }];
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({ "project": proj })).unwrap(),
                    );
                }
                if uri.contains("/assets/blobs/") {
                    let cur = *mode.lock().unwrap();
                    if cur == "missing" {
                        return (
                            StatusCode::NOT_FOUND,
                            "application/json",
                            serde_json::to_vec(&json!({
                                "error": {
                                    "code": "server.not_found",
                                    "message_zh": format!("missing {token}"),
                                    "message_en": format!("missing {token}")
                                }
                            }))
                            .unwrap(),
                        );
                    }
                    return (
                        StatusCode::OK,
                        "application/octet-stream",
                        b"tampered-bytes".to_vec(),
                    );
                }
                (StatusCode::NOT_FOUND, "application/json", b"{}".to_vec())
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url,
                token: token.to_string(),
                profile_name: Some("Err Test".to_string()),
                project_code: None,
                allow_insecure_http: true,
            },
        )
        .await
        .expect("login");

        // 1. Tampered blob -> integrity error, file not materialized, DB not written.
        let err_tampered = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "bad-proj")
            .await
            .err()
            .expect("tampered blob must fail");
        assert_eq!(err_tampered.code, "desktop.sync_asset_integrity_error");
        assert!(!storage_root.join("projects/bad-proj/demo/bad.proto").exists());
        assert!(db.list_mock_projects().await.unwrap().is_empty());

        // 2. Missing blob (404) -> error scrubbed of token, DB still clean.
        *mode.lock().unwrap() = "missing";
        let err_missing = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "bad-proj")
            .await
            .err()
            .expect("404 blob must fail");
        assert!(!err_missing.message_zh.contains(token));
        assert!(!err_missing.message_en.contains(token));
        assert!(db.list_mock_projects().await.unwrap().is_empty());

        // 3. Managed path (`simmock.project.json`) -> rejected before writing.
        *mode.lock().unwrap() = "managed";
        let err_managed = mgr
            .cloud_project_pull(&db, &vault, &storage_root, "bad-proj")
            .await
            .err()
            .expect("managed target path must fail");
        assert_eq!(err_managed.code, "desktop.invalid_workspace_path");
        assert!(db.list_mock_projects().await.unwrap().is_empty());

        server_task.abort();
    }

    #[tokio::test]
    async fn local_project_publish_uploads_missing_blobs_and_retries_idempotently() {
        let (_dir, db, vault, storage_root) = setup_test_env().await;
        let proto_bytes = b"syntax = \"proto3\";\npackage pubdemo;\nmessage Req {}\n".to_vec();
        let proto_sha = format!("{:x}", Sha256::digest(&proto_bytes));

        let proj_rel = "projects/pub-proj";
        let proj_root = storage_root.join(proj_rel);
        let mut proj = sample_project_envelope("pub-proj", "Pub Proj");
        proj.assets_manifest = vec![simmock_protocol::AssetManifestEntry {
            asset_key: "pub-proto".to_string(),
            kind: simmock_protocol::AssetKind::Proto,
            relative_path: "demo/pub.proto".to_string(),
            sha256: proto_sha.clone(),
            size_bytes: proto_bytes.len() as u64,
            mime_type: "text/plain; charset=utf-8".to_string(),
        }];
        workspace_store::save_workspace(&proj_root, &proj, None).expect("save project");
        fs::create_dir_all(proj_root.join("demo")).expect("mkdir demo");
        fs::write(proj_root.join("demo/pub.proto"), &proto_bytes).expect("write proto");

        let rec = MockProjectRecord {
            id: "mp-pub-1".to_string(),
            project_code: "pub-proj".to_string(),
            name: "Pub Proj".to_string(),
            relative_path: proj_rel.to_string(),
            enabled: true,
            standalone_port: None,
            standalone_keep_prefix: true,
            remote_server_url: None,
            remote_project_id: None,
            last_sync_hashes_json: "{}".to_string(),
            updated_at: now_utc_rfc3339(),
        };
        db.upsert_mock_project(&rec).await.expect("seed project");

        let put_attempts = Arc::new(AtomicUsize::new(0));
        let uploaded_body = Arc::new(Mutex::new(Vec::<u8>::new()));
        let last_put_uri = Arc::new(Mutex::new(String::new()));
        let push_conflict_strategies = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

        let expected_hashes = compute_project_entity_hashes(&proj, true).expect("hashes");
        let pa = Arc::clone(&put_attempts);
        let ub = Arc::clone(&uploaded_body);
        let lpu = Arc::clone(&last_put_uri);
        let pcs = Arc::clone(&push_conflict_strategies);
        let sha_clone = proto_sha.clone();
        let (server_url, server_task) = spawn_raw_fake_server(move |method, uri, _auth, body| {
            let pa = Arc::clone(&pa);
            let ub = Arc::clone(&ub);
            let lpu = Arc::clone(&lpu);
            let pcs = Arc::clone(&pcs);
            let sha = sha_clone.clone();
            let hashes = expected_hashes.clone();
            async move {
                if method == Method::GET && uri == "/api/auth/me" {
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({ "user": { "id": "u1", "username": "dev" } }))
                            .unwrap(),
                    );
                }
                if method == Method::POST && uri == "/api/projects" {
                    return (
                        StatusCode::CREATED,
                        "application/json",
                        serde_json::to_vec(&json!({ "project": { "id": "remote-pub-1", "code": "pub-proj" } }))
                            .unwrap(),
                    );
                }
                if method == Method::POST && uri == "/api/projects/remote-pub-1/sync/push" {
                    let v: Value = serde_json::from_slice(&body).expect("push json");
                    pcs.lock()
                        .unwrap()
                        .push(v.get("conflict_strategy").and_then(Value::as_str).map(str::to_string));
                    return (
                        StatusCode::OK,
                        "application/json",
                        serde_json::to_vec(&json!({
                            "ok": true,
                            "base_hashes": hashes,
                            "missing_asset_blobs": [sha]
                        }))
                        .unwrap(),
                    );
                }
                if method == Method::PUT
                    && uri.starts_with(&format!("/api/projects/remote-pub-1/assets/blobs/{sha}"))
                {
                    let n = pa.fetch_add(1, Ordering::SeqCst);
                    *lpu.lock().unwrap() = uri;
                    if n == 0 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "application/json",
                            serde_json::to_vec(&json!({ "error": { "code": "server.io", "message_zh": "临时故障", "message_en": "transient" } })).unwrap(),
                        );
                    }
                    *ub.lock().unwrap() = body;
                    return (StatusCode::OK, "application/json", b"{\"ok\":true}".to_vec());
                }
                (StatusCode::NOT_FOUND, "application/json", b"{}".to_vec())
            }
        })
        .await;

        let mgr = ServerAuthManager::new();
        mgr.login_token(
            &db,
            &vault,
            TokenLoginRequest {
                server_url: server_url.clone(),
                token: "smu_pub_tok".to_string(),
                profile_name: Some("Pub Test".to_string()),
                project_code: None,
                allow_insecure_http: true,
            },
        )
        .await
        .expect("login");

        // First publish succeeds on push, fails on transient blob PUT — binding & hashes must already be saved!
        let first_err = mgr
            .local_project_publish(&db, &vault, &storage_root, "mp-pub-1")
            .await
            .expect_err("first transient PUT failure must surface");
        assert_eq!(first_err.code, "server.io");
        let after_first = db.get_mock_project("mp-pub-1").await.unwrap().unwrap();
        assert_eq!(after_first.remote_project_id.as_deref(), Some("remote-pub-1"));
        assert!(after_first.last_sync_hashes_json.contains("asset:pub-proto"));

        // Retry publish resumes idempotently without re-creating project or forcing conflict_strategy.
        let published = mgr
            .local_project_publish(&db, &vault, &storage_root, "mp-pub-1")
            .await
            .expect("retry publish should upload blob and succeed");
        assert_eq!(published.remote_project_id.as_deref(), Some("remote-pub-1"));
        assert_eq!(put_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(*uploaded_body.lock().unwrap(), proto_bytes);
        assert!(last_put_uri
            .lock()
            .unwrap()
            .contains("mime_type=text%2Fplain%3B+charset%3Dutf-8"));
        let strategies = push_conflict_strategies.lock().unwrap().clone();
        assert_eq!(strategies, vec![Some("force_local".to_string()), None]);

        server_task.abort();
    }

}
