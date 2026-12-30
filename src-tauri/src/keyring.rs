//! Dual-layer credential vault backed by OS keychain with AES-256-GCM encrypted file fallback.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use simmock_runner::SecretProvider;
use simmock_template::BilingualError;
use uuid::Uuid;

use crate::error::DesktopHostError;

pub const SERVICE_PREFIX: &str = "dev.mengdeck.desktop";

/// Cooldown window during which passive SecretProvider lookups will not re-prompt after a denial.
const PASSIVE_KEYCHAIN_DENIAL_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);


/// Returns the canonical Keychain secret reference (`server-profile/<id>`) for a server profile.
pub fn server_profile_secret_ref(profile_id: &str) -> Result<String, DesktopHostError> {
    let id = validate_slot_segment("profile_id", profile_id)?;
    Ok(format!("server-profile/{id}"))
}

/// Returns the `(scope, key)` Keychain slot for a Team Server profile token.
pub fn server_profile_slot(profile_id: &str) -> Result<(String, String), DesktopHostError> {
    let id = validate_slot_segment("profile_id", profile_id)?;
    Ok(("server-profile".to_string(), id))
}

/// Returns the `(scope, key)` Keychain slot for a Data Bank variable set secret.
pub fn bank_set_slot(slug: &str, var_name: &str) -> Result<(String, String), DesktopHostError> {
    let clean_slug = validate_slot_segment("slug", slug)?;
    let clean_var = validate_slot_segment("var_name", var_name)?;
    Ok((format!("bank-set/{clean_slug}"), clean_var))
}

/// Returns the `(scope, key)` Keychain slot for a Data Bank datasource password.
pub fn bank_ds_slot(key: &str) -> Result<(String, String), DesktopHostError> {
    let clean_key = validate_slot_segment("key", key)?;
    Ok((format!("bank-ds/{clean_key}"), "password".to_string()))
}

/// Returns the `(scope, key)` Keychain slot for an environment secret variable.
pub fn env_slot(slug: &str, var_name: &str) -> Result<(String, String), DesktopHostError> {
    let clean_slug = validate_slot_segment("slug", slug)?;
    let clean_var = validate_slot_segment("var_name", var_name)?;
    Ok((format!("env/{clean_slug}"), clean_var))
}

fn validate_slot_segment(label: &str, raw: &str) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(DesktopHostError::invalid_input(
            format!("凭据槽位 `{label}` 包含非法字符或为空"),
            format!("Credential slot `{label}` is empty or contains invalid characters"),
        ));
    }
    Ok(trimmed.to_string())
}
const VAULT_CIPHER: &str = "aes-256-gcm";
const VAULT_FILE_NAME: &str = "vault.enc";
const VAULT_KEY_NAME: &str = "vault.key";
const VAULT_INDEX_NAME: &str = "vault-index.json";
const MASTER_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Controls whether [`KeyringVault`] attempts OS keychain first or isolates to encrypted files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringBackendMode {
    /// Production default: try OS native keychain, automatically falling back to AES-256-GCM file.
    OsWithEncryptedFallback,
    /// Isolated mode (used in tests and headless sandboxes): only read/write AES-256-GCM file.
    EncryptedFileOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    cipher: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultKeyIndex {
    scopes: BTreeMap<String, BTreeSet<String>>,
}

type SecretStoreMap = BTreeMap<String, BTreeMap<String, String>>;

struct VaultState {
    fallback_active: bool,
    index: VaultKeyIndex,
    /// Session cache of OS keychain lookups (`None` is a negative cache entry for `errSecItemNotFound`).
    os_cache: HashMap<(String, String), Option<String>>,
    /// Slots whose non-interactive background read could not obtain the value without user auth.
    /// Skipped by non-interactive lookups (zero OS calls, zero prompts) until user-initiated auth or write.
    os_pending_auth: HashSet<(String, String)>,
    /// Timestamp of last interactive keychain denial (throttles passive SecretProvider lookups).
    os_last_denied_at: Option<Instant>,
    /// Monotonic counter bumped on `set_secret` / `delete_secret` to invalidate in-flight OS reads.
    cache_epoch: u64,
}

/// Abstraction over OS keychain operations so unit tests never touch the real OS keychain.
pub(crate) trait OsKeychainBackend: Send + Sync {
    fn get_password(
        &self,
        service: &str,
        key: &str,
        allow_interaction: bool,
    ) -> keyring::Result<String>;
    fn set_password(&self, service: &str, key: &str, value: &str) -> keyring::Result<()>;
    fn delete_password(&self, service: &str, key: &str) -> keyring::Result<()>;
}

struct NativeOsKeychainBackend;

impl OsKeychainBackend for NativeOsKeychainBackend {
    fn get_password(
        &self,
        service: &str,
        key: &str,
        allow_interaction: bool,
    ) -> keyring::Result<String> {
        let entry = keyring::Entry::new(service, key)?;
        #[cfg(target_os = "macos")]
        if !allow_interaction {
            let _interaction_guard = security_framework::os::macos::keychain::SecKeychain::disable_user_interaction()
                .map_err(|err| keyring::Error::PlatformFailure(Box::new(err)))?;
            return entry.get_password();
        }
        #[cfg(not(target_os = "macos"))]
        let _ = allow_interaction;
        entry.get_password()
    }

    fn set_password(&self, service: &str, key: &str, value: &str) -> keyring::Result<()> {
        keyring::Entry::new(service, key)?.set_password(value)
    }

    fn delete_password(&self, service: &str, key: &str) -> keyring::Result<()> {
        keyring::Entry::new(service, key)?.delete_credential()
    }
}

/// Dual-layer desktop secret vault implementing [`simmock_runner::SecretProvider`].
#[derive(Clone)]
pub struct KeyringVault {
    data_dir: PathBuf,
    mode: KeyringBackendMode,
    os_backend: Arc<dyn OsKeychainBackend>,
    /// Serializes OS keychain I/O (which may block on a modal prompt) WITHOUT holding `inner`.
    os_io_lock: Arc<Mutex<()>>,
    inner: Arc<Mutex<VaultState>>,
}

impl KeyringVault {
    /// Creates a [`KeyringVault`] rooted at `data_dir` with the specified backend mode.
    #[must_use]
    pub fn new(data_dir: PathBuf, mode: KeyringBackendMode) -> Self {
        Self::with_os_backend(data_dir, mode, Arc::new(NativeOsKeychainBackend))
    }

    pub(crate) fn with_os_backend(
        data_dir: PathBuf,
        mode: KeyringBackendMode,
        os_backend: Arc<dyn OsKeychainBackend>,
    ) -> Self {
        let index = load_key_index(&data_dir.join(VAULT_INDEX_NAME)).unwrap_or_default();
        let fallback_active = mode == KeyringBackendMode::EncryptedFileOnly
            || data_dir.join(VAULT_FILE_NAME).exists();
        Self {
            data_dir,
            mode,
            os_backend,
            os_io_lock: Arc::new(Mutex::new(())),
            inner: Arc::new(Mutex::new(VaultState {
                fallback_active,
                index,
                os_cache: HashMap::new(),
                os_pending_auth: std::collections::HashSet::new(),
                os_last_denied_at: None,
                cache_epoch: 0,
            })),
        }
    }

    /// Creates a production [`KeyringVault`] with OS keychain primary and encrypted file fallback.
    #[must_use]
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        Self::new(data_dir, KeyringBackendMode::OsWithEncryptedFallback)
    }

    /// Creates an isolated [`KeyringVault`] using only the AES-256-GCM encrypted file backend.
    #[must_use]
    pub fn encrypted_only(data_dir: PathBuf) -> Self {
        Self::new(data_dir, KeyringBackendMode::EncryptedFileOnly)
    }

    /// Returns whether the encrypted file fallback is currently active.
    #[must_use]
    pub fn is_fallback_active(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.fallback_active)
            .unwrap_or(true)
    }

    /// Stores a secret under `(scope, key)`.
    ///
    /// Returns `Ok(true)` if persisted in OS keychain, or `Ok(false)` if stored in the AES-256-GCM
    /// encrypted fallback file.
    pub fn set_secret(
        &self,
        scope: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        // Strict lock hierarchy: always os_io_lock -> state lock (inner). Never hold state lock across OS I/O.
        let _io_guard = self.lock_os_io()?;
        let slot = (scope.to_string(), key.to_string());
        {
            let mut guard = self.lock_state()?;
            guard.cache_epoch = guard.cache_epoch.wrapping_add(1);
            guard.os_pending_auth.remove(&slot);
        }

        let mut stored_in_os = false;
        if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
            let service = format!("{SERVICE_PREFIX}:{scope}");
            if self.os_backend.set_password(&service, key, value).is_ok() {
                stored_in_os = true;
            }
        }

        let mut guard = self.lock_state()?;
        guard.os_pending_auth.remove(&slot);
        guard.os_last_denied_at = None;

        if stored_in_os {
            // Remove any stale fallback copy for this entry if vault.enc exists.
            if self.vault_file_path().exists() {
                let mut store = self.load_encrypted_store()?;
                if remove_from_store(&mut store, scope, key) {
                    if store.is_empty() {
                        remove_file_if_exists(&self.vault_file_path())?;
                        guard.fallback_active = false;
                    } else {
                        self.save_encrypted_store(&store)?;
                    }
                }
            } else {
                guard.fallback_active = false;
            }
            guard.os_cache.insert(slot, Some(value.to_string()));
        } else {
            guard.os_cache.insert(slot.clone(), None);
            guard.fallback_active = true;
            let mut store = self.load_encrypted_store()?;
            store
                .entry(scope.to_string())
                .or_default()
                .insert(key.to_string(), value.to_string());
            self.save_encrypted_store(&store)?;
        }

        let mut next_index = guard.index.clone();
        next_index
            .scopes
            .entry(scope.to_string())
            .or_default()
            .insert(key.to_string());
        self.save_key_index(&next_index)?;
        guard.index = next_index;

        Ok(stored_in_os)
    }

    /// Deletes a secret from OS keychain (when enabled), encrypted fallback store, and key index.
    pub fn delete_secret(&self, scope: &str, key: &str) -> Result<(), DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        let slot = (scope.to_string(), key.to_string());
        let _io_guard = self.lock_os_io()?;
        {
            let mut guard = self.lock_state()?;
            guard.cache_epoch = guard.cache_epoch.wrapping_add(1);
            guard.os_pending_auth.remove(&slot);
            guard.os_cache.insert(slot.clone(), None);
        }

        if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
            let service = format!("{SERVICE_PREFIX}:{scope}");
            match self.os_backend.delete_password(&service, key) {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(err) => {
                    let fallback_active = self
                        .inner
                        .lock()
                        .map(|g| g.fallback_active)
                        .unwrap_or(true);
                    if !fallback_active {
                        if let Ok(mut g) = self.inner.lock() {
                            g.os_cache.insert(slot.clone(), None);
                        }
                        return Err(DesktopHostError::new(
                            "desktop.keyring_delete_failed",
                            format!("从系统钥匙串删除凭据失败：{err}"),
                            format!("Failed to delete credential from OS keychain: {err}"),
                        ));
                    }
                }
            }
        }

        let mut guard = self.lock_state()?;
        // Re-assert tombstone in case cache state changed while doing cleanup.
        guard.os_cache.insert(slot.clone(), None);

        if self.vault_file_path().exists() {
            let mut store = self.load_encrypted_store()?;
            if remove_from_store(&mut store, scope, key) {
                if store.is_empty() {
                    remove_file_if_exists(&self.vault_file_path())?;
                    if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
                        guard.fallback_active = false;
                    }
                } else {
                    self.save_encrypted_store(&store)?;
                }
            }
        }

        let mut next_index = guard.index.clone();
        if let Some(keys) = next_index.scopes.get_mut(scope) {
            keys.remove(key);
            if keys.is_empty() {
                next_index.scopes.remove(scope);
            }
        }
        self.save_key_index(&next_index)?;
        guard.index = next_index;

        let slot = (scope.to_string(), key.to_string());
        guard.os_cache.insert(slot, None);

        Ok(())
    }

    /// Lists known secret key names in `scope` (never returns secret values).
    #[must_use]
    pub fn list_secret_keys(&self, scope: &str) -> Vec<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| {
                g.index
                    .scopes
                    .get(scope)
                    .map(|set| set.iter().cloned().collect())
            })
            .unwrap_or_default()
    }

    /// Returns whether a secret key is registered under `scope` (never returns secret values).
    #[must_use]
    pub fn has_secret(&self, scope: &str, key: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.index.scopes.get(scope).map(|set| set.contains(key)))
            .unwrap_or(false)
    }

    /// Stores a Team Server auth token under `server-profile/<profile_id>`.
    pub fn set_server_profile_token(
        &self,
        profile_id: &str,
        token: &str,
    ) -> Result<String, DesktopHostError> {
        let (scope, key) = server_profile_slot(profile_id)?;
        let _ = self.set_secret(&scope, &key, token)?;
        server_profile_secret_ref(profile_id)
    }

    /// Deletes a Team Server auth token from `server-profile/<profile_id>`.
    pub fn delete_server_profile_token(&self, profile_id: &str) -> Result<(), DesktopHostError> {
        let (scope, key) = server_profile_slot(profile_id)?;
        self.delete_secret(&scope, &key)
    }

    /// Returns whether a Team Server auth token exists for `profile_id` (never returns plaintext).
    #[must_use]
    pub fn has_server_profile_token(&self, profile_id: &str) -> bool {
        server_profile_slot(profile_id)
            .map(|(scope, key)| self.has_secret(&scope, &key))
            .unwrap_or(false)
    }

    /// Retrieves a raw secret value for internal runtime use only (never exposed via IPC).
    #[cfg(test)]
    pub(crate) fn get_secret_raw(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<Option<String>, DesktopHostError> {
        self.get_secret_raw_with_policy(scope, key, true)
    }

    pub(crate) fn get_secret_raw_with_policy(
        &self,
        scope: &str,
        key: &str,
        allow_interaction: bool,
    ) -> Result<Option<String>, DesktopHostError> {
        // Explicit user actions bypass cooldown so a denied prompt can be immediately retried.
        self.get_secret_raw_internal(scope, key, allow_interaction, true)
    }

    fn get_secret_raw_internal(
        &self,
        scope: &str,
        key: &str,
        allow_interaction: bool,
        bypass_cooldown: bool,
    ) -> Result<Option<String>, DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        let slot = (scope.to_string(), key.to_string());
        let os_enabled = self.mode == KeyringBackendMode::OsWithEncryptedFallback;

        // Phase 1: fast check under state lock; never hold `inner` across OS keychain calls.
        let epoch = {
            let guard = self.lock_state()?;
            if os_enabled {
                if let Some(cached) = guard.os_cache.get(&slot) {
                    return match cached {
                        Some(val) => Ok(Some(val.clone())),
                        None => self.read_fallback_secret(scope, key),
                    };
                }
                if !allow_interaction && guard.os_pending_auth.contains(&slot) {
                    return self.read_fallback_secret(scope, key);
                }
                if allow_interaction && !bypass_cooldown {
                    if let Some(denied_at) = guard.os_last_denied_at {
                        if denied_at.elapsed() < PASSIVE_KEYCHAIN_DENIAL_COOLDOWN {
                            return self.passive_denial_cooldown_error();
                        }
                    }
                }
            }
            guard.cache_epoch
        };

        if os_enabled {
            // Phase 2: serialize OS keychain access without blocking state readers.
            let _io_guard = self.lock_os_io()?;
            {
                let guard = self.lock_state()?;
                if let Some(cached) = guard.os_cache.get(&slot) {
                    return match cached {
                        Some(val) => Ok(Some(val.clone())),
                        None => self.read_fallback_secret(scope, key),
                    };
                }
                if !allow_interaction && guard.os_pending_auth.contains(&slot) {
                    return self.read_fallback_secret(scope, key);
                }
                if allow_interaction && !bypass_cooldown {
                    if let Some(denied_at) = guard.os_last_denied_at {
                        if denied_at.elapsed() < PASSIVE_KEYCHAIN_DENIAL_COOLDOWN {
                            return self.passive_denial_cooldown_error();
                        }
                    }
                }
            }

            let service = format!("{SERVICE_PREFIX}:{scope}");
            let os_result = self.os_backend.get_password(&service, key, allow_interaction);

            match os_result {
                Ok(secret) => {
                    let mut guard = self.lock_state()?;
                    guard.os_pending_auth.remove(&slot);
                    guard.os_last_denied_at = None;
                    if guard.cache_epoch == epoch {
                        guard.os_cache.insert(slot.clone(), Some(secret.clone()));
                        return Ok(Some(secret));
                    }
                    let guard = self.lock_state()?;
                    return self.resolve_after_concurrent_mutation(scope, key, &guard);
                }
                Err(keyring::Error::NoEntry) => {
                    let mut guard = self.lock_state()?;
                    guard.os_pending_auth.remove(&slot);
                    if guard.cache_epoch == epoch {
                        guard.os_cache.insert(slot.clone(), None);
                    }
                }
                Err(err) => {
                    let mut guard = self.lock_state()?;
                    guard.os_pending_auth.insert(slot.clone());
                    if allow_interaction {
                        guard.os_last_denied_at = Some(Instant::now());
                    }
                    if !allow_interaction {
                        // Background / non-interactive read: never trip circuit breaker or fallback flag,
                        // never prompt. Mark as pending user authorization so auto tasks stop retrying it.
                        guard.os_pending_auth.insert(slot.clone());
                        return self.read_fallback_secret(scope, key);
                    }
                    // Interactive read failed (user clicked Deny / Cancel, or keychain locked):
                    // do NOT mark fallback as active (data was not written there) and allow user to retry.
                    let code_hint = format!("{err}");
                    if is_keychain_auth_denied_error(&err) {
                        let detail = keyring_error_detail(&err);
                        drop(guard);
                        return Err(DesktopHostError::new(
                            "desktop.keyring_access_denied",
                            format!("未获得系统钥匙串授权（{detail}）。本次云端操作已取消，本地 Mock 与本地调试不受影响；你可以稍后重试。"),
                            {
                            let reason_en = match detail.as_str() {
                                "已取消" => "canceled",
                                "已拒绝" => "denied",
                                "当前不允许交互授权" => "interaction not allowed",
                                _ => "denied",
                            };
                            format!("OS keychain access was {reason_en} by the user. This operation was skipped; local Mock and local debugging are unaffected. You can retry anytime.")
                        },
                        ));
                    }
                    if code_hint.contains("errSecInteractionNotAllowed") || err_is_interaction_not_allowed(&err) {
                        drop(guard);
                        return Err(DesktopHostError::new(
                            "desktop.keyring_access_denied",
                            "当前环境不允许弹出钥匙串授权窗口。请在解锁的桌面会话中重试，或检查钥匙串锁定状态。".to_string(),
                            "Keychain prompt is not allowed in the current session. Retry in an unlocked desktop session or check keychain lock state.".to_string(),
                        ));
                    }
                    drop(guard);
                    return Err(DesktopHostError::new(
                        "desktop.keyring_access_failed",
                        format!("读取系统钥匙串失败：{code_hint}。本地功能不受影响，可稍后重试。"),
                        format!("Failed to read OS keychain: {code_hint}. Local features are unaffected; please try again later."),
                    ));
                }
            }
        }

        self.read_fallback_secret(scope, key)
    }

    fn passive_denial_cooldown_error(&self) -> Result<Option<String>, DesktopHostError> {
        Err(DesktopHostError::new(
            "desktop.keyring_access_denied",
            "刚才系统钥匙串授权未通过，为避免频繁弹窗，30 秒内暂不重复请求钥匙串（本地 Mock 与本地调试不受影响）；如需立即重试请点击「刷新」或重新登录。".to_string(),
            "Recent OS keychain authorization was not granted; pausing keychain prompts for 30s to avoid repeated dialogs (local Mock and local debugging are unaffected). Click Refresh or sign in to retry immediately.".to_string(),
        ))
    }

    fn lock_os_io(&self) -> Result<std::sync::MutexGuard<'_, ()>, DesktopHostError> {
        self.os_io_lock.lock().map_err(|_| {
            DesktopHostError::internal(
                "凭据库 OS IO 锁已损坏",
                "Credential vault OS I/O lock was poisoned",
            )
        })
    }

    fn read_fallback_secret(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<Option<String>, DesktopHostError> {
        if !self.vault_file_path().exists() {
            return Ok(None);
        }
        let store = self.load_encrypted_store()?;
        Ok(store.get(scope).and_then(|bucket| bucket.get(key)).cloned())
    }

    fn resolve_after_concurrent_mutation(
        &self,
        scope: &str,
        key: &str,
        guard: &VaultState,
    ) -> Result<Option<String>, DesktopHostError> {
        if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
            if let Some(cached) = guard.os_cache.get(&(scope.to_string(), key.to_string())) {
                return Ok(cached.clone());
            }
        }
        self.read_fallback_secret(scope, key)
    }

    /// Resolves a structured `secret_ref` across supported reference schemes:
    /// - `keychain://simmock/<scope>/<key>` (with exact `"refs"` fallback)
    /// - `env://<project>/<env>/<key>` (mapping to `env:<project>:<env>`, fallback `simmock:<project>:<env>`)
    /// - `<scope>/<key>` or `<scope>:<key>` (splitting on the last `/` or `:`)
    pub fn resolve_secret_ref(&self, secret_ref: &str) -> Result<Option<String>, DesktopHostError> {
        self.resolve_secret_ref_with_policy(secret_ref, true)
    }

    /// Resolves a server profile token with explicit interaction policy:
    /// - `allow_interaction = false` (background/auto refresh): returns `Ok(None)` if not already
    ///   cached and would require keychain approval; never prompts and never touches OS keychain twice.
    /// - `allow_interaction = true` (user-initiated action): queries OS keychain if needed (at most once,
    ///   cached on success) and returns `desktop.keyring_access_denied` on user deny/cancel so callers
    ///   can surface a clear bilingual fallback notice without signing out or blocking retry.
    pub(crate) fn resolve_server_profile_token_for_user(
        &self,
        profile_id: &str,
        allow_interaction: bool,
    ) -> Result<Option<String>, DesktopHostError> {
        let (_, key) = server_profile_slot(profile_id)?;
        self.get_secret_raw_with_policy("server-profile", &key, allow_interaction)
    }

    pub(crate) fn resolve_secret_ref_passive(
        &self,
        secret_ref: &str,
    ) -> Result<Option<String>, DesktopHostError> {
        let trimmed = secret_ref.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(DesktopHostError::invalid_input(
                "凭据引用不能为空且不能包含控制字符",
                "Secret reference must be non-empty and contain no control characters",
            ));
        }
        let candidates = parse_secret_ref_candidates(trimmed)?;
        for (scope, key) in candidates {
            if let Some(val) = self.get_secret_raw_internal(&scope, &key, true, false)? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    pub(crate) fn resolve_secret_ref_with_policy(
        &self,
        secret_ref: &str,
        allow_interaction: bool,
    ) -> Result<Option<String>, DesktopHostError> {
        let trimmed = secret_ref.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(DesktopHostError::invalid_input(
                "凭据引用不能为空且不能包含控制字符",
                "Secret reference must be non-empty and contain no control characters",
            ));
        }

        let candidates = parse_secret_ref_candidates(trimmed)?;
        for (scope, key) in candidates {
            if let Some(val) = self.get_secret_raw_with_policy(&scope, &key, allow_interaction)? {
                return Ok(Some(val));
            }
        }

        Ok(None)
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, VaultState>, DesktopHostError> {
        self.inner.lock().map_err(|_| {
            DesktopHostError::internal(
                "凭据库内部锁已损坏",
                "Credential vault internal lock was poisoned",
            )
        })
    }

    fn vault_file_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_FILE_NAME)
    }

    fn vault_key_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_KEY_NAME)
    }

    fn vault_index_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_INDEX_NAME)
    }

    fn ensure_data_dir(&self) -> Result<(), DesktopHostError> {
        let existed = self.data_dir.exists();
        fs::create_dir_all(&self.data_dir).map_err(|err| {
            DesktopHostError::io(
                "无法创建凭据存储目录",
                "Failed to create credential data directory",
                err,
            )
        })?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.data_dir, fs::Permissions::from_mode(0o700)).map_err(
                |err| {
                    DesktopHostError::io(
                        "设置凭据存储目录权限失败",
                        "Failed to set credential data directory permissions",
                        err,
                    )
                },
            )?;
        }
        Ok(())
    }

    fn load_or_create_master_key(&self) -> Result<[u8; MASTER_KEY_LEN], DesktopHostError> {
        let key_path = self.vault_key_path();
        if key_path.exists() {
            return self.read_master_key(&key_path);
        }

        self.ensure_data_dir()?;
        let mut key = [0u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut key);
        write_atomic_restricted(&key_path, &key)?;
        Ok(key)
    }

    fn read_master_key(&self, key_path: &Path) -> Result<[u8; MASTER_KEY_LEN], DesktopHostError> {
        let bytes = fs::read(key_path).map_err(|err| {
            DesktopHostError::io(
                "读取本地加密主密钥失败",
                "Failed to read local vault master key",
                err,
            )
        })?;
        if bytes.len() != MASTER_KEY_LEN {
            return Err(DesktopHostError::new(
                "desktop.keyring_corrupted",
                "本地加密主密钥长度异常，凭据文件已拒绝解密",
                "Local vault master key has invalid length; refusing to decrypt",
            ));
        }
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    fn load_encrypted_store(&self) -> Result<SecretStoreMap, DesktopHostError> {
        let vault_path = self.vault_file_path();
        if !vault_path.exists() {
            return Ok(BTreeMap::new());
        }

        let key_path = self.vault_key_path();
        if !key_path.exists() {
            return Err(DesktopHostError::new(
                "desktop.keyring_corrupted",
                "缺少本地加密主密钥，无法解密凭据库",
                "Local vault master key is missing; cannot decrypt credential vault",
            ));
        }
        let key = self.read_master_key(&key_path)?;

        let raw = fs::read_to_string(&vault_path).map_err(|err| {
            DesktopHostError::io(
                "读取本地加密凭据文件失败",
                "Failed to read encrypted credential vault file",
                err,
            )
        })?;

        let envelope: EncryptedVaultEnvelope = serde_json::from_str(&raw).map_err(|_| {
            DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "本地加密凭据文件格式损坏，无法解析",
                "Encrypted credential vault file is malformed and cannot be parsed",
            )
        })?;

        if envelope.cipher != VAULT_CIPHER {
            return Err(DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "本地加密凭据文件声明了不受支持的加密算法",
                "Encrypted credential vault specifies an unsupported cipher",
            ));
        }

        let nonce_bytes = BASE64.decode(&envelope.nonce_b64).map_err(|_| {
            DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "本地加密凭据随机数编码损坏",
                "Encrypted credential vault nonce encoding is invalid",
            )
        })?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "本地加密凭据随机数长度无效",
                "Encrypted credential vault nonce has invalid length",
            ));
        }

        let ciphertext = BASE64.decode(&envelope.ciphertext_b64).map_err(|_| {
            DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "本地加密凭据密文编码损坏",
                "Encrypted credential vault ciphertext encoding is invalid",
            )
        })?;

        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| {
            DesktopHostError::internal(
                "初始化 AES-256-GCM 加密器失败",
                "Failed to initialize AES-256-GCM cipher",
            )
        })?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|_| {
            DesktopHostError::new(
                "desktop.keyring_decrypt_failed",
                "凭据密文校验失败，文件可能已被篡改或主密钥不匹配",
                "Credential vault decryption failed; ciphertext may be tampered or master key mismatched",
            )
        })?;

        serde_json::from_slice::<SecretStoreMap>(&plaintext).map_err(|_| {
            DesktopHostError::new(
                "desktop.keyring_corrupted",
                "解密后的凭据数据结构异常",
                "Decrypted credential vault payload is malformed",
            )
        })
    }

    fn save_encrypted_store(&self, store: &SecretStoreMap) -> Result<(), DesktopHostError> {
        self.ensure_data_dir()?;
        let key = self.load_or_create_master_key()?;
        let plaintext = serde_json::to_vec(store).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化凭据库失败：{err}"),
                format!("Failed to serialize credential vault: {err}"),
            )
        })?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| {
            DesktopHostError::internal(
                "初始化 AES-256-GCM 加密器失败",
                "Failed to initialize AES-256-GCM cipher",
            )
        })?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext.as_ref()).map_err(|_| {
            DesktopHostError::internal(
                "加密凭据库失败",
                "Failed to encrypt credential vault payload",
            )
        })?;

        let envelope = EncryptedVaultEnvelope {
            cipher: VAULT_CIPHER.to_string(),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
        };
        let mut encoded = serde_json::to_vec_pretty(&envelope).map_err(|err| {
            DesktopHostError::internal(
                format!("编码凭据密文信封失败：{err}"),
                format!("Failed to encode encrypted vault envelope: {err}"),
            )
        })?;
        encoded.push(b'\n');

        write_atomic_restricted(&self.vault_file_path(), &encoded)
    }

    fn save_key_index(&self, index: &VaultKeyIndex) -> Result<(), DesktopHostError> {
        self.ensure_data_dir()?;
        let mut encoded = serde_json::to_vec_pretty(index).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化凭据键名索引失败：{err}"),
                format!("Failed to serialize credential key index: {err}"),
            )
        })?;
        encoded.push(b'\n');
        write_atomic_restricted(&self.vault_index_path(), &encoded)
    }
}

#[async_trait::async_trait]
impl SecretProvider for KeyringVault {
    async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
        // Fast path: resolve purely from session cache without spawning a blocking thread.
        {
            let trimmed = secret_ref.trim();
            if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
                if let Ok(candidates) = parse_secret_ref_candidates(trimmed) {
                    if let Ok(guard) = self.inner.lock() {
                        let mut all_cached = true;
                        let fallback_file_exists = self.vault_file_path().exists();
                        for (scope, key) in &candidates {
                            let slot = (scope.clone(), key.clone());
                            if let Some(Some(val)) = guard.os_cache.get(&slot) {
                                return Ok(Some(val.clone()));
                            }
                            let os_known_miss_or_empty = match self.mode {
                                KeyringBackendMode::EncryptedFileOnly => true,
                                KeyringBackendMode::OsWithEncryptedFallback => {
                                    matches!(guard.os_cache.get(&slot), Some(None))
                                        || guard.os_pending_auth.contains(&slot)
                                }
                            };
                            if !(os_known_miss_or_empty && !fallback_file_exists) {
                                all_cached = false;
                                break;
                            }
                        }
                        if all_cached {
                            return Ok(None);
                        }
                    }
                }
            }
        }

        match self.mode {
            KeyringBackendMode::EncryptedFileOnly => self
                .resolve_secret_ref_passive(secret_ref)
                .map_err(BilingualError::from),
            KeyringBackendMode::OsWithEncryptedFallback => {
                // If all candidates are marked pending-auth and fallback file does not exist, return None immediately
                // without even spawning a thread (passive lookups never prompt for pending-auth slots).
                {
                    if let Ok(candidates) = parse_secret_ref_candidates(secret_ref.trim()) {
                        if !candidates.is_empty() {
                            if let Ok(guard) = self.inner.lock() {
                                let fb_exists = self.vault_file_path().exists();
                                let all_skippable = !fb_exists
                                    && candidates.iter().all(|(s, k)| {
                                        let slot = (s.clone(), k.clone());
                                        guard.os_cache.get(&slot).is_some_and(|v| v.is_none())
                                            || guard.os_pending_auth.contains(&slot)
                                    });
                                if all_skippable {
                                    return Ok(None);
                                }
                            }
                        }
                    }
                }
                let vault = self.clone();
                let owned_ref = secret_ref.to_string();
                tokio::task::spawn_blocking(move || vault.resolve_secret_ref_passive(&owned_ref))
                    .await
                    .map_err(|err| {
                        BilingualError::new(
                            "desktop.keyring_task_failed",
                            format!("读取系统凭据任务异常中断：{err}"),
                            format!("Blocking credential lookup task failed: {err}"),
                        )
                    })?
                    .map_err(BilingualError::from)
            }
        }
    }
}


fn is_keychain_auth_denied_error(err: &keyring::Error) -> bool {
    if err_is_user_canceled(err) || err_is_auth_failed(err) || err_is_interaction_not_allowed(err) {
        return true;
    }
    matches!(err, keyring::Error::NoStorageAccess(_))
}

fn keyring_os_code(err: &keyring::Error) -> Option<i32> {
    let boxed: &dyn std::error::Error = match err {
        keyring::Error::PlatformFailure(e) | keyring::Error::NoStorageAccess(e) => e.as_ref(),
        _ => return None,
    };
    boxed
        .downcast_ref::<security_framework::base::Error>()
        .map(|e| e.code())
}

fn err_is_user_canceled(err: &keyring::Error) -> bool {
    keyring_os_code(err) == Some(-128) || format!("{err}").to_lowercase().contains("cancel")
}

fn err_is_auth_failed(err: &keyring::Error) -> bool {
    matches!(keyring_os_code(err), Some(-25293))
}

fn err_is_interaction_not_allowed(err: &keyring::Error) -> bool {
    matches!(keyring_os_code(err), Some(-25308))
}

fn keyring_error_detail(err: &keyring::Error) -> String {
    match keyring_os_code(err) {
        Some(-128) => "已取消".to_string(),
        Some(-25293) => "已拒绝".to_string(),
        Some(-25308) => "当前不允许交互授权".to_string(),
        _ => {
            let s = err.to_string();
            if s.contains("cancel") || s.contains("Canceled") {
                "已取消".to_string()
            } else if s.to_lowercase().contains("denied") || s.contains("PermissionDenied") || s.to_lowercase().contains("declined") {
                "已拒绝".to_string()
            } else {
                sanitize_detail(&s)
            }
        }
    }
}

fn sanitize_detail(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    cleaned
}

fn validate_scope_and_key(scope: &str, key: &str) -> Result<(), DesktopHostError> {
    validate_component("scope", scope)?;
    validate_component("key", key)?;
    Ok(())
}

fn validate_component(label: &str, value: &str) -> Result<(), DesktopHostError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(DesktopHostError::invalid_input(
            format!("凭据 `{label}` 不能为空且不能包含控制字符"),
            format!("Credential `{label}` must be non-empty and contain no control characters"),
        ));
    }
    Ok(())
}

fn remove_from_store(store: &mut SecretStoreMap, scope: &str, key: &str) -> bool {
    let mut removed = false;
    if let Some(bucket) = store.get_mut(scope) {
        removed = bucket.remove(key).is_some();
        if bucket.is_empty() {
            store.remove(scope);
        }
    }
    removed
}

fn remove_file_if_exists(path: &Path) -> Result<(), DesktopHostError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(DesktopHostError::io(
            "删除空的加密凭据文件失败",
            "Failed to remove empty encrypted credential file",
            err,
        )),
    }
}

fn invalid_secret_ref(secret_ref: &str) -> DesktopHostError {
    DesktopHostError::invalid_input(
        format!("凭据引用 `{secret_ref}` 格式无效，不能包含空段、尾部斜杠或路径穿越段"),
        format!(
            "Invalid secret reference `{secret_ref}`: empty segments, trailing slashes, and traversal segments are forbidden"
        ),
    )
}

fn validate_slash_segments<'a>(
    raw: &'a str,
    full_ref: &str,
) -> Result<Vec<&'a str>, DesktopHostError> {
    if raw.is_empty() {
        return Err(invalid_secret_ref(full_ref));
    }
    let segments: Vec<&str> = raw.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.trim().is_empty() || *seg == "." || *seg == "..")
    {
        return Err(invalid_secret_ref(full_ref));
    }
    Ok(segments)
}

fn parse_secret_ref_candidates(
    secret_ref: &str,
) -> Result<Vec<(String, String)>, DesktopHostError> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut push_unique = |scope: String, key: String| {
        if !scope.trim().is_empty()
            && !key.trim().is_empty()
            && !candidates.iter().any(|(s, k)| s == &scope && k == &key)
        {
            candidates.push((scope, key));
        }
    };

    if let Some(rest) = secret_ref.strip_prefix("keychain://") {
        let Some(path_part) = rest.strip_prefix("simmock/") else {
            return Err(invalid_secret_ref(secret_ref));
        };
        let parts = validate_slash_segments(path_part, secret_ref)?;
        if parts.len() < 2 {
            return Err(invalid_secret_ref(secret_ref));
        }
        let key = parts[parts.len() - 1];
        let scope = parts[..parts.len() - 1].join("/");
        push_unique(scope, key.to_string());
        push_unique("refs".to_string(), secret_ref.to_string());
        return Ok(candidates);
    }

    if let Some(rest) = secret_ref.strip_prefix("env://") {
        let parts = validate_slash_segments(rest, secret_ref)?;
        if parts.len() < 3 {
            return Err(invalid_secret_ref(secret_ref));
        }
        let key = parts[parts.len() - 1];
        let env = parts[parts.len() - 2];
        let project = parts[..parts.len() - 2].join("/");
        push_unique(format!("env:{project}:{env}"), key.to_string());
        push_unique(format!("simmock:{project}:{env}"), key.to_string());
        push_unique(format!("{project}/{env}"), key.to_string());
        push_unique("refs".to_string(), secret_ref.to_string());
        return Ok(candidates);
    }

    if secret_ref.contains("://") {
        return Err(invalid_secret_ref(secret_ref));
    }

    if secret_ref.contains('/') {
        let parts = validate_slash_segments(secret_ref, secret_ref)?;
        if parts.len() < 2 {
            return Err(invalid_secret_ref(secret_ref));
        }
        let key = parts[parts.len() - 1];
        let scope = parts[..parts.len() - 1].join("/");
        push_unique(scope, key.to_string());
        push_unique("refs".to_string(), secret_ref.to_string());
        return Ok(candidates);
    }

    if secret_ref.contains(':') {
        let parts: Vec<&str> = secret_ref.split(':').collect();
        if parts.len() < 2
            || parts
                .iter()
                .any(|seg| seg.trim().is_empty() || *seg == "." || *seg == "..")
        {
            return Err(invalid_secret_ref(secret_ref));
        }
        let key = parts[parts.len() - 1];
        let scope = parts[..parts.len() - 1].join(":");
        push_unique(scope, key.to_string());
        push_unique("refs".to_string(), secret_ref.to_string());
        return Ok(candidates);
    }

    if secret_ref == "." || secret_ref == ".." {
        return Err(invalid_secret_ref(secret_ref));
    }
    push_unique("refs".to_string(), secret_ref.to_string());
    Ok(candidates)
}

fn load_key_index(path: &Path) -> Option<VaultKeyIndex> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<VaultKeyIndex>(&raw).ok()
}

fn write_atomic_restricted(target: &Path, content: &[u8]) -> Result<(), DesktopHostError> {
    let parent = target.parent().ok_or_else(|| {
        DesktopHostError::internal(
            "凭据文件路径缺少父目录",
            "Credential file path is missing a parent directory",
        )
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        fs::rename(&tmp_path, target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(DesktopHostError::io(
            "写入本地凭据文件失败",
            "Failed to write local credential file",
            err,
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn encrypted_fallback_roundtrip_persists_across_reloads() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());
        assert!(vault.is_fallback_active());

        let stored_in_os = vault
            .set_secret("checkout-core", "ds-orders-mysql", "s3cr3t-db-pass")
            .expect("set secret");
        assert!(!stored_in_os);
        assert!(vault.has_secret("checkout-core", "ds-orders-mysql"));
        assert_eq!(
            vault.list_secret_keys("checkout-core"),
            vec!["ds-orders-mysql".to_string()]
        );

        // Reload a fresh KeyringVault instance from the same data_dir.
        let reloaded = KeyringVault::encrypted_only(dir.path().to_path_buf());
        assert!(reloaded.has_secret("checkout-core", "ds-orders-mysql"));
        assert_eq!(
            reloaded.list_secret_keys("checkout-core"),
            vec!["ds-orders-mysql".to_string()]
        );
        assert_eq!(
            reloaded
                .get_secret_raw("checkout-core", "ds-orders-mysql")
                .expect("read secret"),
            Some("s3cr3t-db-pass".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn vault_key_and_encrypted_file_enforce_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("tempdir");
        let nested_dir = dir.path().join("vault-data");
        let vault = KeyringVault::encrypted_only(nested_dir.clone());
        vault
            .set_secret("proj", "API_TOKEN", "top-secret-token")
            .expect("set secret");

        let dir_mode = fs::metadata(&nested_dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(nested_dir.join(VAULT_KEY_NAME))
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        let enc_mode = fs::metadata(nested_dir.join(VAULT_FILE_NAME))
            .expect("enc metadata")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(dir_mode, 0o700);
        assert_eq!(key_mode, 0o600);
        assert_eq!(enc_mode, 0o600);
    }

    #[test]
    fn vault_index_and_encrypted_envelope_contain_zero_plaintext_secrets() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());
        let secret_val = "smp_ultra_secret_plaintext_987654321";
        vault
            .set_secret("sync-scope", "SERVER_TOKEN", secret_val)
            .expect("set secret");

        let index_raw =
            fs::read_to_string(dir.path().join(VAULT_INDEX_NAME)).expect("read index");
        assert!(!index_raw.contains(secret_val));
        assert!(index_raw.contains("SERVER_TOKEN"));

        let enc_raw = fs::read_to_string(dir.path().join(VAULT_FILE_NAME)).expect("read vault");
        assert!(!enc_raw.contains(secret_val));
        assert!(enc_raw.contains("\"aes-256-gcm\""));
    }

    #[test]
    fn ciphertext_tampering_is_rejected_with_bilingual_error() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());
        vault
            .set_secret("proj", "DB_PASS", "real-password")
            .expect("set secret");

        let enc_path = dir.path().join(VAULT_FILE_NAME);
        let mut envelope: EncryptedVaultEnvelope =
            serde_json::from_str(&fs::read_to_string(&enc_path).expect("read"))
                .expect("parse envelope");
        let mut bytes = BASE64
            .decode(&envelope.ciphertext_b64)
            .expect("decode ciphertext");
        bytes[0] ^= 0xFF;
        envelope.ciphertext_b64 = BASE64.encode(bytes);
        fs::write(
            &enc_path,
            serde_json::to_vec_pretty(&envelope).expect("encode"),
        )
        .expect("write tampered");

        let err = vault
            .get_secret_raw("proj", "DB_PASS")
            .expect_err("tampered ciphertext must fail");
        assert_eq!(err.code, "desktop.keyring_decrypt_failed");
        assert!(err.message_en.is_ascii());
    }

    #[tokio::test]
    async fn secret_provider_resolves_keychain_env_and_delimited_refs() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());

        vault
            .set_secret("checkout-core", "ds-orders-mysql", "mysql-pass")
            .expect("set keychain ref");
        vault
            .set_secret(
                "refs",
                "keychain://simmock/direct/exact-ref",
                "exact-ref-pass",
            )
            .expect("set exact ref");
        vault
            .set_secret("env:checkout-core:dev", "API_KEY", "dev-api-key")
            .expect("set env ref");
        vault
            .set_secret("simmock:billing:prod", "SIGNING_KEY", "prod-signing-key")
            .expect("set simmock fallback env ref");
        vault
            .set_secret("custom-scope", "CUSTOM_TOKEN", "tok-123")
            .expect("set custom scope");

        assert_eq!(
            vault
                .require_secret("keychain://simmock/checkout-core/ds-orders-mysql")
                .await
                .expect("resolve keychain ref"),
            "mysql-pass"
        );
        assert_eq!(
            vault
                .require_secret("keychain://simmock/direct/exact-ref")
                .await
                .expect("resolve exact ref fallback"),
            "exact-ref-pass"
        );
        assert_eq!(
            vault
                .require_secret("env://checkout-core/dev/API_KEY")
                .await
                .expect("resolve env ref"),
            "dev-api-key"
        );
        assert_eq!(
            vault
                .require_secret("env://billing/prod/SIGNING_KEY")
                .await
                .expect("resolve simmock env fallback"),
            "prod-signing-key"
        );
        assert_eq!(
            vault
                .get_secret("custom-scope/CUSTOM_TOKEN")
                .await
                .expect("resolve slash ref"),
            Some("tok-123".to_string())
        );
        assert_eq!(
            vault
                .get_secret("custom-scope:CUSTOM_TOKEN")
                .await
                .expect("resolve colon ref"),
            Some("tok-123".to_string())
        );

        let missing = vault
            .require_secret("keychain://simmock/checkout-core/missing-key")
            .await
            .expect_err("missing secret must error");
        assert_eq!(missing.code, "runner.secret_not_found");
    }

    #[test]
    fn delete_secret_clears_store_and_persisted_index() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());
        vault
            .set_secret("simmock:demo:dev", "API_KEY", "secret-val")
            .expect("set");
        assert!(vault.has_secret("simmock:demo:dev", "API_KEY"));

        vault
            .delete_secret("simmock:demo:dev", "API_KEY")
            .expect("delete");
        assert!(!vault.has_secret("simmock:demo:dev", "API_KEY"));
        assert!(vault.list_secret_keys("simmock:demo:dev").is_empty());
        assert!(!dir.path().join(VAULT_FILE_NAME).exists());
        assert_eq!(
            vault
                .get_secret_raw("simmock:demo:dev", "API_KEY")
                .expect("read after delete"),
            None
        );

        let reloaded = KeyringVault::encrypted_only(dir.path().to_path_buf());
        assert!(reloaded.list_secret_keys("simmock:demo:dev").is_empty());
        assert_eq!(
            reloaded
                .get_secret_raw("simmock:demo:dev", "API_KEY")
                .expect("read after reload"),
            None
        );
    }

    #[test]
    fn rejects_malformed_secret_refs_consistently() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());

        for malformed in [
            "",
            "   ",
            "keychain://simmock/",
            "keychain://simmock/only-one",
            "keychain://simmock/checkout-core/ds-orders-mysql/",
            "keychain://simmock/checkout-core//ds-orders-mysql",
            "keychain://simmock/../escape/key",
            "keychain://other/scope/key",
            "env://",
            "env://proj",
            "env://proj/only-two",
            "env://proj/dev/API_KEY/",
            "env://proj//dev/API_KEY",
            "env://proj/../API_KEY",
            "unknown://a/b",
            "scope/",
            "/key",
            "scope//key",
            "../key",
            "scope/..",
            "scope:",
            ":key",
            "scope::key",
            "..",
            ".",
        ] {
            let err = vault
                .resolve_secret_ref(malformed)
                .expect_err(&format!("malformed ref `{malformed}` must be rejected"));
            assert_eq!(
                err.code, "desktop.invalid_input",
                "unexpected code for `{malformed}`: {err}"
            );
        }
    }

    #[test]
    fn rejects_empty_or_control_char_scope_and_key() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());

        for (scope, key) in [
            ("", "KEY"),
            ("   ", "KEY"),
            ("scope", ""),
            ("scope", "   "),
            ("bad\0scope", "KEY"),
            ("scope", "bad\nkey"),
        ] {
            let err = vault
                .set_secret(scope, key, "val")
                .expect_err("invalid input must fail");
            assert_eq!(err.code, "desktop.invalid_input");
        }
    }

    #[test]
    fn service_prefix_uses_mengdeck_and_slot_helpers_match_spec() {
        assert_eq!(SERVICE_PREFIX, "dev.mengdeck.desktop");
        assert_eq!(
            server_profile_secret_ref("prof-1").expect("ref"),
            "server-profile/prof-1"
        );
        assert_eq!(
            server_profile_slot("prof-1").expect("profile slot"),
            ("server-profile".to_string(), "prof-1".to_string())
        );
        assert_eq!(
            bank_set_slot("global", "API_TOKEN").expect("bank set slot"),
            ("bank-set/global".to_string(), "API_TOKEN".to_string())
        );
        assert_eq!(
            bank_ds_slot("orders-pg").expect("bank ds slot"),
            ("bank-ds/orders-pg".to_string(), "password".to_string())
        );
        assert_eq!(
            env_slot("staging", "SECRET_KEY").expect("env slot"),
            ("env/staging".to_string(), "SECRET_KEY".to_string())
        );
    }
    struct FakeKeychain {
        entries: std::sync::Mutex<BTreeMap<(String, String), String>>,
        get_calls: std::sync::atomic::AtomicUsize,
        interactive_get_calls: std::sync::atomic::AtomicUsize,
        deny_access: std::sync::atomic::AtomicBool,
        deny_noninteractive_only: std::sync::atomic::AtomicBool,
        deny_next_interactive_once: std::sync::atomic::AtomicBool,
        get_delay_ms: u64,
    }

    impl FakeKeychain {
        fn new() -> Self {
            Self {
                entries: std::sync::Mutex::new(BTreeMap::new()),
                get_calls: std::sync::atomic::AtomicUsize::new(0),
                interactive_get_calls: std::sync::atomic::AtomicUsize::new(0),
                deny_access: std::sync::atomic::AtomicBool::new(false),
                deny_noninteractive_only: std::sync::atomic::AtomicBool::new(false),
                deny_next_interactive_once: std::sync::atomic::AtomicBool::new(false),
                get_delay_ms: 0,
            }
        }

        fn with_delay(mut self, ms: u64) -> Self {
            self.get_delay_ms = ms;
            self
        }

        fn seed(&self, service: &str, key: &str, value: &str) {
            self.entries
                .lock()
                .unwrap()
                .insert((service.to_string(), key.to_string()), value.to_string());
        }

        fn get_calls(&self) -> usize {
            self.get_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn interactive_get_calls(&self) -> usize {
            self.interactive_get_calls
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl OsKeychainBackend for FakeKeychain {
        fn get_password(
            &self,
            service: &str,
            key: &str,
            allow_interaction: bool,
        ) -> keyring::Result<String> {
            self.get_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if allow_interaction {
                self.interactive_get_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if self.get_delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(self.get_delay_ms));
            }
            if self.deny_access.load(std::sync::atomic::Ordering::SeqCst)
                || (!allow_interaction && self.deny_noninteractive_only.load(std::sync::atomic::Ordering::SeqCst))
            {
                return Err(keyring::Error::NoStorageAccess(Box::new(
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "user denied"),
                )));
            }
            if allow_interaction
                && self
                    .deny_next_interactive_once
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(keyring::Error::PlatformFailure(Box::new(
                    std::io::Error::new(std::io::ErrorKind::Interrupted, "errSecUserCanceled"),
                )));
            }
            self.entries
                .lock()
                .unwrap()
                .get(&(service.to_string(), key.to_string()))
                .cloned()
                .ok_or(keyring::Error::NoEntry)
        }

        fn set_password(&self, service: &str, key: &str, value: &str) -> keyring::Result<()> {
            self.entries
                .lock()
                .unwrap()
                .insert((service.to_string(), key.to_string()), value.to_string());
            Ok(())
        }

        fn delete_password(&self, service: &str, key: &str) -> keyring::Result<()> {
            self.entries
                .lock()
                .unwrap()
                .remove(&(service.to_string(), key.to_string()));
            Ok(())
        }
    }

    #[test]
    fn os_keychain_secret_is_fetched_only_once_per_session() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "smu_token_once");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        for _ in 0..10 {
            let val = vault
                .resolve_secret_ref("server-profile/p1")
                .unwrap()
                .unwrap();
            assert_eq!(val, "smu_token_once");
        }
        assert_eq!(
            fake.get_calls(),
            1,
            "repeated resolves must hit memory cache instead of OS keychain"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_secret_lookups_coalesce_to_single_os_read() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new().with_delay(50));
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "smu_concurrent");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        let mut handles = Vec::new();
        for _ in 0..8 {
            let v = vault.clone();
            handles.push(tokio::spawn(async move {
                v.resolve_secret_ref("server-profile/p1").unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap(), Some("smu_concurrent".to_string()));
        }
        assert_eq!(
            fake.get_calls(),
            1,
            "concurrent lookups must share one in-flight OS keychain read"
        );
    }

    #[test]
    fn non_interactive_denial_never_prompts_and_never_poisons_fallback_state() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.deny_access.store(true, std::sync::atomic::Ordering::SeqCst);
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        // Background (non-interactive) lookups must never prompt and must quietly return None.
        assert_eq!(
            vault.resolve_secret_ref_with_policy("server-profile/missing", false).unwrap(),
            None
        );
        assert_eq!(fake.interactive_get_calls(), 0);
        for scope_key in [
            ("env/dev", "API_KEY"),
            ("bank-set/global", "TOKEN"),
            ("bank-ds/pg", "password"),
            ("refs", "custom-ref"),
        ] {
            assert_eq!(
                vault.get_secret_raw_with_policy(scope_key.0, scope_key.1, false).unwrap(),
                None
            );
        }
        assert_eq!(
            fake.interactive_get_calls(),
            0,
            "non-interactive lookups must never trigger an interactive keychain prompt"
        );
        assert!(!vault.is_fallback_active());

        // Interactive lookups that the user denies return a clear bilingual error and do NOT fall through
        // to other candidates (so one click never pops multiple keychain dialogs).
        let err = vault.resolve_secret_ref("server-profile/missing").unwrap_err();
        assert_eq!(err.code, "desktop.keyring_access_denied");
        assert!(!vault.is_fallback_active());
    }

    #[test]
    fn multi_candidate_ref_stops_probing_os_after_first_denial() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.deny_access.store(true, std::sync::atomic::Ordering::SeqCst);
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        let err = vault
            .resolve_secret_ref("env://checkout/dev/API_KEY")
            .expect_err("interactive denial must surface explicit error");
        assert_eq!(err.code, "desktop.keyring_access_denied");
        assert_eq!(
            fake.get_calls(),
            1,
            "candidate fallback list must stop immediately after first interactive denial"
        );
        assert_eq!(fake.interactive_get_calls(), 1);
    }

    #[test]
    fn missing_secret_is_negative_cached_and_set_recovers_cleanly() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "old-token");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        assert_eq!(vault.resolve_secret_ref("server-profile/never-set").unwrap(), None);
        let calls_after_first_miss = fake.get_calls();
        assert!(calls_after_first_miss >= 1);
        for _ in 0..5 {
            assert_eq!(vault.resolve_secret_ref("server-profile/never-set").unwrap(), None);
        }
        assert_eq!(
            fake.get_calls(),
            calls_after_first_miss,
            "missing secret candidates must be negative cached"
        );

        fake.deny_access.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = vault.resolve_secret_ref("server-profile/p1").unwrap_err();
        assert_eq!(err.code, "desktop.keyring_access_denied");

        let saved = vault.set_server_profile_token("p1", "fresh-token").unwrap();
        assert_eq!(saved, "server-profile/p1");
        assert!(!vault.is_fallback_active());
        let calls_before_read = fake.get_calls();
        assert_eq!(
            vault.resolve_secret_ref("server-profile/p1").unwrap(),
            Some("fresh-token".to_string())
        );
        assert_eq!(fake.get_calls(), calls_before_read, "write-through populates cache without OS re-read");
    }

    #[test]
    fn has_secret_and_cache_hits_do_not_block_while_keychain_prompt_is_open() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new().with_delay(300));
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );
        fake.get_calls.store(0, std::sync::atomic::Ordering::SeqCst);
        // Register index + cache via set_secret, then clear cache for p1 to simulate cold OS entry.
        vault.set_secret("server-profile", "p2", "tok2").unwrap();
        vault.set_secret("server-profile", "p1", "tok1").unwrap();
        {
            let mut guard = vault.lock_state().unwrap();
            guard.os_cache.remove(&("server-profile".to_string(), "p1".to_string()));
        }
        fake.get_calls.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            vault.get_secret_raw("server-profile", "p2").unwrap(),
            Some("tok2".to_string())
        );

        let v2 = vault.clone();
        let reader = std::thread::spawn(move || v2.get_secret_raw("server-profile", "p1").unwrap());
        std::thread::sleep(std::time::Duration::from_millis(50));

        let start = std::time::Instant::now();
        assert!(vault.has_secret("server-profile", "p2"));
        assert_eq!(
            vault.get_secret_raw("server-profile", "p2").unwrap(),
            Some("tok2".to_string())
        );
        assert!(
            start.elapsed() < std::time::Duration::from_millis(120),
            "cached reads and index queries must not block behind a pending keychain dialog"
        );
        assert_eq!(reader.join().unwrap(), Some("tok1".to_string()));
    }

    #[test]
    fn logout_during_slow_keychain_read_prevents_stale_token_resurrection() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new().with_delay(300));
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "tok-before-logout");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        let v2 = vault.clone();
        let reader = std::thread::spawn(move || v2.get_secret_raw("server-profile", "p1").unwrap());
        std::thread::sleep(std::time::Duration::from_millis(50));

        // User logs out while OS read is still pending.
        vault.delete_server_profile_token("p1").unwrap();

        // join() ensures the in-flight reader finished BEFORE delete_secret completed (since delete
        // takes the OS I/O lock after the reader). Subsequent reads must see the tombstone, never stale token.
        let _ = reader.join().unwrap();
        assert_eq!(
            vault.get_secret_raw("server-profile", "p1").unwrap(),
            None,
            "deleted token must remain evicted from cache after logout completes"
        );
    }
    #[test]
    fn non_interactive_background_miss_does_not_block_later_user_authorized_read() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "tok-noninteractive");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        // Simulate non-interactive backend behavior when ACL would prompt:
        // FakeKeychain tracks allow_interaction; enforce non-interactive errors via deny_noninteractive flag.
        fake.deny_noninteractive_only.store(true, std::sync::atomic::Ordering::SeqCst);

        let val_noninteractive = vault
            .resolve_secret_ref_with_policy("server-profile/p1", false)
            .unwrap();
        assert_eq!(
            val_noninteractive, None,
            "non-interactive lookup must return None without prompting"
        );
        assert_eq!(
            fake.interactive_get_calls(),
            0,
            "non-interactive lookup must never allow interaction"
        );

        // User explicitly triggers interactive action (clicks Refresh): must be allowed to read & cache!
        let val_interactive = vault
            .resolve_secret_ref_with_policy("server-profile/p1", true)
            .unwrap();
        assert_eq!(val_interactive, Some("tok-noninteractive".to_string()));
        assert_eq!(fake.interactive_get_calls(), 1);

        // Subsequent auto refreshes (even non-interactive) must hit memory cache, zero OS calls.
        for _ in 0..5 {
            assert_eq!(
                vault.resolve_secret_ref_with_policy("server-profile/p1", false).unwrap(),
                Some("tok-noninteractive".to_string())
            );
        }
        assert_eq!(fake.interactive_get_calls(), 1, "cached reads must not touch OS keychain");
    }
    #[test]
    fn interactive_denial_returns_dedicated_error_and_allows_user_retry() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.seed("dev.mengdeck.desktop:server-profile", "p1", "real-server-token");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        // User clicks Refresh and presses Deny/Cancel once:
        fake.deny_next_interactive_once
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let denied_err = vault
            .resolve_server_profile_token_for_user("p1", true)
            .expect_err("user denial must surface explicit bilingual error, not Ok(None)");
        assert_eq!(denied_err.code, "desktop.keyring_access_denied");
        assert!(denied_err.message_zh.contains("拒绝") || denied_err.message_zh.contains("取消"));
        assert!(denied_err.message_en.to_lowercase().contains("denied") || denied_err.message_en.to_lowercase().contains("cancel"));
        assert!(!vault.is_fallback_active(), "denial must NOT mark encrypted fallback as active");

        // Non-interactive auto refresh in between must NOT prompt and must NOT hard-fail with denial:
        let auto_res = vault.resolve_server_profile_token_for_user("p1", false);
        assert_eq!(auto_res.unwrap(), None, "non-interactive auto lookup when uncached returns None without prompting");
        assert_eq!(fake.interactive_get_calls(), 1, "auto non-interactive lookup must not trigger any interactive prompt");

        // User retries by clicking again -> OS prompt is allowed again and succeeds!
        let retried = vault
            .resolve_server_profile_token_for_user("p1", true)
            .expect("retry after denial must succeed");
        assert_eq!(retried.as_deref(), Some("real-server-token"));
        assert_eq!(fake.interactive_get_calls(), 2);

        // Once cached in memory, subsequent auto or manual calls never touch OS keychain again.
        for _ in 0..5 {
            assert_eq!(
                vault.resolve_server_profile_token_for_user("p1", false).unwrap(),
                Some("real-server-token".to_string())
            );
        }
        assert_eq!(fake.interactive_get_calls(), 2);
    }
    #[test]
    fn passive_lookups_throttled_after_denial_but_manual_user_retry_bypasses_cooldown() {
        let dir = TempDir::new().unwrap();
        let fake = Arc::new(FakeKeychain::new());
        fake.seed("dev.mengdeck.desktop:bank-set/global", "API_KEY", "secret-val");
        fake.seed("dev.mengdeck.desktop:refs", "bank-set/global/API_KEY", "fallback-ref-val");
        let vault = KeyringVault::with_os_backend(
            dir.path().to_path_buf(),
            KeyringBackendMode::OsWithEncryptedFallback,
            fake.clone(),
        );

        // 1. Passive runtime lookup (e.g. Mock gateway step) gets denied by user:
        fake.deny_next_interactive_once.store(true, std::sync::atomic::Ordering::SeqCst);
        let err1 = vault
            .resolve_secret_ref_passive("keychain://simmock/bank-set/global/API_KEY")
            .unwrap_err();
        assert_eq!(err1.code, "desktop.keyring_access_denied");
        assert_eq!(
            fake.get_calls(),
            1,
            "after passive denial, must NOT keep probing fallback candidate `refs` and trigger a 2nd prompt"
        );

        // 2. Within cooldown, passive lookups return explicit cooldown notice with ZERO OS calls:
        for _ in 0..10 {
            let err_n = vault
                .resolve_secret_ref_passive("keychain://simmock/bank-set/global/API_KEY")
                .unwrap_err();
            assert_eq!(err_n.code, "desktop.keyring_access_denied");
        }
        assert_eq!(fake.get_calls(), 1, "cooldown window must suppress passive OS keychain calls");

        // 3. Explicit manual user refresh bypasses cooldown immediately:
        let manual = vault
            .resolve_secret_ref_with_policy("keychain://simmock/bank-set/global/API_KEY", true)
            .unwrap();
        assert_eq!(manual.as_deref(), Some("secret-val"));
        assert_eq!(fake.get_calls(), 2);

        // 4. After success, cache serves everything without OS access:
        assert_eq!(
            vault.resolve_secret_ref_passive("keychain://simmock/bank-set/global/API_KEY").unwrap(),
            Some("secret-val".to_string())
        );
        assert_eq!(fake.get_calls(), 2);
    }
}
