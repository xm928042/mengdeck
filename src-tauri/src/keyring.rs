//! Dual-layer credential vault backed by OS keychain with AES-256-GCM encrypted file fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
/// Account name for the single OS keychain master key encrypting `vault-os.enc`.
pub const OS_MASTER_KEY_ACCOUNT: &str = "vault-master-key";

/// Structured Keychain slot descriptor used by `secret_set_slot` / `secret_has_slot` /
/// `secret_delete_slot` to avoid ad-hoc caller-constructed scope strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretSlotDescriptor {
    Env {
        domain: String,
        #[serde(default)]
        project_code: Option<String>,
        env_slug: String,
        var_key: String,
    },
    BankSet {
        domain: String,
        #[serde(default)]
        project_code: Option<String>,
        set_slug: String,
        var_key: String,
    },
    Datasource {
        domain: String,
        #[serde(default)]
        project_code: Option<String>,
        datasource_key: String,
    },
    ServerProfile {
        profile_id: String,
    },
}

impl SecretSlotDescriptor {
    /// Returns the canonical `simmock-protocol` secret reference for this slot.
    pub fn canonical_ref(&self) -> Result<String, DesktopHostError> {
        match self {
            Self::Env {
                domain,
                project_code,
                env_slug,
                var_key,
            } => {
                let d = validate_domain_name(domain)?;
                let code = validate_optional_project_code(&d, project_code.as_deref())?;
                let env = validate_slot_segment("env_slug", env_slug)?;
                let key = validate_slot_segment("var_key", var_key)?;
                Ok(simmock_protocol::env_secret_ref(&d, code.as_deref(), &env, &key))
            }
            Self::BankSet {
                domain,
                project_code,
                set_slug,
                var_key,
            } => {
                let d = validate_domain_name(domain)?;
                let code = validate_optional_project_code(&d, project_code.as_deref())?;
                let set = validate_slot_segment("set_slug", set_slug)?;
                let key = validate_slot_segment("var_key", var_key)?;
                Ok(simmock_protocol::bank_set_secret_ref(
                    &d,
                    code.as_deref(),
                    &set,
                    &key,
                ))
            }
            Self::Datasource {
                domain,
                project_code,
                datasource_key,
            } => {
                let d = validate_domain_name(domain)?;
                let code = validate_optional_project_code(&d, project_code.as_deref())?;
                let ds = validate_slot_segment("datasource_key", datasource_key)?;
                Ok(simmock_protocol::datasource_secret_ref(&d, code.as_deref(), &ds))
            }
            Self::ServerProfile { profile_id } => server_profile_secret_ref(profile_id),
        }
    }

    /// Maps this descriptor to its canonical `(scope, key)` OS Keychain slot.
    pub fn to_slot(&self) -> Result<(String, String), DesktopHostError> {
        let canonical = self.canonical_ref()?;
        canonical_ref_to_slot(&canonical)
    }
}

fn validate_domain_name(raw: &str) -> Result<String, DesktopHostError> {
    let lower = raw.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "personal" | "project") {
        Ok(lower)
    } else {
        Err(DesktopHostError::invalid_input(
            format!("非法的凭据域 `{raw}`：仅支持 `personal` 或 `project`"),
            format!("Invalid credential domain `{raw}`: expected `personal` or `project`"),
        ))
    }
}

fn validate_optional_project_code(
    domain: &str,
    project_code: Option<&str>,
) -> Result<Option<String>, DesktopHostError> {
    if domain == "personal" {
        return Ok(None);
    }
    let Some(raw) = project_code.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(DesktopHostError::invalid_input(
            "项目域凭据槽位必须提供 `project_code`",
            "Project-domain credential slot requires `project_code`",
        ));
    };
    Ok(Some(validate_slot_segment("project_code", raw)?))
}

/// Returns `true` if `scope` targets the reserved `server-profile` credential namespace.
#[must_use]
pub fn is_reserved_server_profile_scope(scope: &str) -> bool {
    let lower = scope.trim().to_ascii_lowercase();
    lower == "server-profile"
        || lower.starts_with("server-profile/")
        || lower.starts_with("server-profile:")
}

/// Returns the canonical Keychain secret reference (`server-profile/<id>`) for a server profile.
pub fn server_profile_secret_ref(profile_id: &str) -> Result<String, DesktopHostError> {
    let id = validate_slot_segment("profile_id", profile_id)?;
    Ok(simmock_protocol::server_profile_secret_ref(&id))
}

/// Returns the canonical `(scope, key)` Keychain slot `("server-profile/<id>", "token")`.
pub fn server_profile_slot(profile_id: &str) -> Result<(String, String), DesktopHostError> {
    let id = validate_slot_segment("profile_id", profile_id)?;
    Ok((format!("server-profile/{id}"), "token".to_string()))
}

/// Returns the `(scope, key)` Keychain slot for a Data Bank variable set secret in personal domain.
pub fn bank_set_slot(slug: &str, var_name: &str) -> Result<(String, String), DesktopHostError> {
    let clean_slug = validate_slot_segment("slug", slug)?;
    let clean_var = validate_slot_segment("var_name", var_name)?;
    let canonical = simmock_protocol::bank_set_secret_ref("personal", None, &clean_slug, &clean_var);
    canonical_ref_to_slot(&canonical)
}

/// Returns the `(scope, key)` Keychain slot for a Data Bank datasource password in personal domain.
pub fn bank_ds_slot(key: &str) -> Result<(String, String), DesktopHostError> {
    let clean_key = validate_slot_segment("key", key)?;
    let canonical = simmock_protocol::datasource_secret_ref("personal", None, &clean_key);
    canonical_ref_to_slot(&canonical)
}

/// Returns the `(scope, key)` Keychain slot for an environment secret variable in personal domain.
pub fn env_slot(slug: &str, var_name: &str) -> Result<(String, String), DesktopHostError> {
    let clean_slug = validate_slot_segment("slug", slug)?;
    let clean_var = validate_slot_segment("var_name", var_name)?;
    let canonical = simmock_protocol::env_secret_ref("personal", None, &clean_slug, &clean_var);
    canonical_ref_to_slot(&canonical)
}

/// Maps a canonical `simmock-protocol` secret ref to its `(scope, key)` Keychain slot.
pub fn canonical_ref_to_slot(canonical_ref: &str) -> Result<(String, String), DesktopHostError> {
    let parts = validate_slash_segments(canonical_ref.trim(), canonical_ref)?;
    if parts.len() == 2 && parts[0] == "server-profile" {
        return Ok((format!("server-profile/{}", parts[1]), "token".to_string()));
    }
    if parts.len() == 3 && parts[0] == "personal" && parts[1] == "ds" {
        return Ok((format!("personal/ds/{}", parts[2]), "password".to_string()));
    }
    if parts.len() == 4 && parts[0] == "project" && parts[2] == "ds" {
        return Ok((
            format!("project/{}/ds/{}", parts[1], parts[3]),
            "password".to_string(),
        ));
    }
    if parts.len() < 2 {
        return Err(invalid_secret_ref(canonical_ref));
    }
    let key = parts[parts.len() - 1];
    let scope = parts[..parts.len() - 1].join("/");
    Ok((scope, key.to_string()))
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
const OS_VAULT_FILE_NAME: &str = "vault-os.enc";
const VAULT_KEY_NAME: &str = "vault.key";
const VAULT_INDEX_NAME: &str = "vault-index.json";
const VAULT_META_NAME: &str = "vault-meta.json";
const MASTER_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Controls whether [`KeyringVault`] attempts OS keychain first or isolates to encrypted files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringBackendMode {
    /// Production default: try OS native keychain; only Linux without Secret Service may auto-fallback.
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

/// Persistent metadata protecting fallback-period secret writes from being shadowed by stale OS
/// keychain entries and tracking OS probe lock diagnostics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultMeta {
    #[serde(default)]
    fallback_authoritative: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    last_os_error: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

/// Read-only status snapshot exposed to the desktop UI via `keyring_get_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringStatus {
    pub backend: String,
    pub fallback_active: bool,
    pub keychain_locked: bool,
    pub fallback_secret_count: usize,
    pub last_os_error: Option<String>,
}

/// Result of attempting to migrate encrypted-file fallback secrets back into the OS keychain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMigrationReport {
    pub migrated_count: usize,
    pub remaining_fallback_count: usize,
    pub warnings: Vec<String>,
}

type SecretStoreMap = BTreeMap<String, BTreeMap<String, String>>;

struct VaultState {
    fallback_active: bool,
    keychain_locked: bool,
    last_os_error: Option<String>,
    os_master_key: Option<[u8; MASTER_KEY_LEN]>,
    os_store_cache: Option<SecretStoreMap>,
    index: VaultKeyIndex,
    meta: VaultMeta,
}

impl Drop for VaultState {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.os_master_key {
            key.fill(0);
        }
    }
}

#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
#[cfg(target_os = "macos")]
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
#[cfg(any(target_os = "macos", test))]
const INTERACTION_NOT_ALLOWED_MSG: &str = "User interaction is not allowed";

#[cfg(target_os = "macos")]
static MACOS_KEYCHAIN_INTERACTION_LOCK: Mutex<()> = Mutex::new(());

/// Abstraction over the OS native keychain so fallback lifecycles can be tested deterministically.
pub(crate) trait OsKeyringBackend: Send + Sync {
    fn get_password(
        &self,
        service: &str,
        key: &str,
        allow_interaction: bool,
    ) -> Result<String, keyring::Error>;
    fn set_password(&self, service: &str, key: &str, value: &str) -> Result<(), keyring::Error>;
    fn delete_credential(&self, service: &str, key: &str) -> Result<(), keyring::Error>;
}

struct NativeOsKeyringBackend;

#[cfg(target_os = "macos")]
fn map_macos_sec_error(err: security_framework::base::Error) -> keyring::Error {
    match err.code() {
        ERR_SEC_ITEM_NOT_FOUND => keyring::Error::NoEntry,
        ERR_SEC_INTERACTION_NOT_ALLOWED => {
            keyring::Error::PlatformFailure(INTERACTION_NOT_ALLOWED_MSG.into())
        }
        _ => {
            let msg = err
                .message()
                .unwrap_or_else(|| format!("OSStatus {}", err.code()));
            keyring::Error::PlatformFailure(msg.into())
        }
    }
}

#[cfg(target_os = "macos")]
impl OsKeyringBackend for NativeOsKeyringBackend {
    fn get_password(
        &self,
        service: &str,
        key: &str,
        allow_interaction: bool,
    ) -> Result<String, keyring::Error> {
        let _serial = MACOS_KEYCHAIN_INTERACTION_LOCK.lock().ok();
        let _no_ui = if !allow_interaction {
            security_framework::os::macos::keychain::SecKeychain::disable_user_interaction().ok()
        } else {
            None
        };
        let bytes = security_framework::passwords::get_generic_password(service, key)
            .map_err(map_macos_sec_error)?;
        String::from_utf8(bytes)
            .map_err(|err| keyring::Error::BadEncoding(err.into_bytes()))
    }

    fn set_password(&self, service: &str, key: &str, value: &str) -> Result<(), keyring::Error> {
        security_framework::passwords::set_generic_password(service, key, value.as_bytes())
            .map_err(map_macos_sec_error)
    }

    fn delete_credential(&self, service: &str, key: &str) -> Result<(), keyring::Error> {
        security_framework::passwords::delete_generic_password(service, key)
            .map_err(map_macos_sec_error)
    }
}

#[cfg(not(target_os = "macos"))]
impl OsKeyringBackend for NativeOsKeyringBackend {
    fn get_password(
        &self,
        service: &str,
        key: &str,
        _allow_interaction: bool,
    ) -> Result<String, keyring::Error> {
        keyring::Entry::new(service, key)?.get_password()
    }

    fn set_password(&self, service: &str, key: &str, value: &str) -> Result<(), keyring::Error> {
        keyring::Entry::new(service, key)?.set_password(value)
    }

    fn delete_credential(&self, service: &str, key: &str) -> Result<(), keyring::Error> {
        keyring::Entry::new(service, key)?.delete_credential()
    }
}

/// Dual-layer desktop secret vault implementing [`simmock_runner::SecretProvider`].
#[derive(Clone)]
pub struct KeyringVault {
    data_dir: PathBuf,
    mode: KeyringBackendMode,
    os_backend: Arc<dyn OsKeyringBackend>,
    is_linux_platform: bool,
    inner: Arc<Mutex<VaultState>>,
}

impl KeyringVault {
    /// Creates a [`KeyringVault`] rooted at `data_dir` with the specified backend mode.
    #[must_use]
    pub fn new(data_dir: PathBuf, mode: KeyringBackendMode) -> Self {
        Self::new_with_backend(
            data_dir,
            mode,
            Arc::new(NativeOsKeyringBackend),
            cfg!(target_os = "linux"),
        )
    }

    fn new_with_backend(
        data_dir: PathBuf,
        mode: KeyringBackendMode,
        os_backend: Arc<dyn OsKeyringBackend>,
        is_linux_platform: bool,
    ) -> Self {
        let index = load_key_index(&data_dir.join(VAULT_INDEX_NAME)).unwrap_or_default();
        let meta = load_vault_meta(&data_dir.join(VAULT_META_NAME)).unwrap_or_default();
        let fallback_active = mode == KeyringBackendMode::EncryptedFileOnly
            || data_dir.join(VAULT_FILE_NAME).exists();
        Self {
            data_dir,
            mode,
            os_backend,
            is_linux_platform,
            inner: Arc::new(Mutex::new(VaultState {
                fallback_active,
                keychain_locked: false,
                last_os_error: meta.last_os_error.clone(),
                os_master_key: None,
                os_store_cache: None,
                index,
                meta,
            })),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_mock_os_backend(
        data_dir: PathBuf,
        os_backend: Arc<dyn OsKeyringBackend>,
        is_linux_platform: bool,
    ) -> Self {
        Self::new_with_backend(
            data_dir,
            KeyringBackendMode::OsWithEncryptedFallback,
            os_backend,
            is_linux_platform,
        )
    }

    /// Creates a production [`KeyringVault`] with OS keychain primary and gated Linux fallback.
    #[must_use]
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        Self::new(data_dir, KeyringBackendMode::OsWithEncryptedFallback)
    }

    /// Creates an isolated [`KeyringVault`] using only the AES-256-GCM encrypted file backend.
    #[must_use]
    pub fn encrypted_only(data_dir: PathBuf) -> Self {
        Self::new(data_dir, KeyringBackendMode::EncryptedFileOnly)
    }

    /// Probes the OS keychain without creating any entries. On Linux without Secret Service,
    /// activates encrypted file fallback; on macOS/Windows locks, records `keychain_locked`.
    pub fn probe_os_backend(&self) -> KeyringStatus {
        if self.mode == KeyringBackendMode::EncryptedFileOnly {
            return self.status();
        }
        let probe_res = self
            .os_backend
            .get_password(SERVICE_PREFIX, OS_MASTER_KEY_ACCOUNT, false);
        if let Ok(mut guard) = self.inner.lock() {
            match probe_res {
                Ok(b64) => {
                    if let Ok(key) = decode_master_key_b64(&b64) {
                        guard.os_master_key = Some(key);
                    }
                    guard.keychain_locked = false;
                    guard.last_os_error = None;
                    guard.fallback_active = self.vault_file_path().exists();
                }
                Err(keyring::Error::NoEntry) => {
                    guard.keychain_locked = false;
                    guard.last_os_error = None;
                    guard.fallback_active = self.vault_file_path().exists();
                }
                Err(err) => {
                    let msg = err.to_string();
                    if fallback_policy_allows(self.is_linux_platform, &msg) {
                        guard.fallback_active = true;
                        guard.keychain_locked = false;
                        guard.last_os_error = Some(msg.clone());
                    } else {
                        guard.keychain_locked = true;
                        guard.last_os_error = Some(msg.clone());
                    }
                    guard.meta.last_os_error = Some(msg);
                    guard.meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
                    let _ = self.save_vault_meta(&guard.meta);
                }
            }
        }
        self.status()
    }

    /// Returns a read-only snapshot of the current keyring backend status.
    #[must_use]
    pub fn status(&self) -> KeyringStatus {
        let Ok(guard) = self.inner.lock() else {
            return KeyringStatus {
                backend: "locked".to_string(),
                fallback_active: true,
                keychain_locked: true,
                fallback_secret_count: 0,
                last_os_error: Some("Vault internal lock poisoned".to_string()),
            };
        };
        let fallback_secret_count: usize = guard
            .meta
            .fallback_authoritative
            .values()
            .map(BTreeSet::len)
            .sum();
        let backend = if self.mode == KeyringBackendMode::EncryptedFileOnly {
            "encrypted_file_only"
        } else if guard.keychain_locked {
            "locked"
        } else if guard.fallback_active {
            if self.is_linux_platform {
                "encrypted_file_linux_no_secret_service"
            } else {
                "encrypted_file_fallback"
            }
        } else {
            "os_keyring"
        };
        KeyringStatus {
            backend: backend.to_string(),
            fallback_active: guard.fallback_active,
            keychain_locked: guard.keychain_locked,
            fallback_secret_count,
            last_os_error: guard.last_os_error.clone(),
        }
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
    /// On macOS/Windows, if the OS keychain is locked or unreachable, fails closed with
    /// `desktop.keychain_locked` instead of silently downgrading to `vault.enc`.
    /// Returns `Ok(true)` if persisted in OS keychain, or `Ok(false)` if stored in the AES-256-GCM
    /// encrypted fallback file (Linux absent Secret Service or `EncryptedFileOnly` test mode).
    pub fn set_secret(
        &self,
        scope: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        let mut guard = self.lock_state()?;
        let mut stored_in_os = false;

        if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
            if let Some(master_key) = self.load_or_init_os_master_key(&mut guard, true, true)? {
                self.ensure_os_store_loaded(&mut guard, &master_key)?;
                if let Some(ref mut os_store) = guard.os_store_cache {
                    os_store
                        .entry(scope.to_string())
                        .or_default()
                        .insert(key.to_string(), value.to_string());
                    encrypt_store_file(&self.os_vault_file_path(), &master_key, os_store)?;
                }
                stored_in_os = true;
            }
        }

        let mut next_meta = guard.meta.clone();
        if stored_in_os {
            // Remove any stale fallback copy and fallback-authoritative marker for this entry.
            if self.vault_file_path().exists() {
                let mut store = self.load_encrypted_store()?;
                if remove_from_store(&mut store, scope, key) {
                    if store.is_empty() {
                        remove_file_if_exists(&self.vault_file_path())?;
                        remove_file_if_exists(&self.vault_key_path())?;
                        guard.fallback_active = false;
                    } else {
                        self.save_encrypted_store(&store)?;
                    }
                }
            } else {
                guard.fallback_active = false;
            }
            remove_from_meta(&mut next_meta, scope, key);
            next_meta.last_os_error = None;
            // Clean up any legacy per-entry OS keychain item for this slot best-effort.
            let legacy_service = format!("{SERVICE_PREFIX}:{scope}");
            let _ = self.os_backend.delete_credential(&legacy_service, key);
        } else {
            guard.fallback_active = true;
            let mut store = self.load_encrypted_store()?;
            store
                .entry(scope.to_string())
                .or_default()
                .insert(key.to_string(), value.to_string());
            self.save_encrypted_store(&store)?;
            next_meta
                .fallback_authoritative
                .entry(scope.to_string())
                .or_default()
                .insert(key.to_string());
            next_meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
        }
        self.save_vault_meta(&next_meta)?;
        guard.meta = next_meta;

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

    /// Migrates all secrets stored in `vault.enc` back into the single-master-key `vault-os.enc`
    /// once the OS keychain is available.
    pub fn migrate_fallback_to_os_keyring(&self) -> Result<VaultMigrationReport, DesktopHostError> {
        if self.mode == KeyringBackendMode::EncryptedFileOnly {
            return Ok(VaultMigrationReport::default());
        }
        let mut guard = self.lock_state()?;
        if !self.vault_file_path().exists() {
            guard.fallback_active = false;
            return Ok(VaultMigrationReport::default());
        }
        let mut store = self.load_encrypted_store()?;
        let total_entries: usize = store.values().map(BTreeMap::len).sum();
        if total_entries == 0 {
            remove_file_if_exists(&self.vault_file_path())?;
            remove_file_if_exists(&self.vault_key_path())?;
            guard.fallback_active = false;
            return Ok(VaultMigrationReport::default());
        }

        let Some(master_key) = self.load_or_init_os_master_key(&mut guard, true, true)? else {
            let mut report = VaultMigrationReport {
                remaining_fallback_count: total_entries,
                ..Default::default()
            };
            let reason = guard
                .last_os_error
                .clone()
                .unwrap_or_else(|| "OS keyring unavailable".to_string());
            report.warnings.push(reason);
            return Ok(report);
        };
        self.ensure_os_store_loaded(&mut guard, &master_key)?;

        let mut next_meta = guard.meta.clone();
        let mut next_index = guard.index.clone();
        let mut report = VaultMigrationReport::default();

        if let Some(ref mut os_store) = guard.os_store_cache {
            for (scope, bucket) in &store {
                let target = os_store.entry(scope.clone()).or_default();
                let idx_keys = next_index.scopes.entry(scope.clone()).or_default();
                for (key, value) in bucket {
                    target.insert(key.clone(), value.clone());
                    idx_keys.insert(key.clone());
                    remove_from_meta(&mut next_meta, scope, key);
                    report.migrated_count += 1;
                }
            }
            encrypt_store_file(&self.os_vault_file_path(), &master_key, os_store)?;
        }

        store.clear();
        remove_file_if_exists(&self.vault_file_path())?;
        remove_file_if_exists(&self.vault_key_path())?;
        guard.fallback_active = false;
        guard.keychain_locked = false;
        guard.last_os_error = None;
        next_meta.last_os_error = None;
        next_meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
        self.save_vault_meta(&next_meta)?;
        guard.meta = next_meta;
        self.save_key_index(&next_index)?;
        guard.index = next_index;

        Ok(report)
    }

    /// Deletes all registered secret keys under `scope`, returning non-blocking warning strings.
    pub fn delete_scope_secrets(&self, scope: &str) -> Vec<String> {
        let keys = self.list_secret_keys(scope);
        let mut warnings = Vec::new();
        for key in keys {
            if let Err(err) = self.delete_secret(scope, &key) {
                warnings.push(format!("{scope}/{key}: {}", err.message_en));
            }
        }
        warnings
    }

    /// Migrates all registered secret keys from `old_scope` to `new_scope`, returning warnings.
    pub fn rename_scope_secrets(&self, old_scope: &str, new_scope: &str) -> Vec<String> {
        if old_scope == new_scope {
            return Vec::new();
        }
        let keys = self.list_secret_keys(old_scope);
        let mut warnings = Vec::new();
        for key in keys {
            for w in self.move_secret_slot(old_scope, &key, new_scope, &key) {
                warnings.push(w);
            }
        }
        warnings
    }

    /// Renames a single secret key inside `scope`, returning non-blocking warning strings.
    pub fn rename_secret_key(&self, scope: &str, old_key: &str, new_key: &str) -> Vec<String> {
        if old_key == new_key {
            return Vec::new();
        }
        self.move_secret_slot(scope, old_key, scope, new_key)
    }

    fn move_secret_slot(
        &self,
        old_scope: &str,
        old_key: &str,
        new_scope: &str,
        new_key: &str,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        match self.get_secret_raw(old_scope, old_key) {
            Ok(Some(val)) => {
                if let Err(err) = self.set_secret(new_scope, new_key, &val) {
                    warnings.push(format!(
                        "{old_scope}/{old_key} -> {new_scope}/{new_key}: {}",
                        err.message_en
                    ));
                    return warnings;
                }
                if let Err(err) = self.delete_secret(old_scope, old_key) {
                    warnings.push(format!("{old_scope}/{old_key}: {}", err.message_en));
                }
            }
            Ok(None) => {}
            Err(err) => warnings.push(format!("{old_scope}/{old_key}: {}", err.message_en)),
        }
        warnings
    }

    /// Deletes a secret from the single-master-key vault, any legacy per-entry OS keychain slot,
    /// encrypted fallback store, and key index.
    pub fn delete_secret(&self, scope: &str, key: &str) -> Result<(), DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        let mut guard = self.lock_state()?;

        if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
            let indexed = guard
                .index
                .scopes
                .get(scope)
                .is_some_and(|keys| keys.contains(key));
            let need_os_store_update =
                guard.os_store_cache.is_some() || (self.os_vault_file_path().exists() && indexed);
            if need_os_store_update {
                if let Some(master_key) = self.load_or_init_os_master_key(&mut guard, false, true)?
                {
                    self.ensure_os_store_loaded(&mut guard, &master_key)?;
                    if let Some(ref mut os_store) = guard.os_store_cache {
                        if remove_from_store(os_store, scope, key) {
                            if os_store.is_empty() {
                                remove_file_if_exists(&self.os_vault_file_path())?;
                            } else {
                                encrypt_store_file(
                                    &self.os_vault_file_path(),
                                    &master_key,
                                    os_store,
                                )?;
                            }
                        }
                    }
                }
            }
            // Best-effort removal of any legacy per-entry OS keychain item so deleted secrets cannot resurrect.
            let legacy_service = format!("{SERVICE_PREFIX}:{scope}");
            match self.os_backend.delete_credential(&legacy_service, key) {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(err) => {
                    if !guard.fallback_active && !self.os_vault_file_path().exists() {
                        return Err(DesktopHostError::new(
                            "desktop.keyring_delete_failed",
                            format!("从系统钥匙串删除凭据失败：{err}"),
                            format!("Failed to delete credential from OS keychain: {err}"),
                        ));
                    }
                }
            }
        }

        if self.vault_file_path().exists() {
            let mut store = self.load_encrypted_store()?;
            if remove_from_store(&mut store, scope, key) {
                if store.is_empty() {
                    remove_file_if_exists(&self.vault_file_path())?;
                    remove_file_if_exists(&self.vault_key_path())?;
                    if self.mode == KeyringBackendMode::OsWithEncryptedFallback {
                        guard.fallback_active = false;
                    }
                } else {
                    self.save_encrypted_store(&store)?;
                }
            }
        }

        let mut next_meta = guard.meta.clone();
        if remove_from_meta(&mut next_meta, scope, key) {
            next_meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
            self.save_vault_meta(&next_meta)?;
            guard.meta = next_meta;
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
            .map(|(scope, key)| {
                self.has_secret(&scope, &key)
                    || validate_slot_segment("profile_id", profile_id)
                        .map(|id| self.has_secret("server-profile", &id))
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// One-shot startup migration moving legacy `("server-profile", id)` tokens to the canonical
    /// `("server-profile/<id>", "token")` slot and deleting the legacy entry once persisted.
    pub fn migrate_legacy_server_profiles(
        &self,
        profile_ids: &[String],
    ) -> Result<usize, DesktopHostError> {
        let mut migrated = 0usize;
        for raw_id in profile_ids {
            let Ok(id) = validate_slot_segment("profile_id", raw_id) else {
                continue;
            };
            // Skip immediately when local index has no legacy slot (zero OS keychain calls on startup).
            if !self.has_secret("server-profile", &id) {
                continue;
            }
            let (new_scope, new_key) = server_profile_slot(&id)?;
            if self.get_secret_raw(&new_scope, &new_key)?.is_some() {
                // Canonical slot already populated; remove stale legacy entry if present.
                let _ = self.delete_secret("server-profile", &id);
                continue;
            }
            if let Some(legacy_val) = self.get_secret_raw("server-profile", &id)? {
                self.set_secret(&new_scope, &new_key, &legacy_val)?;
                let _ = self.delete_secret("server-profile", &id);
                migrated += 1;
            }
        }
        Ok(migrated)
    }

    /// Retrieves a raw secret value for internal runtime use only (never exposed via IPC).
    pub(crate) fn get_secret_raw(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<Option<String>, DesktopHostError> {
        self.get_secret_raw_with_policy(scope, key, true)
    }

    /// Retrieves a raw secret value while respecting `allow_interaction` when the OS keychain
    /// is locked or denied.
    pub(crate) fn get_secret_raw_with_policy(
        &self,
        scope: &str,
        key: &str,
        allow_interaction: bool,
    ) -> Result<Option<String>, DesktopHostError> {
        validate_scope_and_key(scope, key)?;

        let mut guard = self.lock_state()?;

        // 1. Protect newer fallback-period writes from being overwritten by stale OS entries.
        let is_fallback_auth = guard
            .meta
            .fallback_authoritative
            .get(scope)
            .is_some_and(|keys| keys.contains(key));
        if is_fallback_auth && self.vault_file_path().exists() {
            let store = self.load_encrypted_store()?;
            if let Some(val) = store.get(scope).and_then(|bucket| bucket.get(key)) {
                return Ok(Some(val.clone()));
            }
        }

        // 2. Serve from in-memory session cache with zero OS keychain calls.
        if let Some(val) = guard
            .os_store_cache
            .as_ref()
            .and_then(|store| store.get(scope).and_then(|bucket| bucket.get(key)))
        {
            return Ok(Some(val.clone()));
        }

        // 3. Avoid touching OS keychain for keys absent from an existing local index.
        let indexed = guard
            .index
            .scopes
            .get(scope)
            .is_some_and(|keys| keys.contains(key));
        let index_exists = self.vault_index_path().exists();
        if self.mode == KeyringBackendMode::OsWithEncryptedFallback && (indexed || !index_exists) {
            if self.os_vault_file_path().exists() && guard.os_store_cache.is_none() {
                if let Some(master_key) =
                    self.load_or_init_os_master_key(&mut guard, false, allow_interaction)?
                {
                    self.ensure_os_store_loaded(&mut guard, &master_key)?;
                    if let Some(val) = guard
                        .os_store_cache
                        .as_ref()
                        .and_then(|store| store.get(scope).and_then(|bucket| bucket.get(key)))
                    {
                        return Ok(Some(val.clone()));
                    }
                }
            }

            if !allow_interaction && guard.keychain_locked {
                let msg = guard
                    .last_os_error
                    .clone()
                    .unwrap_or_else(|| "OS keychain is locked".to_string());
                return Err(keychain_locked_error(&msg));
            }

            let legacy_service = format!("{SERVICE_PREFIX}:{scope}");
            match self
                .os_backend
                .get_password(&legacy_service, key, allow_interaction)
            {
                Ok(legacy_secret) => {
                    // Lazy-migrate legacy per-entry OS item into the single-master-key vault.
                    if let Ok(Some(master_key)) =
                        self.load_or_init_os_master_key(&mut guard, true, allow_interaction)
                    {
                        if self.ensure_os_store_loaded(&mut guard, &master_key).is_ok() {
                            if let Some(ref mut os_store) = guard.os_store_cache {
                                os_store
                                    .entry(scope.to_string())
                                    .or_default()
                                    .insert(key.to_string(), legacy_secret.clone());
                                if encrypt_store_file(
                                    &self.os_vault_file_path(),
                                    &master_key,
                                    os_store,
                                )
                                .is_ok()
                                {
                                    let mut next_index = guard.index.clone();
                                    next_index
                                        .scopes
                                        .entry(scope.to_string())
                                        .or_default()
                                        .insert(key.to_string());
                                    if self.save_key_index(&next_index).is_ok() {
                                        guard.index = next_index;
                                    }
                                    let _ = self.os_backend.delete_credential(&legacy_service, key);
                                }
                            }
                        }
                    }
                    return Ok(Some(legacy_secret));
                }
                Err(keyring::Error::NoEntry) => {
                    // Fall through to encrypted fallback store if present.
                }
                Err(err) => {
                    let msg = err.to_string();
                    if !allow_interaction && is_interaction_not_allowed(&msg) {
                        return Err(keychain_interaction_required_error());
                    }
                    if fallback_policy_allows(self.is_linux_platform, &msg) {
                        guard.fallback_active = true;
                        guard.last_os_error = Some(msg);
                    } else {
                        guard.keychain_locked = true;
                        guard.last_os_error = Some(msg.clone());
                        return Err(keychain_locked_error(&msg));
                    }
                }
            }
        }

        // 4. Check encrypted fallback file.
        if !self.vault_file_path().exists() {
            return Ok(None);
        }

        let store = self.load_encrypted_store()?;
        Ok(store.get(scope).and_then(|bucket| bucket.get(key)).cloned())
    }

    /// Resolves a structured `secret_ref` across canonical and legacy compatible schemes.
    ///
    /// Personal-domain canonical refs (`personal/env/...`, `personal/bank-set/...`, `personal/ds/...`)
    /// and `server-profile/<id>` perform read-only fallback onto their legacy slot with write-through
    /// migration (and delete of the old slot once persisted). Project-domain `bank-set` refs strictly
    /// NEVER fall back to bare `bank/<key>` to prevent cross-project secret bleed.
    pub fn resolve_secret_ref(&self, secret_ref: &str) -> Result<Option<String>, DesktopHostError> {
        self.resolve_secret_ref_with_policy(secret_ref, true)
    }

    /// Resolves a structured `secret_ref` while respecting `allow_interaction` when the OS
    /// keychain is locked or previously denied.
    pub fn resolve_secret_ref_with_policy(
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

        if let Some((primary, legacy_list, write_through)) =
            parse_canonical_ref_plan(trimmed)?
        {
            if let Some(val) =
                self.get_secret_raw_with_policy(&primary.0, &primary.1, allow_interaction)?
            {
                return Ok(Some(val));
            }
            for (old_scope, old_key) in legacy_list {
                if let Some(val) =
                    self.get_secret_raw_with_policy(&old_scope, &old_key, allow_interaction)?
                {
                    if write_through {
                        self.set_secret(&primary.0, &primary.1, &val)?;
                        let _ = self.delete_secret(&old_scope, &old_key);
                    }
                    return Ok(Some(val));
                }
            }
            return Ok(None);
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

    fn os_vault_file_path(&self) -> PathBuf {
        self.data_dir.join(OS_VAULT_FILE_NAME)
    }

    fn vault_key_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_KEY_NAME)
    }

    fn vault_index_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_INDEX_NAME)
    }

    fn vault_meta_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_META_NAME)
    }

    fn save_vault_meta(&self, meta: &VaultMeta) -> Result<(), DesktopHostError> {
        self.ensure_data_dir()?;
        let mut encoded = serde_json::to_vec_pretty(meta).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化凭据元数据失败：{err}"),
                format!("Failed to serialize credential vault metadata: {err}"),
            )
        })?;
        encoded.push(b'\n');
        write_atomic_restricted(&self.vault_meta_path(), &encoded)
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

    fn load_or_init_os_master_key(
        &self,
        guard: &mut VaultState,
        create_if_missing: bool,
        allow_interaction: bool,
    ) -> Result<Option<[u8; MASTER_KEY_LEN]>, DesktopHostError> {
        if let Some(cached) = guard.os_master_key {
            return Ok(Some(cached));
        }
        if !allow_interaction && guard.keychain_locked {
            let msg = guard
                .last_os_error
                .clone()
                .unwrap_or_else(|| "OS keychain is locked".to_string());
            return Err(keychain_locked_error(&msg));
        }

        match self
            .os_backend
            .get_password(SERVICE_PREFIX, OS_MASTER_KEY_ACCOUNT, allow_interaction)
        {
            Ok(b64) => {
                let key = decode_master_key_b64(&b64)?;
                guard.os_master_key = Some(key);
                guard.keychain_locked = false;
                guard.last_os_error = None;
                if guard.meta.last_os_error.take().is_some() {
                    guard.meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
                    let _ = self.save_vault_meta(&guard.meta);
                }
                Ok(Some(key))
            }
            Err(keyring::Error::NoEntry) => {
                if self.os_vault_file_path().exists() {
                    return Err(DesktopHostError::new(
                        "desktop.keyring_corrupted",
                        "系统钥匙串中缺少主密钥，无法解密本地凭据库",
                        "OS keychain master key is missing; cannot decrypt local credential vault",
                    ));
                }
                if !create_if_missing {
                    return Ok(None);
                }
                let mut key = [0u8; MASTER_KEY_LEN];
                OsRng.fill_bytes(&mut key);
                let encoded = BASE64.encode(key);
                match self
                    .os_backend
                    .set_password(SERVICE_PREFIX, OS_MASTER_KEY_ACCOUNT, &encoded)
                {
                    Ok(()) => {
                        guard.os_master_key = Some(key);
                        guard.keychain_locked = false;
                        guard.last_os_error = None;
                        Ok(Some(key))
                    }
                    Err(err) => {
                        key.fill(0);
                        let msg = err.to_string();
                        if fallback_policy_allows(self.is_linux_platform, &msg) {
                            guard.fallback_active = true;
                            guard.last_os_error = Some(msg);
                            Ok(None)
                        } else {
                            guard.keychain_locked = true;
                            guard.last_os_error = Some(msg.clone());
                            guard.meta.last_os_error = Some(msg.clone());
                            guard.meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
                            let _ = self.save_vault_meta(&guard.meta);
                            Err(keychain_locked_error(&msg))
                        }
                    }
                }
            }
            Err(err) => {
                let msg = err.to_string();
                if !allow_interaction && is_interaction_not_allowed(&msg) {
                    return Err(keychain_interaction_required_error());
                }
                if fallback_policy_allows(self.is_linux_platform, &msg) {
                    guard.fallback_active = true;
                    guard.last_os_error = Some(msg);
                    Ok(None)
                } else {
                    guard.keychain_locked = true;
                    guard.last_os_error = Some(msg.clone());
                    guard.meta.last_os_error = Some(msg.clone());
                    guard.meta.updated_at = Some(chrono::Utc::now().to_rfc3339());
                    let _ = self.save_vault_meta(&guard.meta);
                    Err(keychain_locked_error(&msg))
                }
            }
        }
    }

    fn ensure_os_store_loaded(
        &self,
        guard: &mut VaultState,
        master_key: &[u8; MASTER_KEY_LEN],
    ) -> Result<(), DesktopHostError> {
        if guard.os_store_cache.is_some() {
            return Ok(());
        }
        let path = self.os_vault_file_path();
        let store = if path.exists() {
            decrypt_store_file(&path, master_key)?
        } else {
            BTreeMap::new()
        };
        if !self.vault_index_path().exists() && !store.is_empty() {
            let mut rebuilt = VaultKeyIndex::default();
            for (scope, bucket) in &store {
                rebuilt
                    .scopes
                    .insert(scope.clone(), bucket.keys().cloned().collect());
            }
            if self.save_key_index(&rebuilt).is_ok() {
                guard.index = rebuilt;
            }
        }
        guard.os_store_cache = Some(store);
        Ok(())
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
        decrypt_store_file(&vault_path, &key)
    }

    fn save_encrypted_store(&self, store: &SecretStoreMap) -> Result<(), DesktopHostError> {
        self.ensure_data_dir()?;
        let key = self.load_or_create_master_key()?;
        encrypt_store_file(&self.vault_file_path(), &key, store)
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
        match self.mode {
            KeyringBackendMode::EncryptedFileOnly => self
                .resolve_secret_ref(secret_ref)
                .map_err(BilingualError::from),
            KeyringBackendMode::OsWithEncryptedFallback => {
                let vault = self.clone();
                let owned_ref = secret_ref.to_string();
                tokio::task::spawn_blocking(move || vault.resolve_secret_ref(&owned_ref))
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

fn decode_master_key_b64(raw: &str) -> Result<[u8; MASTER_KEY_LEN], DesktopHostError> {
    let bytes = BASE64.decode(raw.trim()).map_err(|_| {
        DesktopHostError::new(
            "desktop.keyring_corrupted",
            "系统钥匙串中的主密钥编码损坏，拒绝解密",
            "OS keychain master key encoding is invalid; refusing to decrypt",
        )
    })?;
    if bytes.len() != MASTER_KEY_LEN {
        return Err(DesktopHostError::new(
            "desktop.keyring_corrupted",
            "系统钥匙串中的主密钥长度异常，拒绝解密",
            "OS keychain master key has invalid length; refusing to decrypt",
        ));
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn decrypt_store_file(
    vault_path: &Path,
    key: &[u8; MASTER_KEY_LEN],
) -> Result<SecretStoreMap, DesktopHostError> {
    let raw = fs::read_to_string(vault_path).map_err(|err| {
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

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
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

fn encrypt_store_file(
    vault_path: &Path,
    key: &[u8; MASTER_KEY_LEN],
    store: &SecretStoreMap,
) -> Result<(), DesktopHostError> {
    if let Some(parent) = vault_path.parent() {
        let existed = parent.exists();
        fs::create_dir_all(parent).map_err(|err| {
            DesktopHostError::io(
                "无法创建凭据存储目录",
                "Failed to create credential data directory",
                err,
            )
        })?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let plaintext = serde_json::to_vec(store).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化凭据库失败：{err}"),
            format!("Failed to serialize credential vault: {err}"),
        )
    })?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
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

    write_atomic_restricted(vault_path, &encoded)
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

type SlotPair = (String, String);

/// Returns `(primary_slot, legacy_fallbacks, write_through_migrate)` for canonical W07 refs.
fn parse_canonical_ref_plan(
    secret_ref: &str,
) -> Result<Option<(SlotPair, Vec<SlotPair>, bool)>, DesktopHostError> {
    if secret_ref.contains("://") || secret_ref.contains(':') || !secret_ref.contains('/') {
        return Ok(None);
    }
    let parts = validate_slash_segments(secret_ref, secret_ref)?;
    if parts.len() == 2 && parts[0] == "server-profile" {
        let id = parts[1];
        return Ok(Some((
            (format!("server-profile/{id}"), "token".to_string()),
            vec![("server-profile".to_string(), id.to_string())],
            true,
        )));
    }
    if parts.len() == 4 && parts[0] == "personal" && parts[1] == "env" {
        let (slug, key) = (parts[2], parts[3]);
        return Ok(Some((
            (format!("personal/env/{slug}"), key.to_string()),
            vec![(format!("env/{slug}"), key.to_string())],
            true,
        )));
    }
    if parts.len() == 4 && parts[0] == "personal" && parts[1] == "bank-set" {
        let (slug, key) = (parts[2], parts[3]);
        return Ok(Some((
            (format!("personal/bank-set/{slug}"), key.to_string()),
            vec![(format!("bank-set/{slug}"), key.to_string())],
            true,
        )));
    }
    if parts.len() == 3 && parts[0] == "personal" && parts[1] == "ds" {
        let ds_key = parts[2];
        return Ok(Some((
            (format!("personal/ds/{ds_key}"), "password".to_string()),
            vec![
                (format!("bank-ds/{ds_key}"), "password".to_string()),
                (format!("bank/{ds_key}"), "password".to_string()),
            ],
            true,
        )));
    }
    if parts.len() == 5 && parts[0] == "project" && parts[2] == "env" {
        let (code, slug, key) = (parts[1], parts[3], parts[4]);
        return Ok(Some((
            (format!("project/{code}/env/{slug}"), key.to_string()),
            vec![
                (format!("env:{code}:{slug}"), key.to_string()),
                (format!("simmock:{code}:{slug}"), key.to_string()),
                (format!("{code}/{slug}"), key.to_string()),
                (code.to_string(), key.to_string()),
            ],
            false,
        )));
    }
    if parts.len() == 5 && parts[0] == "project" && parts[2] == "bank-set" {
        let (code, slug, key) = (parts[1], parts[3], parts[4]);
        // Never fall back to bare `bank/<key>` for project domain to avoid cross-project bleed.
        return Ok(Some((
            (format!("project/{code}/bank-set/{slug}"), key.to_string()),
            Vec::new(),
            false,
        )));
    }
    if parts.len() == 4 && parts[0] == "project" && parts[2] == "ds" {
        let (code, ds_key) = (parts[1], parts[3]);
        return Ok(Some((
            (format!("project/{code}/ds/{ds_key}"), "password".to_string()),
            vec![
                (format!("bank-ds/{ds_key}"), "password".to_string()),
                (format!("bank/{ds_key}"), "password".to_string()),
            ],
            false,
        )));
    }
    Ok(None)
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
        if parts.len() == 3 && parts[0] == "bank" && parts[2] == "password" {
            let ds_key = parts[1];
            push_unique(format!("personal/ds/{ds_key}"), "password".to_string());
            push_unique(format!("bank-ds/{ds_key}"), "password".to_string());
            push_unique(format!("bank/{ds_key}"), "password".to_string());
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

fn load_vault_meta(path: &Path) -> Option<VaultMeta> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<VaultMeta>(&raw).ok()
}

fn remove_from_meta(meta: &mut VaultMeta, scope: &str, key: &str) -> bool {
    let mut removed = false;
    if let Some(keys) = meta.fallback_authoritative.get_mut(scope) {
        removed = keys.remove(key);
        if keys.is_empty() {
            meta.fallback_authoritative.remove(scope);
        }
    }
    removed
}

pub(crate) fn fallback_policy_allows(is_linux: bool, err_msg: &str) -> bool {
    if !is_linux {
        return false;
    }
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("secret service")
        || lower.contains("org.freedesktop.secrets")
        || lower.contains("dbus")
        || lower.contains("zbus")
        || lower.contains("no such interface")
        || lower.contains("cannot launch")
        || lower.contains("no storage access")
        || lower.contains("platform")
}

fn is_interaction_not_allowed(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("user interaction is not allowed") || lower.contains("-25308")
}

fn keychain_interaction_required_error() -> DesktopHostError {
    DesktopHostError::new(
        "desktop.keychain_interaction_required",
        "需要系统钥匙串授权才能访问云端凭据，请点击刷新以解锁",
        "OS keychain authorization is required to access cloud credentials; click Refresh to unlock",
    )
}

fn keychain_locked_error(detail: &str) -> DesktopHostError {
    DesktopHostError::new(
        "desktop.keychain_locked",
        format!("系统钥匙串已锁定或不可用，已拒绝静默降级写入明文或本地文件：{detail}"),
        format!(
            "OS keychain is locked or unavailable; refusing silent file fallback: {detail}"
        ),
    )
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
            ("server-profile/prof-1".to_string(), "token".to_string())
        );
        assert_eq!(
            bank_set_slot("global", "API_TOKEN").expect("bank set slot"),
            ("personal/bank-set/global".to_string(), "API_TOKEN".to_string())
        );
        assert_eq!(
            bank_ds_slot("orders-pg").expect("bank ds slot"),
            ("personal/ds/orders-pg".to_string(), "password".to_string())
        );
        assert_eq!(
            env_slot("staging", "SECRET_KEY").expect("env slot"),
            ("personal/env/staging".to_string(), "SECRET_KEY".to_string())
        );
        assert!(is_reserved_server_profile_scope("server-profile"));
        assert!(is_reserved_server_profile_scope("server-profile/abc"));
        assert!(is_reserved_server_profile_scope("SERVER-PROFILE:abc"));
        assert!(!is_reserved_server_profile_scope("personal/env/dev"));
    }

    #[tokio::test]
    async fn canonical_slots_isolate_projects_and_migrate_personal_legacy_entries() {
        let dir = TempDir::new().expect("tempdir");
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());

        // Legacy personal entries migrate write-through to canonical slot and delete old key.
        vault.set_secret("env/dev", "API_TOKEN", "legacy-env-val").unwrap();
        vault
            .set_secret("bank-set/global", "SHARED", "legacy-bank-val")
            .unwrap();
        vault
            .set_secret("server-profile", "p1", "legacy-profile-tok")
            .unwrap();
        vault
            .set_secret("bank-ds/orders", "password", "legacy-ds-pw")
            .unwrap();

        assert_eq!(
            vault
                .get_secret("personal/env/dev/API_TOKEN")
                .await
                .unwrap()
                .as_deref(),
            Some("legacy-env-val")
        );
        assert!(vault.has_secret("personal/env/dev", "API_TOKEN"));
        assert!(!vault.has_secret("env/dev", "API_TOKEN"));

        assert_eq!(
            vault
                .get_secret("personal/bank-set/global/SHARED")
                .await
                .unwrap()
                .as_deref(),
            Some("legacy-bank-val")
        );
        assert!(vault.has_secret("personal/bank-set/global", "SHARED"));
        assert!(!vault.has_secret("bank-set/global", "SHARED"));

        assert_eq!(
            vault
                .get_secret("server-profile/p1")
                .await
                .unwrap()
                .as_deref(),
            Some("legacy-profile-tok")
        );
        assert!(vault.has_secret("server-profile/p1", "token"));
        assert!(!vault.has_secret("server-profile", "p1"));

        // Legacy keychain://simmock/bank/<ds>/password prefers new slot, falls back to old slot.
        assert_eq!(
            vault
                .get_secret("keychain://simmock/bank/orders/password")
                .await
                .unwrap()
                .as_deref(),
            Some("legacy-ds-pw")
        );
        vault
            .set_secret("personal/ds/orders", "password", "canonical-ds-pw")
            .unwrap();
        assert_eq!(
            vault
                .get_secret("keychain://simmock/bank/orders/password")
                .await
                .unwrap()
                .as_deref(),
            Some("canonical-ds-pw")
        );

        // Project domain bank-set NEVER falls back to bare bank/<key> (zero cross-project bleed).
        vault.set_secret("bank/TOKEN", "TOKEN", "bare-tok").unwrap();
        vault.set_secret("bank", "TOKEN", "bare-tok-2").unwrap();
        assert_eq!(
            vault
                .get_secret("project/alpha/bank-set/global/TOKEN")
                .await
                .unwrap(),
            None
        );
        vault
            .set_secret("project/alpha/bank-set/global", "TOKEN", "alpha-tok")
            .unwrap();
        assert_eq!(
            vault
                .get_secret("project/beta/bank-set/global/TOKEN")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            vault
                .get_secret("project/alpha/bank-set/global/TOKEN")
                .await
                .unwrap()
                .as_deref(),
            Some("alpha-tok")
        );

        // Startup server profile migration helper.
        vault
            .set_secret("server-profile", "p2", "legacy-p2-tok")
            .unwrap();
        let migrated = vault
            .migrate_legacy_server_profiles(&["p2".to_string()])
            .unwrap();
        assert_eq!(migrated, 1);
        assert!(vault.has_secret("server-profile/p2", "token"));
        assert!(!vault.has_secret("server-profile", "p2"));
    }

    #[test]
    fn fallback_policy_allows_only_linux_without_secret_service() {
        assert!(!fallback_policy_allows(false, "User interaction is not allowed"));
        assert!(!fallback_policy_allows(false, "secret service unavailable"));
        assert!(fallback_policy_allows(true, "org.freedesktop.secrets not found"));
        assert!(fallback_policy_allows(true, "DBus connection refused"));
        assert!(!fallback_policy_allows(true, "permission denied by user"));
    }

    #[test]
    fn vault_meta_tracks_fallback_authoritative_and_scope_rename_delete() {
        let dir = TempDir::new().unwrap();
        let vault = KeyringVault::encrypted_only(dir.path().to_path_buf());
        vault.set_secret("personal/env/dev", "TOKEN", "v1").unwrap();
        vault.set_secret("personal/env/dev", "KEY", "k1").unwrap();
        assert_eq!(vault.status().backend, "encrypted_file_only");
        assert_eq!(vault.status().fallback_secret_count, 2);
        assert!(dir.path().join(VAULT_META_NAME).exists());

        // Rename scope migrates all keys and removes old scope.
        let warn = vault.rename_scope_secrets("personal/env/dev", "personal/env/staging");
        assert!(warn.is_empty());
        assert!(!vault.has_secret("personal/env/dev", "TOKEN"));
        assert_eq!(
            vault.get_secret_raw("personal/env/staging", "TOKEN").unwrap().as_deref(),
            Some("v1")
        );

        // Rename single key inside scope.
        let warn = vault.rename_secret_key("personal/env/staging", "TOKEN", "API_TOKEN");
        assert!(warn.is_empty());
        assert!(!vault.has_secret("personal/env/staging", "TOKEN"));
        assert_eq!(
            vault.get_secret_raw("personal/env/staging", "API_TOKEN").unwrap().as_deref(),
            Some("v1")
        );

        // Delete entire scope clears all keys & vault_meta.
        let warn = vault.delete_scope_secrets("personal/env/staging");
        assert!(warn.is_empty());
        assert_eq!(vault.status().fallback_secret_count, 0);
        assert!(vault.list_secret_keys("personal/env/staging").is_empty());
    }

    #[derive(Default)]
    struct MockOsState {
        unavailable_msg: Option<String>,
        require_interaction: bool,
        entries: BTreeMap<(String, String), String>,
        get_calls: usize,
        set_calls: usize,
        delete_calls: usize,
    }

    #[derive(Clone, Default)]
    struct MockOsKeyringBackend {
        state: Arc<Mutex<MockOsState>>,
    }

    impl MockOsKeyringBackend {
        fn set_unavailable(&self, msg: Option<&str>) {
            self.state.lock().unwrap().unavailable_msg = msg.map(str::to_string);
        }

        fn set_require_interaction(&self, required: bool) {
            self.state.lock().unwrap().require_interaction = required;
        }

        fn seed(&self, scope: &str, key: &str, val: &str) {
            let service = format!("{SERVICE_PREFIX}:{scope}");
            self.state
                .lock()
                .unwrap()
                .entries
                .insert((service, key.to_string()), val.to_string());
        }

        fn raw(&self, scope: &str, key: &str) -> Option<String> {
            let service = format!("{SERVICE_PREFIX}:{scope}");
            self.state
                .lock()
                .unwrap()
                .entries
                .get(&(service, key.to_string()))
                .cloned()
        }

        fn entry_count(&self) -> usize {
            self.state.lock().unwrap().entries.len()
        }

        fn has_master_key(&self) -> bool {
            self.state
                .lock()
                .unwrap()
                .entries
                .contains_key(&(SERVICE_PREFIX.to_string(), OS_MASTER_KEY_ACCOUNT.to_string()))
        }

        fn get_calls(&self) -> usize {
            self.state.lock().unwrap().get_calls
        }

        fn reset_calls(&self) {
            let mut guard = self.state.lock().unwrap();
            guard.get_calls = 0;
            guard.set_calls = 0;
            guard.delete_calls = 0;
        }
    }

    impl OsKeyringBackend for MockOsKeyringBackend {
        fn get_password(
            &self,
            service: &str,
            key: &str,
            allow_interaction: bool,
        ) -> Result<String, keyring::Error> {
            let mut guard = self.state.lock().unwrap();
            guard.get_calls += 1;
            if let Some(msg) = &guard.unavailable_msg {
                return Err(keyring::Error::PlatformFailure(msg.clone().into()));
            }
            if guard.require_interaction && !allow_interaction {
                return Err(keyring::Error::PlatformFailure(
                    INTERACTION_NOT_ALLOWED_MSG.into(),
                ));
            }
            guard
                .entries
                .get(&(service.to_string(), key.to_string()))
                .cloned()
                .ok_or(keyring::Error::NoEntry)
        }

        fn set_password(
            &self,
            service: &str,
            key: &str,
            value: &str,
        ) -> Result<(), keyring::Error> {
            let mut guard = self.state.lock().unwrap();
            guard.set_calls += 1;
            if let Some(msg) = &guard.unavailable_msg {
                return Err(keyring::Error::PlatformFailure(msg.clone().into()));
            }
            guard
                .entries
                .insert((service.to_string(), key.to_string()), value.to_string());
            Ok(())
        }

        fn delete_credential(&self, service: &str, key: &str) -> Result<(), keyring::Error> {
            let mut guard = self.state.lock().unwrap();
            guard.delete_calls += 1;
            if let Some(msg) = &guard.unavailable_msg {
                return Err(keyring::Error::PlatformFailure(msg.clone().into()));
            }
            guard
                .entries
                .remove(&(service.to_string(), key.to_string()));
            Ok(())
        }
    }

    #[test]
    fn linux_no_secret_service_fallback_authoritative_and_migration_lifecycle() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        mock_os.set_unavailable(Some("org.freedesktop.secrets not found"));

        // 1. Linux without Secret Service activates encrypted fallback.
        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            true,
        );
        let probe = vault.probe_os_backend();
        assert!(probe.fallback_active);
        assert!(!probe.keychain_locked);
        assert_eq!(probe.backend, "encrypted_file_linux_no_secret_service");

        // 2. Write during fallback creates vault.enc / vault.key / vault-meta.json with 0600 on Unix.
        let stored_in_os = vault
            .set_secret("personal/env/dev", "API_TOKEN", "fallback-fresh-v2")
            .expect("fallback write must succeed on linux without secret service");
        assert!(!stored_in_os);
        assert_eq!(vault.status().fallback_secret_count, 1);
        assert!(dir.path().join(VAULT_FILE_NAME).exists());
        assert!(dir.path().join(VAULT_KEY_NAME).exists());
        assert!(dir.path().join(VAULT_META_NAME).exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in [VAULT_FILE_NAME, VAULT_KEY_NAME, VAULT_META_NAME] {
                let mode = fs::metadata(dir.path().join(name))
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{name} must have mode 0600");
            }
        }

        // 3. OS Secret Service comes back containing a stale value; vault_meta keeps fallback authoritative.
        mock_os.set_unavailable(None);
        mock_os.seed("personal/env/dev", "API_TOKEN", "os-stale-v1");
        let reloaded = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            true,
        );
        assert_eq!(
            reloaded
                .get_secret_raw("personal/env/dev", "API_TOKEN")
                .expect("read authoritative fallback")
                .as_deref(),
            Some("fallback-fresh-v2")
        );

        // 4. Migrate fallback secrets into single-master-key vault-os.enc and verify cleanup.
        let report = reloaded
            .migrate_fallback_to_os_keyring()
            .expect("migrate fallback secrets");
        assert_eq!(report.migrated_count, 1);
        assert_eq!(report.remaining_fallback_count, 0);
        assert!(report.warnings.is_empty());
        assert!(mock_os.has_master_key());
        assert!(dir.path().join(OS_VAULT_FILE_NAME).exists());
        let enc_raw = fs::read_to_string(dir.path().join(OS_VAULT_FILE_NAME)).expect("read os vault");
        assert!(!enc_raw.contains("fallback-fresh-v2"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(OS_VAULT_FILE_NAME))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{OS_VAULT_FILE_NAME} must have mode 0600");
        }
        assert!(!dir.path().join(VAULT_FILE_NAME).exists());
        assert!(!dir.path().join(VAULT_KEY_NAME).exists());
        let after = reloaded.status();
        assert!(!after.fallback_active);
        assert_eq!(after.fallback_secret_count, 0);
        assert_eq!(after.backend, "os_keyring");

        // Reloading from disk resolves migrated secret via the single OS master key.
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            true,
        );
        assert_eq!(
            restarted
                .get_secret_raw("personal/env/dev", "API_TOKEN")
                .expect("read migrated secret")
                .as_deref(),
            Some("fallback-fresh-v2")
        );

        // 5. Non-Linux fails closed on the same error instead of writing fallback files.
        let mac_dir = TempDir::new().expect("mac tempdir");
        let locked_os = MockOsKeyringBackend::default();
        locked_os.set_unavailable(Some("org.freedesktop.secrets not found"));
        let non_linux = KeyringVault::with_mock_os_backend(
            mac_dir.path().to_path_buf(),
            Arc::new(locked_os),
            false,
        );
        let err = non_linux
            .set_secret("personal/env/dev", "API_TOKEN", "nope")
            .expect_err("non-linux must fail closed");
        assert_eq!(err.code, "desktop.keychain_locked");
        assert!(!mac_dir.path().join(VAULT_FILE_NAME).exists());
    }

    #[test]
    fn single_master_key_caches_session_and_stores_all_secrets_under_one_os_entry() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );

        let samples = [
            ("server-profile/p1", "token", "tok-1"),
            ("personal/env/dev", "API_KEY", "key-dev"),
            ("personal/bank-set/global", "SHARED", "shared-val"),
            ("personal/ds/orders", "password", "db-pass"),
            ("capture-upstream-proxy", "auth", "user:pass"),
        ];
        for (scope, key, val) in samples {
            assert!(vault.set_secret(scope, key, val).expect("set secret"));
        }

        assert_eq!(mock_os.entry_count(), 1, "OS keychain must hold exactly 1 master-key item");
        assert!(mock_os.has_master_key());
        assert!(dir.path().join(OS_VAULT_FILE_NAME).exists());
        assert!(!dir.path().join(VAULT_FILE_NAME).exists());
        assert!(!dir.path().join(VAULT_KEY_NAME).exists());

        // Simulate app restart with a fresh vault and read all 5 secrets twice (10 reads).
        mock_os.reset_calls();
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        for _ in 0..2 {
            for (scope, key, expected) in samples {
                assert_eq!(
                    restarted.get_secret_raw(scope, key).unwrap().as_deref(),
                    Some(expected)
                );
            }
        }
        assert_eq!(
            mock_os.get_calls(),
            1,
            "entire session must hit OS keychain only once to unlock master key"
        );
    }

    #[test]
    fn unindexed_missing_secret_and_migrated_profile_check_make_zero_os_calls() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        vault.set_server_profile_token("p1", "tok-p1").expect("store token");

        mock_os.reset_calls();
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        assert_eq!(
            restarted
                .migrate_legacy_server_profiles(&["p1".to_string()])
                .expect("migration check"),
            0
        );
        assert_eq!(
            restarted
                .resolve_secret_ref("capture-upstream-proxy/auth")
                .expect("missing unindexed ref"),
            None
        );
        assert_eq!(
            mock_os.get_calls(),
            0,
            "migrated profile check and unindexed lookups must make zero OS keychain calls"
        );
    }

    #[test]
    fn lazy_migrates_legacy_per_entry_os_item_into_single_master_key_vault() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        mock_os.seed("server-profile/legacy-1", "token", "tok-old");

        // Write matching vault-index.json containing the legacy entry.
        let mut index = VaultKeyIndex::default();
        index
            .scopes
            .entry("server-profile/legacy-1".to_string())
            .or_default()
            .insert("token".to_string());
        write_atomic_restricted(
            &dir.path().join(VAULT_INDEX_NAME),
            &serde_json::to_vec_pretty(&index).unwrap(),
        )
        .unwrap();

        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        let val = vault
            .resolve_secret_ref("server-profile/legacy-1")
            .expect("resolve legacy item");
        assert_eq!(val.as_deref(), Some("tok-old"));
        assert_eq!(mock_os.raw("server-profile/legacy-1", "token"), None);
        assert!(mock_os.has_master_key());
        assert_eq!(mock_os.entry_count(), 1);
        assert!(dir.path().join(OS_VAULT_FILE_NAME).exists());

        // After restart, reading again hits only the single master key once.
        mock_os.reset_calls();
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        assert_eq!(
            restarted
                .resolve_secret_ref("server-profile/legacy-1")
                .unwrap()
                .as_deref(),
            Some("tok-old")
        );
        assert_eq!(mock_os.get_calls(), 1);
    }

    #[test]
    fn non_interactive_read_skips_os_prompt_when_keychain_locked() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        vault.set_server_profile_token("p1", "tok-secret").expect("set token");

        // Simulate restart where user denies OS keychain access.
        mock_os.set_unavailable(Some("User canceled authorization"));
        mock_os.reset_calls();
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        let err1 = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", true)
            .expect_err("locked keychain must fail");
        assert_eq!(err1.code, "desktop.keychain_locked");
        assert_eq!(mock_os.get_calls(), 1);

        // Non-interactive follow-up must short-circuit without calling OS keychain again.
        let err2 = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", false)
            .expect_err("non-interactive read must fail fast while locked");
        assert_eq!(err2.code, "desktop.keychain_locked");
        assert_eq!(mock_os.get_calls(), 1);

        // Interactive retry after keychain unlocks succeeds and clears locked state.
        mock_os.set_unavailable(None);
        let recovered = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", true)
            .expect("interactive retry succeeds");
        assert_eq!(recovered.as_deref(), Some("tok-secret"));
        assert!(!restarted.status().keychain_locked);
    }

    #[test]
    fn non_interactive_read_returns_interaction_required_without_locking_vault() {
        let dir = TempDir::new().expect("tempdir");
        let mock_os = MockOsKeyringBackend::default();
        let vault = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );
        vault.set_server_profile_token("p1", "tok-secret").expect("set token");

        mock_os.set_require_interaction(true);
        mock_os.reset_calls();
        let restarted = KeyringVault::with_mock_os_backend(
            dir.path().to_path_buf(),
            Arc::new(mock_os.clone()),
            false,
        );

        let err = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", false)
            .expect_err("non-interactive read must return interaction_required");
        assert_eq!(err.code, "desktop.keychain_interaction_required");
        assert!(!restarted.status().keychain_locked);
        assert_eq!(restarted.status().last_os_error, None);
        assert_eq!(mock_os.get_calls(), 1);
        let meta = load_vault_meta(&dir.path().join(VAULT_META_NAME)).unwrap_or_default();
        assert_eq!(meta.last_os_error, None);

        // Once unlocked interactively, subsequent non-interactive reads hit memory cache (0 OS calls).
        let unlocked = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", true)
            .expect("interactive unlock succeeds");
        assert_eq!(unlocked.as_deref(), Some("tok-secret"));
        assert_eq!(mock_os.get_calls(), 2);

        let cached = restarted
            .resolve_secret_ref_with_policy("server-profile/p1", false)
            .expect("cached non-interactive read succeeds");
        assert_eq!(cached.as_deref(), Some("tok-secret"));
        assert_eq!(mock_os.get_calls(), 2);
    }
}
