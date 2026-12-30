//! Top-level Personal Domain storage CRUD and local runtime variable writeback separation.
//!
//! Files live directly under `<storage_root>/` (`environments/`, `bank/sets/`,
//! `bank/datasources.json`, `requests/`) and remain strictly isolated from Mock projects under
//! `<storage_root>/projects/<relative_path>/`.
//!
//! Captured non-secret bank variables are stored exclusively in SQLite `app_settings` under
//! `runtime_var_overrides:*` keys so disk `.set.json` files and canonical cloud sync hashes
//! stay completely untouched (never marking cloud sync dirty). Secret variables (`is_secret: true`)
//! and `smp_`/`smu_` tokens are never persisted in plaintext to disk or SQLite.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use simmock_protocol::{
    personal_space_canonical_sha256, validate_bank_set_slug, BankOperationType, BankSpec,
    BankVariableSetSpec, BankVariableSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec,
    PersonalSpaceEnvelope,
};
use simmock_runner::{
    BankConnectorConfig, BankConnectorManager, BankOperationResult, CapturedVarMutation,
    SecretProvider,
};
use simmock_template::{DesktopLocalPolicy, OutboundCaller, OutboundPolicy};

use crate::error::{sanitize_ascii, DesktopHostError};
use crate::keyring::KeyringVault;
use crate::runtime_db::RuntimeDb;
use crate::workspace_store::{self, SavedRequestSpec, WorkspaceParseError};

/// SQLite `app_settings` key storing non-secret runtime captured overrides for Personal Domain.
pub const SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL: &str = "runtime_var_overrides:personal";

/// Built-in default Personal Domain environment slug seeded when `<storage_root>/environments/` is empty.
pub const DEFAULT_PERSONAL_ENV_SLUG: &str = "local-default";

/// Returns the default Personal Domain local environment specification.
#[must_use]
pub fn default_personal_environment() -> EnvironmentSpec {
    EnvironmentSpec {
        slug: DEFAULT_PERSONAL_ENV_SLUG.to_string(),
        name: "Local Default".to_string(),
        scope: EnvironmentScope::Local,
        is_default: true,
        variables: vec![EnvVariableSpec {
            key: "BASE_URL".to_string(),
            default_value: Some("http://127.0.0.1:9000".to_string()),
            is_secret: false,
            description: "Unified Mock gateway URL".to_string(),
        }],
    }
}

/// Returns whether `<storage_root>/environments/` already contains at least one `*.env.json` file.
#[must_use]
pub fn has_any_personal_env_file(storage_root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(storage_root.join("environments")) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(".env.json"))
    })
}

/// Seeds `environments/local-default.env.json` when `<storage_root>/environments/` has no env files.
pub fn ensure_default_personal_env(storage_root: &Path) -> Result<bool, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    if has_any_personal_env_file(&canonical_root) {
        return Ok(false);
    }
    save_personal_env(&canonical_root, default_personal_environment())?;
    Ok(true)
}

/// Prefix for SQLite `app_settings` keys storing non-secret runtime captured overrides per project.
pub const SETTING_RUNTIME_VAR_OVERRIDES_PROJECT_PREFIX: &str = "runtime_var_overrides:project:";

/// Persisted storage initialization and relocation status returned to IPC callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStatus {
    /// Canonical resolved `MengDeck` storage root directory path.
    pub root: String,
    /// Whether the storage root has been initialized and persisted in `app_settings`.
    pub initialized: bool,
    /// Whether initialization fell back from Documents to Home.
    pub used_fallback: bool,
    /// Optional non-blocking bilingual notice (for example when fallback occurred).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<DesktopHostError>,
    /// External or broken symlinks skipped during migration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_symlinks: Vec<String>,
}

/// Snapshot of Personal Domain environments and isolated parse errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalEnvsSnapshot {
    /// Loaded valid environments from `<storage_root>/environments/`.
    pub environments: Vec<EnvironmentSpec>,
    /// Non-fatal single-file parse or validation diagnostics (files left untouched).
    #[serde(default)]
    pub parse_errors: Vec<WorkspaceParseError>,
}

/// Snapshot of Personal Domain Data Bank variable sets and isolated parse errors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalBankSetsSnapshot {
    /// Loaded valid variable sets from `<storage_root>/bank/sets/` with runtime overrides overlaid.
    pub sets: Vec<BankVariableSetSpec>,
    /// Non-fatal single-file parse or validation diagnostics (files left untouched).
    #[serde(default)]
    pub parse_errors: Vec<WorkspaceParseError>,
}

/// Snapshot of Personal Domain saved requests and collection folders.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalRequestsSnapshot {
    /// Loaded saved requests from `<storage_root>/requests/`.
    pub requests: Vec<SavedRequestSpec>,
    /// Loaded logical folder list from `<storage_root>/requests/collection.json`.
    pub directories: Vec<String>,
    /// Non-fatal single-file parse or validation diagnostics (files left untouched).
    #[serde(default)]
    pub parse_errors: Vec<WorkspaceParseError>,
}

/// Runtime variable overrides map: `set_slug -> { var_key -> value_string }`.
pub type RuntimeVarOverrides = BTreeMap<String, BTreeMap<String, String>>;

/// Returns the SQLite `app_settings` key holding runtime variable overrides for `project_id`.
#[must_use]
pub fn runtime_var_overrides_project_key(project_id: &str) -> String {
    format!(
        "{SETTING_RUNTIME_VAR_OVERRIDES_PROJECT_PREFIX}{}",
        project_id.trim()
    )
}

/// Special `set_slug` sentinel storing environment runtime variable overrides inside `runtime_var_overrides`.
pub const ENV_OVERRIDE_SET_SLUG: &str = "__env__";

fn normalize_domain_key(setting_or_domain: &str) -> String {
    let trimmed = setting_or_domain.trim();
    if let Some(rest) = trimmed.strip_prefix("runtime_var_overrides:") {
        rest.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Reads non-secret local runtime variable overrides from SQLite `runtime_var_overrides`.
pub async fn load_runtime_var_overrides(
    db: &RuntimeDb,
    setting_key: &str,
) -> Result<RuntimeVarOverrides, DesktopHostError> {
    let domain_key = normalize_domain_key(setting_key);
    db.get_runtime_var_overrides(&domain_key, "").await
}

/// Reads non-secret local runtime environment overrides for `(domain_key, env_slug)`.
pub async fn load_runtime_env_overrides(
    db: &RuntimeDb,
    domain_key: &str,
    env_slug: &str,
) -> Result<BTreeMap<String, String>, DesktopHostError> {
    let grouped = db
        .get_runtime_var_overrides(&normalize_domain_key(domain_key), env_slug.trim())
        .await?;
    Ok(grouped.get(ENV_OVERRIDE_SET_SLUG).cloned().unwrap_or_default())
}

/// Persists a single non-secret local runtime environment override (without modifying `.env.json`).
pub async fn set_runtime_env_override(
    db: &RuntimeDb,
    domain_key: &str,
    env_slug: &str,
    var_key: &str,
    value: &str,
) -> Result<(), DesktopHostError> {
    db.set_runtime_var_override(
        &normalize_domain_key(domain_key),
        env_slug.trim(),
        ENV_OVERRIDE_SET_SLUG,
        var_key.trim(),
        value,
    )
    .await
}

/// Applies non-secret local runtime overrides onto mutable `sets` in memory, skipping any
/// variable marked `is_secret == true`.
pub fn apply_runtime_var_overrides_to_sets(
    sets: &mut [BankVariableSetSpec],
    overrides: &RuntimeVarOverrides,
) {
    for (set_slug, vars) in overrides {
        let Some(set) = sets.iter_mut().find(|s| &s.slug == set_slug) else {
            continue;
        };
        for (key, value) in vars {
            if let Some(existing) = set
                .variables
                .iter_mut()
                .find(|v| v.name == *key || v.key == *key)
            {
                if existing.is_secret {
                    continue;
                }
                existing.value = Some(value.clone());
                existing.source = "extracted".to_string();
            } else {
                set.variables.push(BankVariableSpec {
                    key: key.clone(),
                    name: key.clone(),
                    value: Some(value.clone()),
                    is_secret: false,
                    source: "extracted".to_string(),
                    description: None,
                });
            }
        }
    }
}

/// Persists non-secret captured mutations into SQLite `runtime_var_overrides` without modifying
/// disk `.set.json` files (so canonical cloud sync hashes remain strictly unchanged).
///
/// Any variable marked `is_secret == true` or containing `smp_`/`smu_` tokens or PEM private key
/// headers is silently skipped to uphold the zero-plaintext-secret invariant.
pub async fn persist_runtime_captured_mutations(
    db: &RuntimeDb,
    setting_key: &str,
    sets: &[BankVariableSetSpec],
    mutations: &[CapturedVarMutation],
) -> Result<bool, DesktopHostError> {
    if mutations.is_empty() {
        return Ok(false);
    }

    let domain_key = normalize_domain_key(setting_key);
    let existing = db.get_runtime_var_overrides(&domain_key, "").await?;
    let mut changed = false;

    for mutation in mutations {
        let Some(set) = sets.iter().find(|s| s.slug == mutation.target_set_slug) else {
            continue;
        };
        if set
            .variables
            .iter()
            .any(|v| (v.name == mutation.key || v.key == mutation.key) && v.is_secret)
        {
            continue;
        }
        let val_str = json_value_to_bank_string(&mutation.value);
        if contains_forbidden_plaintext_secret(&val_str) {
            continue;
        }
        let already_same = existing
            .get(&mutation.target_set_slug)
            .and_then(|m| m.get(&mutation.key))
            .map(String::as_str)
            == Some(val_str.as_str());
        if !already_same {
            db.set_runtime_var_override(
                &domain_key,
                "",
                &mutation.target_set_slug,
                &mutation.key,
                &val_str,
            )
            .await?;
            changed = true;
        }
    }

    Ok(changed)
}

/// Clears stale runtime overrides for a saved set when variables become `is_secret: true` or are
/// explicitly edited back to non-extracted manual values.
pub async fn prune_runtime_overrides_for_saved_set(
    db: &RuntimeDb,
    setting_key: &str,
    saved_set: &BankVariableSetSpec,
) -> Result<(), DesktopHostError> {
    let domain_key = normalize_domain_key(setting_key);
    let overrides = db.get_runtime_var_overrides(&domain_key, "").await?;
    let Some(set_map) = overrides.get(&saved_set.slug) else {
        return Ok(());
    };
    for key in set_map.keys() {
        let keep = match saved_set
            .variables
            .iter()
            .find(|v| v.name == *key || v.key == *key)
        {
            Some(var) if var.is_secret => false,
            Some(var) => var.source == "extracted",
            None => false,
        };
        if !keep {
            db.delete_runtime_var_override(&domain_key, "", &saved_set.slug, key)
                .await?;
        }
    }
    Ok(())
}

/// Removes all cached runtime overrides for a deleted bank variable set so recreating a set
/// with the same slug never resurrects stale runtime values.
pub async fn remove_runtime_overrides_for_set(
    db: &RuntimeDb,
    setting_key: &str,
    slug: &str,
) -> Result<(), DesktopHostError> {
    let domain_key = normalize_domain_key(setting_key);
    db.delete_runtime_var_overrides_for_set(&domain_key, slug.trim())
        .await
}

fn json_value_to_bank_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn contains_bearer_literal(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("bearer ") {
        let prev_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let after = rest[pos + "bearer ".len()..].trim_start();
        if prev_ok
            && !after.is_empty()
            && !after.starts_with("${")
            && !after.starts_with("{{")
        {
            let tok_len = after
                .bytes()
                .take_while(|b| !b.is_ascii_whitespace())
                .count();
            if tok_len >= 8 {
                return true;
            }
        }
        rest = &rest[pos + "bearer ".len()..];
    }
    false
}

fn contains_forbidden_plaintext_secret(raw: &str) -> bool {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("BEGIN ") && upper.contains("PRIVATE KEY") {
        return true;
    }
    crate::runtime_db::contains_smp_token(raw) || contains_bearer_literal(raw)
}

fn validate_personal_env_slug(slug: &str) -> Result<String, DesktopHostError> {
    let trimmed = slug.trim();
    let ok = !trimmed.is_empty()
        && trimmed.len() <= 80
        && trimmed != "."
        && trimmed != ".."
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !ok {
        return Err(DesktopHostError::invalid_input(
            format!("非法的个人环境 slug `{slug}`：仅允许 `[A-Za-z0-9_-]` 且长度 1..=80"),
            format!(
                "Invalid personal environment slug `{}`: allowed `[A-Za-z0-9_-]`, length 1..=80",
                sanitize_ascii(slug)
            ),
        ));
    }
    Ok(trimmed.to_string())
}

/// Loads the canonical Personal Domain envelope directly from disk (without runtime overlay).
pub fn load_personal_space_from_disk(
    storage_root: &Path,
) -> Result<PersonalSpaceEnvelope, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let mut parse_errors = Vec::new();
    let environments = workspace_store::load_split_environments(&canonical_root, &mut parse_errors)?;
    let bank = workspace_store::load_split_bank(&canonical_root, &mut parse_errors)?;
    let (requests, _) = workspace_store::load_split_requests(&canonical_root, &mut parse_errors)?;
    let proto_requests = requests
        .into_iter()
        .map(|r| r.to_protocol_saved_request())
        .collect();
    Ok(PersonalSpaceEnvelope {
        requests: proto_requests,
        environments,
        bank,
        updated_at: String::new(),
    })
}

/// Computes the deterministic canonical SHA-256 hash of the Personal Domain on disk.
pub fn compute_personal_space_canonical_hash(
    storage_root: &Path,
) -> Result<String, DesktopHostError> {
    let space = load_personal_space_from_disk(storage_root)?;
    personal_space_canonical_sha256(&space).map_err(DesktopHostError::from)
}

/// Lists all Personal Domain environments from `<storage_root>/environments/*.env.json`.
pub fn list_personal_envs(storage_root: &Path) -> Result<PersonalEnvsSnapshot, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let mut parse_errors = Vec::new();
    let environments =
        workspace_store::load_split_environments(&canonical_root, &mut parse_errors)?;
    Ok(PersonalEnvsSnapshot {
        environments,
        parse_errors,
    })
}

/// Validates and atomically writes a Personal Domain environment file.
pub fn save_personal_env(
    storage_root: &Path,
    mut env: EnvironmentSpec,
) -> Result<EnvironmentSpec, DesktopHostError> {
    let slug = validate_personal_env_slug(&env.slug)?;
    env.slug = slug.clone();
    workspace_store::validate_single_environment_secrets(&env)?;
    let raw_val = serde_json::to_value(&env).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化个人环境失败：{err}"),
            format!("Failed to serialize personal environment: {err}"),
        )
    })?;
    let rel = format!("environments/{slug}.env.json");
    workspace_store::validate_no_smp_tokens_in_json(&raw_val, &rel)?;

    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let env_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "environments")?;
    workspace_store::ensure_dir_all_tracked(&env_dir, None)?;
    let path = workspace_store::resolve_safe_workspace_path(&canonical_root, &rel)?;
    workspace_store::atomic_write_bytes(
        &path,
        workspace_store::to_pretty_json_deterministic(&env)?.as_bytes(),
        None,
    )?;
    Ok(env)
}

/// Deletes `<storage_root>/environments/<slug>.env.json`.
pub fn delete_personal_env(storage_root: &Path, slug: &str) -> Result<bool, DesktopHostError> {
    let valid_slug = validate_personal_env_slug(slug)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let rel = format!("environments/{valid_slug}.env.json");
    let path = workspace_store::resolve_safe_workspace_path(&canonical_root, &rel)?;
    if !path.exists() {
        return Ok(false);
    }
    let meta = fs::symlink_metadata(&path).map_err(|err| {
        DesktopHostError::io(
            format!("检查个人环境文件元数据失败 `{rel}`"),
            format!("Failed to inspect personal environment metadata `{rel}`"),
            err,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DesktopHostError::new(
            "desktop.invalid_workspace_path",
            format!("拒绝删除非普通文件或符号链接 `{rel}`"),
            format!("Refusing to delete non-regular file or symlink `{rel}`"),
        ));
    }
    let canonical_target = fs::canonicalize(&path).map_err(|err| {
        DesktopHostError::io(
            format!("解析个人环境文件路径失败 `{rel}`"),
            format!("Failed to canonicalize personal environment path `{rel}`"),
            err,
        )
    })?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(DesktopHostError::new(
            "desktop.invalid_workspace_path",
            format!("拒绝删除存储目录外的路径 `{rel}`"),
            format!("Refusing to delete path outside storage root `{rel}`"),
        ));
    }
    fs::remove_file(&canonical_target).map_err(|err| {
        DesktopHostError::io(
            format!("删除个人环境文件失败 `{rel}`"),
            format!("Failed to delete personal environment file `{rel}`"),
            err,
        )
    })?;
    Ok(true)
}

/// Lists Personal Domain Data Bank variable sets (ensuring built-in `global.set.json`) with
/// local non-secret runtime captured overrides overlaid in memory.
pub async fn list_personal_bank_sets(
    storage_root: &Path,
    db: &RuntimeDb,
) -> Result<PersonalBankSetsSnapshot, DesktopHostError> {
    let root = storage_root.to_path_buf();
    let (mut sets, parse_errors) = tokio::task::spawn_blocking(move || {
        workspace_store::ensure_global_bank_set_file(&root, None)?;
        let canonical = workspace_store::canonicalize_workspace_root(&root)?;
        let mut parse_errors = Vec::new();
        let bank = workspace_store::load_split_bank(&canonical, &mut parse_errors)?;
        Ok::<_, DesktopHostError>((bank.sets, parse_errors))
    })
    .await
    .map_err(|err| {
        DesktopHostError::internal(
            format!("加载个人变量集任务异常中断：{err}"),
            format!("Personal bank set load task panicked: {err}"),
        )
    })??;

    let overrides = load_runtime_var_overrides(db, SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL).await?;
    apply_runtime_var_overrides_to_sets(&mut sets, &overrides);
    Ok(PersonalBankSetsSnapshot { sets, parse_errors })
}

/// Validates and atomically persists a Personal Domain Data Bank variable set.
pub async fn save_personal_bank_set(
    storage_root: &Path,
    db: &RuntimeDb,
    mut set: BankVariableSetSpec,
) -> Result<BankVariableSetSpec, DesktopHostError> {
    let trimmed_slug = set.slug.trim().to_string();
    validate_bank_set_slug(&trimmed_slug).map_err(DesktopHostError::from)?;
    if trimmed_slug == "global" {
        set.is_builtin = true;
    } else if set.is_builtin {
        return Err(DesktopHostError::new(
            "desktop.builtin_bank_set_protected",
            "仅内置 `global` 变量集合允许标记为 `is_builtin`",
            "Only built-in `global` variable set may set `is_builtin = true`",
        ));
    }
    set.slug = trimmed_slug;

    let root = storage_root.to_path_buf();
    let saved_clone = set.clone();
    tokio::task::spawn_blocking(move || {
        workspace_store::save_bank_variable_set(&root, &saved_clone, None)?;
        Ok::<_, DesktopHostError>(())
    })
    .await
    .map_err(|err| {
        DesktopHostError::internal(
            format!("保存个人变量集任务异常中断：{err}"),
            format!("Personal bank set save task panicked: {err}"),
        )
    })??;

    prune_runtime_overrides_for_saved_set(db, SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL, &set).await?;
    Ok(set)
}

/// Deletes a Personal Domain Data Bank variable set, protecting built-in `global`.
pub fn delete_personal_bank_set(storage_root: &Path, slug: &str) -> Result<bool, DesktopHostError> {
    workspace_store::delete_bank_variable_set(storage_root, slug, None)
}

/// Loads Personal Domain saved requests and folders from `<storage_root>/requests/`.
pub fn list_personal_requests(
    storage_root: &Path,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let mut parse_errors = Vec::new();
    let (requests, directories) =
        workspace_store::load_split_requests(&canonical_root, &mut parse_errors)?;
    Ok(PersonalRequestsSnapshot {
        requests,
        directories,
        parse_errors,
    })
}

/// Validates and atomically persists the entire Personal Domain request tree
/// (`requests/collection.json` + `requests/<dir>/<slug>.req.json`) under `<storage_root>`.
pub fn save_personal_requests(
    storage_root: &Path,
    requests: &[SavedRequestSpec],
    directories: &[String],
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    workspace_store::save_workspace_requests(&canonical_root, requests, directories, None, true)?;
    list_personal_requests(&canonical_root)
}

/// Validates and atomically upserts a single Personal Domain saved request (including
/// `pre_steps`/`post_steps`) without scanning or deleting any unlisted/corrupted files.
pub fn save_personal_request(
    storage_root: &Path,
    request: SavedRequestSpec,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    workspace_store::save_single_request_file(storage_root, &request, None)?;
    list_personal_requests(storage_root)
}

/// Deletes only the Personal Domain saved request file matching `id`.
pub fn delete_personal_request(storage_root: &Path, id: &str) -> Result<bool, DesktopHostError> {
    workspace_store::delete_single_request_by_id(storage_root, id, None)
}

fn normalize_non_empty_request_dir(raw: &str) -> Result<String, DesktopHostError> {
    let segs = workspace_store::sanitize_logical_directory_segments(raw)?;
    if segs.is_empty() {
        return Err(DesktopHostError::invalid_input(
            "请求目录路径不能为空",
            "Request directory path must not be empty",
        ));
    }
    Ok(segs.join("/"))
}

fn dir_matches_or_is_descendant(candidate: &str, prefix: &str) -> bool {
    candidate == prefix
        || candidate
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn rewrite_dir_prefix(current: &str, old_prefix: &str, new_prefix: &str) -> String {
    if current == old_prefix {
        new_prefix.to_string()
    } else if let Some(rest) = current.strip_prefix(old_prefix) {
        if rest.starts_with('/') {
            format!("{new_prefix}{rest}")
        } else {
            current.to_string()
        }
    } else {
        current.to_string()
    }
}

fn remove_empty_request_dir_if_safe(canonical_root: &Path, logical_dir: &str) {
    let Ok(requests_dir) = workspace_store::resolve_safe_workspace_path(canonical_root, "requests")
    else {
        return;
    };
    let Ok(canon_requests) = fs::canonicalize(&requests_dir) else {
        return;
    };
    let rel = format!("requests/{logical_dir}");
    let Ok(target) = workspace_store::resolve_safe_workspace_path(canonical_root, &rel) else {
        return;
    };
    if !target.is_dir() {
        return;
    }
    let Ok(canon_target) = fs::canonicalize(&target) else {
        return;
    };
    if !canon_target.starts_with(&canon_requests) || canon_target == canon_requests {
        return;
    }
    // Non-recursive removal guarantees non-empty folders (e.g. holding broken.req.json) stay intact.
    let _ = fs::remove_dir(&canon_target);
}

/// Validates and saves `directories` to `<storage_root>/requests/collection.json` without touching
/// any `.req.json` files.
pub fn save_personal_request_directories(
    storage_root: &Path,
    directories: Vec<String>,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    workspace_store::save_request_directories_manifest(storage_root, &directories, None)?;
    list_personal_requests(storage_root)
}

/// Batch-saves Personal Domain requests (updating `sort_order` / `directory_path` and moving each
/// request's own superseded file) and persists `directories` to `requests/collection.json`.
///
/// Strictly preserves all unlisted and corrupted `.req.json` files (`allow_delete_unlisted = false`).
pub fn save_personal_request_batch(
    storage_root: &Path,
    requests: Vec<SavedRequestSpec>,
    directories: Vec<String>,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    // Fail closed before touching disk if any request or directory is invalid / contains secrets.
    workspace_store::validate_saved_request_batch(&requests)?;
    workspace_store::save_request_directories_manifest(storage_root, &directories, None)?;
    for req in &requests {
        workspace_store::save_single_request_file(storage_root, req, None)?;
    }
    list_personal_requests(storage_root)
}

/// Creates a Personal Domain request directory in `requests/collection.json` and on disk.
pub fn create_personal_request_directory(
    storage_root: &Path,
    path: &str,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let normalized = normalize_non_empty_request_dir(path)?;
    let mut dirs = list_personal_requests(storage_root)?.directories;
    if !dirs.iter().any(|d| d == &normalized) {
        dirs.push(normalized.clone());
    }
    workspace_store::save_request_directories_manifest(storage_root, &dirs, None)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let abs_dir = workspace_store::resolve_safe_workspace_path(
        &canonical_root,
        &format!("requests/{normalized}"),
    )?;
    workspace_store::ensure_dir_all_tracked(&abs_dir, None)?;
    list_personal_requests(storage_root)
}

/// Renames a Personal Domain request directory (and its descendant entries), updating
/// `directory_path` on all valid requests inside it while leaving corrupted `.req.json` untouched.
pub fn rename_personal_request_directory(
    storage_root: &Path,
    old_path: &str,
    new_path: &str,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let old_norm = normalize_non_empty_request_dir(old_path)?;
    let new_norm = normalize_non_empty_request_dir(new_path)?;
    if dir_matches_or_is_descendant(&new_norm, &old_norm) && new_norm != old_norm {
        return Err(DesktopHostError::invalid_input(
            format!("不能将目录 `{old_norm}` 重命名到其子目录 `{new_norm}` 内"),
            format!("Cannot rename directory `{old_norm}` into its descendant `{new_norm}`"),
        ));
    }
    if old_norm == new_norm {
        return list_personal_requests(storage_root);
    }

    let snapshot = list_personal_requests(storage_root)?;
    let mut next_dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut old_dirs_to_cleanup = Vec::new();
    for dir in &snapshot.directories {
        let segs = match workspace_store::sanitize_logical_directory_segments(dir) {
            Ok(s) if !s.is_empty() => s.join("/"),
            _ => continue,
        };
        if dir_matches_or_is_descendant(&segs, &old_norm) {
            old_dirs_to_cleanup.push(segs.clone());
            let rewritten = rewrite_dir_prefix(&segs, &old_norm, &new_norm);
            if seen.insert(rewritten.clone()) {
                next_dirs.push(rewritten);
            }
        } else if seen.insert(segs.clone()) {
            next_dirs.push(segs);
        }
    }
    if seen.insert(new_norm.clone()) {
        next_dirs.push(new_norm.clone());
    }
    if !old_dirs_to_cleanup.iter().any(|d| d == &old_norm) {
        old_dirs_to_cleanup.push(old_norm.clone());
    }

    for mut req in snapshot.requests {
        let req_dir = workspace_store::sanitize_logical_directory_segments(&req.directory_path)
            .map(|s| s.join("/"))
            .unwrap_or_default();
        if dir_matches_or_is_descendant(&req_dir, &old_norm) {
            req.directory_path = rewrite_dir_prefix(&req_dir, &old_norm, &new_norm);
            workspace_store::save_single_request_file(storage_root, &req, None)?;
        }
    }

    workspace_store::save_request_directories_manifest(storage_root, &next_dirs, None)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let abs_new = workspace_store::resolve_safe_workspace_path(
        &canonical_root,
        &format!("requests/{new_norm}"),
    )?;
    workspace_store::ensure_dir_all_tracked(&abs_new, None)?;

    old_dirs_to_cleanup.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
    for old_d in &old_dirs_to_cleanup {
        remove_empty_request_dir_if_safe(&canonical_root, old_d);
    }
    list_personal_requests(storage_root)
}

/// Deletes a Personal Domain request directory (and descendant entries) from
/// `requests/collection.json`.
///
/// When `delete_requests == false`, valid requests inside the deleted subtree are moved safely to
/// the parent directory (or root `""`). When `delete_requests == true`, only managed `.req.json`
/// files strictly inside `<storage_root>/requests/` are deleted (corrupted files are preserved).
pub fn delete_personal_request_directory(
    storage_root: &Path,
    path: &str,
    delete_requests: bool,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let norm = normalize_non_empty_request_dir(path)?;
    let parent_dir = norm
        .rsplit_once('/')
        .map(|(p, _)| p.to_string())
        .unwrap_or_default();

    let snapshot = list_personal_requests(storage_root)?;
    let mut removed_dirs = vec![norm.clone()];
    let mut next_dirs = Vec::new();
    let mut seen = HashSet::new();
    for dir in &snapshot.directories {
        let segs = match workspace_store::sanitize_logical_directory_segments(dir) {
            Ok(s) if !s.is_empty() => s.join("/"),
            _ => continue,
        };
        if dir_matches_or_is_descendant(&segs, &norm) {
            if !removed_dirs.iter().any(|d| d == &segs) {
                removed_dirs.push(segs);
            }
        } else if seen.insert(segs.clone()) {
            next_dirs.push(segs);
        }
    }

    for mut req in snapshot.requests {
        let req_dir = workspace_store::sanitize_logical_directory_segments(&req.directory_path)
            .map(|s| s.join("/"))
            .unwrap_or_default();
        if dir_matches_or_is_descendant(&req_dir, &norm) {
            if delete_requests {
                let _ = workspace_store::delete_single_request_by_id(storage_root, &req.id, None)?;
            } else {
                req.directory_path = parent_dir.clone();
                workspace_store::save_single_request_file(storage_root, &req, None)?;
            }
        }
    }

    workspace_store::save_request_directories_manifest(storage_root, &next_dirs, None)?;
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    removed_dirs.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
    for old_d in &removed_dirs {
        remove_empty_request_dir_if_safe(&canonical_root, old_d);
    }
    list_personal_requests(storage_root)
}

/// Executes a Personal Domain Data Bank operation (`db_query`, `redis_cmd`, or `http_call`) under
/// [`DesktopLocalPolicy`], persisting non-secret captured mutations strictly to SQLite runtime
/// state without modifying `.set.json` files or dirtying cloud sync hashes.
#[allow(clippy::too_many_arguments)]
pub async fn run_personal_bank_operation(
    storage_root: &Path,
    db: &RuntimeDb,
    vault: &KeyringVault,
    policy: Arc<DesktopLocalPolicy>,
    local_mock_port: Option<u16>,
    set_slug: &str,
    operation_key: &str,
    env_slug: Option<&str>,
    extra_vars: BTreeMap<String, Value>,
) -> Result<BankOperationResult, DesktopHostError> {
    let target_set_slug = set_slug.trim();
    if target_set_slug.is_empty() {
        return Err(DesktopHostError::invalid_input(
            "变量集合 slug 不能为空",
            "Bank variable set slug must not be empty",
        ));
    }
    validate_bank_set_slug(target_set_slug).map_err(DesktopHostError::from)?;

    let root = storage_root.to_path_buf();
    let (envs, bank): (Vec<EnvironmentSpec>, BankSpec) = tokio::task::spawn_blocking(move || {
        workspace_store::ensure_global_bank_set_file(&root, None)?;
        let canonical = workspace_store::canonicalize_workspace_root(&root)?;
        let mut parse_errors = Vec::new();
        let envs = workspace_store::load_split_environments(&canonical, &mut parse_errors)?;
        let bank = workspace_store::load_split_bank(&canonical, &mut parse_errors)?;
        Ok::<_, DesktopHostError>((envs, bank))
    })
    .await
    .map_err(|err| {
        DesktopHostError::internal(
            format!("加载个人数据银行配置任务异常中断：{err}"),
            format!("Personal data bank load task panicked: {err}"),
        )
    })??;

    let mut working_sets = bank.sets;
    let overrides = load_runtime_var_overrides(db, SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL).await?;
    apply_runtime_var_overrides_to_sets(&mut working_sets, &overrides);

    let op = working_sets
        .iter()
        .find(|s| s.slug == target_set_slug)
        .and_then(|s| s.operations.iter().find(|o| o.key == operation_key))
        .cloned()
        .ok_or_else(|| {
            DesktopHostError::not_found(
                format!("个人数据银行操作 `{target_set_slug}.{operation_key}`"),
                format!(
                    "Personal bank operation `{}.{}`",
                    sanitize_ascii(target_set_slug),
                    sanitize_ascii(operation_key)
                ),
            )
        })?;

    let ds_opt = if op.op_type == BankOperationType::HttpCall {
        None
    } else {
        let ds = bank
            .datasources
            .iter()
            .find(|d| d.key == op.datasource_key)
            .cloned()
            .ok_or_else(|| {
                DesktopHostError::not_found(
                    format!("个人数据源 `{}`", op.datasource_key),
                    format!(
                        "Personal datasource `{}`",
                        sanitize_ascii(&op.datasource_key)
                    ),
                )
            })?;
        Some(ds)
    };

    let mut runtime_env = Map::new();
    let mut secrets = Vec::new();
    let selected_env = env_slug
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|slug| envs.iter().find(|e| e.slug == slug))
        .or_else(|| envs.iter().find(|e| e.is_default))
        .or_else(|| envs.first());
    if let Some(env) = selected_env {
        for var in &env.variables {
            if var.is_secret {
                for candidate in [
                    format!("personal/env/{}/{}", env.slug, var.key),
                    format!("env/{}/{}", env.slug, var.key),
                    format!("bank/{}", var.key),
                ] {
                    if let Some(val) = vault
                        .get_secret(&candidate)
                        .await
                        .map_err(DesktopHostError::from)?
                    {
                        if !val.is_empty() {
                            secrets.push(val.clone());
                        }
                        runtime_env.insert(var.key.clone(), Value::String(val));
                        break;
                    }
                }
            } else if let Some(val) = &var.default_value {
                runtime_env.insert(var.key.clone(), Value::String(val.clone()));
            }
        }
    }

    let mut vars_obj = Map::new();
    for (k, v) in extra_vars {
        vars_obj.insert(k, v);
    }

    // Resolve Data Bank set secrets strictly into the ephemeral in-memory `template_ctx`
    // (never mutating `working_sets`, disk `.set.json`, or SQLite) and register them for
    // error scrubbing. `simmock-core`'s `build_effective_bank_context` skips `var.is_secret`
    // entries on `var_sets`, while keeping `is_secret: true` on `working_sets` preserves both
    // `collect_http_secrets` and `persist_runtime_captured_mutations` safety guards.
    let set_slugs: HashSet<String> = working_sets.iter().map(|s| s.slug.clone()).collect();
    for set in &working_sets {
        for bank_var in &set.variables {
            if !bank_var.is_secret {
                continue;
            }
            let key = bank_var.key.trim();
            let symbol = if bank_var.name.trim().is_empty() {
                key
            } else {
                bank_var.name.trim()
            };
            if key.is_empty() && symbol.is_empty() {
                continue;
            }
            let mut candidates = Vec::with_capacity(6);
            if !key.is_empty() {
                candidates.push(simmock_protocol::bank_set_secret_ref(
                    "personal",
                    None,
                    &set.slug,
                    key,
                ));
                candidates.push(format!("bank-set/{}/{key}", set.slug));
            }
            if !symbol.is_empty() && symbol != key {
                candidates.push(simmock_protocol::bank_set_secret_ref(
                    "personal",
                    None,
                    &set.slug,
                    symbol,
                ));
                candidates.push(format!("bank-set/{}/{symbol}", set.slug));
            }
            if !key.is_empty() {
                candidates.push(format!("bank/{}/{key}", set.slug));
                candidates.push(format!("bank/{key}"));
            }
            for candidate in candidates {
                if let Some(val) = vault
                    .get_secret(&candidate)
                    .await
                    .map_err(DesktopHostError::from)?
                {
                    if val.is_empty() {
                        continue;
                    }
                    secrets.push(val.clone());
                    let entry = vars_obj
                        .entry(set.slug.clone())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(set_map) = entry {
                        if !symbol.is_empty() {
                            set_map
                                .entry(symbol.to_string())
                                .or_insert_with(|| Value::String(val.clone()));
                        }
                        if !key.is_empty() && key != symbol {
                            set_map
                                .entry(key.to_string())
                                .or_insert_with(|| Value::String(val.clone()));
                        }
                    }
                    if set.slug == "global" {
                        if !symbol.is_empty() && !set_slugs.contains(symbol) {
                            vars_obj
                                .entry(symbol.to_string())
                                .or_insert_with(|| Value::String(val.clone()));
                        }
                        if !key.is_empty() && key != symbol && !set_slugs.contains(key) {
                            vars_obj
                                .entry(key.to_string())
                                .or_insert_with(|| Value::String(val.clone()));
                        }
                    }
                    break;
                }
            }
        }
    }

    let template_ctx = json!({
        "vars": Value::Object(vars_obj),
        "env": Value::Object(runtime_env.clone()),
    });

    let cfg = BankConnectorConfig::new(policy as Arc<dyn OutboundPolicy>, Arc::new(vault.clone()))
        .with_caller(OutboundCaller::RunnerStep)
        .with_local_mock_port(local_mock_port)
        .with_sqlite_root(Some(storage_root.to_path_buf()));
    let manager = BankConnectorManager::new(cfg);

    let res = manager
        .execute_operation_with_sets(
            ds_opt.as_ref(),
            &op,
            target_set_slug,
            &template_ctx,
            &[],
            Some(&runtime_env),
            Some(&mut working_sets),
            true,
        )
        .await;
    manager.close_all().await;

    let mut result = res.map_err(|err| {
        let mut host_err = DesktopHostError::from(err);
        for secret in &secrets {
            if !secret.is_empty() {
                host_err.message_zh = host_err.message_zh.replace(secret, "[REDACTED]");
                host_err.message_en = host_err.message_en.replace(secret, "[REDACTED]");
                if let Some(ref mut details) = host_err.details {
                    *details = details.replace(secret, "[REDACTED]");
                }
            }
        }
        host_err
    })?;

    // Workaround for simmock-core 6f6d2c5 bank_manager.rs:939 moving `http.body` into
    // `result_json["body"]` without restoring it.
    if let Some(http_res) = result.http.as_mut() {
        if http_res.body.is_null() {
            if let Some(moved_body) = result.result_json.get("body") {
                if !moved_body.is_null() {
                    http_res.body = moved_body.clone();
                }
            }
        }
    }

    persist_runtime_captured_mutations(
        db,
        SETTING_RUNTIME_VAR_OVERRIDES_PERSONAL,
        &working_sets,
        &result.captured_mutations,
    )
    .await?;

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_store::{RequestAuthSpec, RequestBodyMode, RequestSettingsSpec};
    use simmock_protocol::{GrpcCallType, ProtocolKind, WsFrameType};

    fn sample_req(id: &str, name: &str, url: &str, dir: &str) -> SavedRequestSpec {
        SavedRequestSpec {
            id: id.to_string(),
            name: name.to_string(),
            protocol: ProtocolKind::Http,
            directory_path: dir.to_string(),
            sort_order: 0,
            method: "GET".to_string(),
            url: url.to_string(),
            params: Vec::new(),
            path_params: Vec::new(),
            headers: Vec::new(),
            disabled_auto_headers: Vec::new(),
            auth: RequestAuthSpec::default(),
            body_mode: RequestBodyMode::None,
            body_text: String::new(),
            multipart_fields: Vec::new(),
            binary_file_path: String::new(),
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
    }

    #[tokio::test]
    async fn save_and_delete_personal_request_preserve_broken_and_manual_files_and_report_parse_errors()
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let req_dir = root.join("requests");
        fs::create_dir_all(&req_dir).expect("mkdir requests");

        let good_req = sample_req("good-id", "Good", "https://example.com/v1", "");
        let good_path = req_dir.join("good.req.json");
        fs::write(
            &good_path,
            serde_json::to_vec_pretty(&good_req).expect("serialize good"),
        )
        .expect("write good.req.json");

        let broken_bytes = b"{ invalid json syntax !!!".to_vec();
        let broken_path = req_dir.join("broken.req.json");
        fs::write(&broken_path, &broken_bytes).expect("write broken.req.json");

        let manual_req = sample_req("manual-id", "Manual", "https://example.com/manual", "");
        let manual_bytes = serde_json::to_vec_pretty(&manual_req).expect("serialize manual");
        let manual_path = req_dir.join("manual.req.json");
        fs::write(&manual_path, &manual_bytes).expect("write manual.req.json");

        // Also seed a broken env and broken bank set file to verify parse_errors passthrough.
        fs::create_dir_all(root.join("environments")).expect("mkdir envs");
        fs::write(root.join("environments/broken.env.json"), "{ bad env").expect("write bad env");
        fs::create_dir_all(root.join("bank/sets")).expect("mkdir bank sets");
        fs::write(root.join("bank/sets/broken.set.json"), "{ bad set").expect("write bad set");

        // Save modified `good` request -> broken & manual must remain byte-for-byte intact.
        let updated_good = sample_req("good-id", "Good Updated", "https://example.com/v2", "");
        let snap = save_personal_request(root, updated_good).expect("save updated good");
        assert_eq!(fs::read(&broken_path).expect("read broken"), broken_bytes);
        assert_eq!(fs::read(&manual_path).expect("read manual"), manual_bytes);
        assert!(snap
            .requests
            .iter()
            .any(|r| r.id == "good-id" && r.url == "https://example.com/v2"));
        assert!(snap
            .requests
            .iter()
            .any(|r| r.id == "manual-id"));
        assert!(snap
            .parse_errors
            .iter()
            .any(|e| e.relative_path == "requests/broken.req.json"));

        // Verify env & bank list functions also surface parse_errors.
        let env_snap = list_personal_envs(root).expect("list envs");
        assert!(env_snap
            .parse_errors
            .iter()
            .any(|e| e.relative_path == "environments/broken.env.json"));

        let db = RuntimeDb::open(&root.join("runtime.db")).await.expect("open db");
        let bank_snap = list_personal_bank_sets(root, &db).await.expect("list bank sets");
        assert!(bank_snap
            .parse_errors
            .iter()
            .any(|e| e.relative_path == "bank/sets/broken.set.json"));

        // Delete `good-id` -> only `good.req.json` is deleted; broken & manual stay untouched.
        let deleted = delete_personal_request(root, "good-id").expect("delete good");
        assert!(deleted);
        assert!(!good_path.exists());
        assert_eq!(fs::read(&broken_path).expect("read broken after del"), broken_bytes);
        assert_eq!(fs::read(&manual_path).expect("read manual after del"), manual_bytes);
    }

    #[test]
    fn personal_request_directories_crud_rename_delete_batch_reorder_and_preserve_broken() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        // 1. Create directories (including nested).
        let snap = create_personal_request_directory(root, "orders").expect("create orders");
        assert_eq!(snap.directories, vec!["orders"]);
        let snap =
            create_personal_request_directory(root, "orders/admin").expect("create orders/admin");
        assert_eq!(snap.directories, vec!["orders", "orders/admin"]);
        assert!(root.join("requests/orders/admin").is_dir());

        // 2. Save requests into nested directory + seed root & nested broken `.req.json`.
        let mut r1 = sample_req("req-1", "First", "https://example.com/1", "orders/admin");
        r1.sort_order = 1;
        let mut r2 = sample_req("req-2", "Second", "https://example.com/2", "orders/admin");
        r2.sort_order = 2;
        save_personal_request(root, r1.clone()).expect("save r1");
        save_personal_request(root, r2.clone()).expect("save r2");

        let broken_root = root.join("requests/broken.req.json");
        let broken_nested = root.join("requests/orders/admin/broken-nested.req.json");
        let broken_bytes = b"{ not valid json".to_vec();
        fs::write(&broken_root, &broken_bytes).expect("write broken root");
        fs::write(&broken_nested, &broken_bytes).expect("write broken nested");

        // 3. Batch save reorders sort_order & moves r2 to parent `orders`; broken files survive!
        r2.directory_path = "orders".to_string();
        r2.sort_order = 0;
        r1.sort_order = 1;
        let after_batch = save_personal_request_batch(
            root,
            vec![r1.clone(), r2.clone()],
            vec!["orders".to_string(), "orders/admin".to_string()],
        )
        .expect("batch save");
        assert_eq!(fs::read(&broken_root).unwrap(), broken_bytes);
        assert_eq!(fs::read(&broken_nested).unwrap(), broken_bytes);
        assert!(after_batch
            .parse_errors
            .iter()
            .any(|e| e.relative_path == "requests/broken.req.json"));
        assert!(after_batch
            .parse_errors
            .iter()
            .any(|e| e.relative_path == "requests/orders/admin/broken-nested.req.json"));
        let b_r1 = after_batch.requests.iter().find(|r| r.id == "req-1").unwrap();
        let b_r2 = after_batch.requests.iter().find(|r| r.id == "req-2").unwrap();
        assert_eq!(b_r1.directory_path, "orders/admin");
        assert_eq!(b_r1.sort_order, 1);
        assert_eq!(b_r2.directory_path, "orders");
        assert_eq!(b_r2.sort_order, 0);

        // 4. Rename `orders` -> `billing`: updates directories & request directory_path!
        let renamed = rename_personal_request_directory(root, "orders", "billing")
            .expect("rename orders -> billing");
        assert_eq!(renamed.directories, vec!["billing", "billing/admin"]);
        assert_eq!(
            renamed
                .requests
                .iter()
                .find(|r| r.id == "req-1")
                .unwrap()
                .directory_path,
            "billing/admin"
        );
        assert_eq!(
            renamed
                .requests
                .iter()
                .find(|r| r.id == "req-2")
                .unwrap()
                .directory_path,
            "billing"
        );
        assert_eq!(fs::read(&broken_nested).unwrap(), broken_bytes);

        // 5. Delete `billing/admin` with delete_requests=false -> moves req-1 to parent `billing`.
        let moved = delete_personal_request_directory(root, "billing/admin", false)
            .expect("delete billing/admin without deleting requests");
        assert_eq!(moved.directories, vec!["billing"]);
        assert_eq!(
            moved
                .requests
                .iter()
                .find(|r| r.id == "req-1")
                .unwrap()
                .directory_path,
            "billing"
        );

        // 6. Delete `billing` with delete_requests=true -> deletes req-1 & req-2, keeps broken!
        let purged = delete_personal_request_directory(root, "billing", true)
            .expect("delete billing with requests");
        assert!(purged.directories.is_empty());
        assert!(purged.requests.is_empty());
        assert_eq!(fs::read(&broken_root).unwrap(), broken_bytes);
        assert_eq!(fs::read(&broken_nested).unwrap(), broken_bytes);

        // 7. Validation guards: traversal, rename into descendant, duplicate ID, plaintext secret.
        assert!(create_personal_request_directory(root, "../escape").is_err());
        assert!(rename_personal_request_directory(root, "a", "a/b").is_err());
        let dup_err = save_personal_request_batch(root, vec![r1.clone(), r1.clone()], vec![])
            .expect_err("duplicate IDs must fail");
        assert_eq!(dup_err.code, "desktop.invalid_input");

        let mut bad_sec = sample_req("bad-sec", "Bad", "https://example.com", "secret-dir");
        bad_sec.headers.push(crate::workspace_store::RequestKvItem {
            key: "Authorization".to_string(),
            value: "Bearer real-plaintext-secret-token".to_string(),
            enabled: true,
            description: String::new(),
        });
        let sec_err = save_personal_request_batch(root, vec![bad_sec], vec!["secret-dir".to_string()])
            .expect_err("plaintext secret must fail closed");
        assert_eq!(sec_err.code, "protocol.secret_plaintext_forbidden");
        assert!(!root.join("requests/secret-dir").exists());
    }
}
