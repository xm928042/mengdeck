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
}

/// Snapshot of Personal Domain saved requests and collection folders.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalRequestsSnapshot {
    /// Loaded saved requests from `<storage_root>/requests/`.
    pub requests: Vec<SavedRequestSpec>,
    /// Loaded logical folder list from `<storage_root>/requests/collection.json`.
    pub directories: Vec<String>,
    /// Non-fatal per-file parse diagnostics collected while reading `<storage_root>/requests/`.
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

/// Reads non-secret local runtime variable overrides from SQLite `app_settings`.
pub async fn load_runtime_var_overrides(
    db: &RuntimeDb,
    setting_key: &str,
) -> Result<RuntimeVarOverrides, DesktopHostError> {
    let Some(rec) = db.get_app_setting(setting_key).await? else {
        return Ok(BTreeMap::new());
    };
    let parsed: RuntimeVarOverrides = serde_json::from_str(&rec.value_json).map_err(|err| {
        DesktopHostError::internal(
            format!("解析本地运行时变量覆盖 `{setting_key}` 失败：{err}"),
            format!("Failed to decode local runtime var overrides `{setting_key}`: {err}"),
        )
    })?;
    Ok(parsed)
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
                });
            }
        }
    }
}

/// Persists non-secret captured mutations into SQLite `app_settings` without modifying disk
/// `.set.json` files (so canonical cloud sync hashes remain strictly unchanged).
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

    let mut overrides = load_runtime_var_overrides(db, setting_key).await?;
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
        let entry = overrides
            .entry(mutation.target_set_slug.clone())
            .or_default();
        if entry.get(&mutation.key).map(String::as_str) != Some(val_str.as_str()) {
            entry.insert(mutation.key.clone(), val_str);
            changed = true;
        }
    }

    if changed {
        let encoded = serde_json::to_string(&overrides).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化运行时变量覆盖失败：{err}"),
                format!("Failed to encode runtime var overrides: {err}"),
            )
        })?;
        db.set_app_setting(setting_key, &encoded).await?;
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
    let mut overrides = load_runtime_var_overrides(db, setting_key).await?;
    let Some(set_map) = overrides.get_mut(&saved_set.slug) else {
        return Ok(());
    };
    let before = set_map.len();
    set_map.retain(|k, _| {
        match saved_set
            .variables
            .iter()
            .find(|v| v.name == *k || v.key == *k)
        {
            Some(var) if var.is_secret => false,
            Some(var) => var.source == "extracted",
            None => false,
        }
    });
    let changed = set_map.len() != before;
    if set_map.is_empty() {
        overrides.remove(&saved_set.slug);
    }
    if changed {
        let encoded = serde_json::to_string(&overrides).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化运行时变量覆盖失败：{err}"),
                format!("Failed to encode runtime var overrides: {err}"),
            )
        })?;
        db.set_app_setting(setting_key, &encoded).await?;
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
    let mut overrides = load_runtime_var_overrides(db, setting_key).await?;
    if overrides.remove(slug.trim()).is_some() {
        let encoded = serde_json::to_string(&overrides).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化运行时变量覆盖失败：{err}"),
                format!("Failed to encode runtime var overrides: {err}"),
            )
        })?;
        db.set_app_setting(setting_key, &encoded).await?;
    }
    Ok(())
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
pub fn list_personal_envs(storage_root: &Path) -> Result<Vec<EnvironmentSpec>, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let mut parse_errors = Vec::new();
    workspace_store::load_split_environments(&canonical_root, &mut parse_errors)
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
    fs::remove_file(&path).map_err(|err| {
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
) -> Result<Vec<BankVariableSetSpec>, DesktopHostError> {
    let root = storage_root.to_path_buf();
    let mut sets = tokio::task::spawn_blocking(move || {
        workspace_store::ensure_global_bank_set_file(&root, None)?;
        let canonical = workspace_store::canonicalize_workspace_root(&root)?;
        let mut parse_errors = Vec::new();
        let bank = workspace_store::load_split_bank(&canonical, &mut parse_errors)?;
        Ok::<_, DesktopHostError>(bank.sets)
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
    Ok(sets)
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
    workspace_store::save_workspace_requests(&canonical_root, requests, directories, None)?;
    list_personal_requests(&canonical_root)
}

/// Validates and atomically upserts a Personal Domain saved request (including `pre_steps`/`post_steps`).
pub fn save_personal_request(
    storage_root: &Path,
    request: SavedRequestSpec,
) -> Result<PersonalRequestsSnapshot, DesktopHostError> {
    let trimmed_id = request.id.trim();
    if trimmed_id.is_empty() {
        return Err(DesktopHostError::invalid_input(
            "个人请求缺少有效的 id",
            "Personal saved request is missing a non-empty id",
        ));
    }
    let display_rel = if request.name.trim().is_empty() {
        format!("requests/{trimmed_id}.req.json")
    } else {
        format!("requests/{} ({trimmed_id})", request.name.trim())
    };
    workspace_store::validate_saved_request_secrets(&request, &display_rel)?;

    let mut snap = list_personal_requests(storage_root)?;
    if let Some(pos) = snap.requests.iter().position(|r| r.id == trimmed_id) {
        snap.requests[pos] = request.clone();
    } else {
        snap.requests.push(request.clone());
    }
    let dir = request.directory_path.trim().to_string();
    if !dir.is_empty() {
        let mut seen: HashSet<String> = snap.directories.iter().cloned().collect();
        if seen.insert(dir.clone()) {
            snap.directories.push(dir);
        }
    }
    workspace_store::save_workspace_requests(
        storage_root,
        &snap.requests,
        &snap.directories,
        None,
    )?;
    list_personal_requests(storage_root)
}

/// Deletes a Personal Domain saved request by `id`.
pub fn delete_personal_request(storage_root: &Path, id: &str) -> Result<bool, DesktopHostError> {
    let trimmed_id = id.trim();
    if trimmed_id.is_empty() {
        return Ok(false);
    }
    let mut snap = list_personal_requests(storage_root)?;
    let before = snap.requests.len();
    snap.requests.retain(|r| r.id != trimmed_id);
    if snap.requests.len() == before {
        return Ok(false);
    }
    workspace_store::save_workspace_requests(
        storage_root,
        &snap.requests,
        &snap.directories,
        None,
    )?;
    Ok(true)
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
            let mut candidates = Vec::with_capacity(4);
            if !key.is_empty() {
                candidates.push(format!("bank-set/{}/{key}", set.slug));
            }
            if !symbol.is_empty() && symbol != key {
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

    let result = res.map_err(|err| {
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
    use crate::workspace_store::{
        RequestAuthSpec, RequestBodyMode, RequestKvItem, RequestSettingsSpec,
    };
    use simmock_protocol::{GrpcCallType, ProtocolKind, WsFrameType};

    fn sample_req(id: &str, name: &str, dir: &str, url: &str) -> SavedRequestSpec {
        SavedRequestSpec {
            id: id.to_string(),
            name: name.to_string(),
            directory_path: dir.to_string(),
            sort_order: 0,
            protocol: ProtocolKind::Http,
            method: "GET".to_string(),
            url: url.to_string(),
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
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            settings: RequestSettingsSpec::default(),
            description: String::new(),
        }
    }

    #[test]
    fn save_personal_requests_persists_tree_empty_dirs_renames_and_deletes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        let req_a = sample_req("req-a", "List Orders", "orders", "https://api.example.com/orders");
        let req_b = sample_req("req-b", "Health", "", "https://api.example.com/health");
        let saved = save_personal_requests(
            root,
            &[req_a.clone(), req_b],
            &["orders".to_string(), "empty-folder".to_string()],
        )
        .expect("bulk save should succeed");
        assert!(saved.parse_errors.is_empty());
        assert_eq!(saved.requests.len(), 2);
        assert_eq!(saved.directories, vec!["orders", "empty-folder"]);

        // Rename directory and remove req-b.
        let mut moved = req_a;
        moved.directory_path = "billing".to_string();
        let updated = save_personal_requests(root, &[moved], &["billing".to_string()])
            .expect("rename/delete bulk save should succeed");
        assert!(updated.parse_errors.is_empty());
        assert_eq!(updated.requests.len(), 1);
        assert_eq!(updated.requests[0].id, "req-a");
        assert_eq!(updated.requests[0].directory_path, "billing");
        assert_eq!(updated.directories, vec!["billing"]);
    }

    #[test]
    fn save_personal_requests_rejects_plaintext_secret_without_mutating_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        let clean = sample_req("req-clean", "Clean", "safe", "https://api.example.com/ok");
        save_personal_requests(root, &[clean], &["safe".to_string()]).expect("initial save");

        let mut bad = sample_req("req-bad", "Bad", "safe", "https://api.example.com/bad");
        bad.headers.push(RequestKvItem {
            key: "Authorization".to_string(),
            value: "Bearer smp_live_secret_value_123456".to_string(),
            enabled: true,
            description: String::new(),
        });
        let err = save_personal_requests(root, &[bad], &["safe".to_string()])
            .expect_err("plaintext secret must be blocked");
        assert!(
            err.code.contains("secret") || err.message_zh.contains("明文"),
            "unexpected error: {err:?}"
        );

        let after = list_personal_requests(root).expect("reload");
        assert_eq!(after.requests.len(), 1);
        assert_eq!(after.requests[0].id, "req-clean");
    }

    #[test]
    fn list_personal_requests_reports_corrupt_file_in_parse_errors_without_blocking_healthy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        let healthy = sample_req("req-ok", "Healthy", "", "https://api.example.com/ok");
        save_personal_requests(root, &[healthy], &[]).expect("save healthy");
        fs::write(root.join("requests/broken.req.json"), "{ invalid json").expect("write broken");

        let listed = list_personal_requests(root).expect("list should still succeed");
        assert_eq!(listed.requests.len(), 1);
        assert_eq!(listed.requests[0].id, "req-ok");
        assert_eq!(listed.parse_errors.len(), 1);
        assert!(listed.parse_errors[0].relative_path.ends_with("broken.req.json"));
    }
}
