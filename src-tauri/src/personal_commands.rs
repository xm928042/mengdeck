//! Tauri commands and helpers for Personal Domain Data Bank datasources.
//!
//! Datasource metadata is persisted strictly under `<storage_root>/bank/datasources.json`
//! (zero plaintext passwords). Passwords are stored exclusively in OS Keychain / encrypted vault
//! under the canonical `simmock_protocol::datasource_secret_ref("personal", None, &ds.key)` slot.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use simmock_protocol::{datasource_secret_ref, validate_project_json_secrets, DataSourceSpec};
use simmock_runner::{BankConnectorConfig, BankConnectorManager, DataSourceHealthReport};
use simmock_template::{DesktopLocalPolicy, OutboundCaller, OutboundPolicy};
use tauri::State;

use crate::error::DesktopHostError;
use crate::host_runtime::DesktopHostRuntime;
use crate::keyring::{canonical_ref_to_slot, KeyringVault};
use crate::workspace_store;

/// Snapshot returned by `personal_bank_datasource_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalDatasourcesSnapshot {
    pub datasources: Vec<DataSourceSpec>,
    #[serde(default)]
    pub parse_errors: Vec<DesktopHostError>,
}

fn validate_datasource_key(raw: &str) -> Result<String, DesktopHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(DesktopHostError::invalid_input(
            format!("数据源键名 `{raw}` 非法：不能为空或包含空白/路径分隔符"),
            format!("Invalid datasource key `{raw}`: must be non-empty without whitespace or separators"),
        ));
    }
    Ok(trimmed.to_string())
}

fn load_datasources_file(storage_root: &Path) -> Result<PersonalDatasourcesSnapshot, DesktopHostError> {
    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let path = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank/datasources.json")?;
    if !path.exists() {
        return Ok(PersonalDatasourcesSnapshot {
            datasources: Vec::new(),
            parse_errors: Vec::new(),
        });
    }
    let raw = fs::read_to_string(&path).map_err(|err| {
        DesktopHostError::io(
            "读取个人数据源配置失败 `bank/datasources.json`",
            "Failed to read personal datasources `bank/datasources.json`",
            err,
        )
    })?;
    let mut parse_errors = Vec::new();
    let datasources = match serde_json::from_str::<Vec<DataSourceSpec>>(&raw) {
        Ok(list) => list,
        Err(err) => {
            parse_errors.push(DesktopHostError::new(
                "desktop.invalid_json",
                format!("解析 `bank/datasources.json` 失败：{err}"),
                format!("Failed to parse `bank/datasources.json`: {err}"),
            ));
            Vec::new()
        }
    };
    Ok(PersonalDatasourcesSnapshot {
        datasources,
        parse_errors,
    })
}

fn save_datasources_file(
    storage_root: &Path,
    datasources: &[DataSourceSpec],
) -> Result<(), DesktopHostError> {
    let ds_val = serde_json::to_value(datasources).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化个人数据源失败：{err}"),
            format!("Failed to serialize personal datasources: {err}"),
        )
    })?;
    let wrapped = json!({ "bank": { "datasources": ds_val } });
    validate_project_json_secrets(&wrapped).map_err(DesktopHostError::from)?;
    workspace_store::validate_no_smp_tokens_in_json(&wrapped, "bank/datasources.json")?;

    let canonical_root = workspace_store::canonicalize_workspace_root(storage_root)?;
    let bank_dir = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank")?;
    workspace_store::ensure_dir_all_tracked(&bank_dir, None)?;
    let path = workspace_store::resolve_safe_workspace_path(&canonical_root, "bank/datasources.json")?;
    workspace_store::atomic_write_bytes(
        &path,
        workspace_store::to_pretty_json_deterministic(&datasources)?.as_bytes(),
        None,
    )
}

/// Core implementation for listing personal datasources.
pub fn list_personal_datasources(
    storage_root: &Path,
) -> Result<PersonalDatasourcesSnapshot, DesktopHostError> {
    load_datasources_file(storage_root)
}

/// Core implementation for saving a personal datasource (password stored strictly in Keychain).
pub fn save_personal_datasource(
    storage_root: &Path,
    vault: &KeyringVault,
    mut datasource: DataSourceSpec,
    password: Option<String>,
) -> Result<DataSourceSpec, DesktopHostError> {
    let key = validate_datasource_key(&datasource.key)?;
    datasource.key = key.clone();
    if datasource.managed_by_server {
        return Err(DesktopHostError::invalid_input(
            "不能在个人域保存 `managed_by_server: true` 的系统预设数据源",
            "Cannot save a `managed_by_server: true` datasource in the personal domain",
        ));
    }

    let canonical_ref = datasource_secret_ref("personal", None, &key);
    let (slot_scope, slot_key) = canonical_ref_to_slot(&canonical_ref)?;

    let mut wrote_secret = false;
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        vault.set_secret(&slot_scope, &slot_key, &pw)?;
        datasource.secret_ref = Some(canonical_ref);
        wrote_secret = true;
    } else if datasource
        .secret_ref
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty())
        || vault.has_secret(&slot_scope, &slot_key)
    {
        datasource.secret_ref = Some(canonical_ref);
    }

    let mut snapshot = load_datasources_file(storage_root)?;
    if let Some(idx) = snapshot.datasources.iter().position(|d| d.key == key) {
        snapshot.datasources[idx] = datasource.clone();
    } else {
        snapshot.datasources.push(datasource.clone());
    }
    if let Err(err) = save_datasources_file(storage_root, &snapshot.datasources) {
        if wrote_secret {
            let _ = vault.delete_secret(&slot_scope, &slot_key);
        }
        return Err(err);
    }
    Ok(datasource)
}

/// Core implementation for deleting a personal datasource and cleaning its Keychain slot.
pub fn delete_personal_datasource(
    storage_root: &Path,
    vault: &KeyringVault,
    key: &str,
) -> Result<bool, DesktopHostError> {
    let clean_key = validate_datasource_key(key)?;
    let mut snapshot = load_datasources_file(storage_root)?;
    let before = snapshot.datasources.len();
    snapshot.datasources.retain(|d| d.key != clean_key);
    if snapshot.datasources.len() == before {
        return Ok(false);
    }
    save_datasources_file(storage_root, &snapshot.datasources)?;
    let canonical_ref = datasource_secret_ref("personal", None, &clean_key);
    if let Ok((slot_scope, slot_key)) = canonical_ref_to_slot(&canonical_ref) {
        let _ = vault.delete_secret(&slot_scope, &slot_key);
    }
    Ok(true)
}

/// Core implementation for testing connectivity to a saved personal datasource.
pub async fn test_personal_datasource(
    storage_root: &Path,
    vault: &KeyringVault,
    policy: Arc<DesktopLocalPolicy>,
    key: &str,
) -> Result<DataSourceHealthReport, DesktopHostError> {
    let clean_key = validate_datasource_key(key)?;
    let root = storage_root.to_path_buf();
    let snapshot = tokio::task::spawn_blocking(move || load_datasources_file(&root))
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("读取个人数据源任务异常中断：{err}"),
                format!("Personal datasource load task panicked: {err}"),
            )
        })??;
    let ds = snapshot
        .datasources
        .into_iter()
        .find(|d| d.key == clean_key)
        .ok_or_else(|| {
            DesktopHostError::not_found(
                format!("个人数据源 `{clean_key}`"),
                format!("Personal datasource `{clean_key}`"),
            )
        })?;
    let cfg = BankConnectorConfig::new(policy as Arc<dyn OutboundPolicy>, Arc::new(vault.clone()))
        .with_caller(OutboundCaller::RunnerStep)
        .with_sqlite_root(Some(storage_root.to_path_buf()));
    let manager = BankConnectorManager::new(cfg);
    let res = manager
        .test_connection(&ds)
        .await
        .map_err(DesktopHostError::from);
    manager.close_all().await;
    res
}

/// Lists Personal Domain datasources from `<storage_root>/bank/datasources.json`.
#[tauri::command]
pub async fn personal_bank_datasource_list(
    runtime: State<'_, DesktopHostRuntime>,
) -> Result<PersonalDatasourcesSnapshot, DesktopHostError> {
    let root = runtime.personal_storage_root().await?;
    tokio::task::spawn_blocking(move || list_personal_datasources(&root))
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("加载个人数据源任务异常中断：{err}"),
                format!("Personal datasource list task panicked: {err}"),
            )
        })?
}

/// Saves a Personal Domain datasource metadata entry and optionally updates its Keychain password.
#[tauri::command]
pub async fn personal_bank_datasource_save(
    runtime: State<'_, DesktopHostRuntime>,
    datasource: DataSourceSpec,
    password: Option<String>,
) -> Result<DataSourceSpec, DesktopHostError> {
    let root = runtime.personal_storage_root().await?;
    let vault = runtime.vault_clone();
    tokio::task::spawn_blocking(move || save_personal_datasource(&root, &vault, datasource, password))
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("保存个人数据源任务异常中断：{err}"),
                format!("Personal datasource save task panicked: {err}"),
            )
        })?
}

/// Deletes a Personal Domain datasource entry and cleans its Keychain password slot.
#[tauri::command]
pub async fn personal_bank_datasource_delete(
    runtime: State<'_, DesktopHostRuntime>,
    key: String,
) -> Result<bool, DesktopHostError> {
    let root = runtime.personal_storage_root().await?;
    let vault = runtime.vault_clone();
    tokio::task::spawn_blocking(move || delete_personal_datasource(&root, &vault, &key))
        .await
        .map_err(|err| {
            DesktopHostError::internal(
                format!("删除个人数据源任务异常中断：{err}"),
                format!("Personal datasource delete task panicked: {err}"),
            )
        })?
}

/// Tests connectivity to a Personal Domain datasource using Keychain secret resolution.
#[tauri::command]
pub async fn personal_bank_datasource_test(
    runtime: State<'_, DesktopHostRuntime>,
    key: String,
) -> Result<DataSourceHealthReport, DesktopHostError> {
    let root = runtime.personal_storage_root().await?;
    let vault = runtime.vault_clone();
    let policy = runtime.outbound_policy_clone();
    test_personal_datasource(&root, &vault, policy, &key).await
}
