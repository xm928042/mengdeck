//! Unified `MengDeck` dual-domain storage root manager, safe migration, and legacy project import.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use simmock_protocol::{
    has_legacy_bank_arrays, migrate_legacy_bank_json, rewrite_legacy_template_refs_in_project,
    validate_project_code, validate_project_json_secrets, validate_project_secrets,
    LegacyBankMigrationReport, RESERVED_PROJECT_CODES,
};
use simmock_runner::error::sanitize_ascii;
use uuid::Uuid;

use crate::error::DesktopHostError;
use crate::runtime_db::{MockProjectRecord, RuntimeDb};
use crate::workspace_store;

/// Default top-level storage directory name created under the user's Documents (or Home) folder.
pub const DEFAULT_STORAGE_DIR_NAME: &str = "MengDeck";

/// Non-secret root metadata manifest file stored at `<storage_root>/mengdeck.workspace.json`.
pub const WORKSPACE_ROOT_MANIFEST_FILE: &str = "mengdeck.workspace.json";

/// Canonical format marker for `mengdeck.workspace.json`.
pub const WORKSPACE_ROOT_FORMAT: &str = "mengdeck-workspace";

/// Top-level subdirectories provisioned for the dual-domain `MengDeck` storage layout.
pub const DUAL_DOMAIN_DIRS: [&str; 7] = [
    "requests",
    "environments",
    "bank/sets",
    "scenarios",
    "load_plans",
    "datasets",
    "projects",
];

/// Lightweight non-secret root metadata written to `<storage_root>/mengdeck.workspace.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRootManifest {
    pub format: String,
    pub name: String,
    pub updated_at: String,
}

/// Result returned when resolving and provisioning the unified `MengDeck` storage root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageInitResult {
    /// Canonical resolved storage root directory path.
    pub root: PathBuf,
    /// Whether initialization fell back from `<docs_dir>/MengDeck` to `<home_dir>/MengDeck`.
    pub used_fallback: bool,
    /// Optional non-blocking bilingual notice (for example when fallback occurred).
    pub notice: Option<DesktopHostError>,
}

/// Result returned when switching or migrating the storage root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSwitchResult {
    pub root: PathBuf,
    #[serde(default)]
    pub skipped_symlinks: Vec<String>,
}

/// Result returned when importing a legacy project directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportOutcome {
    pub record: MockProjectRecord,
    pub migration_report: LegacyBankMigrationReport,
    #[serde(default)]
    pub skipped_symlinks: Vec<String>,
}

/// Manages initialization, verified relocation, and legacy project import for the `MengDeck`
/// dual-domain plaintext storage root.
#[derive(Debug, Clone, Default)]
pub struct StorageManager {
    docs_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    cached_root: Arc<RwLock<Option<PathBuf>>>,
}

impl StorageManager {
    /// Creates a [`StorageManager`] that resolves platform Documents and Home directories lazily.
    #[must_use]
    pub fn new() -> Self {
        Self {
            docs_dir: None,
            home_dir: None,
            cached_root: Arc::new(RwLock::new(None)),
        }
    }

    /// Creates a [`StorageManager`] with explicit Documents and Home directory overrides (for tests).
    #[must_use]
    pub fn with_default_dirs(docs_dir: Option<PathBuf>, home_dir: Option<PathBuf>) -> Self {
        Self {
            docs_dir,
            home_dir,
            cached_root: Arc::new(RwLock::new(None)),
        }
    }

    fn set_cached_root(&self, root: Option<PathBuf>) {
        if let Ok(mut guard) = self.cached_root.write() {
            *guard = root;
        }
    }

    fn get_cached_root(&self) -> Option<PathBuf> {
        self.cached_root.read().ok().and_then(|g| g.clone())
    }

    /// Ensures the unified storage root is initialized, persisting `app_settings.storage_root`.
    ///
    /// Caches the verified canonical root in memory so read-only list IPCs do not create probe
    /// files on disk on every call. If a previously configured custom root disappears (for example
    /// an unmounted `/Volumes/...` disk), returns `desktop.storage_root_unavailable` instead of
    /// blindly calling `create_dir_all`.
    pub async fn ensure_initialized(
        &self,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {
        if let Some(configured) = db.get_storage_root().await? {
            let configured_path = PathBuf::from(&configured);
            if let Some(cached) = self.get_cached_root() {
                if (cached == configured_path
                    || fs::canonicalize(&configured_path)
                        .ok()
                        .as_ref()
                        == Some(&cached))
                    && cached.is_dir()
                {
                    return Ok(StorageInitResult {
                        root: cached,
                        used_fallback: false,
                        notice: None,
                    });
                }
            }
            if !configured_path.exists() || !configured_path.is_dir() {
                self.set_cached_root(None);
                return Err(DesktopHostError::new(
                    "desktop.storage_root_unavailable",
                    format!(
                        "已配置的存储目录 `{configured}` 当前不可访问（磁盘未挂载或已被移动），请重新选择目录或重置为默认目录"
                    ),
                    format!(
                        "Configured storage root `{}` is unavailable (unmounted or moved); choose another folder or reset to default",
                        sanitize_ascii(&configured)
                    ),
                ));
            }
            let root = init_dual_domain_root(&configured_path).map_err(|err| {
                DesktopHostError::new(
                    "desktop.storage_init_failed",
                    format!(
                        "无法初始化已配置的存储目录 `{configured}`：{}",
                        err.message_zh
                    ),
                    format!(
                        "Failed to initialize configured storage root `{}`: {}",
                        sanitize_ascii(&configured),
                        err.message_en
                    ),
                )
            })?;
            self.set_cached_root(Some(root.clone()));
            return Ok(StorageInitResult {
                root,
                used_fallback: false,
                notice: None,
            });
        }

        let docs = self.docs_dir.clone().or_else(resolve_platform_docs_dir);
        let home = self.home_dir.clone().or_else(resolve_platform_home_dir);
        let init = Self::ensure_initialized_with_dirs(docs, home, db).await?;
        self.set_cached_root(Some(init.root.clone()));
        Ok(init)
    }

    /// Resets `app_settings.storage_root` back to the platform default (`Documents/MengDeck`,
    /// falling back to `Home/MengDeck`) without touching or deleting the previously configured root.
    pub async fn reset_to_default(
        &self,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {
        let docs = self.docs_dir.clone().or_else(resolve_platform_docs_dir);
        let home = self.home_dir.clone().or_else(resolve_platform_home_dir);
        let init = Self::provision_default_dirs(docs, home, db).await?;
        self.set_cached_root(Some(init.root.clone()));
        Ok(init)
    }

    /// Testable initialization helper accepting explicit `docs_dir` and `home_dir` candidates.
    pub async fn ensure_initialized_with_dirs(
        docs_dir: Option<PathBuf>,
        home_dir: Option<PathBuf>,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {
        if let Some(configured) = db.get_storage_root().await? {
            let configured_path = PathBuf::from(&configured);
            if !configured_path.exists() || !configured_path.is_dir() {
                return Err(DesktopHostError::new(
                    "desktop.storage_root_unavailable",
                    format!(
                        "已配置的存储目录 `{configured}` 当前不可访问（磁盘未挂载或已被移动），请重新选择目录或重置为默认目录"
                    ),
                    format!(
                        "Configured storage root `{}` is unavailable (unmounted or moved); choose another folder or reset to default",
                        sanitize_ascii(&configured)
                    ),
                ));
            }
            let root = init_dual_domain_root(&configured_path).map_err(|err| {
                DesktopHostError::new(
                    "desktop.storage_init_failed",
                    format!(
                        "无法初始化已配置的存储目录 `{configured}`：{}",
                        err.message_zh
                    ),
                    format!(
                        "Failed to initialize configured storage root `{}`: {}",
                        sanitize_ascii(&configured),
                        err.message_en
                    ),
                )
            })?;
            return Ok(StorageInitResult {
                root,
                used_fallback: false,
                notice: None,
            });
        }
        Self::provision_default_dirs(docs_dir, home_dir, db).await
    }

    async fn provision_default_dirs(
        docs_dir: Option<PathBuf>,
        home_dir: Option<PathBuf>,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {

        let primary_candidate = docs_dir.map(|d| d.join(DEFAULT_STORAGE_DIR_NAME));
        let fallback_candidate = home_dir.map(|h| h.join(DEFAULT_STORAGE_DIR_NAME));

        let mut primary_err_detail: Option<DesktopHostError> = None;
        if let Some(primary) = primary_candidate {
            match init_dual_domain_root(&primary) {
                Ok(root) => {
                    db.set_storage_root(&root).await?;
                    return Ok(StorageInitResult {
                        root,
                        used_fallback: false,
                        notice: None,
                    });
                }
                Err(err) => {
                    primary_err_detail = Some(err);
                }
            }
        }

        if let Some(fallback) = fallback_candidate {
            match init_dual_domain_root(&fallback) {
                Ok(root) => {
                    db.set_storage_root(&root).await?;
                    let reason_zh = primary_err_detail
                        .as_ref()
                        .map(|e| format!("（原因：{}）", e.message_zh))
                        .unwrap_or_default();
                    let reason_en = primary_err_detail
                        .as_ref()
                        .map(|e| format!(" ({})", e.message_en))
                        .unwrap_or_default();
                    let notice = DesktopHostError::new(
                        "desktop.storage_fallback_home",
                        format!(
                            "无法在文档目录创建 MengDeck 存储区{reason_zh}，已回退至 `{}`",
                            root.display()
                        ),
                        format!(
                            "Could not initialize MengDeck storage in Documents{reason_en}; fell back to `{}`",
                            sanitize_ascii(&root.display().to_string())
                        ),
                    );
                    return Ok(StorageInitResult {
                        root,
                        used_fallback: true,
                        notice: Some(notice),
                    });
                }
                Err(fallback_err) => {
                    return Err(DesktopHostError::new(
                        "desktop.storage_init_failed",
                        format!(
                            "无法初始化 MengDeck 存储目录（回退目录亦失败：{}）",
                            fallback_err.message_zh
                        ),
                        format!(
                            "Failed to initialize MengDeck storage directory (fallback also failed: {})",
                            fallback_err.message_en
                        ),
                    ));
                }
            }
        }

        let err_zh = primary_err_detail
            .as_ref()
            .map(|e| e.message_zh.as_str())
            .unwrap_or("未找到可用的文档目录或主目录");
        let err_en = primary_err_detail
            .as_ref()
            .map(|e| e.message_en.as_str())
            .unwrap_or("no writable Documents or Home directory found");
        Err(DesktopHostError::new(
            "desktop.storage_init_failed",
            format!("无法初始化 MengDeck 存储目录：{err_zh}"),
            format!("Failed to initialize MengDeck storage directory: {err_en}"),
        ))
    }

    /// Switches `app_settings.storage_root` to `target`, optionally migrating all files with
    /// pre-swap file count and byte-size verification inside `spawn_blocking`.
    pub async fn change_storage_root(
        &self,
        db: &RuntimeDb,
        target: PathBuf,
        migrate: bool,
    ) -> Result<PathBuf, DesktopHostError> {
        Ok(self.change_storage_root_detailed(db, target, migrate).await?.root)
    }

    /// Detailed variant of [`Self::change_storage_root`] returning skipped external symlinks.
    pub async fn change_storage_root_detailed(
        &self,
        db: &RuntimeDb,
        target: PathBuf,
        migrate: bool,
    ) -> Result<StorageSwitchResult, DesktopHostError> {
        let raw_target = target.to_string_lossy();
        if target.as_os_str().is_empty() || raw_target.trim().is_empty() {
            return Err(migrate_failed(
                "目标存储目录路径不能为空",
                "Target storage root path must not be empty",
            ));
        }

        if let Ok(meta) = fs::symlink_metadata(&target) {
            if !meta.is_dir() && !(meta.file_type().is_symlink() && target.is_dir()) {
                return Err(migrate_failed(
                    format!("目标路径 `{}` 不是目录", target.display()),
                    format!(
                        "Target path `{}` is not a directory",
                        sanitize_ascii(&target.display().to_string())
                    ),
                ));
            }
        }

        let normalized_target =
            normalize_target_path(&target).map_err(|err| migrate_failed(err.message_zh, err.message_en))?;

        let current_opt = db.get_storage_root().await?;
        let mut skipped_symlinks = Vec::new();
        let rollback_holder: MigrationRollback;
        let canonical_new = if let Some(current_str) = current_opt {
            let current_path = PathBuf::from(&current_str);
            let canonical_current = fs::canonicalize(&current_path).unwrap_or(current_path);

            if canonical_current == normalized_target {
                let initialized = init_dual_domain_root(&normalized_target)
                    .map_err(|err| migrate_failed(err.message_zh, err.message_en))?;
                self.set_cached_root(Some(initialized.clone()));
                return Ok(StorageSwitchResult {
                    root: initialized,
                    skipped_symlinks,
                });
            }

            if migrate && canonical_current.is_dir() {
                if normalized_target.starts_with(&canonical_current) {
                    return Err(migrate_failed(
                        "目标存储目录不能位于当前存储目录内部（防止递归复制）",
                        "Target storage root must not be nested inside the current storage root",
                    ));
                }
                if canonical_current.starts_with(&normalized_target) {
                    return Err(migrate_failed(
                        "目标存储目录不能是当前存储目录的父目录",
                        "Target storage root must not be an ancestor of the current storage root",
                    ));
                }

                let src_for_job = canonical_current.clone();
                let dst_for_job = normalized_target.clone();
                let (canonical_new, skipped, tracker) = tokio::task::spawn_blocking(move || {
                    let mut tracker = MigrationRollback::default();
                    let mut skipped = Vec::new();
                    let copy_res = (|| -> Result<PathBuf, DesktopHostError> {
                        let manifest = copy_tree_tracked(
                            &src_for_job,
                            &dst_for_job,
                            &mut tracker,
                            false,
                            &mut skipped,
                        )?;
                        verify_copied_manifest(&dst_for_job, &manifest)?;
                        init_dual_domain_root_tracked(&dst_for_job, Some(&mut tracker))
                    })();
                    match copy_res {
                        Ok(path) => Ok((path, skipped, tracker)),
                        Err(err) => {
                            tracker.rollback();
                            Err(migrate_failed(err.message_zh, err.message_en))
                        }
                    }
                })
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("迁移存储目录任务异常中断：{err}"),
                        format!("Storage migration blocking task panicked: {err}"),
                    )
                })??;
                skipped_symlinks = skipped;
                rollback_holder = tracker;
                canonical_new
            } else {
                let dst_for_job = normalized_target.clone();
                let (canonical_new, tracker) = tokio::task::spawn_blocking(move || {
                    let mut tracker = MigrationRollback::default();
                    match init_dual_domain_root_tracked(&dst_for_job, Some(&mut tracker)) {
                        Ok(path) => Ok((path, tracker)),
                        Err(err) => {
                            tracker.rollback();
                            Err(migrate_failed(err.message_zh, err.message_en))
                        }
                    }
                })
                .await
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("初始化新存储目录任务异常中断：{err}"),
                        format!("Storage init blocking task panicked: {err}"),
                    )
                })??;
                rollback_holder = tracker;
                canonical_new
            }
        } else {
            let dst_for_job = normalized_target.clone();
            let (canonical_new, tracker) = tokio::task::spawn_blocking(move || {
                let mut tracker = MigrationRollback::default();
                match init_dual_domain_root_tracked(&dst_for_job, Some(&mut tracker)) {
                    Ok(path) => Ok((path, tracker)),
                    Err(err) => {
                        tracker.rollback();
                        Err(migrate_failed(err.message_zh, err.message_en))
                    }
                }
            })
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("初始化新存储目录任务异常中断：{err}"),
                    format!("Storage init blocking task panicked: {err}"),
                )
            })??;
            rollback_holder = tracker;
            canonical_new
        };

        if let Err(err) = db.set_storage_root(&canonical_new).await {
            rollback_holder.rollback();
            return Err(err);
        }
        self.set_cached_root(Some(canonical_new.clone()));
        Ok(StorageSwitchResult {
            root: canonical_new,
            skipped_symlinks,
        })
    }

    /// Copies a legacy `simmock.project.json` folder into `<storage_root>/projects/<code_or_unique>/`
    /// without touching the source directory, migrating legacy flat `bank/variables.json` and
    /// `bank/operations.json` into `bank/sets/*.set.json`.
    pub async fn import_legacy_project(
        &self,
        db: &RuntimeDb,
        source_dir: &Path,
    ) -> Result<MockProjectRecord, DesktopHostError> {
        Ok(self.import_legacy_project_detailed(db, source_dir).await?.record)
    }

    /// Detailed variant of [`Self::import_legacy_project`] returning migration report and warnings.
    pub async fn import_legacy_project_detailed(
        &self,
        db: &RuntimeDb,
        source_dir: &Path,
    ) -> Result<LegacyImportOutcome, DesktopHostError> {
        let storage_root_str = db.get_storage_root().await?.ok_or_else(|| {
            DesktopHostError::new(
                "desktop.storage_not_initialized",
                "MengDeck 存储目录尚未初始化，请先完成首次启动配置",
                "MengDeck storage root is not initialized yet",
            )
        })?;
        let storage_root = fs::canonicalize(&storage_root_str).map_err(|err| {
            DesktopHostError::io(
                "无法解析当前存储根目录",
                "Failed to canonicalize current storage root",
                err,
            )
        })?;

        if !source_dir.exists() {
            return Err(DesktopHostError::not_found(
                format!("待导入项目目录 `{}`", source_dir.display()),
                format!(
                    "Legacy project directory `{}`",
                    sanitize_ascii(&source_dir.display().to_string())
                ),
            ));
        }
        let canonical_src = fs::canonicalize(source_dir).map_err(|err| {
            DesktopHostError::io(
                format!("无法解析待导入项目目录 `{}`", source_dir.display()),
                format!(
                    "Failed to resolve legacy project directory `{}`",
                    sanitize_ascii(&source_dir.display().to_string())
                ),
                err,
            )
        })?;
        if !canonical_src.is_dir() {
            return Err(DesktopHostError::invalid_input(
                "待导入路径不是目录",
                "Legacy project import path must be a directory",
            ));
        }

        // Guard against recursive import from storage_root itself or any ancestor of storage_root.
        if storage_root.starts_with(&canonical_src) {
            return Err(migrate_failed(
                "待导入项目目录不能是当前 MengDeck 存储根目录或其父目录（防止递归复制）",
                "Legacy project source directory must not be the MengDeck storage root or an ancestor of it",
            ));
        }

        let manifest_path = canonical_src.join("simmock.project.json");
        let manifest_meta = fs::symlink_metadata(&manifest_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                DesktopHostError::not_found(
                    "旧项目清单 `simmock.project.json`",
                    "Legacy project manifest `simmock.project.json`",
                )
            } else {
                DesktopHostError::io(
                    "无法检查旧项目清单 `simmock.project.json`",
                    "Failed to inspect legacy project manifest `simmock.project.json`",
                    err,
                )
            }
        })?;
        if manifest_meta.is_dir() {
            return Err(DesktopHostError::invalid_input(
                "旧项目清单 `simmock.project.json` 不是普通文件",
                "Legacy project manifest `simmock.project.json` is not a regular file",
            ));
        }

        // Symlink-containment + size-capped read BEFORE parsing `simmock.project.json`.
        let raw_manifest_text =
            read_contained_text_limited(&canonical_src, &manifest_path, "simmock.project.json")?;
        let raw_manifest_val: Value = serde_json::from_str(&raw_manifest_text).map_err(|err| {
            DesktopHostError::new(
                "desktop.invalid_json",
                format!("旧项目清单 JSON 解析失败：{err}"),
                format!("Failed to parse legacy project manifest JSON: {err}"),
            )
        })?;
        validate_legacy_json_secrets(&raw_manifest_val, "simmock.project.json")?;
        validate_project_json_secrets(&raw_manifest_val).map_err(DesktopHostError::from)?;

        // Pre-scan all legacy files (skipping VCS/node_modules/.DS_Store) for plaintext secrets,
        // private key files (.key/.pem/.p12/.pfx), tokens, and invalid JSON BEFORE copying.
        prescan_legacy_split_dirs(&canonical_src)?;
        prescan_forbidden_key_files(&canonical_src, &canonical_src)?;

        // Load project through workspace_store and enforce zero-secret & JSON validity gates.
        let loaded = workspace_store::load_workspace(&canonical_src)?;
        for parse_err in &loaded.parse_errors {
            if matches!(
                parse_err.error.code.as_str(),
                "protocol.secret_plaintext_forbidden"
                    | "protocol.secret_leak_detected"
                    | "desktop.request_secret_plaintext_forbidden"
                    | "desktop.invalid_json"
            ) {
                return Err(parse_err.error.clone());
            }
        }
        validate_project_secrets(&loaded.project).map_err(DesktopHostError::from)?;

        let existing_in_root = db.list_mock_projects_for_root(&storage_root.to_string_lossy()).await?;
        let taken_codes: std::collections::BTreeSet<String> = existing_in_root
            .iter()
            .map(|r| r.project_code.clone())
            .collect();
        let validated_code = sanitize_and_dedup_project_code(
            &loaded.project.project.code,
            canonical_src.file_name().and_then(OsStr::to_str),
            &taken_codes,
        );

        let projects_dir = storage_root.join("projects");
        let base_dir_name = sanitize_project_dir_name(&validated_code, Some("project"));
        let unique_dir_name = pick_unique_project_dir(&projects_dir, &base_dir_name, db).await?;
        let relative_path = format!("projects/{unique_dir_name}");
        let dest_dir = projects_dir.join(&unique_dir_name);
        if dest_dir.starts_with(&canonical_src) {
            return Err(migrate_failed(
                "目标导入路径不能位于待导入源目录内部（防止递归复制）",
                "Import destination directory must not be nested inside the source directory",
            ));
        }

        let src_for_job = canonical_src.clone();
        let dst_for_job = dest_dir.clone();
        let projects_dir_job = projects_dir.clone();
        let code_for_job = validated_code.clone();
        let orig_apis = loaded.project.apis.clone();

        let (migration_report, skipped_symlinks, tracker) =
            tokio::task::spawn_blocking(move || {
                let mut tracker = MigrationRollback::default();
                let mut skipped = Vec::new();
                if fs::symlink_metadata(&projects_dir_job).is_err() {
                    tracker.record_dir_chain(&projects_dir_job);
                }
                fs::create_dir_all(&projects_dir_job).map_err(|err| {
                    DesktopHostError::io(
                        "无法创建 projects 目录",
                        "Failed to create projects directory",
                        err,
                    )
                })?;

                let run_res = (|| -> Result<LegacyBankMigrationReport, DesktopHostError> {
                    let manifest = copy_tree_tracked(
                        &src_for_job,
                        &dst_for_job,
                        &mut tracker,
                        true,
                        &mut skipped,
                    )?;
                    verify_copied_manifest(&dst_for_job, &manifest)?;
                    let report = migrate_legacy_bank_in_copy(&dst_for_job, &orig_apis)?;
                    ensure_global_set_tracked(&dst_for_job, Some(&mut tracker))?;
                    rewrite_copied_project_code(&dst_for_job, &code_for_job)?;
                    Ok(report)
                })();

                match run_res {
                    Ok(report) => Ok((report, skipped, tracker)),
                    Err(err) => {
                        tracker.rollback();
                        Err(err)
                    }
                }
            })
            .await
            .map_err(|err| {
                DesktopHostError::internal(
                    format!("导入旧项目任务异常中断：{err}"),
                    format!("Legacy project import task panicked: {err}"),
                )
            })??;

        let storage_root_canonical_str = storage_root.to_string_lossy().into_owned();
        let record = MockProjectRecord {
            id: Uuid::new_v4().to_string(),
            project_code: validated_code.clone(),
            name: loaded.project.project.name.clone(),
            relative_path,
            storage_root: storage_root_canonical_str,
            local_route_slug: validated_code,
            enabled: true,
            standalone_port: loaded.standalone_port,
            standalone_keep_prefix: loaded.standalone_keep_prefix,
            sort_order: 0,
            remote_server_url: None,
            remote_project_id: None,
            last_sync_hashes_json: "{}".to_string(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        };
        let persisted = match db.upsert_mock_project(&record).await {
            Ok(p) => p,
            Err(err) => {
                tracker.rollback();
                return Err(err);
            }
        };
        Ok(LegacyImportOutcome {
            record: persisted,
            migration_report,
            skipped_symlinks,
        })
    }
}

fn resolve_platform_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

fn resolve_platform_docs_dir() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(xdg) = std::env::var_os("XDG_DOCUMENTS_DIR") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p);
        }
    }
    resolve_platform_home_dir().map(|home| home.join("Documents"))
}

fn init_dual_domain_root(root: &Path) -> Result<PathBuf, DesktopHostError> {
    init_dual_domain_root_tracked(root, None)
}

fn ensure_global_set_tracked(
    root: &Path,
    tracker: Option<&mut MigrationRollback>,
) -> Result<(), DesktopHostError> {
    let bank_dir = root.join("bank");
    let sets_dir = bank_dir.join("sets");
    let global_path = sets_dir.join("global.set.json");
    if let Some(t) = tracker {
        if fs::symlink_metadata(&bank_dir).is_err() {
            t.created_dirs.push(bank_dir);
        }
        if fs::symlink_metadata(&sets_dir).is_err() {
            t.created_dirs.push(sets_dir);
        }
        if fs::symlink_metadata(&global_path).is_err() {
            t.created_files.push(global_path);
        }
    }
    workspace_store::ensure_global_bank_set_file(root, None)?;
    Ok(())
}

fn ensure_default_personal_env_tracked(
    root: &Path,
    tracker: Option<&mut MigrationRollback>,
) -> Result<(), DesktopHostError> {
    if crate::personal_domain::has_any_personal_env_file(root) {
        return Ok(());
    }
    let env_dir = root.join("environments");
    let default_env_path = env_dir.join(format!(
        "{}.env.json",
        crate::personal_domain::DEFAULT_PERSONAL_ENV_SLUG
    ));
    if let Some(t) = tracker {
        if fs::symlink_metadata(&env_dir).is_err() {
            t.created_dirs.push(env_dir);
        }
        if fs::symlink_metadata(&default_env_path).is_err() {
            t.created_files.push(default_env_path);
        }
    }
    crate::personal_domain::ensure_default_personal_env(root)?;
    Ok(())
}

fn init_dual_domain_root_tracked(
    root: &Path,
    mut tracker: Option<&mut MigrationRollback>,
) -> Result<PathBuf, DesktopHostError> {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if !meta.is_dir() && !(meta.file_type().is_symlink() && root.is_dir()) {
            return Err(DesktopHostError::io(
                format!("存储路径 `{}` 不是目录", root.display()),
                format!(
                    "Storage path `{}` is not a directory",
                    sanitize_ascii(&root.display().to_string())
                ),
                "not a directory",
            ));
        }
    }

    if let Some(t) = tracker.as_deref_mut() {
        t.record_dir_chain(root);
    }
    fs::create_dir_all(root).map_err(|err| {
        DesktopHostError::io(
            format!("无法创建存储目录 `{}`", root.display()),
            format!(
                "Failed to create storage directory `{}`",
                sanitize_ascii(&root.display().to_string())
            ),
            err,
        )
    })?;

    // Verify write permission even when the directory already exists.
    probe_dir_writable(root)?;

    let canonical_root = fs::canonicalize(root).map_err(|err| {
        DesktopHostError::io(
            format!("无法解析存储目录 `{}`", root.display()),
            format!(
                "Failed to canonicalize storage directory `{}`",
                sanitize_ascii(&root.display().to_string())
            ),
            err,
        )
    })?;

    for rel in DUAL_DOMAIN_DIRS {
        let dir = canonical_root.join(rel);
        if let Some(t) = tracker.as_deref_mut() {
            t.record_dir_chain(&dir);
        }
        fs::create_dir_all(&dir).map_err(|err| {
            DesktopHostError::io(
                format!("无法创建子目录 `{rel}`"),
                format!("Failed to create dual-domain directory `{rel}`"),
                err,
            )
        })?;
    }

    ensure_global_set_tracked(&canonical_root, tracker.as_deref_mut())?;
    ensure_default_personal_env_tracked(&canonical_root, tracker.as_deref_mut())?;

    let root_manifest_path = canonical_root.join(WORKSPACE_ROOT_MANIFEST_FILE);
    if fs::symlink_metadata(&root_manifest_path).is_err() {
        if let Some(t) = tracker {
            t.created_files.push(root_manifest_path.clone());
        }
        let manifest = WorkspaceRootManifest {
            format: WORKSPACE_ROOT_FORMAT.to_string(),
            name: DEFAULT_STORAGE_DIR_NAME.to_string(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        };
        let mut content = serde_json::to_string_pretty(&manifest).map_err(|err| {
            DesktopHostError::internal(
                format!("序列化工作区清单失败：{err}"),
                format!("Failed to serialize workspace root manifest: {err}"),
            )
        })?;
        content.push('\n');
        workspace_store::atomic_write_bytes(&root_manifest_path, content.as_bytes(), None)?;
    }

    Ok(canonical_root)
}

fn probe_dir_writable(dir: &Path) -> Result<(), DesktopHostError> {
    let probe_path = dir.join(format!(".{}.mengdeck.probe", Uuid::new_v4().simple()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path)?;
        file.write_all(b"")?;
        file.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(&probe_path);
    write_res.map_err(|err| {
        DesktopHostError::io(
            format!("存储目录 `{}` 不可写", dir.display()),
            format!(
                "Storage directory `{}` is not writable",
                sanitize_ascii(&dir.display().to_string())
            ),
            err,
        )
    })
}

fn normalize_target_path(target: &Path) -> Result<PathBuf, DesktopHostError> {
    let absolute = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                DesktopHostError::io(
                    "无法读取当前工作目录",
                    "Failed to resolve current working directory",
                    err,
                )
            })?
            .join(target)
    };

    let mut existing = absolute.as_path();
    let mut tail_segments: Vec<PathBuf> = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            DesktopHostError::invalid_input(
                format!("目标路径 `{}` 无法解析", target.display()),
                format!(
                    "Target path `{}` cannot be normalized",
                    sanitize_ascii(&target.display().to_string())
                ),
            )
        })?;
        tail_segments.push(PathBuf::from(name));
        existing = existing.parent().ok_or_else(|| {
            DesktopHostError::invalid_input(
                format!("目标路径 `{}` 缺少父目录", target.display()),
                format!(
                    "Target path `{}` has no parent directory",
                    sanitize_ascii(&target.display().to_string())
                ),
            )
        })?;
    }

    let mut normalized = fs::canonicalize(existing).map_err(|err| {
        DesktopHostError::io(
            format!("无法解析目标祖先目录 `{}`", existing.display()),
            format!(
                "Failed to canonicalize ancestor directory `{}`",
                sanitize_ascii(&existing.display().to_string())
            ),
            err,
        )
    })?;

    for seg in tail_segments.into_iter().rev() {
        for comp in seg.components() {
            match comp {
                Component::Normal(s) => normalized.push(s),
                Component::CurDir => {}
                Component::ParentDir => {
                    normalized.pop();
                }
                _ => {
                    return Err(DesktopHostError::invalid_input(
                        "目标路径包含非法路径段",
                        "Target path contains an invalid component",
                    ));
                }
            }
        }
    }

    Ok(normalized)
}

#[derive(Default)]
struct MigrationRollback {
    created_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
}

impl MigrationRollback {
    fn record_dir_chain(&mut self, dir: &Path) {
        let mut missing = Vec::new();
        let mut cur = dir;
        while fs::symlink_metadata(cur).is_err() {
            missing.push(cur.to_path_buf());
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
        for path in missing.into_iter().rev() {
            if !self.created_dirs.contains(&path) {
                self.created_dirs.push(path);
            }
        }
    }

    fn rollback(self) {
        for file in self.created_files.into_iter().rev() {
            let _ = fs::remove_file(&file);
        }
        for dir in self.created_dirs.into_iter().rev() {
            let _ = fs::remove_dir(&dir);
        }
    }
}

fn copy_tree_tracked(
    src_root: &Path,
    dst_root: &Path,
    tracker: &mut MigrationRollback,
    skip_cache_dirs: bool,
    skipped_symlinks: &mut Vec<String>,
) -> Result<Vec<(PathBuf, u64)>, DesktopHostError> {
    if let Ok(meta) = fs::symlink_metadata(dst_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(DesktopHostError::new(
                "desktop.invalid_path",
                format!("目标路径 `{}` 是符号链接或非目录，拒绝写入", dst_root.display()),
                format!(
                    "Destination path `{}` is a symlink or non-directory; refusing to write",
                    sanitize_ascii(&dst_root.display().to_string())
                ),
            ));
        }
    }
    tracker.record_dir_chain(dst_root);
    fs::create_dir_all(dst_root).map_err(|err| {
        DesktopHostError::io(
            format!("无法创建目标目录 `{}`", dst_root.display()),
            format!(
                "Failed to create destination directory `{}`",
                sanitize_ascii(&dst_root.display().to_string())
            ),
            err,
        )
    })?;
    probe_dir_writable(dst_root)?;

    let mut manifest = Vec::new();
    copy_dir_recursive(
        src_root,
        src_root,
        dst_root,
        tracker,
        skip_cache_dirs,
        skipped_symlinks,
        &mut manifest,
    )?;
    Ok(manifest)
}

fn should_skip_import_entry(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(".simmock-cache" | ".git" | ".svn" | ".hg" | "node_modules" | ".DS_Store")
    )
}

fn copy_dir_recursive(
    src_root: &Path,
    current_src: &Path,
    current_dst: &Path,
    tracker: &mut MigrationRollback,
    skip_cache_dirs: bool,
    skipped_symlinks: &mut Vec<String>,
    manifest: &mut Vec<(PathBuf, u64)>,
) -> Result<(), DesktopHostError> {
    for entry_res in fs::read_dir(current_src).map_err(|err| {
        DesktopHostError::io(
            format!("无法读取源目录 `{}`", current_src.display()),
            format!(
                "Failed to read source directory `{}`",
                sanitize_ascii(&current_src.display().to_string())
            ),
            err,
        )
    })? {
        let entry = entry_res.map_err(|err| {
            DesktopHostError::io(
                "读取源目录项失败",
                "Failed to read directory entry during copy",
                err,
            )
        })?;
        let name = entry.file_name();
        if skip_cache_dirs && should_skip_import_entry(&name) {
            continue;
        }
        let src_path = entry.path();
        let rel_display = src_path
            .strip_prefix(src_root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| src_path.display().to_string());
        let meta = fs::symlink_metadata(&src_path).map_err(|err| {
            DesktopHostError::io(
                format!("无法检查源路径元数据 `{}`", src_path.display()),
                format!(
                    "Failed to inspect source metadata `{}`",
                    sanitize_ascii(&src_path.display().to_string())
                ),
                err,
            )
        })?;

        let dst_path = current_dst.join(&name);
        if meta.file_type().is_symlink() {
            let Ok(resolved) = fs::canonicalize(&src_path) else {
                skipped_symlinks.push(rel_display);
                continue;
            };
            if !resolved.starts_with(src_root) {
                skipped_symlinks.push(rel_display);
                continue;
            }
            #[cfg(unix)]
            {
                if let Ok(link_target) = fs::read_link(&src_path) {
                    if fs::symlink_metadata(&dst_path).is_err() {
                        if std::os::unix::fs::symlink(&link_target, &dst_path).is_ok() {
                            tracker.created_files.push(dst_path.clone());
                        } else {
                            skipped_symlinks.push(rel_display);
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                skipped_symlinks.push(rel_display);
            }
            continue;
        }

        if meta.is_dir() {
            match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    if dst_meta.file_type().is_symlink() {
                        return Err(DesktopHostError::new(
                            "desktop.invalid_path",
                            format!("目标目录 `{}` 是符号链接，拒绝跟随写入", dst_path.display()),
                            format!(
                                "Destination directory `{}` is a symlink; refusing to follow",
                                sanitize_ascii(&dst_path.display().to_string())
                            ),
                        ));
                    }
                    if !dst_meta.is_dir() {
                        return Err(DesktopHostError::new(
                            "desktop.invalid_path",
                            format!("目标路径 `{}` 已存在且不是目录", dst_path.display()),
                            format!(
                                "Destination path `{}` already exists and is not a directory",
                                sanitize_ascii(&dst_path.display().to_string())
                            ),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    tracker.created_dirs.push(dst_path.clone());
                    fs::create_dir_all(&dst_path).map_err(|create_err| {
                        DesktopHostError::io(
                            format!("无法创建目标子目录 `{}`", dst_path.display()),
                            format!(
                                "Failed to create destination subdirectory `{}`",
                                sanitize_ascii(&dst_path.display().to_string())
                            ),
                            create_err,
                        )
                    })?;
                }
                Err(err) => {
                    return Err(DesktopHostError::io(
                        format!("无法检查目标路径元数据 `{}`", dst_path.display()),
                        format!(
                            "Failed to inspect destination metadata `{}`",
                            sanitize_ascii(&dst_path.display().to_string())
                        ),
                        err,
                    ));
                }
            }
            copy_dir_recursive(
                src_root,
                &src_path,
                &dst_path,
                tracker,
                skip_cache_dirs,
                skipped_symlinks,
                manifest,
            )?;
        } else if meta.is_file() {
            match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    if dst_meta.file_type().is_symlink() {
                        return Err(DesktopHostError::new(
                            "desktop.invalid_path",
                            format!("目标文件 `{}` 是符号链接，拒绝跟随或覆盖", dst_path.display()),
                            format!(
                                "Destination file `{}` is a symlink; refusing to follow or overwrite",
                                sanitize_ascii(&dst_path.display().to_string())
                            ),
                        ));
                    }
                    return Err(DesktopHostError::new(
                        "desktop.invalid_path",
                        format!("目标文件 `{}` 已存在，拒绝覆盖", dst_path.display()),
                        format!(
                            "Destination file `{}` already exists; refusing to overwrite",
                            sanitize_ascii(&dst_path.display().to_string())
                        ),
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(DesktopHostError::io(
                        format!("无法检查目标文件元数据 `{}`", dst_path.display()),
                        format!(
                            "Failed to inspect destination file metadata `{}`",
                            sanitize_ascii(&dst_path.display().to_string())
                        ),
                        err,
                    ));
                }
            }
            let src_len = meta.len();
            fs::copy(&src_path, &dst_path).map_err(|err| {
                DesktopHostError::io(
                    format!("复制文件失败 `{}`", src_path.display()),
                    format!(
                        "Failed to copy file `{}`",
                        sanitize_ascii(&src_path.display().to_string())
                    ),
                    err,
                )
            })?;
            tracker.created_files.push(dst_path.clone());
            if let Ok(file) = File::open(&dst_path) {
                let _ = file.sync_all();
            }
            let rel = src_path
                .strip_prefix(src_root)
                .map(Path::to_path_buf)
                .map_err(|err| {
                    DesktopHostError::internal(
                        format!("计算相对路径失败：{err}"),
                        format!("Failed to compute relative copy path: {err}"),
                    )
                })?;
            manifest.push((rel, src_len));
        }
    }
    Ok(())
}

fn prescan_forbidden_key_files(src_root: &Path, dir: &Path) -> Result<(), DesktopHostError> {
    const FORBIDDEN_EXTS: [&str; 4] = ["key", "pem", "p12", "pfx"];
    for entry_res in fs::read_dir(dir).map_err(|err| {
        DesktopHostError::io(
            "扫描待导入项目文件失败",
            "Failed to scan legacy project files",
            err,
        )
    })? {
        let entry = entry_res.map_err(|err| {
            DesktopHostError::io(
                "读取待导入目录项失败",
                "Failed to read legacy project entry",
                err,
            )
        })?;
        let name = entry.file_name();
        if should_skip_import_entry(&name) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            prescan_forbidden_key_files(src_root, &path)?;
        } else if meta.is_file() {
            let ext = path
                .extension()
                .and_then(OsStr::to_str)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let rel = path
                .strip_prefix(src_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| path.display().to_string());
            if FORBIDDEN_EXTS.contains(&ext.as_str()) {
                return Err(DesktopHostError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("待导入项目包含敏感私钥/证书文件 `{rel}`，拒绝导入"),
                    format!(
                        "Legacy project contains sensitive key/certificate file `{}`; import rejected",
                        sanitize_ascii(&rel)
                    ),
                ));
            }
            // Scan non-JSON text files (e.g. .env, .txt, .yaml, .toml) for tokens/PEM.
            if !rel.to_ascii_lowercase().ends_with(".json") && meta.len() <= 2 * 1024 * 1024 {
                if let Ok(text) = fs::read_to_string(&path) {
                    let upper = text.to_ascii_uppercase();
                    if (upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----"))
                        || has_raw_token(&text, "smp_")
                        || has_raw_token(&text, "smu_")
                    {
                        return Err(DesktopHostError::new(
                            "protocol.secret_plaintext_forbidden",
                            format!("待导入项目文本文件 `{rel}` 检测到明文私钥或令牌，拒绝导入"),
                            format!(
                                "Plaintext private key or token detected in legacy text file `{}`; import rejected",
                                sanitize_ascii(&rel)
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn sanitize_and_dedup_project_code(
    raw_code: &str,
    folder_fallback: Option<&str>,
    taken_codes: &std::collections::BTreeSet<String>,
) -> String {
    let base_raw = if validate_project_code(raw_code.trim()).is_ok() {
        raw_code.trim().to_string()
    } else {
        let mut s = sanitize_project_dir_name(raw_code, folder_fallback);
        if s.len() < 2 {
            s = format!("{s}-proj");
        }
        if !s
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            s = format!("p-{s}");
        }
        if s.len() > 58 {
            s.truncate(58);
        }
        if RESERVED_PROJECT_CODES.contains(&s.as_str()) {
            s = format!("proj-{s}");
        }
        if validate_project_code(&s).is_ok() {
            s
        } else {
            "imported-proj".to_string()
        }
    };
    if !taken_codes.contains(&base_raw) {
        return base_raw;
    }
    let mut n = 2usize;
    loop {
        let suffix = format!("-{n}");
        let max_base = 63usize.saturating_sub(suffix.len());
        let prefix = if base_raw.len() > max_base {
            &base_raw[..max_base]
        } else {
            base_raw.as_str()
        };
        let candidate = format!("{prefix}{suffix}");
        if !taken_codes.contains(&candidate) && validate_project_code(&candidate).is_ok() {
            return candidate;
        }
        n += 1;
    }
}

fn rewrite_copied_project_code(dest_dir: &Path, new_code: &str) -> Result<(), DesktopHostError> {
    let manifest_path = dest_dir.join("simmock.project.json");
    let raw = fs::read_to_string(&manifest_path).map_err(|err| {
        DesktopHostError::io(
            "读取已复制项目清单失败",
            "Failed to read copied project manifest",
            err,
        )
    })?;
    let mut val: Value = serde_json::from_str(&raw).map_err(|err| {
        DesktopHostError::new(
            "desktop.invalid_json",
            format!("解析已复制项目清单失败：{err}"),
            format!("Failed to parse copied project manifest: {err}"),
        )
    })?;
    let current = val
        .pointer("/project/code")
        .and_then(Value::as_str)
        .unwrap_or("");
    if current == new_code {
        return Ok(());
    }
    if let Some(proj_obj) = val.get_mut("project").and_then(Value::as_object_mut) {
        proj_obj.insert("code".to_string(), Value::String(new_code.to_string()));
    }
    let encoded = workspace_store::to_pretty_json_deterministic(&val)?;
    workspace_store::atomic_write_bytes(&manifest_path, encoded.as_bytes(), None)
}

fn migrate_legacy_bank_in_copy(
    dest_dir: &Path,
    apis: &[simmock_protocol::ApiSpec],
) -> Result<LegacyBankMigrationReport, DesktopHostError> {
    let vars_path = dest_dir.join("bank/variables.json");
    let ops_path = dest_dir.join("bank/operations.json");
    let ds_path = dest_dir.join("bank/datasources.json");
    let manifest_path = dest_dir.join("simmock.project.json");

    let mut manifest_val: Value = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let vars_val: Option<Value> = if vars_path.is_file() {
        let text = fs::read_to_string(&vars_path).map_err(|err| {
            DesktopHostError::io(
                "读取旧 bank/variables.json 失败",
                "Failed to read legacy bank/variables.json",
                err,
            )
        })?;
        Some(serde_json::from_str(&text).map_err(|err| {
            DesktopHostError::new(
                "desktop.invalid_json",
                format!("解析旧 bank/variables.json 失败：{err}"),
                format!("Failed to parse legacy bank/variables.json: {err}"),
            )
        })?)
    } else {
        None
    };

    let ops_val: Option<Value> = if ops_path.is_file() {
        let text = fs::read_to_string(&ops_path).map_err(|err| {
            DesktopHostError::io(
                "读取旧 bank/operations.json 失败",
                "Failed to read legacy bank/operations.json",
                err,
            )
        })?;
        Some(serde_json::from_str(&text).map_err(|err| {
            DesktopHostError::new(
                "desktop.invalid_json",
                format!("解析旧 bank/operations.json 失败：{err}"),
                format!("Failed to parse legacy bank/operations.json: {err}"),
            )
        })?)
    } else {
        None
    };

    let ds_val: Value = if ds_path.is_file() {
        fs::read_to_string(&ds_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!([]))
    } else {
        manifest_val
            .pointer("/bank/datasources")
            .cloned()
            .unwrap_or_else(|| json!([]))
    };

    let mut bank_obj = serde_json::Map::new();
    bank_obj.insert("datasources".to_string(), ds_val);
    let mut existing_sets = Vec::new();
    let sets_dir = dest_dir.join("bank/sets");
    if sets_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&sets_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(OsStr::to_str) == Some("json") {
                    if let Ok(s) = fs::read_to_string(&p) {
                        if let Ok(v) = serde_json::from_str::<Value>(&s) {
                            existing_sets.push(v);
                        }
                    }
                }
            }
        }
    } else if let Some(arr) = manifest_val.pointer("/bank/sets").and_then(Value::as_array) {
        existing_sets.extend(arr.iter().cloned());
    }
    bank_obj.insert("sets".to_string(), Value::Array(existing_sets));

    if let Some(v) = vars_val {
        bank_obj.insert("variables".to_string(), v);
    } else if let Some(v) = manifest_val.pointer("/bank/variables") {
        bank_obj.insert("variables".to_string(), v.clone());
    }
    if let Some(o) = ops_val {
        bank_obj.insert("operations".to_string(), o);
    } else if let Some(o) = manifest_val.pointer("/bank/operations") {
        bank_obj.insert("operations".to_string(), o.clone());
    }

    let bank_json = Value::Object(bank_obj);
    if !has_legacy_bank_arrays(&bank_json) {
        return Ok(LegacyBankMigrationReport::default());
    }

    let (migrated_bank, report) =
        migrate_legacy_bank_json(&bank_json, apis).map_err(DesktopHostError::from)?;

    // Persist migrated variable sets first before removing dead legacy files.
    for set in &migrated_bank.sets {
        workspace_store::save_bank_variable_set(dest_dir, set, None)?;
    }

    // Rewrite exact legacy `${vars.<old>}` references in the copied workspace APIs.
    if !report.rewrites.is_empty() {
        if let Ok(mut loaded_copy) = workspace_store::load_workspace(dest_dir) {
            if rewrite_legacy_template_refs_in_project(&mut loaded_copy.project, &report.rewrites) > 0 {
                let _ = workspace_store::save_workspace(dest_dir, &loaded_copy.project, None);
            }
        }
    }

    // Strip legacy arrays from copied manifest if present.
    if let Some(bank_map) = manifest_val.get_mut("bank").and_then(Value::as_object_mut) {
        bank_map.remove("variables");
        bank_map.remove("operations");
        if let Ok(encoded) = workspace_store::to_pretty_json_deterministic(&manifest_val) {
            let _ = workspace_store::atomic_write_bytes(&manifest_path, encoded.as_bytes(), None);
        }
    }

    // Delete dead legacy flat files strictly inside the copied directory.
    if vars_path.is_file() {
        let _ = fs::remove_file(&vars_path);
    }
    if ops_path.is_file() {
        let _ = fs::remove_file(&ops_path);
    }

    Ok(report)
}

fn verify_copied_manifest(dst_root: &Path, manifest: &[(PathBuf, u64)]) -> Result<(), DesktopHostError> {
    let mut verified_count = 0usize;
    let mut verified_bytes = 0u64;
    let expected_bytes: u64 = manifest.iter().map(|(_, len)| *len).sum();

    for (rel, expected_len) in manifest {
        let copied = dst_root.join(rel);
        let meta = fs::metadata(&copied).map_err(|err| {
            DesktopHostError::io(
                format!("校验已复制文件失败 `{}`", rel.display()),
                format!(
                    "Failed to verify copied file `{}`",
                    sanitize_ascii(&rel.display().to_string())
                ),
                err,
            )
        })?;
        if !meta.is_file() || meta.len() != *expected_len {
            return Err(DesktopHostError::internal(
                format!(
                    "迁移文件校验不一致 `{}`：期望 {} 字节，实际 {} 字节",
                    rel.display(),
                    expected_len,
                    meta.len()
                ),
                format!(
                    "Copied file verification mismatch for `{}`: expected {} bytes, got {}",
                    sanitize_ascii(&rel.display().to_string()),
                    expected_len,
                    meta.len()
                ),
            ));
        }
        verified_count += 1;
        verified_bytes = verified_bytes.saturating_add(meta.len());
    }

    if verified_count != manifest.len() || verified_bytes != expected_bytes {
        return Err(DesktopHostError::internal(
            format!(
                "迁移完整性校验失败：期望 {} 个文件/{} 字节，实际 {} 个文件/{} 字节",
                manifest.len(),
                expected_bytes,
                verified_count,
                verified_bytes
            ),
            format!(
                "Migration integrity check failed: expected {} files/{} bytes, got {} files/{} bytes",
                manifest.len(),
                expected_bytes,
                verified_count,
                verified_bytes
            ),
        ));
    }
    Ok(())
}

fn read_contained_text_limited(
    canonical_root: &Path,
    candidate: &Path,
    display_rel: &str,
) -> Result<String, DesktopHostError> {
    let meta = fs::symlink_metadata(candidate).map_err(|err| {
        DesktopHostError::io(
            format!("无法检查文件元数据 `{display_rel}`"),
            format!("Failed to inspect metadata for `{display_rel}`"),
            err,
        )
    })?;
    if meta.file_type().is_symlink() {
        let resolved = fs::canonicalize(candidate).map_err(|err| {
            DesktopHostError::new(
                "desktop.invalid_path",
                format!("无法解析符号链接 `{display_rel}`：{err}"),
                format!("Failed to resolve symlink `{display_rel}`: {err}"),
            )
        })?;
        if !resolved.starts_with(canonical_root) {
            return Err(DesktopHostError::new(
                "desktop.invalid_path",
                format!("文件 `{display_rel}` 符号链接越界，拒绝读取"),
                format!("Symlink `{display_rel}` escapes source project root"),
            ));
        }
        let target_meta = fs::metadata(&resolved).map_err(|err| {
            DesktopHostError::io(
                format!("无法读取符号链接目标元数据 `{display_rel}`"),
                format!("Failed to inspect symlink target `{display_rel}`"),
                err,
            )
        })?;
        if !target_meta.is_file() {
            return Err(DesktopHostError::invalid_input(
                format!("文件 `{display_rel}` 不是普通文件"),
                format!("File `{display_rel}` is not a regular file"),
            ));
        }
        return workspace_store::read_text_file_limited(&resolved, display_rel);
    }
    if !meta.is_file() {
        return Err(DesktopHostError::invalid_input(
            format!("文件 `{display_rel}` 不是普通文件"),
            format!("File `{display_rel}` is not a regular file"),
        ));
    }
    workspace_store::read_text_file_limited(candidate, display_rel)
}

fn prescan_legacy_split_dirs(canonical_src: &Path) -> Result<(), DesktopHostError> {
    const SCAN_DIRS: [&str; 5] = [
        "environments",
        "bank",
        "requests",
        "scenarios",
        "load_plans",
    ];
    for rel_dir in SCAN_DIRS {
        let dir = canonical_src.join(rel_dir);
        match fs::symlink_metadata(&dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(DesktopHostError::io(
                    format!("无法检查旧项目目录 `{rel_dir}`"),
                    format!("Failed to inspect legacy directory `{rel_dir}`"),
                    err,
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = fs::canonicalize(&dir).map_err(|err| {
                        DesktopHostError::new(
                            "desktop.invalid_path",
                            format!("无法解析目录符号链接 `{rel_dir}`：{err}"),
                            format!("Failed to resolve directory symlink `{rel_dir}`: {err}"),
                        )
                    })?;
                    if !resolved.starts_with(canonical_src) {
                        return Err(DesktopHostError::new(
                            "desktop.invalid_path",
                            format!("目录 `{rel_dir}` 符号链接越界，拒绝导入"),
                            format!("Directory symlink `{rel_dir}` escapes source project root"),
                        ));
                    }
                    continue;
                }
                if !meta.is_dir() {
                    continue;
                }
                prescan_json_dir_recursive(canonical_src, &dir)?;
            }
        }
    }
    Ok(())
}

fn prescan_json_dir_recursive(canonical_src: &Path, dir: &Path) -> Result<(), DesktopHostError> {
    for entry_res in fs::read_dir(dir).map_err(|err| {
        DesktopHostError::io(
            format!("无法扫描旧项目目录 `{}`", dir.display()),
            format!(
                "Failed to scan legacy directory `{}`",
                sanitize_ascii(&dir.display().to_string())
            ),
            err,
        )
    })? {
        let entry = entry_res.map_err(|err| {
            DesktopHostError::io(
                "读取旧项目目录项失败",
                "Failed to read legacy directory entry",
                err,
            )
        })?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_src)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| path.display().to_string());
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            DesktopHostError::io(
                format!("无法检查文件元数据 `{rel}`"),
                format!("Failed to inspect metadata for `{rel}`"),
                err,
            )
        })?;
        if meta.file_type().is_symlink() {
            let resolved = fs::canonicalize(&path).map_err(|err| {
                DesktopHostError::new(
                    "desktop.invalid_path",
                    format!("无法解析符号链接 `{rel}`：{err}"),
                    format!("Failed to resolve symlink `{rel}`: {err}"),
                )
            })?;
            if !resolved.starts_with(canonical_src) {
                return Err(DesktopHostError::new(
                    "desktop.invalid_path",
                    format!("旧项目文件 `{rel}` 符号链接越界，拒绝导入"),
                    format!("Legacy file symlink `{rel}` escapes source project root"),
                ));
            }
            continue;
        }
        if meta.is_dir() {
            prescan_json_dir_recursive(canonical_src, &path)?;
        } else if meta.is_file() && rel.to_ascii_lowercase().ends_with(".json") {
            let text = read_contained_text_limited(canonical_src, &path, &rel)?;
            let val: Value = serde_json::from_str(&text).map_err(|err| {
                DesktopHostError::new(
                    "desktop.invalid_json",
                    format!("旧项目 JSON 文件 `{rel}` 解析失败：{err}"),
                    format!("Failed to parse legacy JSON file `{rel}`: {err}"),
                )
            })?;
            validate_legacy_json_secrets(&val, &rel)?;
            if rel == "bank/datasources.json" {
                let wrapped = serde_json::json!({ "bank": { "datasources": val } });
                validate_project_json_secrets(&wrapped).map_err(DesktopHostError::from)?;
            }
        }
    }
    Ok(())
}

fn validate_legacy_json_secrets(value: &Value, display_rel: &str) -> Result<(), DesktopHostError> {
    if contains_prefixed_token_in_json(value) {
        return Err(DesktopHostError::new(
            "protocol.secret_plaintext_forbidden",
            format!("旧项目文件 `{display_rel}` 中检测到明文 `smp_` 或 `smu_` 令牌，禁止导入"),
            format!(
                "Plaintext `smp_` or `smu_` token detected in legacy file `{display_rel}`; import rejected"
            ),
        ));
    }

    if let Some(vars) = value.pointer("/bank/variables").and_then(Value::as_array) {
        check_secret_var_array(vars, "value", display_rel)?;
    }
    if display_rel == "bank/variables.json" {
        if let Some(vars) = value.as_array() {
            check_secret_var_array(vars, "value", display_rel)?;
        }
    }
    if let Some(vars) = value.get("variables").and_then(Value::as_array) {
        check_secret_var_array(vars, "value", display_rel)?;
        check_secret_var_array(vars, "default_value", display_rel)?;
    }
    if let Some(envs) = value.get("environments").and_then(Value::as_array) {
        for env in envs {
            if let Some(vars) = env.get("variables").and_then(Value::as_array) {
                check_secret_var_array(vars, "default_value", display_rel)?;
            }
        }
    }
    if let Some(sets) = value.pointer("/bank/sets").and_then(Value::as_array) {
        for set in sets {
            if let Some(vars) = set.get("variables").and_then(Value::as_array) {
                check_secret_var_array(vars, "value", display_rel)?;
            }
        }
    }

    check_sensitive_object_values(value, display_rel)
}

fn check_secret_var_array(
    vars: &[Value],
    value_field: &str,
    display_rel: &str,
) -> Result<(), DesktopHostError> {
    for var in vars {
        let is_secret = var
            .get("is_secret")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_value = var.get(value_field).is_some_and(|v| !v.is_null());
        if is_secret && has_value {
            return Err(DesktopHostError::new(
                "protocol.secret_plaintext_forbidden",
                format!("旧项目文件 `{display_rel}` 的密钥变量包含明文 `{value_field}`，禁止导入"),
                format!(
                    "Secret variable in legacy file `{display_rel}` contains plaintext `{value_field}`; import rejected"
                ),
            ));
        }
    }
    Ok(())
}

fn check_sensitive_object_values(value: &Value, display_rel: &str) -> Result<(), DesktopHostError> {
    const SENSITIVE_VALUE_KEYS: [&str; 12] = [
        "password",
        "passwd",
        "secret",
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "token",
        "api_key_value",
        "authorization",
    ];
    match value {
        Value::String(s) => {
            let upper = s.to_ascii_uppercase();
            if upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----") {
                return Err(DesktopHostError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("旧项目文件 `{display_rel}` 检测到 PEM 私钥明文，禁止导入"),
                    format!("Plaintext PEM private key detected in legacy file `{display_rel}`"),
                ));
            }
            if has_non_templated_bearer(s) {
                return Err(DesktopHostError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("旧项目文件 `{display_rel}` 检测到明文 Bearer 令牌，禁止导入"),
                    format!("Plaintext Bearer token detected in legacy file `{display_rel}`"),
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_sensitive_object_values(item, display_rel)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.trim().to_ascii_lowercase();
                if SENSITIVE_VALUE_KEYS.contains(&lower.as_str()) {
                    if let Value::String(raw) = v {
                        let stripped = strip_template_and_auth_scheme(raw);
                        if !stripped.is_empty() {
                            return Err(DesktopHostError::new(
                                "protocol.secret_plaintext_forbidden",
                                format!(
                                    "旧项目文件 `{display_rel}` 的敏感字段 `{k}` 包含明文凭据，禁止导入"
                                ),
                                format!(
                                    "Sensitive field `{k}` in legacy file `{display_rel}` contains plaintext credential; import rejected"
                                ),
                            ));
                        }
                    }
                }
                check_sensitive_object_values(v, display_rel)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn strip_template_and_auth_scheme(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if rest.starts_with("${") {
            let after = &rest[2..];
            let mut depth = 1usize;
            let mut consumed = None;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            consumed = Some(2 + idx + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(len) = consumed {
                rest = &rest[len..];
                continue;
            }
        } else if rest.starts_with("{{") {
            if let Some(end_idx) = rest[2..].find("}}") {
                rest = &rest[2 + end_idx + 2..];
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    let mut trimmed = out.trim_start();
    loop {
        let lower = trimmed.to_ascii_lowercase();
        let mut matched = None;
        for scheme in ["bearer", "basic", "token", "apikey", "digest"] {
            if let Some(after) = lower.strip_prefix(scheme) {
                if after.is_empty() || after.starts_with(char::is_whitespace) {
                    matched = Some(scheme.len());
                    break;
                }
            }
        }
        let Some(len) = matched else {
            break;
        };
        trimmed = trimmed[len..].trim_start();
    }
    trimmed.trim().to_string()
}

fn has_non_templated_bearer(input: &str) -> bool {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if rest.starts_with("${") {
            if let Some(end_idx) = rest[2..].find('}') {
                rest = &rest[2 + end_idx + 1..];
                continue;
            }
        } else if rest.starts_with("{{") {
            if let Some(end_idx) = rest[2..].find("}}") {
                rest = &rest[2 + end_idx + 2..];
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    let lower = out.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 7 <= bytes.len() {
        if lower[i..].starts_with("bearer") {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = &lower[i + 6..];
            if prev_ok && after.starts_with(char::is_whitespace) {
                let token = after
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                    .next()
                    .unwrap_or("");
                if !token.is_empty() {
                    return true;
                }
            }
        }
        let ch = lower[i..].chars().next().unwrap_or_default();
        i += ch.len_utf8();
    }
    false
}

fn contains_prefixed_token_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => has_raw_token(s, "smp_") || has_raw_token(s, "smu_"),
        Value::Array(items) => items.iter().any(contains_prefixed_token_in_json),
        Value::Object(map) => map.iter().any(|(k, v)| {
            has_raw_token(k, "smp_")
                || has_raw_token(k, "smu_")
                || contains_prefixed_token_in_json(v)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn has_raw_token(input: &str, prefix: &str) -> bool {
    let bytes = input.as_bytes();
    let plen = prefix.len();
    let mut i = 0;
    while i + plen < bytes.len() {
        if input[i..].starts_with(prefix) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut end = i + plen;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'.' | b'_' | b'-'))
                {
                    end += 1;
                }
                if end - (i + plen) >= 4 {
                    return true;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or_default();
        i += ch.len_utf8();
    }
    false
}

fn sanitize_project_dir_name(code: &str, folder_fallback: Option<&str>) -> String {
    let candidate = if !code.trim().is_empty() {
        code.trim()
    } else {
        folder_fallback.unwrap_or("project")
    };
    let mut out = String::with_capacity(candidate.len().min(64));
    let mut last_dash = false;
    for ch in candidate.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "project".to_string()
    } else {
        out
    }
}

async fn pick_unique_project_dir(
    projects_dir: &Path,
    base_name: &str,
    db: &RuntimeDb,
) -> Result<String, DesktopHostError> {
    let mut suffix = 1usize;
    loop {
        let candidate = if suffix == 1 {
            base_name.to_string()
        } else {
            format!("{base_name}-{suffix}")
        };
        let rel = format!("projects/{candidate}");
        let exists_on_disk = projects_dir.join(&candidate).exists();
        let exists_in_db = db.get_mock_project_by_relative_path(&rel).await?.is_some();
        if !exists_on_disk && !exists_in_db {
            return Ok(candidate);
        }
        suffix += 1;
    }
}

fn migrate_failed(zh: impl Into<String>, en: impl Into<String>) -> DesktopHostError {
    DesktopHostError::new("desktop.storage_migrate_failed", zh, en)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    use crate::runtime_db::SETTING_STORAGE_ROOT;
    use crate::workspace_store;

    async fn open_temp_db(dir: &TempDir) -> RuntimeDb {
        RuntimeDb::open(&dir.path().join("app_data").join("runtime.db"))
            .await
            .expect("open temp runtime db")
    }

    #[tokio::test]
    async fn first_run_init_creates_dual_domain_tree_and_persists_setting() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        let home = tmp.path().join("Home");
        fs::create_dir_all(&docs).expect("create docs");
        fs::create_dir_all(&home).expect("create home");
        let db = open_temp_db(&tmp).await;

        let res = StorageManager::ensure_initialized_with_dirs(
            Some(docs.clone()),
            Some(home),
            &db,
        )
        .await
        .expect("init storage");

        let expected = fs::canonicalize(docs.join("MengDeck")).expect("canonical expected");
        assert_eq!(res.root, expected);
        assert!(!res.used_fallback);
        assert!(res.notice.is_none());

        for rel in DUAL_DOMAIN_DIRS {
            assert!(
                res.root.join(rel).is_dir(),
                "expected directory `{rel}` inside storage root"
            );
        }
        let global_set_path = res.root.join("bank/sets/global.set.json");
        assert!(global_set_path.is_file());
        let global_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_set_path).expect("read global set"))
                .expect("parse global set");
        assert_eq!(global_json["slug"], "global");
        assert_eq!(global_json["is_builtin"], true);

        let default_env_path = res.root.join("environments/local-default.env.json");
        assert!(default_env_path.is_file());
        let env_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&default_env_path).expect("read default env"))
                .expect("parse default env");
        assert_eq!(env_json["slug"], "local-default");
        assert_eq!(env_json["scope"], "local");
        assert_eq!(env_json["is_default"], true);

        let manifest_path = res.root.join(WORKSPACE_ROOT_MANIFEST_FILE);
        assert!(manifest_path.is_file());
        assert!(!res.root.join("runtime.db").exists());

        let persisted = db
            .get_storage_root()
            .await
            .expect("read storage_root setting")
            .expect("storage_root should be persisted");
        assert_eq!(PathBuf::from(persisted), expected);
    }

    #[tokio::test]
    async fn reinit_does_not_recreate_default_env_when_custom_env_exists() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let first = StorageManager::ensure_initialized_with_dirs(Some(docs.clone()), None, &db)
            .await
            .expect("first init");
        let default_path = first.root.join("environments/local-default.env.json");
        assert!(default_path.is_file());
        fs::remove_file(&default_path).expect("remove default env");
        let custom_path = first.root.join("environments/custom.env.json");
        fs::write(
            &custom_path,
            r#"{"slug":"custom","name":"Custom","scope":"local","is_default":true,"variables":[]}"#,
        )
        .expect("write custom env");

        StorageManager::ensure_initialized_with_dirs(Some(docs), None, &db)
            .await
            .expect("second init");
        assert!(!default_path.exists());
        assert!(custom_path.is_file());
    }

    #[tokio::test]
    async fn first_run_init_falls_back_to_home_when_docs_missing_or_unwritable() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("Home");
        fs::create_dir_all(&home).expect("create home");
        let db = open_temp_db(&tmp).await;

        // Case 1: Docs directory missing (`None`).
        let res_missing =
            StorageManager::ensure_initialized_with_dirs(None, Some(home.clone()), &db)
                .await
                .expect("fallback on missing docs_dir");
        let expected_home = fs::canonicalize(home.join("MengDeck")).expect("canonical home");
        assert_eq!(res_missing.root, expected_home);
        assert!(res_missing.used_fallback);
        assert!(res_missing.notice.is_some());
        assert!(res_missing
            .notice
            .as_ref()
            .expect("notice")
            .message_en
            .is_ascii());

        // Case 2: Fresh DB where `docs_dir` is blocked by a regular file.
        let tmp2 = TempDir::new().expect("tempdir2");
        let blocking_file = tmp2.path().join("Documents");
        fs::write(&blocking_file, "not a directory").expect("write blocking file");
        let home2 = tmp2.path().join("Home");
        fs::create_dir_all(&home2).expect("create home2");
        let db2 = open_temp_db(&tmp2).await;

        let res_file = StorageManager::ensure_initialized_with_dirs(
            Some(blocking_file),
            Some(home2.clone()),
            &db2,
        )
        .await
        .expect("fallback on file-blocked docs_dir");
        assert_eq!(
            res_file.root,
            fs::canonicalize(home2.join("MengDeck")).expect("canonical home2")
        );
        assert!(res_file.used_fallback);
        assert!(res_file.notice.is_some());
        assert!(res_file.root.join("bank/sets/global.set.json").is_file());
    }

    #[tokio::test]
    async fn change_storage_root_failure_keeps_original_and_pointer_unchanged() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs.clone()), None);

        let init = manager.ensure_initialized(&db).await.expect("init");
        let sentinel = init.root.join("requests/keep.txt");
        fs::write(&sentinel, "original-content").expect("write sentinel");

        // Regular file target must fail without changing storage_root or original files.
        let file_target = tmp.path().join("regular-file");
        fs::write(&file_target, "blocker").expect("write file target");
        let err_file = manager
            .change_storage_root(&db, file_target, true)
            .await
            .expect_err("file target must fail");
        assert_eq!(err_file.code, "desktop.storage_migrate_failed");

        // Target nested inside current root must fail to prevent recursive copy.
        let nested_target = init.root.join("projects/nested-root");
        let err_nested = manager
            .change_storage_root(&db, nested_target.clone(), true)
            .await
            .expect_err("nested target must fail");
        assert_eq!(err_nested.code, "desktop.storage_migrate_failed");
        assert!(!nested_target.exists());

        // Original content and persisted pointer remain unchanged.
        assert_eq!(
            fs::read_to_string(&sentinel).expect("read sentinel"),
            "original-content"
        );
        let stored = db
            .get_app_setting(SETTING_STORAGE_ROOT)
            .await
            .expect("get setting")
            .expect("setting exists");
        let stored_path: String = serde_json::from_str(&stored.value_json).expect("decode setting");
        assert_eq!(PathBuf::from(stored_path), init.root);
    }

    #[tokio::test]
    async fn change_storage_root_migrate_true_copies_and_verifies_before_swap() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs), None);

        let init = manager.ensure_initialized(&db).await.expect("init");
        fs::write(init.root.join("requests/sample.req.json"), "{\"id\":\"r1\"}")
            .expect("write sample request");
        fs::create_dir_all(init.root.join("projects/alpha")).expect("create alpha");
        fs::write(init.root.join("projects/alpha/note.txt"), "hello-alpha").expect("write note");

        let new_root = tmp.path().join("CustomStorage").join("MengDeck");
        let swapped = manager
            .change_storage_root(&db, new_root.clone(), true)
            .await
            .expect("migrate storage root");

        let canonical_new = fs::canonicalize(&new_root).expect("canonical new root");
        assert_eq!(swapped, canonical_new);
        assert_eq!(
            fs::read_to_string(swapped.join("requests/sample.req.json")).expect("read copied req"),
            "{\"id\":\"r1\"}"
        );
        assert_eq!(
            fs::read_to_string(swapped.join("projects/alpha/note.txt")).expect("read copied note"),
            "hello-alpha"
        );
        assert!(swapped.join("bank/sets/global.set.json").is_file());
        assert!(init.root.join("requests/sample.req.json").is_file());
        assert_eq!(
            PathBuf::from(
                db.get_storage_root()
                    .await
                    .expect("get storage root")
                    .expect("present")
            ),
            canonical_new
        );

        // Non-migrating switch initializes fresh dual-domain layout without copying old files.
        let fresh_root = tmp.path().join("FreshMengDeck");
        let switched = manager
            .change_storage_root(&db, fresh_root.clone(), false)
            .await
            .expect("switch without migrate");
        assert_eq!(
            switched,
            fs::canonicalize(&fresh_root).expect("canonical fresh")
        );
        assert!(switched.join("bank/sets/global.set.json").is_file());
        assert!(!switched.join("requests/sample.req.json").exists());
    }

    #[tokio::test]
    async fn import_legacy_project_copies_without_mutating_source_handles_dupes_and_blocks_secrets() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs), None);
        let init = manager.ensure_initialized(&db).await.expect("init");

        // Build a valid legacy split workspace outside MengDeck.
        let legacy_dir = tmp.path().join("legacy-orders");
        let mut proj = workspace_store::create_default_project("orders", "Orders Legacy", 8787);
        proj.bank.sets.clear();
        workspace_store::save_workspace(&legacy_dir, &proj, None).expect("save legacy");
        fs::remove_file(legacy_dir.join("bank/sets/global.set.json")).ok();
        fs::write(legacy_dir.join("notes.txt"), "keep-source-intact").expect("write note");

        let first = manager
            .import_legacy_project(&db, &legacy_dir)
            .await
            .expect("first import");
        assert_eq!(first.project_code, "orders");
        assert_eq!(first.name, "Orders Legacy");
        assert_eq!(first.relative_path, "projects/orders");
        assert!(init
            .root
            .join(&first.relative_path)
            .join("simmock.project.json")
            .is_file());
        assert!(init
            .root
            .join(&first.relative_path)
            .join("bank/sets/global.set.json")
            .is_file());
        assert!(legacy_dir.join("notes.txt").is_file());
        assert!(!legacy_dir.join("bank/sets/global.set.json").exists());

        // Second import of same code appends numeric suffix cleanly.
        let second = manager
            .import_legacy_project(&db, &legacy_dir)
            .await
            .expect("second import");
        assert_ne!(second.id, first.id);
        assert_eq!(second.relative_path, "projects/orders-2");
        assert!(init
            .root
            .join(&second.relative_path)
            .join("simmock.project.json")
            .is_file());

        let rows = db.list_mock_projects().await.expect("list mock projects");
        assert_eq!(rows.len(), 2);

        // Plaintext secret in legacy project must be rejected before copying.
        let secret_dir = tmp.path().join("legacy-secret");
        fs::create_dir_all(&secret_dir).expect("create secret dir");
        let mut bad = workspace_store::create_default_project("secret-proj", "Secret Proj", 8787);
        bad.environments[0].variables[0].is_secret = true;
        bad.environments[0].variables[0].default_value = Some("plaintext-leak".to_string());
        fs::write(
            secret_dir.join("simmock.project.json"),
            serde_json::to_string_pretty(&bad).expect("serialize bad"),
        )
        .expect("write bad manifest");

        let err = manager
            .import_legacy_project(&db, &secret_dir)
            .await
            .expect_err("secret project must be rejected");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");
        assert!(!init.root.join("projects/secret-proj").exists());

        // Raw `smu_` user token in legacy manifest must also be rejected.
        let token_dir = tmp.path().join("legacy-token");
        fs::create_dir_all(&token_dir).expect("create token dir");
        let mut tok = workspace_store::create_default_project("tok-proj", "Tok Proj", 8787);
        tok.project.description = "smu_live_abcdef123456".to_string();
        fs::write(
            token_dir.join("simmock.project.json"),
            serde_json::to_string_pretty(&tok).expect("serialize tok"),
        )
        .expect("write tok manifest");
        let tok_err = manager
            .import_legacy_project(&db, &token_dir)
            .await
            .expect_err("smu_ token project must be rejected");
        assert_eq!(tok_err.code, "protocol.secret_plaintext_forbidden");
        assert!(!init.root.join("projects/tok-proj").exists());
    }

    #[tokio::test]
    async fn import_legacy_project_scans_split_files_guards_recursion_symlinks_and_db_rollback() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs), None);
        let init = manager.ensure_initialized(&db).await.expect("init");

        // 1. Legacy bank/variables.json with plaintext secret must be rejected before copy.
        let legacy_vars = tmp.path().join("legacy-bank-vars-secret");
        let proj = workspace_store::create_default_project("var-leak", "Var Leak", 8787);
        workspace_store::save_workspace(&legacy_vars, &proj, None).expect("save base");
        fs::write(
            legacy_vars.join("bank/variables.json"),
            r#"[{"key":"k","name":"k","value":"plain-secret","is_secret":true,"source":"manual"}]"#,
        )
        .expect("write legacy bank/variables.json");
        assert_eq!(
            manager
                .import_legacy_project(&db, &legacy_vars)
                .await
                .expect_err("legacy bank/variables.json secret must fail")
                .code,
            "protocol.secret_plaintext_forbidden"
        );
        assert!(!init.root.join("projects/var-leak").exists());

        // 2. Legacy bank/operations.json with raw token or invalid JSON must be rejected before copy.
        let legacy_ops = tmp.path().join("legacy-bank-ops-token");
        let proj_ops = workspace_store::create_default_project("op-leak", "Op Leak", 8787);
        workspace_store::save_workspace(&legacy_ops, &proj_ops, None).expect("save base");
        fs::write(
            legacy_ops.join("bank/operations.json"),
            r#"[{"key":"op1","name":"smu_live_abcdef123456","op_type":"db_query"}]"#,
        )
        .expect("write legacy bank/operations.json");
        assert_eq!(
            manager
                .import_legacy_project(&db, &legacy_ops)
                .await
                .expect_err("legacy bank/operations.json token must fail")
                .code,
            "protocol.secret_plaintext_forbidden"
        );
        assert!(!init.root.join("projects/op-leak").exists());

        fs::write(legacy_ops.join("bank/operations.json"), "{ invalid json")
            .expect("corrupt legacy bank/operations.json");
        assert_eq!(
            manager
                .import_legacy_project(&db, &legacy_ops)
                .await
                .expect_err("invalid legacy JSON must fail")
                .code,
            "desktop.invalid_json"
        );
        assert!(!init.root.join("projects/op-leak").exists());

        // 3. Source == storage_root or ancestor of storage_root must fail recursion guard.
        assert_eq!(
            manager
                .import_legacy_project(&db, &init.root)
                .await
                .expect_err("storage_root as source must fail")
                .code,
            "desktop.storage_migrate_failed"
        );
        assert_eq!(
            manager
                .import_legacy_project(&db, init.root.parent().expect("parent"))
                .await
                .expect_err("ancestor of storage_root must fail")
                .code,
            "desktop.storage_migrate_failed"
        );

        // 4. Escaping simmock.project.json symlink must be rejected before reading.
        #[cfg(unix)]
        {
            let outside_manifest = tmp.path().join("outside-manifest.json");
            let ext_proj = workspace_store::create_default_project("ext-sym", "Ext Sym", 8787);
            fs::write(
                &outside_manifest,
                serde_json::to_string_pretty(&ext_proj).expect("ser"),
            )
            .expect("write outside manifest");
            let sym_dir = tmp.path().join("legacy-sym-manifest");
            fs::create_dir_all(&sym_dir).expect("mkdir sym_dir");
            std::os::unix::fs::symlink(&outside_manifest, sym_dir.join("simmock.project.json"))
                .expect("symlink manifest");
            assert_eq!(
                manager
                    .import_legacy_project(&db, &sym_dir)
                    .await
                    .expect_err("escaping manifest symlink must fail")
                    .code,
                "desktop.invalid_path"
            );
            assert!(!init.root.join("projects/ext-sym").exists());
        }

        // 5. DB upsert failure cleans up newly created dest_dir (including global.set.json).
        let clean_src = tmp.path().join("legacy-db-fail");
        let clean_proj = workspace_store::create_default_project("db-fail", "DB Fail", 8787);
        workspace_store::save_workspace(&clean_src, &clean_proj, None).expect("save clean");
        sqlx::query(
            "CREATE TRIGGER fail_mock_insert BEFORE INSERT ON workspaces
             BEGIN SELECT RAISE(ABORT, 'simulated workspaces insert error'); END;",
        )
        .execute(db.pool())
        .await
        .expect("create fail trigger");
        assert!(manager.import_legacy_project(&db, &clean_src).await.is_err());
        assert!(
            !init.root.join("projects/db-fail").exists(),
            "dest_dir must be rolled back on DB failure"
        );
        sqlx::query("DROP TRIGGER fail_mock_insert")
            .execute(db.pool())
            .await
            .expect("drop fail trigger");
    }

    #[tokio::test]
    async fn change_storage_root_rejects_dest_symlink_overwrite_and_rolls_back_on_db_failure() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs), None);
        let init = manager.ensure_initialized(&db).await.expect("init");
        fs::write(init.root.join("requests/item.txt"), "src-data").expect("write src");

        // 1. Existing file collision in target must fail without overwriting pre-existing file.
        let collide_target = tmp.path().join("collide-target");
        fs::create_dir_all(collide_target.join("requests")).expect("mkdir collide requests");
        let pre_existing = collide_target.join("requests/item.txt");
        fs::write(&pre_existing, "pre-existing-safe").expect("write pre-existing");
        let err_overwrite = manager
            .change_storage_root(&db, collide_target.clone(), true)
            .await
            .expect_err("overwrite must fail");
        assert_eq!(err_overwrite.code, "desktop.storage_migrate_failed");
        assert_eq!(
            fs::read_to_string(&pre_existing).expect("read pre-existing"),
            "pre-existing-safe"
        );
        assert_eq!(
            PathBuf::from(db.get_storage_root().await.expect("get").expect("set")),
            init.root
        );

        // 2. Destination symlink must be rejected.
        #[cfg(unix)]
        {
            let sym_target = tmp.path().join("sym-target");
            let outside_dir = tmp.path().join("outside-dir");
            fs::create_dir_all(&outside_dir).expect("mkdir outside");
            fs::create_dir_all(&sym_target).expect("mkdir sym_target");
            std::os::unix::fs::symlink(&outside_dir, sym_target.join("requests"))
                .expect("symlink requests");
            let err_sym = manager
                .change_storage_root(&db, sym_target, true)
                .await
                .expect_err("destination symlink must fail");
            assert_eq!(err_sym.code, "desktop.storage_migrate_failed");
            assert!(!outside_dir.join("item.txt").exists());
        }

        // 3. DB failure during update rolls back newly created target directory & keeps pointer.
        let db_fail_target = tmp.path().join("db-fail-target");
        sqlx::query(
            "CREATE TRIGGER fail_settings_update BEFORE UPDATE ON app_settings
             BEGIN SELECT RAISE(ABORT, 'simulated settings update failure'); END;",
        )
        .execute(db.pool())
        .await
        .expect("create fail trigger");
        assert!(manager
            .change_storage_root(&db, db_fail_target.clone(), true)
            .await
            .is_err());
        assert!(
            !db_fail_target.exists(),
            "newly created target dir must be rolled back on DB failure"
        );
        assert_eq!(
            PathBuf::from(db.get_storage_root().await.expect("get").expect("set")),
            init.root
        );
    }

    #[tokio::test]
    async fn import_legacy_project_migrates_legacy_bank_files_and_rejects_private_key_files() {
        let tmp = TempDir::new().expect("tempdir");
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).expect("create docs");
        let db = open_temp_db(&tmp).await;
        let manager = StorageManager::with_default_dirs(Some(docs), None);
        let init = manager.ensure_initialized(&db).await.expect("init");

        // 1. Legacy project containing bank/variables.json and bank/operations.json migrates cleanly.
        let src = tmp.path().join("legacy-bank");
        let proj = workspace_store::create_default_project("Legacy_Code", "Legacy Bank", 9000);
        workspace_store::save_workspace(&src, &proj, None).expect("save base");
        fs::write(
            src.join("bank/variables.json"),
            r#"[{"key":"g_tok","name":"g_tok","value":"v1","scope":"global","is_secret":false}]"#,
        )
        .expect("write legacy vars");
        fs::write(
            src.join("bank/operations.json"),
            r#"[{"key":"op_ping","name":"Ping","op_type":"http_call","datasource_key":"","http_config":{"method":"GET","url":"http://127.0.0.1:9000/ping"}}]"#,
        )
        .expect("write legacy ops");

        let outcome = manager
            .import_legacy_project_detailed(&db, &src)
            .await
            .expect("import legacy bank project");
        assert_eq!(outcome.migration_report.migrated_variables, 1);
        assert_eq!(outcome.migration_report.migrated_operations, 1);
        assert_eq!(outcome.record.project_code, "legacy-code");
        let dest = init.root.join(&outcome.record.relative_path);
        assert!(dest.join("bank/sets/global.set.json").is_file());
        assert!(!dest.join("bank/variables.json").exists());
        assert!(!dest.join("bank/operations.json").exists());
        // Source directory remains untouched.
        assert!(src.join("bank/variables.json").is_file());
        assert!(src.join("bank/operations.json").is_file());

        // 2. Private key file (.pem/.key) in legacy folder must be rejected before copy.
        let key_src = tmp.path().join("legacy-with-pem");
        let key_proj = workspace_store::create_default_project("pem-proj", "PEM Proj", 9000);
        workspace_store::save_workspace(&key_src, &key_proj, None).expect("save key proj");
        fs::write(key_src.join("server.pem"), "dummy-pem-file").expect("write pem");
        let err = manager
            .import_legacy_project_detailed(&db, &key_src)
            .await
            .expect_err("pem file must be rejected");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");
        assert!(!init.root.join("projects/pem-proj").exists());
    }
}
