//! Unified `MengDeck` dual-domain storage root manager, safe migration, and legacy project import.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use simmock_protocol::{validate_project_json_secrets, validate_project_secrets};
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

/// Manages initialization, verified relocation, and legacy project import for the `MengDeck`
/// dual-domain plaintext storage root.
#[derive(Debug, Clone, Default)]
pub struct StorageManager {
    docs_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
}

impl StorageManager {
    /// Creates a [`StorageManager`] that resolves platform Documents and Home directories lazily.
    #[must_use]
    pub fn new() -> Self {
        Self {
            docs_dir: None,
            home_dir: None,
        }
    }

    /// Creates a [`StorageManager`] with explicit Documents and Home directory overrides (for tests).
    #[must_use]
    pub fn with_default_dirs(docs_dir: Option<PathBuf>, home_dir: Option<PathBuf>) -> Self {
        Self { docs_dir, home_dir }
    }

    /// Ensures the unified storage root is initialized, persisting `app_settings.storage_root`.
    pub async fn ensure_initialized(
        &self,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {
        let docs = self.docs_dir.clone().or_else(resolve_platform_docs_dir);
        let home = self.home_dir.clone().or_else(resolve_platform_home_dir);
        Self::ensure_initialized_with_dirs(docs, home, db).await
    }

    /// Testable initialization helper accepting explicit `docs_dir` and `home_dir` candidates.
    pub async fn ensure_initialized_with_dirs(
        docs_dir: Option<PathBuf>,
        home_dir: Option<PathBuf>,
        db: &RuntimeDb,
    ) -> Result<StorageInitResult, DesktopHostError> {
        if let Some(configured) = db.get_storage_root().await? {
            let root = init_dual_domain_root(Path::new(&configured)).map_err(|err| {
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
    /// pre-swap file count and byte-size verification.
    pub async fn change_storage_root(
        &self,
        db: &RuntimeDb,
        target: PathBuf,
        migrate: bool,
    ) -> Result<PathBuf, DesktopHostError> {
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

        let normalized_target = normalize_target_path(&target).map_err(|err| {
            migrate_failed(err.message_zh, err.message_en)
        })?;

        let current_opt = db.get_storage_root().await?;
        if let Some(current_str) = current_opt {
            let current_path = PathBuf::from(&current_str);
            let canonical_current = fs::canonicalize(&current_path).unwrap_or(current_path);

            if canonical_current == normalized_target {
                let initialized = init_dual_domain_root(&normalized_target)
                    .map_err(|err| migrate_failed(err.message_zh, err.message_en))?;
                return Ok(initialized);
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

                let mut tracker = MigrationRollback::default();
                let copy_res = (|| -> Result<PathBuf, DesktopHostError> {
                    let manifest = copy_tree_tracked(&canonical_current, &normalized_target, &mut tracker, false)?;
                    verify_copied_manifest(&normalized_target, &manifest)?;
                    let canonical_new = init_dual_domain_root(&normalized_target)?;
                    Ok(canonical_new)
                })();

                match copy_res {
                    Ok(canonical_new) => {
                        db.set_storage_root(&canonical_new).await?;
                        return Ok(canonical_new);
                    }
                    Err(err) => {
                        tracker.rollback();
                        return Err(migrate_failed(err.message_zh, err.message_en));
                    }
                }
            }
        }

        let canonical_new = init_dual_domain_root(&normalized_target)
            .map_err(|err| migrate_failed(err.message_zh, err.message_en))?;
        db.set_storage_root(&canonical_new).await?;
        Ok(canonical_new)
    }

    /// Copies a legacy `simmock.project.json` folder into `<storage_root>/projects/<code_or_unique>/`
    /// without touching the source directory, old `app_data_dir`, or Keychain.
    pub async fn import_legacy_project(
        &self,
        db: &RuntimeDb,
        source_dir: &Path,
    ) -> Result<MockProjectRecord, DesktopHostError> {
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

        let manifest_path = canonical_src.join("simmock.project.json");
        if !manifest_path.is_file() {
            return Err(DesktopHostError::not_found(
                "旧项目清单 `simmock.project.json`",
                "Legacy project manifest `simmock.project.json`",
            ));
        }

        // Pre-scan raw `simmock.project.json` before loading so even legacy flat `bank.variables`
        // secrets and raw `smp_`/`smu_` tokens are blocked prior to any disk copy.
        let raw_manifest_text = fs::read_to_string(&manifest_path).map_err(|err| {
            DesktopHostError::io(
                "无法读取旧项目清单 `simmock.project.json`",
                "Failed to read legacy project manifest `simmock.project.json`",
                err,
            )
        })?;
        let raw_manifest_val: Value = serde_json::from_str(&raw_manifest_text).map_err(|err| {
            DesktopHostError::new(
                "desktop.invalid_json",
                format!("旧项目清单 JSON 解析失败：{err}"),
                format!("Failed to parse legacy project manifest JSON: {err}"),
            )
        })?;
        validate_legacy_json_secrets(&raw_manifest_val)?;
        validate_project_json_secrets(&raw_manifest_val).map_err(DesktopHostError::from)?;

        // Load project through workspace_store and enforce zero-secret hard-gate.
        let loaded = workspace_store::load_workspace(&canonical_src)?;
        for parse_err in &loaded.parse_errors {
            if matches!(
                parse_err.error.code.as_str(),
                "protocol.secret_plaintext_forbidden"
                    | "protocol.secret_leak_detected"
                    | "desktop.request_secret_plaintext_forbidden"
            ) {
                return Err(parse_err.error.clone());
            }
        }
        validate_project_secrets(&loaded.project).map_err(DesktopHostError::from)?;

        let projects_dir = storage_root.join("projects");
        fs::create_dir_all(&projects_dir).map_err(|err| {
            DesktopHostError::io(
                "无法创建 projects 目录",
                "Failed to create projects directory",
                err,
            )
        })?;

        let base_dir_name = sanitize_project_dir_name(
            &loaded.project.project.code,
            canonical_src.file_name().and_then(OsStr::to_str),
        );
        let unique_dir_name = pick_unique_project_dir(&projects_dir, &base_dir_name, db).await?;
        let relative_path = format!("projects/{unique_dir_name}");
        let dest_dir = projects_dir.join(&unique_dir_name);

        let mut tracker = MigrationRollback::default();
        let copy_res = (|| -> Result<(), DesktopHostError> {
            let manifest = copy_tree_tracked(&canonical_src, &dest_dir, &mut tracker, true)?;
            verify_copied_manifest(&dest_dir, &manifest)?;
            workspace_store::ensure_global_bank_set_file(&dest_dir, None)?;
            Ok(())
        })();

        if let Err(err) = copy_res {
            tracker.rollback();
            return Err(err);
        }

        let record = MockProjectRecord {
            id: Uuid::new_v4().to_string(),
            project_code: loaded.project.project.code.clone(),
            name: loaded.project.project.name.clone(),
            relative_path,
            enabled: true,
            standalone_port: loaded.standalone_port,
            standalone_keep_prefix: loaded.standalone_keep_prefix,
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
        Ok(persisted)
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
        fs::create_dir_all(&dir).map_err(|err| {
            DesktopHostError::io(
                format!("无法创建子目录 `{rel}`"),
                format!("Failed to create dual-domain directory `{rel}`"),
                err,
            )
        })?;
    }

    workspace_store::ensure_global_bank_set_file(&canonical_root, None)?;

    let root_manifest_path = canonical_root.join(WORKSPACE_ROOT_MANIFEST_FILE);
    if !root_manifest_path.exists() {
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
        while !cur.exists() {
            missing.push(cur.to_path_buf());
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
        for path in missing.into_iter().rev() {
            self.created_dirs.push(path);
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
) -> Result<Vec<(PathBuf, u64)>, DesktopHostError> {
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
        &mut manifest,
    )?;
    Ok(manifest)
}

fn copy_dir_recursive(
    src_root: &Path,
    current_src: &Path,
    current_dst: &Path,
    tracker: &mut MigrationRollback,
    skip_cache_dirs: bool,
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
        if skip_cache_dirs && name == OsStr::new(".simmock-cache") {
            continue;
        }
        let src_path = entry.path();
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

        if meta.file_type().is_symlink() {
            let resolved = fs::canonicalize(&src_path).map_err(|err| {
                DesktopHostError::io(
                    format!("无法解析符号链接 `{}`", src_path.display()),
                    format!(
                        "Failed to resolve symlink `{}`",
                        sanitize_ascii(&src_path.display().to_string())
                    ),
                    err,
                )
            })?;
            if !resolved.starts_with(src_root) {
                return Err(DesktopHostError::new(
                    "desktop.invalid_path",
                    format!("拒绝复制越界符号链接 `{}`", src_path.display()),
                    format!(
                        "Refusing to copy symlink escaping source root: `{}`",
                        sanitize_ascii(&src_path.display().to_string())
                    ),
                ));
            }
            continue;
        }

        let dst_path = current_dst.join(&name);
        if meta.is_dir() {
            if !dst_path.exists() {
                tracker.created_dirs.push(dst_path.clone());
            }
            fs::create_dir_all(&dst_path).map_err(|err| {
                DesktopHostError::io(
                    format!("无法创建目标子目录 `{}`", dst_path.display()),
                    format!(
                        "Failed to create destination subdirectory `{}`",
                        sanitize_ascii(&dst_path.display().to_string())
                    ),
                    err,
                )
            })?;
            copy_dir_recursive(
                src_root,
                &src_path,
                &dst_path,
                tracker,
                skip_cache_dirs,
                manifest,
            )?;
        } else if meta.is_file() {
            let existed = dst_path.exists();
            let src_len = meta.len();
            if !existed {
                tracker.created_files.push(dst_path.clone());
            }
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

fn validate_legacy_json_secrets(value: &Value) -> Result<(), DesktopHostError> {
    if contains_prefixed_token_in_json(value) {
        return Err(DesktopHostError::new(
            "protocol.secret_plaintext_forbidden",
            "旧项目文件中检测到明文 `smp_` 或 `smu_` 令牌，禁止导入",
            "Plaintext `smp_` or `smu_` token detected in legacy project; import rejected",
        ));
    }
    if let Some(vars) = value.pointer("/bank/variables").and_then(Value::as_array) {
        for var in vars {
            let is_secret = var
                .get("is_secret")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_value = var.get("value").is_some_and(|v| !v.is_null());
            if is_secret && has_value {
                return Err(DesktopHostError::new(
                    "protocol.secret_plaintext_forbidden",
                    "旧项目数据银行变量包含明文密钥，禁止导入",
                    "Legacy project bank variable contains a plaintext secret; import rejected",
                ));
            }
        }
    }
    Ok(())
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
}
