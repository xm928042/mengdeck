//! Desktop application version metadata and signed auto-updater coordinator.

use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Mutex;

use crate::error::DesktopHostError;
use crate::runtime_db::RuntimeDb;

/// Event emitted to frontend listeners during update download, install, and restart.
pub const EVENT_APP_UPDATE_PROGRESS: &str = "app:update-progress";

/// Setting key persisting non-sensitive updater preferences inside `app_settings`.
pub const SETTING_UPDATER_CONFIG: &str = "updater_settings";

/// Canonical GitHub repository URL for MengDeck desktop.
pub const DEFAULT_REPO_URL: &str = "https://github.com/xm928042/mengdeck";

/// Canonical GitHub Releases URL used for manual download fallbacks.
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/xm928042/mengdeck/releases";

/// Persisted updater preferences (strictly non-sensitive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterSettings {
    #[serde(default = "default_auto_check")]
    pub auto_check_on_startup: bool,
    #[serde(default)]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
}

const fn default_auto_check() -> bool {
    true
}

impl Default for UpdaterSettings {
    fn default() -> Self {
        Self {
            auto_check_on_startup: true,
            skipped_version: None,
            last_checked_at: None,
        }
    }
}

/// Partial update patch for updater preferences.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdaterSettingsPatch {
    #[serde(default)]
    pub auto_check_on_startup: Option<bool>,
    #[serde(default)]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub clear_skipped_version: Option<bool>,
}

/// Combined version, platform, and updater preference snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppVersionInfo {
    pub version: String,
    pub target_os: String,
    pub target_arch: String,
    pub repo_url: String,
    pub releases_url: String,
    pub updater_configured: bool,
    pub auto_check_on_startup: bool,
    pub skipped_version: Option<String>,
    pub last_checked_at: Option<String>,
}

/// Availability status returned by [`check_for_updates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckStatus {
    UpToDate,
    Available,
    AvailableSkipped,
}

/// Result payload returned from update checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub status: UpdateCheckStatus,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub pub_date: Option<String>,
    pub release_notes: Option<String>,
    pub release_url: Option<String>,
    pub checked_at: String,
}

/// Progress payload emitted on [`EVENT_APP_UPDATE_PROGRESS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProgressEvent {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
}

struct PendingUpdate {
    update: Update,
    #[allow(dead_code)]
    version: String,
}

/// Managed host state coordinating update checks and preventing concurrent operations.
pub struct AppUpdaterState {
    pending: Mutex<Option<PendingUpdate>>,
    busy: AtomicBool,
}

impl Default for AppUpdaterState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppUpdaterState {
    /// Creates an idle updater state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(None),
            busy: AtomicBool::new(false),
        }
    }
}

struct BusyGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> BusyGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self { flag })
    }
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// Classifies an available remote version against the user's skipped version preference.
#[must_use]
pub fn classify_update_availability(
    latest_version: &str,
    skipped_version: Option<&str>,
    force_ignore_skipped: bool,
) -> UpdateCheckStatus {
    if force_ignore_skipped {
        return UpdateCheckStatus::Available;
    }
    let normalized_latest = normalize_version_tag(latest_version);
    if let Some(skipped) = skipped_version {
        if normalize_version_tag(skipped) == normalized_latest {
            return UpdateCheckStatus::AvailableSkipped;
        }
    }
    UpdateCheckStatus::Available
}

/// Computes a clamped download percentage in `0..=100`, returning `None` when total size is unknown or zero.
#[must_use]
pub fn compute_progress_percent(downloaded: u64, total: Option<u64>) -> Option<u8> {
    let total_bytes = total?;
    if total_bytes == 0 {
        return None;
    }
    let pct = (u128::from(downloaded) * 100) / u128::from(total_bytes);
    Some(pct.min(100) as u8)
}

/// Builds a GitHub Release tag URL for the given version (normalizing optional leading `v`).
#[must_use]
pub fn build_release_tag_url(version: &str) -> String {
    let clean = normalize_version_tag(version);
    format!("{DEFAULT_RELEASES_URL}/tag/v{clean}")
}

fn normalize_version_tag(raw: &str) -> &str {
    raw.trim().strip_prefix('v').unwrap_or(raw.trim())
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Loads persisted updater settings from `app_settings`, falling back to defaults if absent or invalid.
pub async fn load_settings(db: &RuntimeDb) -> UpdaterSettings {
    match db.get_app_setting(SETTING_UPDATER_CONFIG).await {
        Ok(Some(record)) => serde_json::from_str::<UpdaterSettings>(&record.value_json).unwrap_or_default(),
        _ => UpdaterSettings::default(),
    }
}

/// Persists updater settings into `app_settings`.
pub async fn save_settings(db: &RuntimeDb, settings: &UpdaterSettings) -> Result<(), DesktopHostError> {
    let value_json = serde_json::to_string(settings).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化更新设置失败：{err}"),
            format!("Failed to serialize updater settings: {err}"),
        )
    })?;
    db.set_app_setting(SETTING_UPDATER_CONFIG, &value_json).await?;
    Ok(())
}

/// Applies a partial settings patch and returns the persisted [`UpdaterSettings`].
pub async fn apply_settings_patch(
    db: &RuntimeDb,
    patch: UpdaterSettingsPatch,
) -> Result<UpdaterSettings, DesktopHostError> {
    let mut current = load_settings(db).await;
    if let Some(auto_check) = patch.auto_check_on_startup {
        current.auto_check_on_startup = auto_check;
    }
    if patch.clear_skipped_version.unwrap_or(false) {
        current.skipped_version = None;
    } else if let Some(skipped) = patch.skipped_version {
        let trimmed = skipped.trim();
        current.skipped_version = if trimmed.is_empty() {
            None
        } else {
            Some(normalize_version_tag(trimmed).to_string())
        };
    }
    save_settings(db, &current).await?;
    Ok(current)
}

/// Returns current desktop version, platform, and updater configuration snapshot.
pub async fn get_version_info(app: &AppHandle, db: &RuntimeDb) -> AppVersionInfo {
    let settings = load_settings(db).await;
    let updater_configured = app
        .config()
        .plugins
        .0
        .get("updater")
        .and_then(|val| val.get("pubkey"))
        .and_then(|val| val.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    AppVersionInfo {
        version: app.package_info().version.to_string(),
        target_os: std::env::consts::OS.to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        repo_url: DEFAULT_REPO_URL.to_string(),
        releases_url: DEFAULT_RELEASES_URL.to_string(),
        updater_configured,
        auto_check_on_startup: settings.auto_check_on_startup,
        skipped_version: settings.skipped_version,
        last_checked_at: settings.last_checked_at,
    }
}

fn format_updater_error(err: &tauri_plugin_updater::Error, action_zh: &str, action_en: &str) -> DesktopHostError {
    let detail = err.to_string();
    let lower = detail.to_ascii_lowercase();
    if lower.contains("404") || lower.contains("not found") {
        return DesktopHostError::new(
            "updater.manifest_unavailable",
            format!("{action_zh}：尚未找到可用的更新清单，请前往 GitHub Releases 页面手动下载"),
            format!("{action_en}: Update manifest is not available yet. Please download from GitHub Releases manually"),
        );
    }
    if lower.contains("signature") || lower.contains("verify") || lower.contains("minisign") {
        return DesktopHostError::new(
            "updater.signature_invalid",
            format!("{action_zh}：更新包签名校验失败，已拒绝安装。请前往 GitHub 核对 SHA256SUMS.txt"),
            format!("{action_en}: Update signature verification failed and installation was blocked. Verify SHA256SUMS.txt on GitHub"),
        );
    }
    if lower.contains("network")
        || lower.contains("dns")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("connect")
        || lower.contains("reqwest")
    {
        return DesktopHostError::new(
            "updater.network_error",
            format!("{action_zh}：无法连接更新源，请检查网络或代理后重试（{detail}）"),
            format!("{action_en}: Unable to reach the update server. Check network or proxy settings ({detail})"),
        );
    }
    DesktopHostError::new(
        "updater.failed",
        format!("{action_zh}：{detail}"),
        format!("{action_en}: {detail}"),
    )
}

/// Checks the configured GitHub Releases endpoint for a newer signed desktop build.
pub async fn check_for_updates(
    app: &AppHandle,
    state: &AppUpdaterState,
    db: &RuntimeDb,
    force_ignore_skipped: bool,
) -> Result<UpdateCheckResult, DesktopHostError> {
    let Some(_guard) = BusyGuard::try_acquire(&state.busy) else {
        return Err(DesktopHostError::new(
            "updater.busy",
            "正在检查或安装更新，请稍候",
            "An update check or installation is already in progress",
        ));
    };

    let current_version = app.package_info().version.to_string();
    let updater = app
        .updater()
        .map_err(|err| format_updater_error(&err, "初始化更新器失败", "Failed to initialize updater"))?;

    let checked = updater
        .check()
        .await
        .map_err(|err| format_updater_error(&err, "检查更新失败", "Failed to check for updates"))?;

    let checked_at = now_rfc3339();
    let mut settings = load_settings(db).await;
    settings.last_checked_at = Some(checked_at.clone());
    let _ = save_settings(db, &settings).await;

    match checked {
        Some(update) => {
            let latest_version = update.version.clone();
            let status = classify_update_availability(
                &latest_version,
                settings.skipped_version.as_deref(),
                force_ignore_skipped,
            );
            let pub_date = update.date.map(|dt| dt.to_string());
            let release_notes = update.body.clone().filter(|s| !s.trim().is_empty());
            let release_url = Some(build_release_tag_url(&latest_version));

            let mut guard = state.pending.lock().await;
            *guard = Some(PendingUpdate {
                update,
                version: latest_version.clone(),
            });

            Ok(UpdateCheckResult {
                status,
                current_version,
                latest_version: Some(latest_version),
                pub_date,
                release_notes,
                release_url,
                checked_at,
            })
        }
        None => {
            let mut guard = state.pending.lock().await;
            *guard = None;

            Ok(UpdateCheckResult {
                status: UpdateCheckStatus::UpToDate,
                current_version,
                latest_version: None,
                pub_date: None,
                release_notes: None,
                release_url: None,
                checked_at,
            })
        }
    }
}

/// Downloads and installs the previously checked pending update, shutting down local services before restarting.
pub async fn install_pending_update(
    app: &AppHandle,
    state: &AppUpdaterState,
) -> Result<(), DesktopHostError> {
    let Some(_guard) = BusyGuard::try_acquire(&state.busy) else {
        return Err(DesktopHostError::new(
            "updater.busy",
            "正在检查或安装更新，请稍候",
            "An update check or installation is already in progress",
        ));
    };

    let pending = {
        let mut guard = state.pending.lock().await;
        guard.take()
    };

    let Some(pending_update) = pending else {
        return Err(DesktopHostError::new(
            "updater.no_pending_update",
            "未找到待安装的更新包，请先检查更新",
            "No pending update package found. Please check for updates first",
        ));
    };

    let app_for_progress = app.clone();
    let mut downloaded_bytes: u64 = 0;
    let mut last_percent: Option<u8> = None;

    let app_for_finish = app.clone();
    let install_result = pending_update
        .update
        .download_and_install(
            move |chunk_len, content_len| {
                downloaded_bytes = downloaded_bytes.saturating_add(chunk_len as u64);
                let percent = compute_progress_percent(downloaded_bytes, content_len);
                let should_emit = match (percent, last_percent) {
                    (Some(cur), Some(prev)) => cur != prev || cur == 100,
                    (Some(_), None) => true,
                    (None, _) => true,
                };
                if should_emit {
                    last_percent = percent;
                    let _ = app_for_progress.emit(
                        EVENT_APP_UPDATE_PROGRESS,
                        UpdateProgressEvent {
                            phase: "downloading".to_string(),
                            downloaded_bytes,
                            total_bytes: content_len,
                            percent,
                        },
                    );
                }
            },
            move || {
                let _ = app_for_finish.emit(
                    EVENT_APP_UPDATE_PROGRESS,
                    UpdateProgressEvent {
                        phase: "installing".to_string(),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: Some(100),
                    },
                );
            },
        )
        .await;

    if let Err(err) = install_result {
        // Restore pending update so the user can retry without re-checking.
        let mut guard = state.pending.lock().await;
        *guard = Some(pending_update);
        return Err(format_updater_error(
            &err,
            "下载或安装更新失败",
            "Failed to download or install update",
        ));
    }

    let _ = app.emit(
        EVENT_APP_UPDATE_PROGRESS,
        UpdateProgressEvent {
            phase: "restarting".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            percent: Some(100),
        },
    );

    // Gracefully restore system proxy and stop local mock listeners before restarting.
    crate::shutdown_all_services(app).await;
    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn updater_settings_default_and_persist_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let db = RuntimeDb::open(&dir.path().join("runtime.db"))
            .await
            .expect("open runtime db");

        let defaults = load_settings(&db).await;
        assert_eq!(defaults, UpdaterSettings::default());
        assert!(defaults.auto_check_on_startup);
        assert_eq!(defaults.skipped_version, None);
        assert_eq!(defaults.last_checked_at, None);

        let updated = apply_settings_patch(
            &db,
            UpdaterSettingsPatch {
                auto_check_on_startup: Some(false),
                skipped_version: Some("v1.2.3".to_string()),
                clear_skipped_version: None,
            },
        )
        .await
        .expect("persist patch");
        assert!(!updated.auto_check_on_startup);
        assert_eq!(updated.skipped_version.as_deref(), Some("1.2.3"));

        let reloaded = load_settings(&db).await;
        assert_eq!(reloaded, updated);

        let cleared = apply_settings_patch(
            &db,
            UpdaterSettingsPatch {
                auto_check_on_startup: None,
                skipped_version: None,
                clear_skipped_version: Some(true),
            },
        )
        .await
        .expect("clear skipped version");
        assert!(!cleared.auto_check_on_startup);
        assert_eq!(cleared.skipped_version, None);
    }

    #[test]
    fn classify_update_availability_respects_skipped_and_force_flags() {
        assert_eq!(
            classify_update_availability("1.2.0", None, false),
            UpdateCheckStatus::Available
        );
        assert_eq!(
            classify_update_availability("1.2.0", Some("1.2.0"), false),
            UpdateCheckStatus::AvailableSkipped
        );
        assert_eq!(
            classify_update_availability("v1.2.0", Some("1.2.0"), false),
            UpdateCheckStatus::AvailableSkipped
        );
        assert_eq!(
            classify_update_availability("1.2.0", Some("1.2.0"), true),
            UpdateCheckStatus::Available
        );
        assert_eq!(
            classify_update_availability("1.3.0", Some("1.2.0"), false),
            UpdateCheckStatus::Available
        );
    }

    #[test]
    fn compute_progress_percent_handles_edge_cases() {
        assert_eq!(compute_progress_percent(50, None), None);
        assert_eq!(compute_progress_percent(50, Some(0)), None);
        assert_eq!(compute_progress_percent(0, Some(100)), Some(0));
        assert_eq!(compute_progress_percent(25, Some(100)), Some(25));
        assert_eq!(compute_progress_percent(150, Some(100)), Some(100));
    }

    #[test]
    fn build_release_tag_url_normalizes_prefix() {
        assert_eq!(
            build_release_tag_url("1.0.0"),
            "https://github.com/xm928042/mengdeck/releases/tag/v1.0.0"
        );
        assert_eq!(
            build_release_tag_url("v1.2.3-beta.1"),
            "https://github.com/xm928042/mengdeck/releases/tag/v1.2.3-beta.1"
        );
    }
}
