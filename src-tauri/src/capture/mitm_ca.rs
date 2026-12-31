//! Local ECDSA P-256 MITM root CA generation, private-key isolation (`0600`),
//! read-only OS trust probing, and LRU-cached dynamic leaf certificate issuance.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Utc};
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capture::types::{normalize_host, CaInfo, CaTrustState};
use crate::error::DesktopHostError;

const CA_CERT_FILENAME: &str = "root-ca.crt";
const CA_KEY_FILENAME: &str = "root-ca.key";
const CA_META_FILENAME: &str = "root-ca.meta.json";
const DEFAULT_LEAF_LRU_CAPACITY: usize = 512;
const CA_VALIDITY_DAYS: i64 = 365 * 3;
const LEAF_VALIDITY_DAYS: i64 = 90;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCaMeta {
    subject: String,
    fingerprint_sha256: String,
    not_before_utc: String,
    not_after_utc: String,
    exported: bool,
}

struct CaMaterial {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    spki_sha256_base64: String,
    cert: Certificate,
    key_pair: KeyPair,
    meta: StoredCaMeta,
}

struct LeafCacheEntry {
    config: Arc<ServerConfig>,
    expires_at: DateTime<Utc>,
}

struct LeafLruCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashMap<String, LeafCacheEntry>,
}

impl LeafLruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, host: &str) -> Option<Arc<ServerConfig>> {
        let entry = self.entries.get(host)?;
        if Utc::now() + ChronoDuration::hours(1) >= entry.expires_at {
            self.entries.remove(host);
            if let Some(pos) = self.order.iter().position(|h| h == host) {
                self.order.remove(pos);
            }
            return None;
        }
        let cfg = Arc::clone(&entry.config);
        self.touch(host);
        Some(cfg)
    }

    fn insert(&mut self, host: String, cfg: Arc<ServerConfig>, expires_at: DateTime<Utc>) {
        if self.entries.contains_key(&host) {
            self.entries.insert(
                host.clone(),
                LeafCacheEntry {
                    config: cfg,
                    expires_at,
                },
            );
            self.touch(&host);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(host.clone());
        self.entries.insert(
            host,
            LeafCacheEntry {
                config: cfg,
                expires_at,
            },
        );
    }

    fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
    }

    fn touch(&mut self, host: &str) {
        if let Some(pos) = self.order.iter().position(|h| h == host) {
            self.order.remove(pos);
        }
        self.order.push_back(host.to_string());
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Manages the local MITM root CA and per-host dynamic TLS server configs.
pub struct MitmCaManager {
    ca_dir: PathBuf,
    material: Mutex<Option<CaMaterial>>,
    leaf_cache: Mutex<LeafLruCache>,
    ca_generation: AtomicU64,
}

impl MitmCaManager {
    /// Creates a manager backed by `<data_dir>/capture/ca`.
    #[must_use]
    pub fn with_data_dir(data_dir: &Path) -> Self {
        Self {
            ca_dir: data_dir.join("capture").join("ca"),
            material: Mutex::new(None),
            leaf_cache: Mutex::new(LeafLruCache::new(DEFAULT_LEAF_LRU_CAPACITY)),
            ca_generation: AtomicU64::new(0),
        }
    }

    /// Creates a manager with an explicit CA directory and LRU capacity (used in tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_dir_and_capacity(ca_dir: PathBuf, capacity: usize) -> Self {
        Self {
            ca_dir,
            material: Mutex::new(None),
            leaf_cache: Mutex::new(LeafLruCache::new(capacity)),
            ca_generation: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn cert_path(&self) -> PathBuf {
        self.ca_dir.join(CA_CERT_FILENAME)
    }

    #[must_use]
    pub fn key_path(&self) -> PathBuf {
        self.ca_dir.join(CA_KEY_FILENAME)
    }

    /// Returns the parent `capture/` directory holding CA assets, browser profile, and scripts.
    #[must_use]
    pub fn capture_root(&self) -> PathBuf {
        self.ca_dir
            .parent()
            .unwrap_or(&self.ca_dir)
            .to_path_buf()
    }

    fn meta_path(&self) -> PathBuf {
        self.ca_dir.join(CA_META_FILENAME)
    }

    /// Ensures the local ECDSA P-256 root CA exists on disk and is loaded in memory.
    pub fn ensure_loaded(&self) -> Result<(), DesktopHostError> {
        let mut guard = self.material.lock().map_err(|_| {
            DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
        })?;
        if guard.is_some() {
            return Ok(());
        }

        let cert_path = self.cert_path();
        let key_path = self.key_path();
        if cert_path.is_file() && key_path.is_file() {
            enforce_private_key_permissions(&key_path)?;
            let loaded = self.load_from_disk()?;
            *guard = Some(loaded);
            return Ok(());
        }

        let generated = self.generate_and_persist(false)?;
        *guard = Some(generated);
        Ok(())
    }

    /// Regenerates a brand new root CA, clears the leaf certificate LRU cache, and persists it.
    pub fn regenerate(&self) -> Result<CaInfo, DesktopHostError> {
        let (meta, spki, cert_der) = {
            let mut guard = self.material.lock().map_err(|_| {
                DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
            })?;
            let generated = self.generate_and_persist(false)?;
            let meta = generated.meta.clone();
            let spki = generated.spki_sha256_base64.clone();
            let cert_der = generated.cert_der.as_ref().to_vec();
            self.ca_generation.fetch_add(1, Ordering::SeqCst);
            *guard = Some(generated);
            (meta, spki, cert_der)
        };

        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.clear();
        }
        let cert_path = self.cert_path();
        let trust = probe_os_trust_readonly(&cert_path, Some(&cert_der));
        Ok(build_ca_info(&cert_path, &meta, trust, spki))
    }

    /// Returns public CA metadata (never includes private key material).
    pub fn ca_info(&self) -> Result<CaInfo, DesktopHostError> {
        self.ensure_loaded()?;
        let (meta, cert_path, spki, cert_der) = {
            let guard = self.material.lock().map_err(|_| {
                DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
            })?;
            let mat = guard.as_ref().ok_or_else(|| {
                DesktopHostError::internal("CA 未初始化", "MITM CA not initialized")
            })?;
            (
                mat.meta.clone(),
                self.cert_path(),
                mat.spki_sha256_base64.clone(),
                mat.cert_der.as_ref().to_vec(),
            )
        };
        let trust = probe_os_trust_readonly(&cert_path, Some(&cert_der));
        Ok(build_ca_info(&cert_path, &meta, trust, spki))
    }

    /// Returns the Base64-encoded SHA-256 hash of the root CA SubjectPublicKeyInfo (DER)
    /// for Chromium `--ignore-certificate-errors-spki-list`.
    pub fn root_spki_sha256_base64(&self) -> Result<String, DesktopHostError> {
        self.ensure_loaded()?;
        let guard = self.material.lock().map_err(|_| {
            DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
        })?;
        let mat = guard.as_ref().ok_or_else(|| {
            DesktopHostError::internal("CA 未初始化", "MITM CA not initialized")
        })?;
        Ok(mat.spki_sha256_base64.clone())
    }

    /// Exports ONLY the public root CA certificate (`.crt` / `.pem`), never the private key.
    pub fn export_public_cert(&self, dest: &Path) -> Result<CaInfo, DesktopHostError> {
        self.ensure_loaded()?;
        let mut guard = self.material.lock().map_err(|_| {
            DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
        })?;
        let mat = guard.as_mut().ok_or_else(|| {
            DesktopHostError::internal("CA 未初始化", "MITM CA not initialized")
        })?;

        if mat.cert_pem.contains("PRIVATE KEY") {
            return Err(DesktopHostError::new(
                "capture.ca_export_blocked",
                "检测到证书内容异常包含私钥标识，已阻止导出",
                "Refused to export CA certificate because private key marker was detected",
            ));
        }

        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    DesktopHostError::io(
                        "无法创建证书导出目录",
                        "Failed to create certificate export directory",
                        err,
                    )
                })?;
            }
        }
        fs::write(dest, mat.cert_pem.as_bytes()).map_err(|err| {
            DesktopHostError::io(
                "导出根证书失败",
                "Failed to write exported root CA certificate",
                err,
            )
        })?;

        mat.meta.exported = true;
        let _ = write_meta(&self.meta_path(), &mat.meta);
        let meta = mat.meta.clone();
        let spki = mat.spki_sha256_base64.clone();
        let cert_der = mat.cert_der.as_ref().to_vec();
        drop(guard);
        let cert_path = self.cert_path();
        let trust = probe_os_trust_readonly(&cert_path, Some(&cert_der));
        Ok(build_ca_info(&cert_path, &meta, trust, spki))
    }

    /// Issues (or fetches from the 512-slot LRU cache) a TLS `ServerConfig` for `host`.
    pub fn issue_leaf_config(&self, host: &str) -> Result<Arc<ServerConfig>, DesktopHostError> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return Err(DesktopHostError::invalid_input(
                "签发叶证书的主机名不能为空",
                "Target hostname for leaf certificate must not be empty",
            ));
        }

        if let Ok(mut cache) = self.leaf_cache.lock() {
            if let Some(hit) = cache.get(&normalized) {
                return Ok(hit);
            }
        }

        self.ensure_loaded()?;
        let (leaf_cert_der, leaf_key_der, root_cert_der, expires_at, issued_gen) = {
            let guard = self.material.lock().map_err(|_| {
                DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
            })?;
            let mat = guard.as_ref().ok_or_else(|| {
                DesktopHostError::internal("CA 未初始化", "MITM CA not initialized")
            })?;
            let gen = self.ca_generation.load(Ordering::Acquire);
            let (leaf_cert, leaf_key, not_after) =
                sign_leaf_certificate(&normalized, &mat.cert, &mat.key_pair)?;
            (leaf_cert, leaf_key, mat.cert_der.clone(), not_after, gen)
        };

        let provider = shared_crypto_provider();
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                DesktopHostError::new(
                    "capture.tls_config_failed",
                    format!("初始化 TLS 协议配置失败：{err}"),
                    format!("Failed to configure TLS protocol versions: {err}"),
                )
            })?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der, root_cert_der], leaf_key_der)
            .map_err(|err| {
                DesktopHostError::new(
                    "capture.tls_config_failed",
                    format!("装配叶证书 TLS 配置失败：{err}"),
                    format!("Failed to build leaf TLS server config: {err}"),
                )
            })?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(server_cfg);
        if self.ca_generation.load(Ordering::Acquire) == issued_gen {
            if let Ok(mut cache) = self.leaf_cache.lock() {
                if self.ca_generation.load(Ordering::Acquire) == issued_gen {
                    cache.insert(normalized, Arc::clone(&arc_cfg), expires_at);
                }
            }
        }
        Ok(arc_cfg)
    }

    /// Performs a read-only OS trust store probe for the local root CA.
    #[must_use]
    pub fn probe_os_trust(&self) -> CaTrustState {
        let cert_path = self.cert_path();
        if !cert_path.is_file() {
            return CaTrustState::NotExported;
        }
        let cert_der = self
            .material
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|m| m.cert_der.as_ref().to_vec()))
            .or_else(|| {
                fs::read_to_string(&cert_path)
                    .ok()
                    .and_then(|pem| CertificateDer::from_pem_slice(pem.as_bytes()).ok())
                    .map(|der| der.as_ref().to_vec())
            });
        probe_os_trust_readonly(&cert_path, cert_der.as_deref())
    }

    /// Returns the public CA PEM bytes if already loaded/initialized.
    pub fn root_cert_pem(&self) -> Result<String, DesktopHostError> {
        self.ensure_loaded()?;
        let guard = self.material.lock().map_err(|_| {
            DesktopHostError::internal("CA 锁状态异常", "MITM CA mutex poisoned")
        })?;
        let mat = guard.as_ref().ok_or_else(|| {
            DesktopHostError::internal("CA 未初始化", "MITM CA not initialized")
        })?;
        Ok(mat.cert_pem.clone())
    }

    #[cfg(test)]
    fn leaf_cache_len(&self) -> usize {
        self.leaf_cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    fn load_from_disk(&self) -> Result<CaMaterial, DesktopHostError> {
        let cert_pem = fs::read_to_string(self.cert_path()).map_err(|err| {
            DesktopHostError::io("读取根证书失败", "Failed to read root CA certificate", err)
        })?;
        let key_pem = fs::read_to_string(self.key_path()).map_err(|err| {
            DesktopHostError::io("读取根私钥失败", "Failed to read root CA private key", err)
        })?;
        let key_pair = KeyPair::from_pem(&key_pem).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_load_failed",
                format!("解析根 CA 私钥失败：{err}"),
                format!("Failed to parse root CA private key: {err}"),
            )
        })?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_load_failed",
                format!("解析根 CA 证书失败：{err}"),
                format!("Failed to parse root CA certificate: {err}"),
            )
        })?;
        let cert = params.self_signed(&key_pair).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_load_failed",
                format!("重建根 CA 签名上下文失败：{err}"),
                format!("Failed to reconstruct root CA signing context: {err}"),
            )
        })?;

        let meta = fs::read_to_string(self.meta_path())
            .ok()
            .and_then(|raw| serde_json::from_str::<StoredCaMeta>(&raw).ok())
            .unwrap_or_else(|| {
                let fp = cert_pem_sha256_fingerprint(&cert_pem).unwrap_or_default();
                let now = Utc::now();
                StoredCaMeta {
                    subject: "MengDeck Local Proxy CA".to_string(),
                    fingerprint_sha256: fp,
                    not_before_utc: now.to_rfc3339(),
                    not_after_utc: (now + ChronoDuration::days(CA_VALIDITY_DAYS)).to_rfc3339(),
                    exported: false,
                }
            });

        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_load_failed",
                format!("解码根 CA DER 失败：{err}"),
                format!("Failed to decode root CA DER: {err}"),
            )
        })?;

        let spki_sha256_base64 = cert_der_spki_sha256_base64(cert_der.as_ref())?;

        Ok(CaMaterial {
            cert_pem,
            cert_der,
            spki_sha256_base64,
            cert,
            key_pair,
            meta,
        })
    }

    fn generate_and_persist(&self, exported: bool) -> Result<CaMaterial, DesktopHostError> {
        fs::create_dir_all(&self.ca_dir).map_err(|err| {
            DesktopHostError::io("无法创建 CA 私有目录", "Failed to create private CA directory", err)
        })?;
        enforce_ca_dir_permissions(&self.ca_dir);

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_generation_failed",
                format!("生成 ECDSA P-256 根密钥失败：{err}"),
                format!("Failed to generate ECDSA P-256 root keypair: {err}"),
            )
        })?;

        let mut suffix_bytes = [0u8; 3];
        rand::thread_rng().fill_bytes(&mut suffix_bytes);
        let suffix = format!(
            "{:02X}{:02X}{:02X}",
            suffix_bytes[0], suffix_bytes[1], suffix_bytes[2]
        );
        let subject = format!("MengDeck Local Proxy CA ({suffix})");

        let now = Utc::now();
        let start = now - ChronoDuration::days(1);
        let end = now + ChronoDuration::days(CA_VALIDITY_DAYS);

        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_generation_failed",
                format!("构造根 CA 参数失败：{err}"),
                format!("Failed to construct root CA params: {err}"),
            )
        })?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name.push(DnType::CommonName, &subject);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "MengDeck Local");
        params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
        params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);

        let cert = params.self_signed(&key_pair).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_generation_failed",
                format!("自签名根 CA 证书失败：{err}"),
                format!("Failed to self-sign root CA certificate: {err}"),
            )
        })?;

        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let fingerprint = cert_pem_sha256_fingerprint(&cert_pem)?;

        write_private_key_file(&self.key_path(), key_pem.as_bytes())?;
        fs::write(self.cert_path(), cert_pem.as_bytes()).map_err(|err| {
            DesktopHostError::io("写入根 CA 证书失败", "Failed to write root CA certificate", err)
        })?;

        let meta = StoredCaMeta {
            subject,
            fingerprint_sha256: fingerprint,
            not_before_utc: start.to_rfc3339(),
            not_after_utc: end.to_rfc3339(),
            exported,
        };
        write_meta(&self.meta_path(), &meta)?;

        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|err| {
            DesktopHostError::new(
                "capture.ca_generation_failed",
                format!("解码新生成根 CA DER 失败：{err}"),
                format!("Failed to decode newly generated root CA DER: {err}"),
            )
        })?;

        let spki_sha256_base64 = cert_der_spki_sha256_base64(cert_der.as_ref())?;

        Ok(CaMaterial {
            cert_pem,
            cert_der,
            spki_sha256_base64,
            cert,
            key_pair,
            meta,
        })
    }
}

fn shared_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

fn sign_leaf_certificate(
    host: &str,
    ca_cert: &Certificate,
    ca_key: &KeyPair,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, DateTime<Utc>), DesktopHostError> {
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
        DesktopHostError::new(
            "capture.leaf_cert_failed",
            format!("生成叶证书密钥失败：{err}"),
            format!("Failed to generate leaf certificate key: {err}"),
        )
    })?;

    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|err| {
        DesktopHostError::new(
            "capture.leaf_cert_failed",
            format!("初始化叶证书参数失败：{err}"),
            format!("Failed to initialize leaf certificate params: {err}"),
        )
    })?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        params.subject_alt_names = vec![SanType::IpAddress(ip)];
    } else {
        let dns = host.try_into().map_err(|err| {
            DesktopHostError::new(
                "capture.leaf_cert_failed",
                format!("域名 SAN 无效 ({host})：{err}"),
                format!("Invalid DNS SAN ({host}): {err}"),
            )
        })?;
        params.subject_alt_names = vec![SanType::DnsName(dns)];
    }

    let now = Utc::now();
    let start = now - ChronoDuration::days(1);
    let end = now + ChronoDuration::days(LEAF_VALIDITY_DAYS);
    // RFC 5280 caps CommonName at 64 octets; SAN carries the authoritative hostname.
    if host.len() <= 64 {
        params.distinguished_name.push(DnType::CommonName, host);
    }
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);

    let leaf_cert = params.signed_by(&leaf_key, ca_cert, ca_key).map_err(|err| {
        DesktopHostError::new(
            "capture.leaf_cert_failed",
            format!("签发叶证书失败 ({host})：{err}"),
            format!("Failed to sign leaf certificate ({host}): {err}"),
        )
    })?;

    let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der()).map_err(|err| {
        DesktopHostError::new(
            "capture.leaf_cert_failed",
            format!("编码叶证书私钥失败：{err}"),
            format!("Failed to encode leaf private key: {err}"),
        )
    })?;
    Ok((cert_der, key_der, end))
}

fn cert_pem_sha256_fingerprint(cert_pem: &str) -> Result<String, DesktopHostError> {
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|err| {
        DesktopHostError::new(
            "capture.ca_load_failed",
            format!("解码根 CA PEM 失败：{err}"),
            format!("Failed to decode root CA PEM: {err}"),
        )
    })?;
    let digest = Sha256::digest(der.as_ref());
    let parts: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    Ok(parts.join(":"))
}

fn build_ca_info(
    cert_path: &Path,
    meta: &StoredCaMeta,
    trust_state: CaTrustState,
    spki_sha256_base64: String,
) -> CaInfo {
    CaInfo {
        subject: meta.subject.clone(),
        fingerprint_sha256: meta.fingerprint_sha256.clone(),
        not_before_utc: meta.not_before_utc.clone(),
        not_after_utc: meta.not_after_utc.clone(),
        cert_path: cert_path.to_string_lossy().to_string(),
        exported: meta.exported,
        trust_state,
        spki_sha256_base64,
    }
}

/// Pure safe-Rust ASN.1 DER walker extracting the raw `SubjectPublicKeyInfo` TLV bytes
/// from an X.509 certificate (`Certificate -> tbsCertificate -> field[6]`).
pub fn extract_spki_from_x509_der(cert_der: &[u8]) -> Result<&[u8], DesktopHostError> {
    type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);
    fn read_tlv(input: &[u8]) -> Result<DerTlv<'_>, DesktopHostError> {
        let (&tag, rest) = input.split_first().ok_or_else(|| {
            DesktopHostError::new("capture.spki_parse_failed", "证书 DER 提前结束", "Unexpected EOF in X.509 DER")
        })?;
        let (&len_byte, after_len) = rest.split_first().ok_or_else(|| {
            DesktopHostError::new("capture.spki_parse_failed", "证书 DER 长度字段缺失", "Missing length byte in X.509 DER")
        })?;
        let (len, content_start) = if (len_byte & 0x80) == 0 {
            (usize::from(len_byte), after_len)
        } else {
            let n = usize::from(len_byte & 0x7f);
            if n == 0 || n > 4 || after_len.len() < n {
                return Err(DesktopHostError::new(
                    "capture.spki_parse_failed",
                    "证书 DER 长长度编码无效",
                    "Invalid long-form length in X.509 DER",
                ));
            }
            let mut val: usize = 0;
            for &b in &after_len[..n] {
                val = (val << 8) | usize::from(b);
            }
            (val, &after_len[n..])
        };
        if content_start.len() < len {
            return Err(DesktopHostError::new(
                "capture.spki_parse_failed",
                "证书 DER 内容越界",
                "Truncated X.509 DER value",
            ));
        }
        let header_len = input.len() - content_start.len();
        let full_tlv = &input[..header_len + len];
        let content = &content_start[..len];
        let remainder = &content_start[len..];
        Ok((tag, full_tlv, content, remainder))
    }

    let (cert_tag, _, cert_content, _) = read_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(DesktopHostError::new(
            "capture.spki_parse_failed",
            "X.509 根结构不是 SEQUENCE",
            "X.509 certificate outer tag is not SEQUENCE",
        ));
    }
    let (tbs_tag, _, mut cursor, _) = read_tlv(cert_content)?;
    if tbs_tag != 0x30 {
        return Err(DesktopHostError::new(
            "capture.spki_parse_failed",
            "X.509 tbsCertificate 不是 SEQUENCE",
            "X.509 tbsCertificate tag is not SEQUENCE",
        ));
    }

    // Optional explicit [0] version tag
    if let Some((tag, _, _, rest)) = cursor.first().copied().and_then(|_| read_tlv(cursor).ok()) {
        if tag == 0xA0 {
            cursor = rest;
        }
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, _, rest) = read_tlv(cursor)?;
        cursor = rest;
    }
    let (spki_tag, spki_tlv, _, _) = read_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(DesktopHostError::new(
            "capture.spki_parse_failed",
            "X.509 SubjectPublicKeyInfo 不是 SEQUENCE",
            "X.509 SubjectPublicKeyInfo tag is not SEQUENCE",
        ));
    }
    Ok(spki_tlv)
}

/// Computes Chromium `--ignore-certificate-errors-spki-list` value (Base64 SHA-256 of SPKI DER).
pub fn cert_der_spki_sha256_base64(cert_der: &[u8]) -> Result<String, DesktopHostError> {
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use base64::Engine;
    let spki = extract_spki_from_x509_der(cert_der)?;
    let digest = Sha256::digest(spki);
    Ok(BASE64_STD.encode(digest))
}

fn write_meta(path: &Path, meta: &StoredCaMeta) -> Result<(), DesktopHostError> {
    let encoded = serde_json::to_vec_pretty(meta).map_err(|err| {
        DesktopHostError::internal(
            format!("序列化 CA 元数据失败：{err}"),
            format!("Failed to serialize CA metadata: {err}"),
        )
    })?;
    fs::write(path, encoded).map_err(|err| {
        DesktopHostError::io("写入 CA 元数据失败", "Failed to write CA metadata", err)
    })
}

fn write_private_key_file(path: &Path, content: &[u8]) -> Result<(), DesktopHostError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let nonce: u64 = rand::thread_rng().next_u64();
        let tmp_path = parent.join(format!(
            ".{CA_KEY_FILENAME}.tmp.{}.{}",
            std::process::id(),
            nonce
        ));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|err| {
                DesktopHostError::io(
                    "无法创建私有 CA 私钥临时文件",
                    "Failed to create private CA key temp file",
                    err,
                )
            })?;
        if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(DesktopHostError::io(
                "写入私有 CA 私钥失败",
                "Failed to write private CA key file",
                err,
            ));
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(DesktopHostError::io(
                "原子替换私有 CA 私钥失败",
                "Failed to atomically replace private CA key file",
                err,
            ));
        }
        enforce_private_key_permissions(path)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|err| {
            DesktopHostError::io(
                "写入私有 CA 私钥失败",
                "Failed to write private CA key file",
                err,
            )
        })
    }
}

fn enforce_private_key_permissions(path: &Path) -> Result<(), DesktopHostError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(|err| {
            DesktopHostError::io(
                "设置 CA 私钥 0600 权限失败",
                "Failed to enforce 0600 permissions on CA private key",
                err,
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn enforce_ca_dir_permissions(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Pure Rust FIPS 180-4 SHA-1 hex digest used for Windows `certutil` thumbprint fallback.
#[cfg(any(target_os = "windows", test))]
fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    format!("{h0:08X}{h1:08X}{h2:08X}{h3:08X}{h4:08X}")
}

#[cfg(target_os = "windows")]
mod win_cert_store {
    use std::ffi::c_void;
    use std::ptr;
    use std::slice;

    use crate::capture::types::CaTrustState;

    const CERT_STORE_PROV_SYSTEM_W: *const c_void = 10usize as *const c_void;
    const X509_ASN_ENCODING: u32 = 1;
    const PKCS_7_ASN_ENCODING: u32 = 65_536;
    const ENCODING_TYPE: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 16_384;
    const CERT_STORE_READONLY_FLAG: u32 = 32_768;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1u32 << 16;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 2u32 << 16;
    const CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY: u32 = 7u32 << 16;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY: u32 = 8u32 << 16;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE: u32 = 9u32 << 16;
    const CERT_FIND_EXISTING: u32 = 851_968;

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *const c_void,
        h_cert_store: *mut c_void,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenStore(
            lpsz_store_provider: *const c_void,
            dw_encoding_type: u32,
            h_crypt_prov: usize,
            dw_flags: u32,
            pv_para: *const c_void,
        ) -> *mut c_void;
        fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
        fn CertCreateCertificateContext(
            dw_cert_encoding_type: u32,
            pb_cert_encoded: *const u8,
            cb_cert_encoded: u32,
        ) -> *const CertContext;
        fn CertFindCertificateInStore(
            h_cert_store: *mut c_void,
            dw_cert_encoding_type: u32,
            dw_find_flags: u32,
            dw_find_type: u32,
            pv_find_para: *const c_void,
            p_prev_cert_context: *const CertContext,
        ) -> *const CertContext;
        fn CertFreeCertificateContext(p_cert_context: *const CertContext) -> i32;
        fn CertVerifyTimeValidity(
            p_time_to_verify: *const c_void,
            p_cert_info: *const c_void,
        ) -> i32;
    }

    struct StoreHandle(*mut c_void);

    impl Drop for StoreHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CertCloseStore(self.0, 0);
                }
            }
        }
    }

    struct CertContextHandle(*const CertContext);

    impl Drop for CertContextHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CertFreeCertificateContext(self.0);
                }
            }
        }
    }

    fn open_system_store(store_name_utf16: &[u16], location_flag: u32) -> Option<StoreHandle> {
        let flags = location_flag | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG;
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                flags,
                store_name_utf16.as_ptr() as *const c_void,
            )
        };
        if handle.is_null() {
            None
        } else {
            Some(StoreHandle(handle))
        }
    }

    fn find_exact_cert(
        store: &StoreHandle,
        target_ctx: &CertContextHandle,
        expected_der: &[u8],
    ) -> Option<CertContextHandle> {
        let mut prev: *const CertContext = ptr::null();
        loop {
            let found = unsafe {
                CertFindCertificateInStore(
                    store.0,
                    ENCODING_TYPE,
                    0,
                    CERT_FIND_EXISTING,
                    target_ctx.0 as *const c_void,
                    prev,
                )
            };
            if found.is_null() {
                return None;
            }
            let handle = CertContextHandle(found);
            let encoded_matches = unsafe {
                let ctx = &*found;
                !ctx.pb_cert_encoded.is_null()
                    && slice::from_raw_parts(ctx.pb_cert_encoded, ctx.cb_cert_encoded as usize)
                        == expected_der
            };
            if encoded_matches {
                return Some(handle);
            }
            prev = found;
            std::mem::forget(handle);
        }
    }

    pub fn probe_trust_native(cert_der: &[u8]) -> Option<CaTrustState> {
        let Ok(der_len) = u32::try_from(cert_der.len()) else {
            return None;
        };
        let target_raw =
            unsafe { CertCreateCertificateContext(ENCODING_TYPE, cert_der.as_ptr(), der_len) };
        if target_raw.is_null() {
            return None;
        }
        let target_ctx = CertContextHandle(target_raw);

        let disallowed_name: Vec<u16> = "Disallowed\0".encode_utf16().collect();
        for location in [CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE] {
            if let Some(store) = open_system_store(&disallowed_name, location) {
                if find_exact_cert(&store, &target_ctx, cert_der).is_some() {
                    return Some(CaTrustState::Untrusted);
                }
            }
        }

        let root_name: Vec<u16> = "Root\0".encode_utf16().collect();
        let root_locations = [
            CERT_SYSTEM_STORE_CURRENT_USER,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY,
            CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY,
            CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE,
        ];
        let mut opened_any_root = false;
        for location in root_locations {
            let Some(store) = open_system_store(&root_name, location) else {
                continue;
            };
            opened_any_root = true;
            if let Some(found) = find_exact_cert(&store, &target_ctx, cert_der) {
                let time_valid = unsafe {
                    let info = (*found.0).p_cert_info;
                    !info.is_null() && CertVerifyTimeValidity(ptr::null(), info) == 0
                };
                if time_valid {
                    return Some(CaTrustState::Trusted);
                }
            }
        }

        if opened_any_root {
            Some(CaTrustState::Untrusted)
        } else {
            None
        }
    }
}

fn probe_os_trust_readonly(cert_path: &Path, cert_der: Option<&[u8]>) -> CaTrustState {
    #[cfg(target_os = "macos")]
    {
        let _ = cert_der;
        let output = crate::process_util::background_std_command("security")
            .args(["verify-cert", "-L", "-c"])
            .arg(cert_path)
            .args(["-p", "basic"])
            .output();
        match output {
            Ok(out) if out.status.success() => CaTrustState::Trusted,
            Ok(_) => CaTrustState::Untrusted,
            Err(_) => CaTrustState::Unknown,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let owned_der;
        let der_bytes = match cert_der {
            Some(bytes) => Some(bytes),
            None => {
                owned_der = fs::read_to_string(cert_path)
                    .ok()
                    .and_then(|pem| CertificateDer::from_pem_slice(pem.as_bytes()).ok())
                    .map(|der| der.as_ref().to_vec());
                owned_der.as_deref()
            }
        };
        let Some(der) = der_bytes else {
            return CaTrustState::Unknown;
        };

        if let Some(state) = win_cert_store::probe_trust_native(der) {
            return state;
        }

        let thumbprint_sha1 = sha1_hex(der);
        let user_out = crate::process_util::background_std_command("certutil")
            .args(["-user", "-verifystore", "Root", &thumbprint_sha1])
            .output();
        if matches!(user_out, Ok(ref out) if out.status.success()) {
            return CaTrustState::Trusted;
        }
        let machine_out = crate::process_util::background_std_command("certutil")
            .args(["-verifystore", "Root", &thumbprint_sha1])
            .output();
        match machine_out {
            Ok(out) if out.status.success() => CaTrustState::Trusted,
            Ok(_) => CaTrustState::Untrusted,
            Err(_) => match user_out {
                Ok(_) => CaTrustState::Untrusted,
                Err(_) => CaTrustState::Unknown,
            },
        }
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = cert_der;
        let output = crate::process_util::background_std_command("openssl")
            .args(["verify"])
            .arg(cert_path)
            .output();
        match output {
            Ok(out) if out.status.success() => CaTrustState::Trusted,
            Ok(_) => CaTrustState::Untrusted,
            Err(_) => CaTrustState::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ecdsa_ca_with_0600_key_and_public_only_export() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manager = MitmCaManager::with_dir_and_capacity(dir.path().join("ca"), 2);
        manager.ensure_loaded().expect("ensure_loaded");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(manager.key_path())
                .expect("key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let export_path = dir.path().join("exported").join("mengdeck-root-ca.crt");
        let info = manager.export_public_cert(&export_path).expect("export");
        assert!(info.exported);
        assert!(info.fingerprint_sha256.contains(':'));
        assert!(info.subject.starts_with("MengDeck Local Proxy CA"));

        let exported_pem = fs::read_to_string(&export_path).expect("read exported");
        assert!(exported_pem.contains("BEGIN CERTIFICATE"));
        assert!(!exported_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn reloads_same_ca_and_enforces_leaf_lru_capacity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_dir = dir.path().join("ca");
        let m1 = MitmCaManager::with_dir_and_capacity(ca_dir.clone(), 2);
        let info1 = m1.ca_info().expect("info1");

        let m2 = MitmCaManager::with_dir_and_capacity(ca_dir, 2);
        let info2 = m2.ca_info().expect("info2");
        assert_eq!(info1.fingerprint_sha256, info2.fingerprint_sha256);

        let c1 = m2.issue_leaf_config("api.example.com").expect("leaf dns");
        let c1_hit = m2.issue_leaf_config("API.EXAMPLE.COM:443").expect("leaf hit");
        assert!(Arc::ptr_eq(&c1, &c1_hit));
        assert_eq!(m2.leaf_cache_len(), 1);

        let _c2 = m2.issue_leaf_config("127.0.0.1").expect("leaf ipv4");
        assert_eq!(m2.leaf_cache_len(), 2);

        let _c3 = m2.issue_leaf_config("cdn.example.net").expect("leaf 3");
        assert_eq!(m2.leaf_cache_len(), 2);

        let regen = m2.regenerate().expect("regen");
        assert_ne!(info1.fingerprint_sha256, regen.fingerprint_sha256);
        assert_eq!(m2.leaf_cache_len(), 0);
        assert_eq!(m2.ca_generation.load(Ordering::Acquire), 1);

        // Long >64-char hostname omits CommonName (RFC 5280) and succeeds via SAN.
        let long_host = format!("{}.example.com", "a".repeat(58));
        assert!(long_host.len() > 64);
        assert!(m2.issue_leaf_config(&long_host).is_ok());
    }

    #[tokio::test]
    async fn reloaded_ca_signs_leaf_verified_by_original_disk_root_cert() {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConfig, RootCertStore};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let dir = tempfile::tempdir().expect("tempdir");
        let ca_dir = dir.path().join("ca");
        let m1 = MitmCaManager::with_dir_and_capacity(ca_dir.clone(), 4);
        m1.ensure_loaded().expect("generate initial ca");
        let orig_cert_pem = fs::read_to_string(m1.cert_path()).expect("read disk root cert");

        // Reload fresh manager from disk (simulates app restart after trusting root-ca.crt).
        let m2 = MitmCaManager::with_dir_and_capacity(ca_dir, 4);
        let server_cfg = m2.issue_leaf_config("example.test").expect("issue leaf");

        let mut roots = RootCertStore::empty();
        let root_der = CertificateDer::from_pem_slice(orig_cert_pem.as_bytes()).expect("parse root");
        roots.add(root_der).expect("add root");

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (server_io, client_io) = tokio::io::duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(server_cfg);
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let server_name = ServerName::try_from("example.test".to_string()).expect("sni");
        let client_res = connector.connect(server_name, client_io).await;
        assert!(client_res.is_ok(), "client TLS verify failed: {:?}", client_res.err());
        let server_res = server_task.await.expect("join");
        assert!(server_res.is_ok(), "server TLS handshake failed: {:?}", server_res.err());
    }

    #[test]
    fn spki_sha256_base64_matches_openssl() {
        use base64::engine::general_purpose::STANDARD as BASE64_STD;
        use base64::Engine;

        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = MitmCaManager::with_dir_and_capacity(dir.path().join("ca"), 2);
        let info = mgr.ca_info().expect("ca_info");
        let decoded = BASE64_STD.decode(&info.spki_sha256_base64).expect("valid base64");
        assert_eq!(decoded.len(), 32);
        assert_eq!(mgr.root_spki_sha256_base64().unwrap(), info.spki_sha256_base64);

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};
            if let Ok(pub_out) = Command::new("openssl")
                .args(["x509", "-in"])
                .arg(mgr.cert_path())
                .args(["-pubkey", "-noout"])
                .output()
            {
                if pub_out.status.success() {
                    if let Ok(mut der_child) = Command::new("openssl")
                        .args(["pkey", "-pubin", "-outform", "der"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                    {
                        if let Some(mut stdin) = der_child.stdin.take() {
                            let _ = stdin.write_all(&pub_out.stdout);
                        }
                        if let Ok(der_out) = der_child.wait_with_output() {
                            if der_out.status.success() {
                                let expected = BASE64_STD.encode(Sha256::digest(&der_out.stdout));
                                assert_eq!(info.spki_sha256_base64, expected);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn sha1_hex_matches_fips_180_4_vectors_and_openssl() {
        assert_eq!(sha1_hex(b""), "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
        assert_eq!(sha1_hex(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983E441C3BD26EBAAE4AA1F95129E5E54670F1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(sha1_hex(&million_a), "34AA973CD4C4DAA4F61EEB2BDBAD27316534016F");

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let mgr = MitmCaManager::with_dir_and_capacity(dir.path().join("ca"), 2);
            mgr.ensure_loaded().expect("ensure_loaded");
            let cert_pem = fs::read_to_string(mgr.cert_path()).expect("read pem");
            let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).expect("parse der");
            let got = sha1_hex(cert_der.as_ref());

            if let Ok(out) = std::process::Command::new("openssl")
                .args(["x509", "-in"])
                .arg(mgr.cert_path())
                .args(["-fingerprint", "-sha1", "-noout"])
                .output()
            {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let expected = stdout
                        .trim()
                        .split('=')
                        .nth(1)
                        .expect("openssl sha1 fingerprint format")
                        .replace(':', "")
                        .to_ascii_uppercase();
                    assert_eq!(got, expected);
                }
            }
        }
    }
}
