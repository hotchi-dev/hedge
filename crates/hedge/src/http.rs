use crate::error::{Error, Result};
use hedge_core::validate_url;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, ResponseExt};

/// Live download progress reported to the embedding app's UI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

/// Optional TLS & transport settings for public HTTPS or private CA hubs.
#[derive(Clone, Debug)]
pub struct HttpConfig {
    /// When set, pins TLS trust exclusively to these PEM-encoded root CA certificate(s)
    /// without mutating the OS trust store (ideal for private internal hubs).
    /// When `None`, uses Mozilla's `webpki-roots`.
    pub pinned_ca_pem: Option<Vec<u8>>,
    /// Allow `http://127.0.0.1` / `http://localhost` for local tests only (default: false).
    pub allow_loopback_http: bool,
    /// Network timeout per request.
    pub timeout: Duration,
    /// Optional `User-Agent` header value.
    pub user_agent: String,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            pinned_ca_pem: None,
            allow_loopback_http: false,
            timeout: Duration::from_secs(30),
            user_agent: format!("hedge/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// Bounded, synchronous HTTPS client backed by `ureq` + `rustls` (no Tokio, no OpenSSL).
#[derive(Clone)]
pub struct HttpClient {
    agent: Agent,
    allow_loopback_http: bool,
    user_agent: String,
}

impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClient")
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl HttpClient {
    /// Constructs an `HttpClient` using `webpki-roots` or pinned private CA PEM certificates.
    pub fn new(config: &HttpConfig) -> Result<Self> {
        let root_certs = match &config.pinned_ca_pem {
            Some(pem) => {
                let mut certs: Vec<Certificate<'static>> = Vec::new();
                for cert_res in CertificateDer::pem_slice_iter(pem) {
                    let der = cert_res.map_err(|e| Error::Tls(format!("invalid CA PEM: {e}")))?;
                    certs.push(Certificate::from_der(der.as_ref()).to_owned());
                }
                if certs.is_empty() {
                    return Err(Error::Tls(
                        "pinned_ca_pem contained no valid PEM certificates".to_owned(),
                    ));
                }
                RootCerts::new_with_certs(&certs)
            }
            None => RootCerts::WebPki,
        };

        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(root_certs)
            .build();

        let agent = Agent::config_builder()
            .timeout_global(Some(config.timeout))
            .tls_config(tls)
            .max_redirects(5)
            .build()
            .into();

        Ok(Self {
            agent,
            allow_loopback_http: config.allow_loopback_http,
            user_agent: config.user_agent.clone(),
        })
    }

    /// Fetches a bounded response body into memory (for `release.json` and `release.json.sig`).
    pub fn fetch_bytes(
        &self,
        url: &str,
        max_bytes: u64,
        bearer_token: Option<&str>,
    ) -> Result<Vec<u8>> {
        validate_url(url, self.allow_loopback_http)?;
        let mut req = self.agent.get(url).header("User-Agent", &self.user_agent);
        if let Some(token) = bearer_token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        let response = req.call().map_err(|e| Error::Http {
            url: url.to_owned(),
            detail: e.to_string(),
        })?;

        let final_url = response.get_uri().to_string();
        validate_url(&final_url, self.allow_loopback_http)?;

        let mut reader = response.into_body().into_reader();
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| Error::Core(hedge_core::Error::Io(e)))?;
            if n == 0 {
                break;
            }
            let next_len = (out.len() as u64).saturating_add(n as u64);
            if next_len > max_bytes {
                return Err(Error::Core(hedge_core::Error::SizeLimitExceeded {
                    actual: next_len,
                    limit: max_bytes,
                }));
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    /// Streams an artifact to `dest_path`, verifying exact byte count and SHA-256 on the fly
    /// while invoking `on_progress`.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit verified-download parameters"
    )]
    pub fn download_verified<F>(
        &self,
        url: &str,
        dest_path: &Path,
        expected_size: u64,
        expected_sha256: &str,
        max_bytes: u64,
        bearer_token: Option<&str>,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(DownloadProgress),
    {
        validate_url(url, self.allow_loopback_http)?;
        if expected_size > max_bytes {
            return Err(Error::Core(hedge_core::Error::SizeLimitExceeded {
                actual: expected_size,
                limit: max_bytes,
            }));
        }

        let mut req = self.agent.get(url).header("User-Agent", &self.user_agent);
        if let Some(token) = bearer_token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        let response = req.call().map_err(|e| Error::Http {
            url: url.to_owned(),
            detail: e.to_string(),
        })?;

        let final_url = response.get_uri().to_string();
        validate_url(&final_url, self.allow_loopback_http)?;

        let mut reader = response.into_body().into_reader();
        let mut file =
            File::create(dest_path).map_err(|e| Error::Core(hedge_core::Error::Io(e)))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32768];
        let mut downloaded = 0u64;

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| Error::Core(hedge_core::Error::Io(e)))?;
            if n == 0 {
                break;
            }
            downloaded = downloaded.saturating_add(n as u64);
            if downloaded > max_bytes {
                return Err(Error::Core(hedge_core::Error::SizeLimitExceeded {
                    actual: downloaded,
                    limit: max_bytes,
                }));
            }
            file.write_all(&buf[..n])
                .map_err(|e| Error::Core(hedge_core::Error::Io(e)))?;
            hasher.update(&buf[..n]);
            on_progress(DownloadProgress {
                downloaded_bytes: downloaded,
                total_bytes: Some(expected_size),
            });
        }
        file.sync_all()
            .map_err(|e| Error::Core(hedge_core::Error::Io(e)))?;

        if downloaded != expected_size {
            return Err(Error::Core(hedge_core::Error::SizeMismatch {
                expected: expected_size,
                actual: downloaded,
            }));
        }

        let actual_sha = hex::encode(hasher.finalize());
        if actual_sha != expected_sha256 {
            return Err(Error::Core(hedge_core::Error::DigestMismatch {
                expected: expected_sha256.to_owned(),
                actual: actual_sha,
            }));
        }

        Ok(downloaded)
    }
}
