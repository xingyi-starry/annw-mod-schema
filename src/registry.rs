use crate::{
    manifest::{validate_url, ValidationOptions},
    verify_minisign, Artifact, CoreError, ErrorKind, Hash256, MinisignPublicKey, ModManifest,
    RegistryIndex, Result, RuntimeManifest, RuntimeManifestRef, VersionedManifestRef,
};
use reqwest::{
    blocking::{Client, Response},
    header::ETAG,
    StatusCode,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;

const MAX_INDEX_SIZE: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_SIZE: u64 = 4 * 1024 * 1024;
const MAX_SIGNATURE_SIZE: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub struct IndexFetch {
    pub index: RegistryIndex,
    /// Exact signed bytes. Persist these if the signature must be rechecked
    /// after an application restart.
    pub index_json: Vec<u8>,
    pub etag: Option<String>,
}

/// Blocking registry client built on rustls. ETag persistence belongs to the
/// caller/desktop state layer; verification and rollback checks happen here.
pub struct RegistryClient {
    api_host: Url,
    public_key: MinisignPublicKey,
    options: ValidationOptions,
    http: Client,
}

impl RegistryClient {
    pub fn new(
        api_host: &str,
        public_key: MinisignPublicKey,
        options: ValidationOptions,
    ) -> Result<Self> {
        let api_host = normalized_base_url(api_host, &options)?;
        if !matches!(api_host.scheme(), "http" | "https") {
            return Err(CoreError::new(
                ErrorKind::InvalidUrl,
                "RegistryClient requires an HTTP(S) API host",
            ));
        }
        let http = Client::builder()
            .use_rustls_tls()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("annw-mod-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| CoreError::new(ErrorKind::Http, e.to_string()))?;
        Ok(Self {
            api_host,
            public_key,
            options,
            http,
        })
    }

    pub fn api_host(&self) -> &Url {
        &self.api_host
    }

    pub fn fetch_index(&self, previous: Option<&RegistryIndex>) -> Result<IndexFetch> {
        self.fetch_index_with_etag(previous, None)?.ok_or_else(|| {
            CoreError::new(ErrorKind::Http, "unexpected 304 without an ETag request")
        })
    }

    /// `Ok(None)` means HTTP 304. The desktop state layer should retain its
    /// previous verified index in that case.
    pub fn fetch_index_with_etag(
        &self,
        previous: Option<&RegistryIndex>,
        etag: Option<&str>,
    ) -> Result<Option<IndexFetch>> {
        let url = self.api_host.join("v1/index.json").map_err(url_error)?;
        let signature_url = self
            .api_host
            .join("v1/index.json.minisig")
            .map_err(url_error)?;
        let mut request = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(etag) = etag {
            request = request.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        let response = request.send().map_err(http_error)?;
        if response.status() == StatusCode::NOT_MODIFIED && etag.is_some() {
            return Ok(None);
        }
        let response = success(response)?;
        let response_etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = read_response(response, MAX_INDEX_SIZE)?;
        let signature = read_response(
            success(self.http.get(signature_url).send().map_err(http_error)?)?,
            MAX_SIGNATURE_SIZE,
        )?;
        verify_minisign(&bytes, &signature, &self.public_key)?;
        let index: RegistryIndex = serde_json::from_slice(&bytes)?;
        index.validate_with_options(&self.options)?;
        if let Some(previous) = previous {
            index.validate_generation_against(previous)?;
        }
        Ok(Some(IndexFetch {
            index,
            index_json: bytes,
            etag: response_etag,
        }))
    }

    pub fn fetch_manifest(&self, entry: &VersionedManifestRef) -> Result<ModManifest> {
        let bytes = self.fetch_manifest_bytes(&entry.manifest_url, entry.manifest_sha256)?;
        let parsed: ModManifest = serde_json::from_slice(&bytes)
            .map_err(|e| CoreError::new(ErrorKind::Json, format!("{}: {e}", entry.manifest_url)))?;
        parsed.validate_with_options(&self.options)?;
        if parsed.version() != &entry.version {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                "mod manifest version differs from immutable index reference",
            ));
        }
        Ok(parsed)
    }

    pub fn fetch_runtime_manifest(&self, entry: &RuntimeManifestRef) -> Result<RuntimeManifest> {
        let bytes = self.fetch_manifest_bytes(&entry.manifest_url, entry.manifest_sha256)?;
        let parsed: RuntimeManifest = serde_json::from_slice(&bytes)?;
        parsed.validate_with_options(&self.options)?;
        if parsed.runtime.version != entry.version {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                "runtime manifest version differs from immutable index reference",
            ));
        }
        Ok(parsed)
    }

    pub fn download_artifact(
        &self,
        artifact: &Artifact,
        custom_mirror_host: Option<&str>,
    ) -> Result<Vec<u8>> {
        let candidates =
            artifact_candidate_urls_with_policy(artifact, custom_mirror_host, &self.options)?;
        let mut last_error = None;
        for url in candidates {
            match self
                .http
                .get(url)
                .send()
                .map_err(http_error)
                .and_then(success)
                .and_then(|response| read_response(response, artifact.size))
            {
                Ok(bytes) => {
                    if bytes.len() as u64 != artifact.size {
                        last_error = Some(CoreError::new(
                            ErrorKind::ArtifactSizeMismatch,
                            "downloaded artifact has the wrong size",
                        ));
                        continue;
                    }
                    if Hash256::digest(&bytes) != artifact.sha256 {
                        last_error = Some(CoreError::new(
                            ErrorKind::ArtifactHashMismatch,
                            "downloaded artifact has the wrong SHA-256",
                        ));
                        continue;
                    }
                    return Ok(bytes);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| CoreError::new(ErrorKind::InvalidUrl, "artifact has no candidates")))
    }

    fn fetch_manifest_bytes(&self, manifest_url: &str, expected_hash: Hash256) -> Result<Vec<u8>> {
        let url = validate_url(manifest_url, &self.options)?;
        let bytes = read_response(
            success(self.http.get(url.clone()).send().map_err(http_error)?)?,
            MAX_MANIFEST_SIZE,
        )?;
        let actual = Hash256::digest(&bytes);
        if actual != expected_hash {
            return Err(CoreError::new(
                ErrorKind::ManifestHashMismatch,
                format!("manifest {url} hash is {actual}, expected {expected_hash}"),
            ));
        }
        Ok(bytes)
    }
}

/// Candidate order: custom mirror hash key first, then each original URL.
/// With no custom host only the official/original URLs are returned.
pub fn artifact_candidate_urls(
    artifact: &Artifact,
    custom_mirror_host: Option<&str>,
) -> Result<Vec<Url>> {
    artifact_candidate_urls_with_policy(artifact, custom_mirror_host, &ValidationOptions::default())
}

pub fn artifact_candidate_urls_with_policy(
    artifact: &Artifact,
    custom_mirror_host: Option<&str>,
    options: &ValidationOptions,
) -> Result<Vec<Url>> {
    let mut candidates = Vec::new();
    if let Some(host) = custom_mirror_host {
        let base = normalized_base_url(host, options)?;
        candidates.push(
            base.join(&format!("v1/artifacts/sha256/{}", artifact.sha256))
                .map_err(url_error)?,
        );
    }
    for original in &artifact.urls {
        candidates.push(validate_url(original, options)?);
    }
    let mut unique = Vec::new();
    for candidate in candidates {
        if !unique.contains(&candidate) {
            unique.push(candidate);
        }
    }
    Ok(unique)
}

/// Content-addressed artifact cache key. The hash comes from a verified index
/// and manifest, so no untrusted filename participates in path construction.
pub fn artifact_cache_path(cache_root: impl AsRef<Path>, hash: &Hash256) -> PathBuf {
    cache_root
        .as_ref()
        .join("artifacts")
        .join("sha256")
        .join(hash.to_string())
}

fn normalized_base_url(value: &str, options: &ValidationOptions) -> Result<Url> {
    let mut url = validate_url(value, options)?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn success(response: Response) -> Result<Response> {
    if response.status().is_success() {
        Ok(response)
    } else {
        Err(CoreError::new(
            ErrorKind::Http,
            format!("registry returned HTTP {}", response.status()),
        ))
    }
}

fn read_response(response: Response, maximum: u64) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum)
    {
        return Err(CoreError::new(
            ErrorKind::ArchiveLimitExceeded,
            format!("response exceeds {maximum} bytes"),
        ));
    }
    let mut bytes = Vec::new();
    response
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(CoreError::new(
            ErrorKind::ArchiveLimitExceeded,
            format!("response exceeds {maximum} bytes"),
        ));
    }
    Ok(bytes)
}

fn http_error(error: reqwest::Error) -> CoreError {
    CoreError::new(ErrorKind::Http, error.to_string())
}
fn url_error(error: url::ParseError) -> CoreError {
    CoreError::new(ErrorKind::InvalidUrl, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_mirror_hash_candidate_precedes_origins() {
        let hash = Hash256::digest(b"archive");
        let artifact = Artifact {
            urls: vec![
                "https://official.example/a.zip".into(),
                "https://backup.example/a.zip".into(),
            ],
            size: 7,
            sha256: hash,
        };
        let candidates =
            artifact_candidate_urls(&artifact, Some("https://mirror.example/base")).unwrap();
        assert_eq!(
            candidates[0].as_str(),
            format!("https://mirror.example/base/v1/artifacts/sha256/{hash}")
        );
        assert_eq!(candidates[1].as_str(), "https://official.example/a.zip");
        assert_eq!(candidates[2].as_str(), "https://backup.example/a.zip");
        let official = artifact_candidate_urls(&artifact, None).unwrap();
        assert_eq!(official[0].as_str(), "https://official.example/a.zip");
    }

    #[test]
    fn cache_key_is_content_addressed() {
        let hash = Hash256::digest(b"a");
        assert!(artifact_cache_path("cache", &hash).ends_with(
            format!("artifacts/sha256/{hash}").replace('/', std::path::MAIN_SEPARATOR_STR)
        ));
    }
}
