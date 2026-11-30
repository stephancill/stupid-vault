//! The release session API of stupid vault, as used for Developer ID signing and notarization.
//! See README.md for the contract.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub const SESSION_ENV: &str = "VAULT_RELEASE_SESSION";

/// A release session's base URL. It carries the session's secret, so it is never printed: errors
/// name only the endpoint.
pub struct Session {
    base: String,
    http: reqwest::blocking::Client,
}

#[derive(Deserialize)]
pub struct Info {
    pub kind: String,
    #[serde(rename = "teamId")]
    pub team_id: String,
    pub certificate: String,
    #[serde(rename = "bundleIds", default)]
    pub bundle_ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct NewSubmission {
    pub data: NewSubmissionData,
}

#[derive(Deserialize)]
pub struct NewSubmissionData {
    pub id: String,
    pub attributes: NewSubmissionAttributes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSubmissionAttributes {
    pub aws_access_key_id: String,
    pub aws_secret_access_key: String,
    pub aws_session_token: String,
    pub bucket: String,
    pub object: String,
}

impl Session {
    pub fn from_env() -> Result<Self> {
        let value = std::env::var(SESSION_ENV).map_err(|_| {
            anyhow!("{SESSION_ENV} is not set: export the session URL the vault returned when the release session was approved")
        })?;
        Self::parse(&value)
    }

    pub fn parse(value: &str) -> Result<Self> {
        let url = reqwest::Url::parse(value).map_err(|_| anyhow!("{SESSION_ENV} is not a URL"))?;
        let local = matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        );
        if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
            bail!("{SESSION_ENV} must be an https URL (http only for localhost)");
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("{SESSION_ENV} must not carry user credentials");
        }
        let http = reqwest::blocking::Client::builder()
            .user_agent(concat!("vault-codesign/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(120))
            .build()?;
        Ok(Self {
            base: value.trim_end_matches('/').to_string(),
            http,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path)
    }

    /// Sends a request and returns the JSON body, turning any non-2xx answer into an error that
    /// carries the vault's (or Apple's) message.
    fn send(&self, endpoint: &str, request: reqwest::blocking::RequestBuilder) -> Result<Value> {
        let response = request
            .send()
            .with_context(|| format!("vault request {endpoint} failed"))?;
        let status = response.status();
        let text = response
            .text()
            .with_context(|| format!("reading the vault's answer to {endpoint}"))?;
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if !status.is_success() {
            let message = body
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| body.pointer("/errors/0/detail").and_then(Value::as_str))
                .map(str::to_string)
                .unwrap_or_else(|| text.chars().take(500).collect());
            let error = body.get("error").and_then(Value::as_str).unwrap_or("error");
            bail!("vault refused {endpoint} (HTTP {status}, {error}): {message}");
        }
        if body.is_null() {
            bail!("vault answered {endpoint} with something that is not JSON");
        }
        Ok(body)
    }

    pub fn info(&self) -> Result<Info> {
        let body = self.send("GET info", self.http.get(self.url("info")))?;
        let info: Info =
            serde_json::from_value(body).context("vault returned a malformed info response")?;
        if info.kind != "developer-id" {
            bail!(
                "this release session is for {:?}, not developer-id signing",
                info.kind
            );
        }
        Ok(info)
    }

    pub fn certificate_der(info: &Info) -> Result<Vec<u8>> {
        B64.decode(&info.certificate)
            .context("vault returned a certificate that is not base64")
    }

    /// Signs CMS signed attributes with the Developer ID key. Returns the raw RSA signature.
    pub fn sign(&self, signed_attributes: &[u8]) -> Result<Vec<u8>> {
        let body = self.send(
            "POST developer-id/sign",
            self.http
                .post(self.url("developer-id/sign"))
                .json(&json!({ "signedAttributes": B64.encode(signed_attributes) })),
        )?;
        let encoded = body
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("vault's sign response has no signature"))?;
        B64.decode(encoded)
            .context("vault returned a signature that is not base64")
    }

    pub fn create_submission(&self, name: &str, sha256_hex: &str) -> Result<NewSubmission> {
        let body = self.send(
            "POST notary/v2/submissions",
            self.http
                .post(self.url("notary/v2/submissions"))
                .json(&json!({ "submissionName": name, "sha256": sha256_hex })),
        )?;
        serde_json::from_value(body).context("notary submission response is malformed")
    }

    /// The submission's status: "Accepted", "In Progress", "Invalid" or "Rejected".
    pub fn submission_status(&self, id: &str) -> Result<String> {
        let body = self.send(
            "GET notary/v2/submissions/:id",
            self.http
                .get(self.url(&format!("notary/v2/submissions/{id}"))),
        )?;
        body.pointer("/data/attributes/status")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("notary status response has no data.attributes.status"))
    }

    /// Downloads the submission's developer log (JSON) from the URL the notary service gives.
    pub fn submission_log(&self, id: &str) -> Result<Value> {
        let body = self.send(
            "GET notary/v2/submissions/:id/logs",
            self.http
                .get(self.url(&format!("notary/v2/submissions/{id}/logs"))),
        )?;
        let url = body
            .pointer("/data/attributes/developerLogUrl")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("notary logs response has no developerLogUrl"))?;
        // A presigned URL: no session secret, plain client.
        let log = reqwest::blocking::get(url)
            .context("downloading the notarization log")?
            .error_for_status()
            .context("downloading the notarization log")?
            .json::<Value>()
            .context("the notarization log is not JSON")?;
        Ok(log)
    }
}
