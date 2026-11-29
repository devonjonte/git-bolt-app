//! GitHub App JWT authentication and Check Runs API client.

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CHECK_RUN_NAME: &str = "git-bolt";

#[derive(Clone)]
pub struct GitHubAppConfig {
    pub app_id: u64,
    pub private_key_pem: Vec<u8>,
    pub api_base: String,
}

#[derive(Serialize)]
struct JwtClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

#[derive(Deserialize)]
struct InstallTokenResp {
    token: String,
}

#[derive(Deserialize)]
struct CheckRunResp {
    id: u64,
}

impl GitHubAppConfig {
    /// Mint a short-lived RS256 App JWT valid for 9 minutes.
    pub fn mint_jwt(&self) -> Result<String, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?
            .as_secs();
        let claims = JwtClaims {
            iat: now.saturating_sub(60),
            exp: now + 540,
            iss: self.app_id.to_string(),
        };
        let key = EncodingKey::from_rsa_pem(&self.private_key_pem)
            .map_err(|e| format!("invalid RSA private key PEM: {e}"))?;
        encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|e| format!("JWT signing failed: {e}"))
    }

    /// Exchange the App JWT for a repository-scoped installation access token.
    pub fn installation_token(&self, installation_id: u64) -> Result<String, String> {
        let jwt = self.mint_jwt()?;
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base.trim_end_matches('/')
        );
        let resp: InstallTokenResp = ureq::post(&url)
            .set("Authorization", &format!("Bearer {jwt}"))
            .set("Accept", "application/vnd.github+json")
            .set("User-Agent", "git-bolt-app/0.1")
            .set("X-GitHub-Api-Version", "2022-11-28")
            .call()
            .map_err(|e| format!("installation token request failed: {e}"))?
            .into_json()
            .map_err(|e| format!("invalid installation token response: {e}"))?;
        Ok(resp.token)
    }

    /// Create an `in_progress` Check Run named `git-bolt` on `head_sha`.
    pub fn create_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<u64, String> {
        let url = format!(
            "{}/repos/{owner}/{repo}/check-runs",
            self.api_base.trim_end_matches('/')
        );
        let payload = json!({
            "name": CHECK_RUN_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "output": {
                "title": "Verifying git-bolt BLAKE3 commitments...",
                "summary": "Fetching pull request commits and verifying BLAKE3 commitment chains."
            }
        });
        let resp: CheckRunResp = ureq::post(&url)
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/vnd.github+json")
            .set("User-Agent", "git-bolt-app/0.1")
            .set("X-GitHub-Api-Version", "2022-11-28")
            .send_json(payload)
            .map_err(|e| format!("create_check_run failed: {e}"))?
            .into_json()
            .map_err(|e| format!("invalid check_run response: {e}"))?;
        Ok(resp.id)
    }

    /// Complete a Check Run with `conclusion` (`"success"` or `"failure"`), `title`, and Markdown `summary`.
    pub fn complete_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        check_run_id: u64,
        conclusion: &str,
        title: &str,
        summary: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/repos/{owner}/{repo}/check-runs/{check_run_id}",
            self.api_base.trim_end_matches('/')
        );
        let payload = json!({
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": title,
                "summary": summary
            }
        });
        ureq::patch(&url)
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/vnd.github+json")
            .set("User-Agent", "git-bolt-app/0.1")
            .set("X-GitHub-Api-Version", "2022-11-28")
            .send_json(payload)
            .map_err(|e| format!("complete_check_run failed: {e}"))?;
        Ok(())
    }
}
