//! HTTP webhook server for `git-bolt-app`.
//!
//! Required environment variables:
//! - `GITHUB_APP_ID`: numeric GitHub App ID
//! - `GITHUB_PRIVATE_KEY_PATH` (or `GITHUB_PRIVATE_KEY_PEM`): RSA private key PEM
//! - `GITHUB_WEBHOOK_SECRET`: webhook secret for `X-Hub-Signature-256`
//!
//! Optional environment variables:
//! - `BIND_ADDR` (default: `0.0.0.0:8080`)
//! - `GITHUB_API_BASE` (default: `https://api.github.com`)

#![forbid(unsafe_code)]

use git_bolt_app::github::GitHubAppConfig;
use git_bolt_app::verify::{fetch_pr_into_bare_repo, verify_pr_commits};
use git_bolt_app::webhook::{CheckTarget, parse_event, verify_signature};
use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use tiny_http::{Header, Method, Response, Server, StatusCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("git-bolt-app: fatal: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let app_id: u64 = env::var("GITHUB_APP_ID")
        .map_err(|_| "GITHUB_APP_ID is required")?
        .parse()
        .map_err(|e| format!("GITHUB_APP_ID must be a u64: {e}"))?;

    let private_key_pem = if let Ok(path) = env::var("GITHUB_PRIVATE_KEY_PATH") {
        fs::read(&path).map_err(|e| format!("failed to read GITHUB_PRIVATE_KEY_PATH ({path}): {e}"))?
    } else if let Ok(pem) = env::var("GITHUB_PRIVATE_KEY_PEM") {
        pem.into_bytes()
    } else {
        return Err("GITHUB_PRIVATE_KEY_PATH or GITHUB_PRIVATE_KEY_PEM is required".into());
    };

    let webhook_secret = env::var("GITHUB_WEBHOOK_SECRET")
        .map_err(|_| "GITHUB_WEBHOOK_SECRET is required")?
        .into_bytes();

    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let api_base = env::var("GITHUB_API_BASE").unwrap_or_else(|_| "https://api.github.com".to_string());

    let cfg = Arc::new(GitHubAppConfig {
        app_id,
        private_key_pem,
        api_base,
    });
    let secret = Arc::new(webhook_secret);

    let server = Server::http(&bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    eprintln!("git-bolt-app listening on {bind_addr} (app_id={app_id})");

    for mut req in server.incoming_requests() {
        let method = req.method().clone();
        let url = req.url().to_string();

        if method == Method::Get && url == "/healthz" {
            let _ = req.respond(Response::from_string("ok\n").with_status_code(StatusCode(200)));
            continue;
        }

        if method != Method::Post || url != "/webhook" {
            let _ = req.respond(Response::from_string("not found\n").with_status_code(StatusCode(404)));
            continue;
        }

        let event_name = header_value(req.headers(), "X-GitHub-Event").unwrap_or_default();
        let sig = header_value(req.headers(), "X-Hub-Signature-256").unwrap_or_default();

        let mut body = Vec::new();
        if req.as_reader().take(10 * 1024 * 1024).read_to_end(&mut body).is_err() {
            let _ = req.respond(Response::from_string("bad body\n").with_status_code(StatusCode(400)));
            continue;
        }

        if !verify_signature(&secret, &body, &sig) {
            let _ = req.respond(Response::from_string("invalid signature\n").with_status_code(StatusCode(401)));
            continue;
        }

        match parse_event(&event_name, &body) {
            Ok(Some(target)) => {
                let cfg_c = Arc::clone(&cfg);
                thread::spawn(move || {
                    if let Err(e) = process_target(&cfg_c, &target) {
                        eprintln!(
                            "git-bolt-app: error processing {}/{}@{}: {e}",
                            target.owner, target.repo, target.head_sha
                        );
                    }
                });
                let _ = req.respond(Response::from_string("accepted\n").with_status_code(StatusCode(202)));
            }
            Ok(None) => {
                let _ = req.respond(Response::from_string("ignored\n").with_status_code(StatusCode(200)));
            }
            Err(e) => {
                let _ = req.respond(Response::from_string(format!("{e}\n")).with_status_code(StatusCode(400)));
            }
        }
    }

    Ok(())
}

fn header_value(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn process_target(cfg: &GitHubAppConfig, target: &CheckTarget) -> Result<(), String> {
    let token = cfg.installation_token(target.installation_id)?;
    let check_id = cfg.create_check_run(&token, &target.owner, &target.repo, &target.head_sha)?;

    let work_dir = env::temp_dir().join(format!(
        "git-bolt-app-{}-{}-{}",
        target.owner,
        target.repo,
        &target.head_sha[..target.head_sha.len().min(12)]
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir temp dir: {e}"))?;

    let outcome = (|| -> Result<(String, String, String), String> {
        fetch_pr_into_bare_repo(
            &work_dir,
            &target.clone_url,
            &token,
            target.pr_number,
            target.base_sha.as_deref(),
            &target.head_sha,
        )?;
        let res = verify_pr_commits(&work_dir, target.base_sha.as_deref(), &target.head_sha)?;
        let (title, summary) = res.to_check_output();
        let conclusion = if res.all_verified() { "success" } else { "failure" };
        Ok((conclusion.to_string(), title, summary))
    })();

    let _ = fs::remove_dir_all(&work_dir);

    match outcome {
        Ok((conclusion, title, summary)) => {
            cfg.complete_check_run(
                &token,
                &target.owner,
                &target.repo,
                check_id,
                &conclusion,
                &title,
                &summary,
            )?;
        }
        Err(e) => {
            let _ = cfg.complete_check_run(
                &token,
                &target.owner,
                &target.repo,
                check_id,
                "failure",
                "git-bolt verification error",
                &format!("Verification failed with an internal error:\n\n```\n{e}\n```\n"),
            );
            return Err(e);
        }
    }

    Ok(())
}
