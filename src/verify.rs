//! PR commit-range verification backed directly by `git_bolt::chain`.

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session};
use git_bolt::git::GitRepo;
use git_bolt::hex::{decode_lower_hex, to_hex};
use std::path::Path;
use std::process::Command;

/// Verification outcome for a single commit in a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitCheck {
    pub sha1: String,
    pub blake3_id: Option<String>,
    pub status: CommitmentStatus,
}

impl CommitCheck {
    pub fn is_verified(&self) -> bool {
        self.status == CommitmentStatus::Verified && self.blake3_id.is_some()
    }
}

/// Aggregated verification result for all commits in a pull request.
#[derive(Debug, Clone)]
pub struct PrVerification {
    pub commits: Vec<CommitCheck>,
}

impl PrVerification {
    pub fn all_verified(&self) -> bool {
        !self.commits.is_empty() && self.commits.iter().all(CommitCheck::is_verified)
    }

    pub fn failed_commits(&self) -> Vec<&CommitCheck> {
        self.commits.iter().filter(|c| !c.is_verified()).collect()
    }

    /// Render a concise GitHub Check Run `(title, summary_markdown)` pair.
    pub fn to_check_output(&self) -> (String, String) {
        let total = self.commits.len();
        let failed = self.failed_commits();
        let title = if failed.is_empty() && total > 0 {
            format!("All {total} commit(s) carry valid git-bolt BLAKE3 commitments")
        } else if total == 0 {
            "No commits found in pull request range".to_string()
        } else {
            format!(
                "{} of {total} commit(s) failed strict git-bolt verification",
                failed.len()
            )
        };

        let mut md = String::new();
        md.push_str("| Commit | Status | BLAKE3 ID / Reason |\n");
        md.push_str("|---|---|---|\n");
        for c in &self.commits {
            let short = &c.sha1[..c.sha1.len().min(12)];
            match &c.status {
                CommitmentStatus::Verified => {
                    let b3 = c.blake3_id.as_deref().unwrap_or("-");
                    md.push_str(&format!("| `{short}` | Verified | `{b3}` |\n"));
                }
                CommitmentStatus::Absent => {
                    md.push_str(&format!(
                        "| `{short}` | **Missing** | No `bolt-tree`/`bolt-parent` headers |\n"
                    ));
                }
                CommitmentStatus::Stale => {
                    md.push_str(&format!(
                        "| `{short}` | **Stale** | Stale `bolt-*` headers (re-commit with git-bolt) |\n"
                    ));
                }
                CommitmentStatus::Unsupported { algorithms } => {
                    md.push_str(&format!(
                        "| `{short}` | **Unsupported** | Unknown algorithms: {} |\n",
                        algorithms.join(", ")
                    ));
                }
                CommitmentStatus::Malformed { message } => {
                    md.push_str(&format!("| `{short}` | **Malformed** | {message} |\n"));
                }
                CommitmentStatus::DigestMismatch { message } => {
                    md.push_str(&format!("| `{short}` | **Digest mismatch** | {message} |\n"));
                }
            }
        }

        if !failed.is_empty() {
            md.push_str("\n### How to fix\n\n");
            md.push_str("1. Install and enable `git-bolt` locally:\n");
            md.push_str("   ```sh\n   git bolt enable --local\n   ```\n");
            md.push_str("2. Rewrite the branch commits so every commit carries verified `bolt-*` headers:\n");
            md.push_str("   ```sh\n   git rebase --force-rebase origin/main\n   git push --force-with-lease\n   ```\n");
        }
        (title, md)
    }
}

/// Enumerate commits in `base_sha..head_sha` (or just `[head_sha]` if `base_sha` is `None`)
/// and strictly verify every single commit's BLAKE3 commitment chain using a shared `VerifySession`.
pub fn verify_pr_commits(
    repo_dir: &Path,
    base_sha: Option<&str>,
    head_sha: &str,
) -> Result<PrVerification, String> {
    let shas = list_commit_range(repo_dir, base_sha, head_sha)?;
    let mut repo = GitRepo::open(Some(repo_dir)).map_err(|e| format!("open repo: {e}"))?;
    let ctx = ContextKeys::default();
    let mut session = VerifySession::new(false);
    let mut commits = Vec::with_capacity(shas.len());

    for sha_str in shas {
        let oid = decode_lower_hex::<20>(&sha_str)
            .map_err(|e| format!("invalid commit OID {sha_str}: {e}"))?;
        let report = inspect_commit_chain_in_session(&mut repo, &ctx, &oid, None, true, &mut session)
            .map_err(|e| format!("object store read error at {sha_str}: {e:?}"))?;
        let blake3_id = report.digest.map(|d| to_hex(&d));
        commits.push(CommitCheck {
            sha1: sha_str,
            blake3_id,
            status: report.status,
        });
    }

    Ok(PrVerification { commits })
}

fn list_commit_range(
    repo_dir: &Path,
    base_sha: Option<&str>,
    head_sha: &str,
) -> Result<Vec<String>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_dir).arg("rev-list").arg("--reverse");
    match base_sha {
        Some(base) => {
            cmd.arg(format!("{base}..{head_sha}"));
        }
        None => {
            cmd.arg("-n").arg("1").arg(head_sha);
        }
    }
    let out = cmd.output().map_err(|e| format!("git rev-list failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-list exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let shas: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(shas)
}

/// Fetch a GitHub repository into a fresh temporary bare repo using an ephemeral `GIT_ASKPASS`
/// helper (keeping the installation token out of command-line arguments and git config).
pub fn fetch_pr_into_bare_repo(
    bare_dir: &Path,
    clone_url: &str,
    install_token: &str,
    pr_number: Option<u64>,
    base_sha: Option<&str>,
    head_sha: &str,
) -> Result<(), String> {
    run_git(None, &["init", "--bare", "--quiet", &bare_dir.to_string_lossy()], None)?;

    // Build refspecs to fetch: head (via PR ref if available so fork PRs work) + base.
    let mut refspecs = Vec::new();
    if let Some(num) = pr_number {
        refspecs.push(format!("+refs/pull/{num}/head:refs/heads/pr-head"));
    } else {
        refspecs.push(format!("+{head_sha}:refs/heads/pr-head"));
    }
    if let Some(base) = base_sha {
        refspecs.push(format!("+{base}:refs/heads/pr-base"));
    }

    let mut args = vec!["fetch", "--no-tags", "--quiet", clone_url];
    for r in &refspecs {
        args.push(r.as_str());
    }
    run_git(Some(bare_dir), &args, Some(install_token))?;
    Ok(())
}

fn run_git(dir: Option<&Path>, args: &[&str], token: Option<&str>) -> Result<(), String> {
    let mut cmd = Command::new("git");
    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(tok) = token {
        // Use git's built-in credential helper reading from an env var so the token never hits argv or disk.
        cmd.env("GIT_BOLT_APP_TOKEN", tok);
        cmd.arg("-c")
            .arg("credential.helper=!f() { echo username=x-access-token; echo password=$GIT_BOLT_APP_TOKEN; }; f");
    }
    let out = cmd.output().map_err(|e| format!("failed to spawn git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}
