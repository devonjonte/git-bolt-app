use git_bolt::chain::{CommitmentStatus, add_blake3_headers_to_commit};
use git_bolt::git::{GitRepo, ObjKind};
use git_bolt::hex::decode_lower_hex;
use git_bolt_app::verify::verify_pr_commits;
use git_bolt_app::webhook::{is_valid_github_clone_url, is_valid_sha, parse_event, sign_payload, verify_signature};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_plain(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::write(dir.join(file), content).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn commit_with_bolt(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    let plain_sha = commit_plain(dir, file, content, msg);
    let oid = decode_lower_hex::<20>(&plain_sha).unwrap();
    let mut repo = GitRepo::open(Some(dir)).unwrap();
    let new_oid = add_blake3_headers_to_commit(&mut repo, &oid).unwrap();
    let new_hex = git_bolt::hex::to_hex(&new_oid);
    git(dir, &["reset", "--hard", "-q", &new_hex]);
    new_hex
}

fn init_repo() -> TempDir {
    let tmp = TempDir::new().unwrap();
    git(tmp.path(), &["init", "-q", "-b", "main"]);
    tmp
}

#[test]
fn webhook_hmac_signature_accepts_valid_and_rejects_tampered() {
    let secret = b"super-secret-webhook-key";
    let body = br#"{"action":"opened"}"#;
    let sig = sign_payload(secret, body);
    assert!(verify_signature(secret, body, &sig));
    assert!(!verify_signature(secret, br#"{"action":"closed"}"#, &sig));
    assert!(!verify_signature(b"wrong-secret", body, &sig));
    assert!(!verify_signature(secret, body, "sha1=deadbeef"));
    assert!(!verify_signature(secret, body, ""));
}

#[test]
fn webhook_parses_pull_request_opened_and_ignores_closed() {
    let opened = br#"{
      "action": "opened",
      "installation": {"id": 42},
      "repository": {
        "name": "demo",
        "clone_url": "https://github.com/org/demo.git",
        "owner": {"login": "org"}
      },
      "pull_request": {
        "number": 7,
        "base": {"sha": "1111111111111111111111111111111111111111"},
        "head": {"sha": "2222222222222222222222222222222222222222"}
      }
    }"#;
    let target = parse_event("pull_request", opened)
        .unwrap()
        .expect("opened should produce CheckTarget");
    assert_eq!(target.installation_id, 42);
    assert_eq!(target.owner, "org");
    assert_eq!(target.repo, "demo");
    assert_eq!(target.pr_number, Some(7));

    let closed = br#"{
      "action": "closed",
      "installation": {"id": 42},
      "repository": {
        "name": "demo",
        "clone_url": "https://github.com/org/demo.git",
        "owner": {"login": "org"}
      },
      "pull_request": {
        "number": 7,
        "base": {"sha": "1111111111111111111111111111111111111111"},
        "head": {"sha": "2222222222222222222222222222222222222222"}
      }
    }"#;
    assert_eq!(parse_event("pull_request", closed).unwrap(), None);
    assert_eq!(parse_event("ping", b"{}").unwrap(), None);
}

#[test]
fn pr_with_all_bolt_commits_passes_verification() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let c1 = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit 1");
    let c2 = commit_with_bolt(tmp.path(), "b.txt", "beta\n", "bolt commit 2");

    let res = verify_pr_commits(tmp.path(), &base, &c2).unwrap();
    assert!(res.all_verified(), "expected all commits verified: {:?}", res.commits);
    assert_eq!(res.commits.len(), 2);
    assert_eq!(res.commits[0].sha1, c1);
    assert_eq!(res.commits[1].sha1, c2);
    assert!(res.commits[0].blake3_id.is_some());
    assert!(res.commits[1].blake3_id.is_some());
    let (title, summary) = res.to_check_output();
    assert!(title.contains("All 2 commit(s) carry valid git-bolt BLAKE3 commitments"));
    assert!(summary.contains("Verified"));
}

#[test]
fn pr_with_plain_headerless_commit_fails_and_names_offender() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let _c1 = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit 1");
    let c2_plain = commit_plain(tmp.path(), "b.txt", "beta\n", "plain headerless commit");

    let res = verify_pr_commits(tmp.path(), &base, &c2_plain).unwrap();
    assert!(!res.all_verified());
    let failed = res.failed_commits();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].sha1, c2_plain);
    assert_eq!(failed[0].status, CommitmentStatus::Absent);
    let (title, summary) = res.to_check_output();
    assert!(title.contains("1 of 2 commit(s) failed"));
    assert!(summary.contains(&c2_plain[..12]));
    assert!(summary.contains("How to fix"));
}

#[test]
fn pr_with_tampered_bolt_tree_header_fails_with_digest_mismatch() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let good = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit");

    // Read the carrying commit, flip one hex character in `bolt-tree`, write it back.
    let raw = git(tmp.path(), &["cat-file", "commit", &good]);
    let mut tampered = String::new();
    let mut flipped = false;
    for line in raw.lines() {
        if line.starts_with("bolt-tree ") {
            let mut chars: Vec<char> = line.chars().collect();
            let last = chars.len() - 1;
            chars[last] = if chars[last] == '0' { '1' } else { '0' };
            tampered.extend(chars);
            tampered.push('\n');
            flipped = true;
        } else {
            tampered.push_str(line);
            tampered.push('\n');
        }
    }
    assert!(flipped, "expected bolt-tree header in carrying commit");

    let repo = GitRepo::open(Some(tmp.path())).unwrap();
    let bad_oid = repo.hash_object_write(ObjKind::Commit, tampered.as_bytes()).unwrap();
    let bad_hex = git_bolt::hex::to_hex(&bad_oid);
    git(tmp.path(), &["reset", "--hard", "-q", &bad_hex]);

    let res = verify_pr_commits(tmp.path(), &base, &bad_hex).unwrap();
    assert!(!res.all_verified());
    assert!(matches!(
        res.commits[0].status,
        CommitmentStatus::DigestMismatch { .. }
    ));
}

#[test]
fn validates_github_clone_urls_and_commit_shas() {
    assert!(is_valid_github_clone_url("https://github.com/org/repo.git"));
    assert!(is_valid_github_clone_url("https://github.com/org/repo"));
    assert!(!is_valid_github_clone_url("file:///etc/passwd"));
    assert!(!is_valid_github_clone_url("ext::sh -c id"));
    assert!(!is_valid_github_clone_url("https://evil.example/org/repo.git"));
    assert!(!is_valid_github_clone_url("https://github.com/org/../other.git"));

    assert!(is_valid_sha("0123456789abcdef0123456789abcdef01234567"));
    assert!(!is_valid_sha("--upload-pack=sh"));
    assert!(!is_valid_sha("short"));
}
