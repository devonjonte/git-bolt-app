# git-bolt-app

A minimal, zero-`unsafe` Rust GitHub App that enforces [`git-bolt`](https://github.com/servil-software-factory/git-bolt) BLAKE3 commitments on **every commit** in pull request merge rules.

## What it checks

On every `pull_request` (`opened`, `synchronize`, `reopened`) and `check_suite` / `check_run` (`rerequested`) webhook:

1. Verifies GitHub's `X-Hub-Signature-256` HMAC-SHA256 signature in constant time.
2. Mints a short-lived RS256 App JWT and installation token, and creates a **`git-bolt`** Check Run on `head_sha`.
3. Fetches `base_sha` and `refs/pull/<n>/head` (supporting both same-repo and fork PRs) into an isolated temporary bare repo without exposing the token in `argv` or disk config.
4. Verifies **every commit** in `base_sha..head_sha` using `git_bolt::chain::inspect_commit_chain_in_session` (shared `VerifySession`, directly linked to `servil-software-factory/git-bolt` — zero re-implementation of `git-bolt-blake3-v1`):
   - **Pass (`success`):** every commit in the PR has `CommitmentStatus::Verified` (valid `bolt-tree` and `bolt-parent` BLAKE3 commitments matching all blobs, trees, and parents).
   - **Fail (`failure`):** any commit is missing headers (`Absent`), `Stale`, `Malformed`, `Unsupported`, or fails BLAKE3 verification (`DigestMismatch`). The Check Run summary lists every commit's SHA-1, status, canonical 64-hex BLAKE3 ID, and exact remediation commands.

## Enforcing in GitHub PR merge rules (Rulesets / Branch Protection)

1. Register a GitHub App using [`app-manifest.json`](app-manifest.json) (permissions: `checks: write`, `contents: read`, `pull_requests: read`; events: `pull_request`, `check_suite`, `check_run`) and install it on your repositories.
2. Deploy `git-bolt-app` (binary or [`Dockerfile`](Dockerfile)) with:
   ```sh
   GITHUB_APP_ID=<app-id>
   GITHUB_PRIVATE_KEY_PATH=/path/to/private-key.pem
   GITHUB_WEBHOOK_SECRET=<webhook-secret>
   BIND_ADDR=0.0.0.0:8080
   ```
3. In your repository's **Settings → Rules → Rulesets** (for `main` / `next`):
   - Enable **Require status checks to pass** and add **`git-bolt`** (selected from this GitHub App).
   - Enable **Require linear history** and allow only **Rebase and merge** (or fast-forward merges) so GitHub itself does not synthesize a headerless merge or squash commit on the protected branch.

## Running tests

```sh
cargo test
```

## License

Dual-licensed under MIT or Apache-2.0.
