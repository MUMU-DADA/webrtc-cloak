#!/usr/bin/env bash
# Local CI & Release Pre-Push Gate for webrtc-cloak.
# Mirrors (and strictly exceeds) GitHub Actions Ubuntu CI + 16-arch Release checks
# so broken formatting, Linux-only clippy lints, 32-bit armv5te regressions,
# ignored patch fixtures, version drift, or unsanitized strings NEVER reach GitHub.
#
# Usage:
#   ./scripts/ci-gate.sh              # Run full gate manually (always runs tests)
#   ./scripts/ci-gate.sh --fast       # Run Gates 1-6 only (skip cargo test)
#   ./scripts/ci-gate.sh --pre-push   # Invoked automatically by .git/hooks/pre-push

set -euo pipefail

MODE="manual"
CHECK_TAGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --pre-push)
            MODE="pre-push"
            shift
            # Consume pre-push stdin: <local_ref> <local_sha> <remote_ref> <remote_sha>
            if [ ! -t 0 ]; then
                while read -r local_ref local_sha remote_ref _remote_sha; do
                    [ -z "${local_ref:-}" ] && continue
                    if [ "$local_sha" = "0000000000000000000000000000000000000000" ]; then
                        continue
                    fi
                    case "$remote_ref" in
                        refs/tags/v*)
                            CHECK_TAGS+=("${remote_ref#refs/tags/}:$local_sha")
                            ;;
                    esac
                done
            fi
            break
            ;;
        --fast)
            MODE="fast"
            shift
            ;;
        --tag)
            shift
            CHECK_TAGS+=("${1:?missing tag value}:HEAD")
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [ "${CI_GATE_SKIP:-0}" = "1" ]; then
    echo "[ci-gate] CI_GATE_SKIP=1 set, skipping local CI gate." >&2
    exit 0
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
CRATE_DIR="$REPO_ROOT/webrtc-cloak-rs"
cd "$REPO_ROOT"

fail() {
    printf '\n\033[1;31m[ci-gate FAILED]\033[0m %s\n\n' "$1" >&2
    exit 1
}

step() {
    printf '\033[1;36m[ci-gate]\033[0m %s\n' "$1"
}

# -----------------------------------------------------------------------------
# Gate 1: Clean working tree & no ignored/untracked fixture trap in src/patches
# -----------------------------------------------------------------------------
step "1/7 Checking git working tree & ignored patch fixtures..."
if [ "$MODE" = "pre-push" ]; then
    dirty_tracked="$(git status --porcelain --untracked-files=no)"
    if [ -n "$dirty_tracked" ]; then
        printf '%s\n' "$dirty_tracked" >&2
        fail "Working tree has uncommitted tracked changes; commit or stash before pushing so local tests match GitHub checkout."
    fi
fi

untracked_code="$(git ls-files --others --exclude-standard webrtc-cloak-rs/src webrtc-cloak-rs/patches)"
if [ -n "$untracked_code" ]; then
    printf '%s\n' "$untracked_code" >&2
    fail "Untracked source/patch files detected under webrtc-cloak-rs/{src,patches}; stage or remove them before pushing."
fi

ignored_patches="$(
    git status --ignored --porcelain webrtc-cloak-rs/src webrtc-cloak-rs/patches \
    | awk '$1 == "!!" { print $2 }' \
    | grep -Ev '(\.vscode/|/target/|\.DS_Store$|\._|\.cargo-ok$|\.rs\.bk$)' || true
)"
if [ -n "$ignored_patches" ]; then
    printf '%s\n' "$ignored_patches" >&2
    fail "Git-ignored files found inside webrtc-cloak-rs/{src,patches} (would break clean GitHub Actions checkout; add '!' negation in .gitignore if intentional)."
fi

# -----------------------------------------------------------------------------
# Gate 2: Rust toolchain pin parity (rust-toolchain.toml == CI == local rustc)
# -----------------------------------------------------------------------------
step "2/7 Verifying pinned Rust toolchain parity..."
PINNED_RUST="$(
    sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$CRATE_DIR/rust-toolchain.toml" | head -n 1
)"
[ -n "$PINNED_RUST" ] || fail "Missing channel pin in webrtc-cloak-rs/rust-toolchain.toml"

for wf in ".github/workflows/ci.yml" ".github/workflows/release.yml"; do
    if grep -Eq 'dtolnay/rust-toolchain@(stable|nightly|beta|master)' "$wf"; then
        fail "$wf uses a floating toolchain ref; pin to dtolnay/rust-toolchain@${PINNED_RUST}"
    fi
    if ! grep -Fq "dtolnay/rust-toolchain@${PINNED_RUST}" "$wf"; then
        fail "$wf does not match pinned toolchain ${PINNED_RUST}"
    fi
done

(
    cd "$CRATE_DIR"
    if ! rustc --version >/dev/null 2>&1; then
        rustup toolchain install "$PINNED_RUST" --profile minimal
    fi
    actual_rustc="$(rustc --version | awk '{print $2}')"
    [ "$actual_rustc" = "$PINNED_RUST" ] || {
        printf 'Expected rustc %s, got %s\n' "$PINNED_RUST" "$actual_rustc" >&2
        exit 1
    }
    rustup component list --installed | grep -q '^rustfmt' || rustup component add rustfmt
    rustup component list --installed | grep -q '^clippy' || rustup component add clippy
    rustup target list --installed | grep -q '^armv5te-unknown-linux-musleabi$' || rustup target add armv5te-unknown-linux-musleabi
    rustup target list --installed | grep -q '^x86_64-unknown-linux-musl$' || rustup target add x86_64-unknown-linux-musl
) || fail "Local Rust toolchain failed parity check against ${PINNED_RUST}"

# -----------------------------------------------------------------------------
# Gate 3: Tag & release metadata consistency (when pushing refs/tags/v*)
# -----------------------------------------------------------------------------
if [ ${#CHECK_TAGS[@]} -gt 0 ]; then
    step "3/7 Validating release tag metadata (${CHECK_TAGS[*]})..."
    for item in "${CHECK_TAGS[@]}"; do
        tag_name="${item%%:*}"
        tag_sha="${item#*:}"
        expected_ver="${tag_name#v}"
        tag_cargo_ver="$(
            git show "${tag_sha}:webrtc-cloak-rs/Cargo.toml" \
            | sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
        )"
        [ "$tag_cargo_ver" = "$expected_ver" ] || \
            fail "Tag ${tag_name} points to commit where Cargo.toml version='${tag_cargo_ver}' (expected '${expected_ver}')"
        for doc in README.md SPEC.md webrtc-cloak-demo.html .github/workflows/release.yml; do
            cnt="$(git show "${tag_sha}:${doc}" | grep -cF "$tag_name" || true)"
            [ "${cnt:-0}" -gt 0 ] || \
                fail "Tag ${tag_name} missing from ${doc} at ${tag_sha} (update docs & release notes before tagging)"
        done
    done
else
    step "3/7 Tag check skipped (no v* tag in push)."
fi

# -----------------------------------------------------------------------------
# Gate 4: Automated IP & private-pattern desensitization audit
# -----------------------------------------------------------------------------
step "4/7 Running repository & commit-diff desensitization audit..."
python3 - "$REPO_ROOT" <<'PY' || fail "Desensitization / privacy audit failed"
import ipaddress
import os
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
tracked = subprocess.check_output(["git", "-C", str(root), "ls-files"], text=True).splitlines()

v4_pat = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
allowed_exact = {"0.0.0.0", "255.255.255.255", "1.1.1.1", "8.8.8.8", "9.9.9.9"}
allowed_nets = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]

extra_regex = None
deny_file = pathlib.Path.home() / ".config" / "webrtc-cloak" / "private-deny.regex"
if deny_file.is_file():
    lines = [
        ln.strip()
        for ln in deny_file.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if lines:
        extra_regex = re.compile("|".join(f"(?:{p})" for p in lines))

violations = []
binary_exts = {".pcap", ".pcapng", ".png", ".jpg", ".der", ".bin"}

for rel in tracked:
    p = root / rel
    if not p.is_file() or p.suffix in binary_exts:
        continue
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    is_vendored = rel.startswith("webrtc-cloak-rs/patches/") or rel.endswith("Cargo.lock")
    for idx, line in enumerate(text.splitlines(), 1):
        if not is_vendored:
            for tok in v4_pat.findall(line):
                # Skip RFC section numbers like "RFC 8445 §5.1.2.1"
                if f"§{tok}" in line:
                    continue
                try:
                    ip = ipaddress.IPv4Address(tok)
                except ValueError:
                    continue
                if tok in allowed_exact or any(ip in n for n in allowed_nets):
                    continue
                violations.append(f"{rel}:{idx}: non-RFC5737 public IPv4 '{tok}'")
        if extra_regex is not None:
            m = extra_regex.findall(line)
            if m:
                violations.append(f"{rel}:{idx}: matched private deny pattern {sorted(set(m))}")

# Also scan added lines in unpushed commits against origin/main when available
has_origin = (
    subprocess.call(
        ["git", "-C", str(root), "rev-parse", "--verify", "origin/main"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    == 0
)
if has_origin and extra_regex is not None:
    diff = subprocess.check_output(
        ["git", "-C", str(root), "log", "-p", "origin/main..HEAD"], text=True
    )
    cur_commit = ""
    for line in diff.splitlines():
        if line.startswith("commit "):
            cur_commit = line.split()[1][:8]
        elif line.startswith("+") and not line.startswith("+++"):
            m = extra_regex.findall(line)
            if m:
                violations.append(
                    f"commit {cur_commit}: added line matched private deny pattern {sorted(set(m))}"
                )

if violations:
    for v in violations[:25]:
        print("  [privacy]", v, file=sys.stderr)
    sys.exit(1)
PY

# -----------------------------------------------------------------------------
# Gate 5: rustfmt check
# -----------------------------------------------------------------------------
step "5/7 Checking rustfmt (rustc ${PINNED_RUST})..."
(cd "$CRATE_DIR" && cargo fmt --all -- --check) || fail "cargo fmt check failed (run: cd webrtc-cloak-rs && cargo fmt --all)"

# -----------------------------------------------------------------------------
# Gate 6: Host + Cross-OS Linux musl clippy + 32-bit armv5te check
# -----------------------------------------------------------------------------
step "6/7 Running host + Linux cross-target clippy & 32-bit armv5te check..."
(
    cd "$CRATE_DIR"
    cargo clippy --all-targets -- -D warnings
    cargo clippy --no-default-features --all-targets -- -D warnings
    cargo clippy --target x86_64-unknown-linux-musl --all-targets -- -D warnings
    cargo clippy --target x86_64-unknown-linux-musl --no-default-features --all-targets -- -D warnings
    cargo check --target armv5te-unknown-linux-musleabi
    cargo check --target armv5te-unknown-linux-musleabi --no-default-features
) || fail "Clippy or 32-bit armv5te check failed"

# -----------------------------------------------------------------------------
# Gate 7: Full unit & integration test suites (default & --no-default-features)
# -----------------------------------------------------------------------------
if [ "$MODE" = "fast" ]; then
    step "7/7 Skipping cargo test (--fast mode)."
    exit 0
fi

GIT_COMMON_DIR="$(git rev-parse --git-common-dir)"
STAMP_FILE="$GIT_COMMON_DIR/ci-gate-passed-sha"
HEAD_SHA="$(git rev-parse HEAD)"

if [ "$MODE" = "pre-push" ] && [ -f "$STAMP_FILE" ] && [ "$(cat "$STAMP_FILE" 2>/dev/null)" = "$HEAD_SHA" ]; then
    step "7/7 Tests already verified green for commit ${HEAD_SHA:0:8} (cached)."
    exit 0
fi

step "7/7 Running full default & --no-default-features test suites..."
(
    cd "$CRATE_DIR"
    ulimit -n 4096 2>/dev/null || true
    cargo test --all-targets -- --test-threads=4
    cargo test --no-default-features --all-targets -- --test-threads=4
) || fail "Unit / integration test suite failed"

if [ -z "$(git status --porcelain --untracked-files=no)" ]; then
    printf '%s\n' "$HEAD_SHA" > "$STAMP_FILE"
fi

printf '\n\033[1;32m[ci-gate PASSED]\033[0m All 7 local CI & release gates green for %s.\n\n' "${HEAD_SHA:0:8}"
