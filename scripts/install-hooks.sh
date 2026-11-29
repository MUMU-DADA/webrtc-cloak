#!/usr/bin/env bash
# Install repository-local .git/hooks/pre-push chaining seamlessly with global ~/.git-hooks/pre-push.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
GIT_COMMON_DIR="$(cd "$REPO_ROOT" && cd "$(git rev-parse --git-common-dir)" && pwd -P)"
HOOK_PATH="$GIT_COMMON_DIR/hooks/pre-push"

mkdir -p "$(dirname "$HOOK_PATH")"
cat > "$HOOK_PATH" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec "$REPO_ROOT/scripts/ci-gate.sh" --pre-push "$@"
EOF

chmod +x "$HOOK_PATH" "$REPO_ROOT/scripts/ci-gate.sh"
echo "Installed pre-push CI gate hook at: $HOOK_PATH"
