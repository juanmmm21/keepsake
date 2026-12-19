#!/usr/bin/env bash
# Instala el gancho pre-push que pasa la guardia de privacidad con la lista local de términos.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
hook="$(git rev-parse --git-path hooks)/pre-push"
cat > "$hook" <<HOOK
#!/usr/bin/env bash
exec "$root/scripts/privacy-guard.sh" --local
HOOK
chmod +x "$hook"
echo "installed $hook"
