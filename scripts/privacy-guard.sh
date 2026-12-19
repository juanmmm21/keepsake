#!/usr/bin/env bash
# Guardia de privacidad (ADR 0002): busca en los ficheros versionados cosas que nunca deberían
# estar en este repo público.
#
#   scripts/privacy-guard.sh            patrones genéricos (lo que corre la CI)
#   scripts/privacy-guard.sh --local    además, los términos de ~/.config/keepsake-dev/denylist
#                                       (uno por línea), en ficheros y mensajes de commit
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

mode="${1:-}"
found=0

report() {
    echo "privacy-guard: $1" >&2
    found=1
}

files=()
while IFS= read -r -d '' file; do
    [[ -f "$file" && "$file" != scripts/privacy-guard.sh ]] && files+=("$file")
done < <(git ls-files -z)

# Lo permitido: las carpetas de ejemplo y el propio rango de Tailscale escrito como red.
allowed='/(home|Users)/(alice|bob)\b|100\.64\.0\.0/10'

scan() {
    local label="$1" pattern="$2" hits
    if hits=$(grep -nIE -e "$pattern" -- "${files[@]}" | grep -vE "$allowed" || true) && [[ -n "$hits" ]]; then
        report "$label"
        echo "$hits" >&2
    fi
}

scan "home directory other than the example ones" '/(home|Users)/[A-Za-z0-9._-]+'
scan "Tailscale address (100.64.0.0/10)" '\b100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}\b'
scan "private key" '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----'
scan "cloud access key id" '\b(AKIA|ASIA)[0-9A-Z]{16}\b'

if [[ "$mode" == "--local" ]]; then
    denylist="${KEEPSAKE_DENYLIST:-$HOME/.config/keepsake-dev/denylist}"
    if [[ ! -r "$denylist" ]]; then
        report "local denylist not found at $denylist"
    else
        messages=$(git log --format=%B)
        while IFS= read -r term || [[ -n "$term" ]]; do
            [[ -z "$term" || "$term" == \#* ]] && continue
            if grep -nIiF -- "$term" "${files[@]}" >/dev/null; then
                report "a denylisted term appears in tracked files (line $(grep -nxF -- "$term" "$denylist" | cut -d: -f1) of the denylist)"
                grep -lIiF -- "$term" "${files[@]}" >&2
            fi
            if grep -qiF -- "$term" <<<"$messages"; then
                report "a denylisted term appears in commit messages (line $(grep -nxF -- "$term" "$denylist" | cut -d: -f1) of the denylist)"
            fi
        done < "$denylist"
    fi
fi

if [[ "$found" -ne 0 ]]; then
    echo "privacy-guard: blocked, see ADR 0002" >&2
    exit 1
fi
echo "privacy-guard: clean"
