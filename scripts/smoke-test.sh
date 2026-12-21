#!/usr/bin/env bash
# Prueba de humo de un binario ya compilado: crea un repositorio en una carpeta temporal, hace una
# copia de datos generados, la comprueba leyendo los datos y la restaura en otra carpeta, que tiene
# que ser idéntica al original. Es lo que se le pide a un binario antes de publicarlo.
#
#   scripts/smoke-test.sh <ruta-al-binario>
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "uso: $0 <ruta-al-binario>" >&2
    exit 2
fi

binary=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# En macOS mktemp devuelve /var/..., que es un enlace a /private/var: se trabaja con la ruta real
# para que la ruta guardada en la copia y la de la restauración coincidan.
work=$(cd "$work" && pwd -P)

export KEEPSAKE_REPOSITORY="$work/repo"
export KEEPSAKE_PASSWORD_FILE="$work/passphrase"
export KEEPSAKE_CACHE_DIR="$work/cache"
printf 'smoke-test-passphrase\n' >"$KEEPSAKE_PASSWORD_FILE"
chmod 600 "$KEEPSAKE_PASSWORD_FILE"

data="$work/data"
mkdir -p "$data/nested/deeper" "$data/empty"
head -c 5000000 /dev/urandom >"$data/nested/random.bin"
for i in $(seq 1 200); do echo "line $i of a compressible text file"; done >"$data/text.txt"
cp "$data/text.txt" "$data/nested/deeper/duplicate.txt"
ln -s ../text.txt "$data/nested/link"
chmod 640 "$data/text.txt"

"$binary" --version
"$binary" init
"$binary" backup "$data"
"$binary" check --read-data
"$binary" restore latest --target "$work/restored"

if ! diff -r --no-dereference "$data" "$work/restored$data"; then
    echo "smoke-test: lo restaurado no coincide con el original" >&2
    exit 1
fi
if [[ "$(readlink "$work/restored$data/nested/link")" != "../text.txt" ]]; then
    echo "smoke-test: el enlace simbólico no se ha restaurado tal cual" >&2
    exit 1
fi

echo "smoke-test: ok"
