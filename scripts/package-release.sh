#!/usr/bin/env bash
# Empaqueta un binario ya compilado en modo release para una release de GitHub.
#
#   scripts/package-release.sh <target> <version>
#
# Deja en dist/ `keepsake-<version>-<target>.tar.gz` (binario, README y LICENSE dentro de una
# carpeta con el mismo nombre) y su `.sha256`, en el formato que entiende `sha256sum -c`.
# La versión se compara con la del workspace para que una etiqueta mal puesta no publique un
# binario que dice ser otra versión.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "uso: $0 <target> <version>   (por ejemplo: $0 x86_64-unknown-linux-gnu v0.1.0)" >&2
    exit 2
fi

target="$1"
version="$2"

cd "$(git rev-parse --show-toplevel)"

if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "package-release: la versión tiene que ser vX.Y.Z, no '$version'" >&2
    exit 1
fi

manifest_version=$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version = "\(.*\)"$/\1/p;}' Cargo.toml)
if [[ "v$manifest_version" != "$version" ]]; then
    echo "package-release: la etiqueta es $version pero Cargo.toml dice $manifest_version" >&2
    exit 1
fi

binary="target/$target/release/keepsake"
if [[ ! -x "$binary" ]]; then
    echo "package-release: falta $binary (cargo build --release --locked --target $target)" >&2
    exit 1
fi

# El binario tiene que arrancar y decir la versión que se va a publicar. Solo se puede comprobar
# si es de la misma plataforma que el equipo que empaqueta, que es como lo hace la CI.
if reported=$("$binary" --version 2>/dev/null); then
    if [[ "$reported" != "keepsake ${version#v}" ]]; then
        echo "package-release: el binario dice '$reported', se esperaba 'keepsake ${version#v}'" >&2
        exit 1
    fi
else
    echo "package-release: aviso, no se puede ejecutar $binary aquí; no se comprueba su versión" >&2
fi

name="keepsake-$version-$target"
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

mkdir "$staging/$name"
cp "$binary" README.md LICENSE "$staging/$name/"

mkdir -p dist
archive="dist/$name.tar.gz"
# Orden, dueño y fechas fijos: el mismo binario da el mismo paquete.
tar_flags=(--owner=0 --group=0 --numeric-owner)
if grep -q 'GNU tar' <<<"$(tar --version 2>/dev/null)"; then
    tar_flags+=(--sort=name --mtime='@0')
    tar -C "$staging" "${tar_flags[@]}" -czf "$archive" "$name"
else
    # bsdtar (macOS) no tiene --sort ni --mtime; se fija la fecha en los ficheros.
    find "$staging/$name" -exec touch -h -t 197001010000 {} +
    tar -C "$staging" --uid 0 --gid 0 -czf "$archive" "$name"
fi

if command -v sha256sum >/dev/null; then
    (cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
else
    (cd dist && shasum -a 256 "$name.tar.gz" >"$name.tar.gz.sha256")
fi

echo "$archive"
cat "dist/$name.tar.gz.sha256"
