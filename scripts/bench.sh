#!/usr/bin/env bash
# Banco de keepsake contra restic con el mismo árbol: tiempo, bytes subidos y tamaño del
# repositorio, en la primera copia y en una incremental tras tocar una parte del árbol.
#
#   scripts/bench.sh [--size MIB] [--workdir DIR] [--keep]
#
#   --size MIB     tamaño aproximado del árbol generado (por defecto 512)
#   --workdir DIR  carpeta donde crear el árbol y los repositorios (por defecto una temporal);
#                  conviene que esté en el disco que se quiere medir, no en un tmpfs
#   --keep         no borrar la carpeta de trabajo al acabar
#
# Variables: KEEPSAKE (binario ya compilado; si no, se compila en release) y RESTIC (si no,
# `restic` del PATH). El script no instala nada: si falta restic, dice cómo instalarlo.
#
# Los datos son pseudoaleatorios pero reproducibles (AES-CTR con claves fijas), así que dos
# ejecuciones con el mismo --size comparan exactamente lo mismo.
set -euo pipefail

size_mib=512
workdir=""
keep=0
while (($#)); do
    case "$1" in
        --size) size_mib="${2:?--size needs a number of MiB}"; shift 2 ;;
        --workdir) workdir="${2:?--workdir needs a folder}"; shift 2 ;;
        --keep) keep=1; shift ;;
        -h | --help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "bench: unknown argument: $1" >&2; exit 2 ;;
    esac
done
if ! [[ "$size_mib" =~ ^[0-9]+$ ]] || ((size_mib < 16)); then
    echo "bench: --size must be a whole number of MiB, at least 16" >&2
    exit 2
fi

for tool in jq openssl perl; do
    if ! command -v "$tool" >/dev/null; then
        echo "bench: '$tool' is required and was not found in PATH" >&2
        exit 2
    fi
done

restic="${RESTIC:-$(command -v restic || true)}"
if [[ -z "$restic" || ! -x "$restic" ]]; then
    cat >&2 <<'EOF'
bench: restic was not found. Install it and run the bench again, for example:
  Debian/Ubuntu:  sudo apt install restic        (or a newer release, see below)
  macOS:          brew install restic
  any system:     download a release from https://github.com/restic/restic/releases,
                  check it against SHA256SUMS and point RESTIC=/path/to/restic at it
EOF
    exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
keepsake="${KEEPSAKE:-}"
if [[ -z "$keepsake" ]]; then
    echo "bench: building keepsake (release)..." >&2
    cargo build --release --quiet -p keepsake --manifest-path "$root/Cargo.toml"
    keepsake="$root/target/release/keepsake"
fi

if [[ -n "$workdir" ]]; then
    mkdir -p "$workdir"
    work="$(mktemp -d "$workdir/keepsake-bench.XXXXXX")"
else
    work="$(mktemp -d "${TMPDIR:-/tmp}/keepsake-bench.XXXXXX")"
fi
cleanup() {
    if ((keep)); then
        echo "bench: kept $work" >&2
    else
        rm -rf "$work"
    fi
}
trap cleanup EXIT

tree="$work/tree"
password="$work/password"
mkdir -p "$tree"
(umask 077 && printf 'correct horse battery staple\n' >"$password")

# --- datos reproducibles ------------------------------------------------------------------

# Bytes pseudoaleatorios: el flujo de AES-CTR con una clave sacada de la semilla. Se cifran
# exactamente `count` ceros, sin cortar con `head`, para que ningún eslabón muera por SIGPIPE.
random_bytes() {
    local seed="$1" count="$2"
    head -c "$count" /dev/zero |
        openssl enc -aes-128-ctr -K "$(printf '%032x' "$seed")" -iv 00000000000000000000000000000000
}

# Texto comprimible (números en decimal, unas 2,5 veces más pequeño con zstd) en un fichero del
# tamaño pedido: od da 49 caracteres por cada 16 bytes, y lo que sobra se recorta después.
text_file() {
    local seed="$1" count="$2" file="$3"
    random_bytes "$seed" $(((count / 49 + 1) * 16)) | od -An -tu2 -v >"$file"
    perl -e 'truncate $ARGV[0], $ARGV[1] or die "truncate $ARGV[0]: $!\n"' "$file" "$count"
}

total=$((size_mib * 1024 * 1024))
small_count=$((size_mib * 10))        # ficheros de texto de 4 a 16 KiB (~10 % del total)
medium_count=$((size_mib * 15 / 32)) # ficheros de texto de 256 KiB a 1 MiB (~30 %)
big_total=$((total / 2))             # ficheros aleatorios grandes (~50 %, más un duplicado)
big_size=$((32 * 1024 * 1024))
((big_size > big_total / 2)) && big_size=$((big_total / 2))

echo "bench: generating a ${size_mib} MiB tree in $work ..." >&2
seed=1
for ((i = 0; i < small_count; i++)); do
    dir="$tree/small/d$((i % 64))"
    mkdir -p "$dir"
    text_file "$seed" $((4096 + (seed * 2731) % 12288)) "$dir/note-$i.txt"
    seed=$((seed + 1))
done
mkdir -p "$tree/medium"
for ((i = 0; i < medium_count; i++)); do
    text_file "$seed" $((262144 + (seed * 104729) % 786432)) "$tree/medium/log-$i.txt"
    seed=$((seed + 1))
done
mkdir -p "$tree/big"
written=0
i=0
while ((written + big_size <= big_total)); do
    random_bytes "$seed" "$big_size" >"$tree/big/blob-$i.bin"
    written=$((written + big_size))
    seed=$((seed + 1))
    i=$((i + 1))
done
# Un duplicado exacto de un fichero grande: las dos herramientas lo tienen que guardar una sola vez.
mkdir -p "$tree/copy"
cp "$tree/big/blob-0.bin" "$tree/copy/blob-0.bin"

# Cambios para la copia incremental: ficheros reescritos, unos bytes metidos en medio de cada
# fichero grande (desplaza todo lo de detrás, que es donde se nota el troceado por contenido; en
# todos y no en uno para que la cifra no dependa de dónde cae un solo corte),
# un log que crece, ficheros nuevos y ficheros borrados.
mutate() {
    local n=0 file
    for file in "$tree"/small/d*/note-*0.txt; do
        if ((n % 2 == 0)); then
            text_file $((900000 + n)) 6000 "$file"
        fi
        n=$((n + 1))
    done
    local blob half=$((big_size / 2))
    n=0
    for blob in "$tree"/big/blob-*.bin; do
        {
            head -c "$half" "$blob"
            random_bytes $((990000 + n)) 1000
            tail -c +"$((half + 1))" "$blob"
        } >"$blob.new"
        mv "$blob.new" "$blob"
        n=$((n + 1))
    done
    text_file 980001 65536 "$work/grow.txt"
    cat "$work/grow.txt" >>"$tree/medium/log-0.txt"
    mkdir -p "$tree/small/new"
    for ((n = 0; n < 50; n++)); do
        text_file $((980100 + n)) 8192 "$tree/small/new/added-$n.txt"
    done
    rm -f "$tree"/small/d1/note-*.txt
}

# --- medidas ------------------------------------------------------------------------------

now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }

# Tamaño exacto en bytes (portable entre Linux y macOS, que no comparten opciones de du/stat).
repo_bytes() { find "$1" -type f -print0 | xargs -0 cat | wc -c | tr -d ' '; }

# Resultados en variables r_<herramienta>_<fase>_<medida>: sin arrays asociativos, que el bash
# 3.2 de macOS no tiene.
set_result() { printf -v "r_$1_$2_$3" '%s' "$4"; }
get_result() { local name="r_$1_$2_$3"; printf '%s' "${!name}"; }

run_keepsake() {
    local phase="$1" start end out
    start=$(now)
    out=$("$keepsake" --repo "$work/keepsake-repo" --password-file "$password" \
        --cache-dir "$work/keepsake-cache" backup --json "$tree")
    end=$(now)
    set_result keepsake "$phase" seconds "$(perl -e "printf '%.2f', $end - $start")"
    set_result keepsake "$phase" uploaded "$(jq -r '.data_stored' <<<"$out")"
    set_result keepsake "$phase" repo "$(repo_bytes "$work/keepsake-repo")"
}

run_restic() {
    local phase="$1" start end summary
    start=$(now)
    summary=$("$restic" --repo "$work/restic-repo" --password-file "$password" \
        --cache-dir "$work/restic-cache" backup --json "$tree" | jq -c 'select(.message_type == "summary")')
    end=$(now)
    set_result restic "$phase" seconds "$(perl -e "printf '%.2f', $end - $start")"
    # data_added_packed (restic ≥ 0.17) es lo que de verdad se escribe; antes solo había data_added.
    set_result restic "$phase" uploaded "$(jq -r '.data_added_packed // .data_added' <<<"$summary")"
    set_result restic "$phase" repo "$(repo_bytes "$work/restic-repo")"
}

"$keepsake" --repo "$work/keepsake-repo" --password-file "$password" init >/dev/null
"$restic" --repo "$work/restic-repo" --password-file "$password" --cache-dir "$work/restic-cache" \
    init >/dev/null

tree_bytes=$(repo_bytes "$tree")
tree_files=$(find "$tree" -type f | wc -l | tr -d ' ')

echo "bench: first backup..." >&2
run_keepsake first
run_restic first
mutate
echo "bench: incremental backup..." >&2
run_keepsake second
run_restic second

mib() { perl -e "printf '%.1f MiB', $1 / 1048576"; }

cat <<EOF

tree: $(mib "$tree_bytes") in $tree_files files ($(uname -sm), $(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu) CPUs)
keepsake $("$keepsake" --version | awk '{print $2}'), $("$restic" version | awk '{print $1, $2}')

EOF
for phase in first second; do
    [[ "$phase" == first ]] && echo "first backup" || echo "incremental backup"
    for tool in keepsake restic; do
        printf '  %-9s %8s s   uploaded %12s   repository %12s\n' "$tool" \
            "$(get_result "$tool" "$phase" seconds)" \
            "$(mib "$(get_result "$tool" "$phase" uploaded)")" \
            "$(mib "$(get_result "$tool" "$phase" repo)")"
    done
done
