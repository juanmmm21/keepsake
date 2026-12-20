#!/usr/bin/env bash
# Pruebas de keepsake contra un servidor S3 compatible de verdad, en Docker: levanta RustFS
# (licencia Apache 2.0, compatible con la API de S3 y con las escrituras condicionales
# `If-None-Match: *`; MinIO dejó de publicar imágenes), crea un bucket, lanza las pruebas
# marcadas #[ignore] que necesitan S3 y quita el contenedor al acabar.
#
#   scripts/s3-test.sh [--keep] [-- argumentos extra para cargo test]
#
#   --keep   dejar el servidor en marcha al acabar (para repetir pruebas a mano con las
#            variables que imprime)
#
# Variables: KEEPSAKE_S3_IMAGE (imagen; por defecto la versión fijada abajo) y
# KEEPSAKE_S3_PORT (puerto local; por defecto 19000). Solo escucha en 127.0.0.1.
set -euo pipefail

image="${KEEPSAKE_S3_IMAGE:-rustfs/rustfs:1.1.0}"
port="${KEEPSAKE_S3_PORT:-19000}"
name="keepsake-s3-test-$$"
keep=0
while (($#)); do
    case "$1" in
        --keep) keep=1; shift ;;
        --) shift; break ;;
        -h | --help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "s3-test: unknown argument: $1" >&2; exit 2 ;;
    esac
done

for tool in docker curl cargo; do
    command -v "$tool" >/dev/null || { echo "s3-test: $tool is required" >&2; exit 1; }
done

# Credenciales de usar y tirar, solo para este contenedor local.
access_key="keepsake-test"
secret_key="keepsake-test-secret"
bucket="keepsake-test"
endpoint="http://127.0.0.1:${port}"

cleanup() {
    if ((keep == 0)); then
        docker rm -f "$name" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

docker run -d --name "$name" -p "127.0.0.1:${port}:9000" \
    -e RUSTFS_ACCESS_KEY="$access_key" -e RUSTFS_SECRET_KEY="$secret_key" \
    "$image" >/dev/null

# El servidor tarda unos segundos en aceptar peticiones; crear el bucket es la prueba de vida.
created=0
for _ in $(seq 1 60); do
    status=$(curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 "aws:amz:us-east-1:s3" \
        --user "${access_key}:${secret_key}" -X PUT "${endpoint}/${bucket}" || true)
    if [[ "$status" == 200 ]]; then
        created=1
        break
    fi
    sleep 0.5
done
if ((created == 0)); then
    echo "s3-test: the S3 server did not come up; its log:" >&2
    docker logs "$name" >&2 || true
    exit 1
fi

export KEEPSAKE_TEST_S3_URL="s3:${endpoint}/${bucket}"
export AWS_ACCESS_KEY_ID="$access_key"
export AWS_SECRET_ACCESS_KEY="$secret_key"
# Que ninguna configuración de AWS de quien lo lance se cuele en las pruebas.
unset AWS_PROFILE AWS_SESSION_TOKEN AWS_REGION AWS_DEFAULT_REGION AWS_ENDPOINT_URL
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null

cargo test --workspace "$@" -- --ignored s3

# Una subida en partes que falla o pierde la carrera tiene que abortarse: si no, sus partes se
# quedan en el bucket sin verse en los listados (y, en un servicio de pago, facturando).
uploads=$(curl -sf --aws-sigv4 "aws:amz:us-east-1:s3" --user "${access_key}:${secret_key}" \
    "${endpoint}/${bucket}?uploads")
if grep -q '<Upload>' <<<"$uploads"; then
    echo "s3-test: multipart uploads were left behind:" >&2
    echo "$uploads" >&2
    exit 1
fi

if ((keep == 1)); then
    echo "server left running as container $name; to reuse it:"
    echo "  export KEEPSAKE_TEST_S3_URL=$KEEPSAKE_TEST_S3_URL"
    echo "  export AWS_ACCESS_KEY_ID=$access_key AWS_SECRET_ACCESS_KEY=$secret_key"
fi
