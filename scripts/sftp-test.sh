#!/usr/bin/env bash
# Pruebas de keepsake contra un servidor SFTP de verdad, en Docker: levanta OpenSSH (imagen de
# linuxserver.io), crea una clave de usar y tirar, apunta la clave del servidor en un
# known_hosts propio, deja la clave en un ssh-agent propio, lanza las pruebas marcadas #[ignore]
# que necesitan SFTP y lo quita todo al acabar.
#
#   scripts/sftp-test.sh [--keep] [-- argumentos extra para cargo test]
#
#   --keep   dejar el servidor en marcha al acabar (para repetir pruebas a mano con las
#            variables que imprime)
#
# Variables: KEEPSAKE_SFTP_IMAGE (imagen; por defecto la versión fijada abajo) y
# KEEPSAKE_SFTP_PORT (puerto local; por defecto 12222). Solo escucha en 127.0.0.1.
set -euo pipefail

image="${KEEPSAKE_SFTP_IMAGE:-lscr.io/linuxserver/openssh-server:10.3_p1-r2-ls247}"
port="${KEEPSAKE_SFTP_PORT:-12222}"
name="keepsake-sftp-test-$$"
keep=0
while (($#)); do
    case "$1" in
        --keep) keep=1; shift ;;
        --) shift; break ;;
        -h | --help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "sftp-test: unknown argument: $1" >&2; exit 2 ;;
    esac
done

for tool in docker ssh-keygen ssh-keyscan ssh-agent ssh-add cargo; do
    command -v "$tool" >/dev/null || { echo "sftp-test: $tool is required" >&2; exit 1; }
done

work="$(mktemp -d)"
agent_pid=""
cleanup() {
    if [[ -n "$agent_pid" ]]; then
        kill "$agent_pid" 2>/dev/null || true
    fi
    if ((keep == 0)); then
        docker rm -f "$name" >/dev/null 2>&1 || true
        rm -rf "$work"
    fi
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -C keepsake-test -f "$work/id_ed25519"

docker run -d --name "$name" -p "127.0.0.1:${port}:2222" \
    -e USER_NAME=keepsake -e PUBLIC_KEY="$(cat "$work/id_ed25519.pub")" \
    "$image" >/dev/null

# sshd arranca después de preparar el usuario y su clave: que conteste es la prueba de vida.
ready=0
for _ in $(seq 1 60); do
    if ssh-keyscan -q -p "$port" -t ed25519 127.0.0.1 >"$work/known_hosts" 2>/dev/null &&
        [[ -s "$work/known_hosts" ]]; then
        ready=1
        break
    fi
    sleep 0.5
done
if ((ready == 0)); then
    echo "sftp-test: the SFTP server did not come up; its log:" >&2
    docker logs "$name" >&2 || true
    exit 1
fi

# Un agente propio, para no tocar el de quien lo lance (la prueba del agente usa este).
eval "$(ssh-agent -s -a "$work/agent.sock")" >/dev/null
agent_pid="$SSH_AGENT_PID"
ssh-add -q "$work/id_ed25519"

# La carpeta de inicio del usuario en esta imagen es /config.
export KEEPSAKE_TEST_SFTP_URL="sftp://keepsake@127.0.0.1:${port}/config/repos"
export KEEPSAKE_TEST_SFTP_KEY="$work/id_ed25519"
export KEEPSAKE_TEST_SFTP_KNOWN_HOSTS="$work/known_hosts"

cargo test --workspace "$@" -- --ignored sftp

if ((keep == 1)); then
    echo "server left running as container $name; to reuse it:"
    echo "  export KEEPSAKE_TEST_SFTP_URL=$KEEPSAKE_TEST_SFTP_URL"
    echo "  export KEEPSAKE_TEST_SFTP_KEY=$KEEPSAKE_TEST_SFTP_KEY"
    echo "  export KEEPSAKE_TEST_SFTP_KNOWN_HOSTS=$KEEPSAKE_TEST_SFTP_KNOWN_HOSTS"
fi
