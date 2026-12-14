#!/bin/sh
# 容器入口：确保数据目录里存在共享的 relay.secret，然后启动 opendesk-server。
#
# ID 服务与中继必须使用同一个 64 位十六进制 secret；两个容器可能同时启动，
# 因此首次生成时用 flock 互斥，避免两个进程各自生成不同 secret。
set -eu

HOME_DIR="${OPENDESK_HOME:-/data}"
SECRET_FILE="$HOME_DIR/relay.secret"
mkdir -p "$HOME_DIR"

if [ ! -s "$SECRET_FILE" ]; then
    LOCK_FILE="$HOME_DIR/.relay.secret.lock"
    (
        if command -v flock >/dev/null 2>&1; then
            flock 9 || exit 1
        fi
        if [ ! -s "$SECRET_FILE" ]; then
            hex="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
            if [ "${#hex}" -ne 64 ]; then
                echo "entrypoint: 生成 relay.secret 失败（od/tr 不可用？）" >&2
                exit 1
            fi
            umask 077
            printf '%s\n' "$hex" > "$SECRET_FILE"
            echo "entrypoint: 已生成 $SECRET_FILE" >&2
        fi
    ) 9>"$LOCK_FILE"
fi

exec /usr/local/bin/opendesk-server "$@"
