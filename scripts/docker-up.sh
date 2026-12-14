#!/bin/sh
# 一键部署：准备 .env → 构建镜像 → 后台启动 ID 服务与中继。
#
#   ./scripts/docker-up.sh
#
# 可选：先编辑 .env 里的 RELAY_ADVERTISE / 端口，再执行本脚本。
set -eu

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
    echo "未找到 docker，请先安装 Docker Engine 或 Docker Desktop。" >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "Docker 守护进程未运行，请先启动 Docker。" >&2
    exit 1
fi

if [ ! -f .env ]; then
    cp .env.example .env
    echo "已创建 .env（默认 RELAY_ADVERTISE=127.0.0.1，公网部署请修改）"
fi

# shellcheck disable=SC1091
set -a
. ./.env
set +a

echo "构建并启动 opendesk-server …"
docker compose up -d --build

echo
docker compose ps
echo
printf 'ID 服务:   udp/%s\n' "${ID_PORT:-47821}"
printf '中继 QUIC: udp/%s\n' "${RELAY_QUIC_PORT:-47822}"
printf '中继 TCP:  tcp/%s\n' "${RELAY_TCP_PORT:-47823}"
printf '通告地址:  %s\n' "${RELAY_ADVERTISE:-127.0.0.1}"
echo
echo "查看日志: docker compose logs -f"
echo "停止服务: docker compose down"
