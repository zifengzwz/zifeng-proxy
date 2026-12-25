#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
user=$(id -un)
dir=$(pwd -P)
binary=$dir/build/zifeng-proxy
if [[ ! -x $binary && -x $dir/bin/debian13-amd64/zifeng-proxy ]]; then
  binary=$dir/bin/debian13-amd64/zifeng-proxy
fi
if [[ $EUID == 0 ]]; then echo '请以运行服务的普通用户执行，不要使用 sudo bash。' >&2; exit 1; fi
if [[ ! $user =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ || ! $dir =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
  echo '用户名或路径含不支持的特殊字符。' >&2; exit 1
fi
if [[ ! -x $binary ]]; then echo '请先用 CMake 编译 build/zifeng-proxy，或在 Debian 13 使用 bin/debian13-amd64/zifeng-proxy' >&2; exit 1; fi
chmod 600 .env
"$binary" --check
unit=$(mktemp)
trap 'rm -f -- "$unit"' EXIT
sed -e "s|^User=.*|User=$user|" -e "s|^WorkingDirectory=.*|WorkingDirectory=$dir|" \
    -e "s|^ExecStart=.*|ExecStart=$binary|" zifeng-proxy.service > "$unit"
sudo install -m 0644 "$unit" /etc/systemd/system/zifeng-proxy.service
sudo systemctl daemon-reload
sudo systemctl enable zifeng-proxy.service
sudo systemctl restart zifeng-proxy.service
sudo systemctl --no-pager status zifeng-proxy.service
