#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
user=$(id -un)
dir=$(pwd -P)
node_bin=$(node -p 'process.execPath')
if [[ $EUID == 0 ]]; then echo '请以运行服务的普通用户执行，不要使用 sudo bash。' >&2; exit 1; fi
if [[ ! $user =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ || ! $dir =~ ^/[a-zA-Z0-9_./-]+$ || ! $node_bin =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
  echo '用户名或路径含不支持的特殊字符。' >&2; exit 1
fi
"$node_bin" -e 'if (+process.versions.node.split(".")[0]<24) throw Error("请先切换到 Node.js 24")'
chmod 600 .env
"$node_bin" --input-type=module <<'JS'
import {readFileSync} from 'node:fs'
import {parseEnv} from 'node:util'
import {createSecureContext} from 'node:tls'
import {configuration} from './server.js'
const env=parseEnv(readFileSync('.env','utf8'))
configuration(env)
createSecureContext({cert:readFileSync(env.TLS_CERT||'certs/fullchain.pem'),key:readFileSync(env.TLS_KEY||'certs/privkey.pem')})
JS
unit=$(mktemp)
trap 'rm -f -- "$unit"' EXIT
sed -e "s|^User=.*|User=$user|" -e "s|^WorkingDirectory=.*|WorkingDirectory=$dir|" \
    -e "s|^ExecStart=.*|ExecStart=$node_bin server.js|" zifeng-proxy.service > "$unit"
sudo install -m 0644 "$unit" /etc/systemd/system/zifeng-proxy.service
sudo systemctl daemon-reload
sudo systemctl enable zifeng-proxy.service
sudo systemctl restart zifeng-proxy.service
sudo systemctl --no-pager status zifeng-proxy.service
