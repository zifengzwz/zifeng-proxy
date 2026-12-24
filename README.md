# 子峰代理 · 个人版

Linux C++20 版，单管理员、每台设备独立订阅。代理使用 Standalone Asio + OpenSSL，HTTPS 面板使用 cpp-httplib + OpenSSL；SQLite3 持久化，nlohmann/json 处理 API 和日志。无需 Node.js 或 Boost。浏览器仍运行原生 JavaScript。

## 预编译包（Debian 13 / Ubuntu 24.04，x86_64）

仅使用与系统版本及架构匹配的包。将压缩包解压到新目录，不要覆盖正在运行的服务。安装对应的动态库：

- Debian 13：`sudo apt install libcpp-httplib0.18 libsqlite3-0 libssl3t64 libstdc++6`
- Ubuntu 24.04：`sudo apt install libcpp-httplib0.14t64 libsqlite3-0 libssl3t64 libstdc++6`

根据下文配置或迁移，进入包含 `public/` 的项目根目录，执行 `./build/zifeng-proxy --check` 后再启动。其他发行版及 ARM 服务器建议在目标机编译。

## 编译（Debian 13 / Ubuntu 24.04）

在项目根目录执行：

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libasio-dev libssl-dev libsqlite3-dev \
  libcpp-httplib-dev nlohmann-json3-dev python3 openssl
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

内存较小时使用 `-j1`。仅部署 `build/zifeng-proxy` 和 `public/`，运行时还需系统动态库（用 `ldd build/zifeng-proxy` 查看）、配置和证书。测试程序 `zifeng-test-server` **不能部署**，它使用隔离回环测试策略。只构建生产程序可省略 `-DBUILD_TESTING=ON`。可用 `bash package-linux.sh` 打包，不包含私钥、真实配置、数据库或日志。调试构建可设置 `-DENABLE_SANITIZERS=ON` 启用 ASan 和 UBSan。

## 从 Node.js 独立设备版迁移

1. 在单独目录构建和测试，不要同时运行两个版本读写同一数据库。备份旧程序及 systemd 单元，停服后备份整个 `data/`（含 WAL）、`.env`、证书和日志。
2. 保留原有 `data/panel.db`、`public/`、`.env` 和证书相对位置。原有独立设备链接、凭据和历史流量可沿用。配置为每行一个值，含 `#` 请用引号包裹，不展开 shell 变量，不支持跨行值。新增项可省略：`WORKER_THREADS=0` 自动选 2–16 个网络线程；`MAX_CONNECTIONS=4096`，`MAX_DEVICE_CONNECTIONS=256`，`TRAFFIC_FLUSH_INTERVAL=2` 秒。
3. 在运行目录执行 `./build/zifeng-proxy --check`，再运行下方安装脚本替换旧的 Node 服务单元。登录核查设备、订阅和流量，确认无误后再删除备份。需要回滚时，先停服，恢复旧程序、数据库备份和原 systemd 单元，执行 `sudo systemctl daemon-reload` 后启动。回滚备份会丢失升级后新增的记录。

## 部署

1. 将 DOMAIN 的 A 记录指向服务器公网 IPv4，使用纯 DNS 解析，不要开启 HTTP CDN 代理。若配置 AAAA，确保 IPv6 也可达。防火墙放行 WEB_PORT（示例 8388，HTTPS 面板与订阅）和 PROXY_PORT（示例 8389，Trojan TLS 代理）两个不同 TCP 端口。普通用户建议使用 1024–65535。两者使用同一张证书，不要把代理端口送到 HTTP 反向代理。
2. 将模板中的 `example.com` 替换为自己的域名。在项目目录下创建 `certs`，放入覆盖该域名的可信 PEM 证书链 `fullchain.pem` 和无口令的 PEM 私钥 `privkey.pem`，也可以在配置中指定绝对路径。Windows 路径可用正斜杠。证书续期后重启服务。
3. 新装用 `cp -n .env.example .env`，执行 `chmod 600 .env`。按模板填写全部字段。`ADMIN_PATH` 不带斜杠，建议用 `openssl rand -hex 16` 生成；`ADMIN_USERNAME` 为 1–64 字符，`ADMIN_PASSWORD` 为 12–128 字符，建议随机 20 位以上。账号密码每次启动从 `.env` 读取，不再使用数据库登录或网页改密。配置含明文密码，只允许服务账户读取。
4. 在项目根目录运行 `./build/zifeng-proxy`，或按下文安装系统服务，二者不要同时运行。访问 `https://域名:网页端口/ADMIN_PATH的值`，例如 `https://example.com:8388/你的随机串`。根路径、旧 API 和错误入口返回 404，不跳转。隐藏入口不能隐藏端口或替代认证。不要记录完整请求路径。
5. 登录后点「添加设备」，为手机、电脑分别命名，逐台复制对应订阅地址。Clash 在「订阅」添加 URL 并启用配置；Shadowrocket 在「添加节点」选择 Subscribe，粘贴 URL、更新并选中 Zifeng 节点。订阅仍使用 `/sub/设备令牌`，不会暴露管理入口。管理和订阅域名请保持直连。

## Linux 开机自启（systemd）

先停止旧进程。以项目所属普通用户执行，脚本只在安装服务时调用 sudo，自动写入当前用户名、工作目录和可执行文件的绝对路径。安装前可检查 `zifeng-proxy.service` 和脚本内容。

```bash
cd ~/zifeng-proxy
bash install-service.sh    # 校验配置及证书、启用开机启动并启动服务
sudo systemctl is-enabled zifeng-proxy
sudo systemctl status zifeng-proxy
sudo journalctl -u zifeng-proxy -n 50 --no-pager
sudo systemctl restart zifeng-proxy   # 修改 .env 或续期证书后执行
```

关闭并取消自启：`sudo systemctl disable --now zifeng-proxy`。迁移目录后重新运行安装脚本。

从独立设备版升级：停服，备份 `.env`、`data` 和证书，保留原配置中的证书及代理端口，按新模板补齐所有字段。旧数据库密码不再生效。只改管理入口或账号不影响设备订阅；更改域名或网页端口需更新客户端订阅 URL，仅改代理端口需刷新订阅。

## 从共享订阅版升级

停服并备份 `data` 后启动新版。首次启动自动迁移，**旧共享订阅和已下载的代理配置均失效**，请逐台新建设备并重新导入。旧流量无法按物理设备拆分，会汇总到默认禁用的「旧版共享流量」记录中，原 IP 明细留在数据库 `legacy_ips` 表。旧 IP 禁用规则不再适用。

## 服务器状态

登录后在「设备管理」查看服务器及代理进程的运行时间、CPU、内存，以及已认证的 TCP 连接和 UDP 隧道数。页脚由后端返回版本、运行时、系统架构和构建类型。前台概览每 5 秒刷新，日志每 15 秒刷新；切到后台或打开弹窗时暂停刷新。

CPU 每 2 秒取一次差值，进程占比按整机逻辑 CPU 总容量归一化。服务器已用内存为 `MemTotal - MemAvailable`，进程内存为 RSS。启动后首次采样前或无法读取时不显示虚假的零值。容器或 WSL 中的服务器指标反映 Linux 内核可见的环境，不代表容器配额或 Windows 宿主机。

## 控制与统计

- **按凭据而非硬件识别**。同一 Wi-Fi 下可区分不同凭据，切换网络不影响归属。复制同一订阅或节点给多台设备会合并统计。IP 为最近认证的来源；客户端由最近订阅请求的 User-Agent 推测，不代表硬件型号。
- 禁用仅断开该设备连接，拒绝该设备新连接和订阅下载；恢复后旧配置仍可用。泄露时请重置该设备订阅，同时更换 URL 和代理凭据，仅该设备需重新导入。重命名不影响连接，修改管理密码不会重置订阅。
- 流量是累计 TCP 和 UDP 载荷字节，不含 TLS 和协议开销。流量默认约每 2 秒落盘。会话在 12 小时或服务重启后失效。停服后备份整个 `data` 目录，其中含订阅明文凭据和 IP 记录，请勿公开。
- 支持 Trojan TCP CONNECT 和 UDP ASSOCIATE，目标为公网 IPv4 或解析到公网 IPv4 的域名。不支持 IPv6 目标及 TCP 25。建议在服务器防火墙额外限制出站访问内网、云元数据和本机服务。不要在日志中记录完整订阅地址。

## UDP 转发

在原有 TLS/TCP 连接中传输 UDP 数据报，**不用放行新的 UDP 入站端口**。服务器需允许目标 UDP 出站及对应回包。不是原生 UDP 隧道，TCP 丢包可能增加延迟。

从独立设备版升级时，先停服备份数据，覆盖程序后重启。原设备和订阅地址保留，旧流量按 TCP 计，UDP 从零开始。默认对新旧设备启用；若不需要，在首次启动前设置 `UDP_ENABLED=false`。管理页面可单台关闭 UDP，立即断开对应 UDP 隧道，不关闭 TCP。禁用整个设备或重置订阅会断开两者。面板 UDP 连接数指 TLS 内的 UDP 会话数，并非数据包或目标数。

```ini
UDP_ENABLED=true
UDP_TIMEOUT=60
UDP_MAX_SESSIONS=128
UDP_MAX_PACKET_SIZE=8192
UDP_MAX_PPS=500
UDP_ALLOW_DNS=true
UDP_ALLOW_QUIC=true
```

超时单位秒（1–3600）；单设备隧道和目标套接字各自上限 1–256，全服务至多 2048 个 UDP 目标套接字；载荷大小 1–65507 字节；每台设备每秒双向合计 1–10000 包。DNS、QUIC 开关按 UDP 目标端口 53、443 生效，不识别应用内容。默认屏蔽部分放大风险端口（包括 123、1900、11211）。超限可能丢包或关闭隧道。

变更后刷新客户端订阅。Clash 检查节点 `udp: true`，并确保流量经 TUN 或其他支持 UDP 的入口；Shadowrocket 如未自动启用，请在节点设置里确认 UDP 转发。使用标准 Trojan UDP，不选择额外的 UDP-over-TCP 扩展。验证时应观察对应设备 UDP 上下行计数，而不是仅看网页是否可打开。

## 独立日志管理

登录后切换到「日志管理」，按类型、设备名或设备 ID、来源 IP 和本地时间区间筛选。最多展示最新 200 条，页面每 15 秒刷新。清空需要确认，作用于全部类别而非当前筛选，会留下清空审计记录，不影响设备流量和 systemd 日志。

旧版升级无需改配置，以下为默认值。更新后重启服务生效。

```ini
LOG_ENABLED=true
LOG_DIR=logs
LOG_RETENTION_DAYS=7
LOG_MAX_SIZE_MB=20
LOG_LEVEL=info
```

- 使用服务用户可读写的专用目录。按 UTC 日期分文件，每行一条 JSON，time 为毫秒时间戳。system 记录启动、正常停止和清空；access 记录管理页访问、登录、退出、设备操作及订阅成功；proxy 记录 TCP 连接、断开字节数和认证失败；error 记录转发及运行异常。启动前配置错误或进程被强制终止请查 `journalctl -u zifeng-proxy`。
- 级别 info / warn / error 依次提高过滤门槛。按文件大小分卷（1–512 MiB），如 `proxy-2026-12-24.1.log`，不是总空间限额。启动和每小时清理过期文件，保留 1–365 个 UTC 自然日。写入约每半秒批量落盘，突然断电可能丢失末尾记录。关闭日志后停止读写及清理，原有文件保留。
- 包含来源 IP 和设备名，请限制目录访问；不记录管理入口、用户名密码、订阅 URL、节点密钥、目标网址或请求内容。不要把敏感信息写入设备名。每次 TCP 连接都会产生事件，流量较大时建议缩短保留期或改用 warn，并监控可用磁盘空间。

## 验证

按编译章节执行 CTest。测试使用临时目录、自签名证书及本地回环 TCP/UDP 回显服务，不访问真实客户端。上线后仍需测试实际订阅刷新、网页访问和断开连接。
