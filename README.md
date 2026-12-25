# 子峰代理

面向 Linux 的个人 Trojan 代理服务，支持 TCP 和 UDP。通过 HTTPS 面板为每台设备生成独立的 Clash 或 Shadowrocket 订阅，查看流量、连接和服务器负载，或单独停用设备。

## 快速开始

适用于 **Debian 13 / Ubuntu 24.04**。准备一个指向服务器的域名和对应的 TLS 证书，放行 TCP `8388`（管理与订阅）和 `8389`（代理）。无需额外开放 UDP 入站端口。

### 1. 克隆并编译

```bash
git clone https://github.com/zifengzwz/zifeng-proxy.git
cd zifeng-proxy
```

**Debian 13 x86_64** 可直接使用仓库内置的预编译程序 `bin/debian13-amd64/zifeng-proxy`，安装运行库后直接跳到第 2 步：

```bash
sudo apt update
sudo apt install -y libcpp-httplib0.18 libsqlite3-0 libssl3t64 libstdc++6 openssl
```

其他系统（如 Ubuntu 24.04）或自行编译：

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libasio-dev libssl-dev \
  libsqlite3-dev libcpp-httplib-dev nlohmann-json3-dev openssl
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
```

### 2. 配置

```bash
mkdir -p certs
cp -n .env.example .env
chmod 600 .env
openssl rand -hex 16  # 将输出填入 ADMIN_PATH
```

将证书链和私钥分别放入 `certs/fullchain.pem` 和 `certs/privkey.pem`。编辑 `.env`，填写以下四项，其余可保留默认值：

| 配置项 | 填写内容 |
| --- | --- |
| `DOMAIN` | 你的域名，不含协议和端口 |
| `ADMIN_PATH` | 上一步生成的随机串，不带 `/` |
| `ADMIN_USERNAME` | 管理员用户名，1–64 个字符 |
| `ADMIN_PASSWORD` | 管理员密码，12–128 个字符 |

### 3. 启动并添加设备

以普通用户执行：

```bash
bash install-service.sh
```

安装脚本会启动服务并自动设置开机自启。可用以下命令检查状态：

```bash
systemctl is-enabled zifeng-proxy  # enabled 表示已开启开机自启
systemctl status zifeng-proxy      # active (running) 表示正在运行
```

如果开机自启已关闭，执行 `sudo systemctl enable --now zifeng-proxy` 即可启用并立即启动。

打开 `https://你的域名:8388/你的随机串`，登录后点击 **添加设备 → 订阅**，将地址导入客户端。每台设备请使用不同的订阅地址。
