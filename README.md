<p align="center">
  <img src="docs/brand/capri.png" width="72" alt="Capri">
</p>
<h1 align="center">Capri Hub</h1>
<p align="center">
  <strong>把家里的电脑、办公室的工作站和服务器接入同一个浏览器。</strong>
</p>
<p align="center">
  <a href="https://agents.benins.cn/harness/">官网</a> ·
  <a href="#部署中继">部署</a> ·
  <a href="docs/DOCKER.md">Docker 指南</a> ·
  <a href="https://github.com/AgentsHarness/capri-hub/releases/latest">下载</a> ·
  <a href="#常见问题">常见问题</a>
</p>

**Capri 是轻量级的多 Agent 远程协作平台。** Hub 负责设备配对、访问控制和消息转发。**Pi、Grok Build、Codex、DeepSeek Harness、Antigravity CLI 和 OpenCode V2** 运行在各自的 Host 上，Hub 不执行命令，也不需要安装这些 Agent。

> **要使用中继，必须在自己的服务器上部署 Hub，并单独部署 [Capri FE](https://github.com/AgentsHarness/capri-fe#独立部署)。** 如果只在本机使用，直接[下载 Capri Host](https://github.com/AgentsHarness/capri-host/releases/latest) 即可，它已内置网页。

<p align="center">
  <img src="docs/screenshot.png" width="76%" alt="Codex 浅色主题：设备菜单中三台 Host 分别在工作、等待处理和空闲">
  <img src="docs/grok-approval.png" width="22%" alt="Grok 深色主题：通过手机处理远程 Host 发来的命令审批">
  <br>
  <sub>左：Codex 主题 · 选择设备　｜　右：Grok 主题 · 远程审批。截图来自连接 Hub 的 FE，使用示例数据。</sub>
</p>

## 三端如何连接

```text
Capri FE ── HTTPS / WSS ──► Capri Hub ◄── WSS 或可选的 QUIC ── Capri Host × N
```

箭头表示连接由谁发起。每台 [Host](https://github.com/AgentsHarness/capri-host) 主动连出，路由器无需给工作电脑做端口映射。连接建立后，浏览器可以双向收发任务、输出和审批请求。

v1.0.10 使用会话协议 v14，Host 与 Hub 之间沿用 wire v3。从 v1.0.9 升级时，请同步更新 Hub、各台 Host 和独立部署的 FE，然后刷新浏览器。

- **多设备切换**：在一个列表里查看哪些主机在线、忙碌或等待审批。浏览器与所选 Host 在同一台电脑时，FE 优先尝试本机直连，失败再走中继。
- **减少传输**：中继模式默认启用[精简回放](https://agents.benins.cn/harness/#lightweight)，先取对话与工具摘要，按需补齐正文。浏览器支持压缩时，Hub 还会压缩较大的实时事件帧。
- **断线恢复**：Hub 为每台 Host 保留有上限的近期事件缓冲。重新连接后按序号补拉缺口，超出缓冲范围则从 Host 恢复历史。
- **独立账号和只读分享**：每个用户只访问自己配对的设备。管理员可为指定会话签发有期限的访客链接，随时撤销。

## 部署中继

下面以一台 Linux 服务器、Docker Compose 和同机的 HTTPS 反向代理为例。准备一个指向服务器的域名，以及至少一台已经装好 [Capri Host](https://github.com/AgentsHarness/capri-host#快速开始) 的电脑。

### 1. 启动 Hub

```bash
git clone https://github.com/AgentsHarness/capri-hub.git
cd capri-hub
cp .env.example .env
chmod 600 .env
openssl rand -hex 32
```

把生成的随机值填入 `.env` 的 `FE_TOKEN`，作为管理员的登录令牌。保持 `REQUIRE_FE_TOKEN=1`。不要把 `.env` 提交到仓库。只需要 WebSocket 时，可先将 `QUIC_ALLOW_SELF_SIGNED` 设为 `0`，不配置 QUIC 证书。

Compose 默认使用 GHCR 上的私有镜像。有读取权限时先运行 `docker login ghcr.io`。也可以在刚克隆的仓库中用公开源码构建 v1.0.10，将镜像标记为 Compose 使用的本地名称：

```bash
git switch --detach v1.0.10
docker build --build-arg VERSION=1.0.10 -t ghcr.io/agentsharness/capri-hub:latest .
```

```bash
mkdir -p data
sudo chown 10001:10001 data
docker compose up -d --pull missing
docker compose ps
curl -fsS http://127.0.0.1:8787/health
```

[Compose 文件](docker-compose.yml) 使用 `ghcr.io/agentsharness/capri-hub:latest`，支持 amd64 和 arm64。容器以 `10001:10001` 运行，将状态写入挂载的 `./data`。HTTP 仅映射到宿主机回环地址。

### 2. 部署网页和反向代理

**Hub 不提供 HTML 页面。** 按 [FE 构建指南](https://github.com/AgentsHarness/capri-fe#独立部署) 生成 `dist/`，将其中的文件放到服务器的 `/srv/capri-fe/`。以下 Caddy 配置将网页和 Hub 接口放在同一个 HTTPS 域名下，请替换示例域名：

```caddyfile
capri.example.com {
    @hub path /api/* /ws/*
    handle @hub {
        reverse_proxy 127.0.0.1:8787
    }
    handle {
        root * /srv/capri-fe
        try_files {path} /index.html
        file_server
    }
}
```

使用 Nginx 时同样要保留 `/api/` 和 `/ws/` 前缀，为 `/ws/fe` 和 `/ws/host` 开启 WebSocket 升级。代理也在容器中时，使用共享网络和服务名 `capri-hub:8787`，不要指向代理容器自身的回环地址。

### 3. 配对第一台 Host

1. 在浏览器打开部署好的 FE，例如 `https://capri.example.com`，使用自己的 Hub 令牌登录。
2. 左上角点「添加 Host」，获取当前账号的 **6 位配对码**，有效期 15 分钟。
3. 在目标电脑的 Host 设置中填入 Hub 地址和配对码，保存并连接。为同一账号下的每台设备使用不同的 `HOST_ID`。
4. 回到浏览器，在设备列表里选中这台电脑。新建对话并选择工作目录，确认可以看到该设备上已配置的 Agent。

管理员也可以在服务器上运行 `docker compose exec capri-hub capri-hub paircode` 查看当前配对码，加 `-rotate` 立即换码。普通用户请从自己的网页获取配对码，以免设备归到管理员名下。

### 4. 按需启用 QUIC

| 连接 | 默认端口 | 用途 |
| --- | --- | --- |
| 浏览器 / Host → 反向代理 | TCP 443 | HTTPS 和 WebSocket；只使用这条通道也能工作 |
| 反向代理 → Hub | TCP 8787 | HTTP API、配对和 WebSocket，不建议直接公开 |
| Host → Hub | UDP 8788 | 可选的 QUIC 直连通道，不经过 HTTP 反向代理 |

Host 从 v1.0.9 起默认使用 WebSocket。要优先使用 QUIC，请为 Hub 配置 `QUIC_CERT` 和 `QUIC_KEY`，开放 UDP 8788，并在 Host 上设置 `HUB_QUIC=1`。如果之前设置了 `HUB_QUIC_DISABLE=1`，请先移除。QUIC 连接失败时会自动回退到 WebSocket。

使用自签证书时，在 Host 上配置可信的 `HUB_QUIC_PIN`。如果域名经过不转发 UDP 的代理，可在 Host 指定 `HUB_QUIC_HOST`。

## 账号、分享与数据

| 身份 | 权限范围 |
| --- | --- |
| 管理员 | 以 Hub 的 `FE_TOKEN` 登录，可创建用户、重置用户令牌、管理访客及查看连接状态。管理权限不等于能操作其他账号的设备。 |
| 普通用户 | 使用独立令牌登录，只能操作自己配对的 Host 和自己的偏好。用户令牌仅在创建或重置时显示明文。 |
| 访客 | 通过分享链接只读访问获授权的会话，不能发送消息、批准命令或管理设备。 |

Hub 的 `FE_TOKEN`、各台 Host 的 `FE_TOKEN` 和配对码用途不同，无需使用同一值。中继会经过你的服务器，请选用受信任的环境并启用 HTTPS。公开分享前检查会话中的命令输出和文件内容。

**备份**：容器部署请保护 `.env` 并备份整个 `./data/`，包括配对信息、用户、偏好和访客授权。裸二进制默认使用 `~/.capri-hub`，可用 `HUB_DATA_DIR` 修改。Hub 的事件缓冲不是项目或会话备份。

## 常见问题

| 现象 | 先检查 |
| --- | --- |
| 访问 `:8787/` 是 404 | 正常。使用 `/health` 检查 Hub，网页由 FE 提供。 |
| 能打开网页，但没有实时输出 | 检查 `/ws/fe`、`/ws/host` 是否被静态站点接管，反向代理是否支持 WebSocket。 |
| 配对后看不见设备 | 确认配对码所属用户、Hub 地址及 `HOST_ID`。查看 `docker compose logs --tail=100 capri-hub`。 |
| 重建容器后需要重新配对 | 检查 `./data:/data` 是否仍挂载，以及容器用户能否读写其中的文件。 |
| 更新后出现协议不兼容 | 一起更新 Host、Hub 和独立部署的 FE，再刷新网页。 |

临时设置 `CAPRI_LOG_LEVEL=debug` 可查看逐条事件的诊断信息，默认级别是 `info`。端口、证书、`CORS_ORIGINS` 和状态迁移见 [Docker 部署指南](docs/DOCKER.md) 与 [环境变量示例](.env.example)。

### 按 Host 排查故障

默认 `info` 级别会记录中继结果、异常事件和连接变化。把下面的设备 ID 换成目标 Host，按部署方式选择一条命令。systemd 示例使用服务名 `acp-hub`。

```bash
journalctl -u acp-hub --since '30 minutes ago' -o cat | grep -F 'host=windows-pc ' | grep -E 'outcome=([a-z_]+_(error|timeout)|cancelled|invalid_response|warning|detached)'
docker compose logs --since 30m capri-hub | grep -F 'host=windows-pc ' | grep -E 'outcome=([a-z_]+_(error|timeout)|cancelled|invalid_response|warning|detached)'
```

- `[relay]` 的 `host_error` 包括 HTTP 200 返回的 `ok:false`。先看 `path`、`code` 和 `error`，再用同一组 `req`、`boot` 和 `host` 查请求开始和结束。创建会话时还会提取请求指定的运行时、模型、推理强度和权限。
- `relay_error` 和 `cancelled` 可按 `stage` 区分校验、设备查找、探活、派发、确认和等待响应。结合 `[host-link]` 的 `epoch`、通道、断开原因和确认序号排查重连。设备状态取自请求开始时的快照。
- 首条消息受理后仍可能失败。用 `prompt_ref` 或 `session_ref` 搜索 `[relay]` 和 `[host-event]`，按 `epoch` 和 `seq` 定位事件。同一回合可能同时上报错误和结束事件。

诊断范围是经 Hub 中继的请求和 Host 上报的事件。会话及消息标识使用摘要。错误文本会遮盖常见凭据、URL 和本地路径，并限制长度。超过 64 KiB 的响应只记 HTTP 层结果和 `inspection=size_limit`。日志由 systemd 或容器日志驱动保留。

## 从源码构建

使用 Go 1.26.2 或更高版本。在仓库根目录执行：

```bash
go build -o capri-hub ./cmd/capri-hub
go test ./...
(cd wire && go test ./...)
```

直接启动二进制前，请通过服务管理器设置 `FE_TOKEN` 和 `REQUIRE_FE_TOKEN=1`，并限制 HTTP 端口的访问范围。本地打包使用 [release-local.sh](scripts/release-local.sh) 的 `--build-only` 模式。

`wire/` 是独立的 Go 模块，由 Host 和 Hub 共用。[协议概览](wire/README.md) · [传输规范](wire/PROTOCOL-V2.md)

[反馈问题](https://github.com/AgentsHarness/capri-hub/issues) 时请注明三端版本、部署方式、连接通道和复现步骤，移除访问令牌、配对码与私有地址。

[AgentsHarness](https://github.com/AgentsHarness) · [Capri Host](https://github.com/AgentsHarness/capri-host) · [Capri FE](https://github.com/AgentsHarness/capri-fe) · [Linux.do](https://linux.do) · [MITNC-1.0 许可](LICENSE)
