# RDP Web Gateway

`RDP Web Gateway` 是一个使用 Rust 编写的浏览器 RDP 网关。浏览器通过 WebSocket 连接服务端，服务端使用 IronRDP 原生连接 Windows RDP，将桌面帧差分成 64×64 图块并编码为 WebP/JPEG，再发送到浏览器。

<p align="center">
  <img src="./main.png" alt="RDP Web Gateway 界面截图" width="720">
</p>

## 功能

- 原生 IronRDP RDP 客户端
- 浏览器端鼠标、键盘、滚轮、Ctrl+Alt+Del 和中文输入法输入
- 64×64 画面分块差分、精确脏像素边界裁剪与脏块矩形合并（首帧整屏单块编码、WebP 实时档并行编码）
- WebP 无损、WebP 有损、JPEG 和 PNG 编码
- 全二进制 WebSocket 协议（单字节类型标签、可变文本 raw deflate 压缩）
- AES-256-GCM 加密传输首帧凭据
- 每日动态访问路径与未知路径伪装
- 响应式浏览器界面与网络状态统计

## 快速开始

### 环境要求

- Rust 1.88 或更高版本
- 可访问的 Windows 远程桌面主机
- Windows 主机已启用 RDP，并允许目标网络和用户登录

macOS、Linux 和 Windows 上均可构建，但网络可达性和平台原生依赖以实际构建环境为准。

### 构建

```bash
cargo build --release
```

### 运行

```bash
cargo run -- -listen :53389 -codec webp-lossless -quality 50
```

也可以明确指定监听所有 IPv4 网卡后运行发布二进制：

```bash
./target/release/rdp-web-gateway -listen 0.0.0.0:53389 -codec webp-lossless -quality 50
```

确认服务在本机正常响应：

```bash
curl -i http://127.0.0.1:53389/healthz
```

若本机可访问而其他机器不能访问，请在 Rocky Linux 8 上放行端口，并检查云平台安全组/网络 ACL：

```bash
sudo firewall-cmd --permanent --add-port=53389/tcp
sudo firewall-cmd --reload
```

浏览器访问当前 UTC 日期对应的入口：

```text
http://<服务器地址>:53389/timeYYYYMMDD
```

例如日期为 `2026-12-08` 时，访问：

```text
http://127.0.0.1:53389/time20261208
```

## 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen`, `--listen` | `:53389` | `:53389` 会绑定 `0.0.0.0:53389`；也可传完整地址，如 `127.0.0.1:53389` |
| `-codec`, `--codec` | `webp-lossless` | 可选 `webp-lossless`、`webp`、`jpeg`、`png`，传入其他值会报错退出 |
| `-quality`, `--quality` | `50` | `1–100`，用于 WebP 有损和 JPEG 编码，超出范围或非数字会报错退出 |
| `-h`, `--help` | | 打印用法说明 |

未知参数、缺少参数值会直接报错退出，不再静默忽略。

调试日志：

```bash
RUST_LOG=debug cargo run
```

## 使用说明

1. 打开当日入口（入口按 UTC 日期切换，北京时间每天 08:00 更新，可在服务端启动日志中查看今日路径）。
2. 输入 RDP 主机、端口、用户名和密码。
3. 用户名支持 `DOMAIN\user` 和 `user@domain` 格式。
4. 选择分辨率、编码格式和质量后建立连接。

密码可选择保存在浏览器本地存储中。请仅在受信任设备上使用该选项。
若画面不够流畅，可优先使用 WebP 有损编码、将质量调到 50–70，或降低远程分辨率；WebP 无损和 PNG 通常需要更多编码时间与带宽。

## 安全说明

- 凭据不会放入 URL；浏览器使用服务端为当前进程生成的随机 AES 密钥加密首帧。
- 服务端密钥在进程启动时生成，进程重启后需要刷新页面。
- 浏览器到服务端的传输应通过可信网络或 HTTPS/WSS 反向代理保护。
- 每个 WebSocket 连接拥有独立的 RDP 会话、画面通道和输入通道；连接互不替换，断开只会关闭本连接的会话。并发会话数受服务器资源和远程主机限制，当前没有配置硬性并发上限。
- 每日路径校验只是一种入口混淆，不是认证或授权机制。
- 正向暴露到公网前，应增加真实的身份认证、速率限制、审计日志、反向代理和网络隔离。

## 架构

```text
浏览器
  ├─ 加密凭据首帧
  ├─ 键盘、鼠标、滚轮输入
  └─ WebSocket 二进制帧
         │
         ▼
rdp-web-gateway
  ├─ Axum HTTP/WebSocket 路由
  ├─ AES-256-GCM 凭据解密
  ├─ IronRDP 原生 RDP 会话
  └─ 16ms 帧合并、64×64 图块脏区裁剪、矩形合并与图片编码
         │
         ▼
Windows RDP 主机
```

主要文件：

- `src/main.rs`：入口、CLI、路由、WebSocket 会话和图片编码
- `src/protocol.rs`：紧凑二进制协议（类型标签、状态码、压缩与编解码）
- `src/rdp_session.rs`：IronRDP 会话、输入转换和脏块差分
- `src/crypto.rs`：AES-256-GCM 凭据解密
- `src/index.html`：前端页面源文件
- `src/index_html.rs`：前端页面编译期嵌入

## WebSocket 协议

所有消息均为二进制帧，首字节为类型标签，其余字段小端拼接；连接参数（分辨率、编码、质量）和凭据一起放在认证帧里，URL 不再携带查询参数。可变长文本在超过 64 字节且确有收益时使用 raw deflate 压缩，并通过标志位标记。

### 客户端 → 服务端

| 标签 | 消息 | 负载 |
|---|---|---|
| `0x01` | AUTH | `flags u8` + `nonce(12) + AES-GCM 密文 + tag(16)` |
| `0x02` | MOUSEMOVE | `x u16, y u16`（共 5 字节） |
| `0x03` | MOUSEDOWN | `button u8, x u16, y u16`（共 6 字节） |
| `0x04` | MOUSEUP | `button u8, x u16, y u16` |
| `0x05` | WHEEL | `delta i16, x u16, y u16`（共 7 字节） |
| `0x06` | KEYDOWN | `unicode u16, code_len u8, code, key_len u8, key` |
| `0x07` | KEYUP | 同 KEYDOWN |
| `0x08` | SPECIAL | `cmd u8`（`1` = Ctrl+Alt+Del） |
| `0x09` | PING | `t u32`（毫秒时间戳低 32 位） |
| `0x0A` | TEXT | `len u16, utf8 文本`（输入法提交的文本） |

AUTH 的 `flags`：`bit0` 表示解密后的明文用 raw deflate 压缩，`bit1` 表示客户端支持 raw deflate 解压（服务端据此压缩响应文本）。密钥为页面下发的 AES-256 密钥。解密后的明文（版本 1）：

```text
version u8 (1)
width u16, height u16
codec u8 (0=使用服务端默认, 1=webp-lossless, 2=webp, 3=jpeg, 4=png)
quality u8 (0=使用服务端默认)
host_len u16, host, port u16
user_len u16, user
pass_len u16, pass
```

KEYDOWN / KEYUP 中 `unicode` 为 0 时按 `code` 映射物理扫描码（Ctrl/Alt/Meta 组合走此路径），否则按 Unicode 文本输入。

### 服务端 → 客户端

| 标签 | 消息 | 负载 |
|---|---|---|
| `0x01` | FRAME | `width u16, height u16, count u16` + 图块列表 |
| `0x02` | STATUS | `code u8, flags u8, len u32, detail` |
| `0x03` | DESKTOP_SIZE | `width u16, height u16`（共 5 字节） |
| `0x04` | PONG | `t u32`（回显 PING 的 t，共 5 字节） |

FRAME 的每个图块：`x u16, y u16, w u16, h u16, codec u8, len u32, data`（图块头 13 字节）。`codec` 为 `1` 表示 WebP、`2` 表示 PNG、`3` 表示 JPEG。

STATUS 的 `code`：`0x01` 桌面已就绪；`0x10` RDP 连接失败、`0x11` 会话已断开、`0x12` 会话异常中断、`0x13` 会话初始化失败、`0x14` 认证参数缺失、`0x15` 认证解密失败、`0x16` RDP 启动失败（`0x10` 及以上客户端视为错误并断开）。`detail` 为 UTF-8 原因文本，`flags bit0` 表示该文本经过 raw deflate 压缩。

## 前端开发

编辑 `src/index.html` 后直接运行或构建：

```bash
cargo build
```

前端通过 `include_str!` 编译期嵌入，无需额外生成资源文件。

## 开发与检查

可运行以下命令进行检查：

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

发布构建：

```bash
cargo build --release
```

## GitHub Actions 打包

每次推送提交或手动触发 Actions 时，工作流会运行格式检查、测试和 Clippy，并为 Linux x86_64 构建压缩包。Linux 包使用 musl 静态链接，不依赖目标服务器上的 glibc 版本。可在 GitHub 仓库的 Actions 运行记录中下载构建产物。

Linux 发布包使用静态 musl 链接，可在 Rocky Linux 8 等 x86_64 Linux 发行版上运行。也可以在本机交叉编译并打包；需安装 Rust、tar、file，以及 `musl-gcc`（Linux）或 Zig（macOS/Linux）：

```bash
./scripts/package-linux-musl.sh
```

脚本会生成 `dist/rdp-web-gateway-linux-musl-x86_64.tar.gz`，并验证生成的是静态链接二进制。若服务器本机访问 `/healthz` 正常、外部仍连接不上，通常需要检查服务器防火墙与云平台入站规则。

推送 `v` 开头的版本标签会自动创建 GitHub Release 并附上 Linux 压缩包。也可以手动运行 Actions，在 `release_tag` 输入框填写版本标签（例如 `v1.0.3`）来发布；留空时只构建下载包：

```bash
git tag v0.1.1
git push origin v0.1.1
```

## 许可证

本项目使用 [MIT License](LICENSE)。
