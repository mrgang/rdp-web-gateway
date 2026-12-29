# RDP Web Gateway

`RDP Web Gateway` 是一个使用 Rust 编写的浏览器远程网关。浏览器通过 WebSocket 连接服务端：RDP 侧由服务端使用 IronRDP 原生连接 Windows RDP，将桌面帧差分成 64×64 图块并编码为 WebP/JPEG，再发送到浏览器；SSH 侧由服务端使用 russh 原生连接 Linux/Unix 主机，通过 WebSocket 提供浏览器终端（xterm.js）。

<p align="center">
  <img src="./main.png" alt="RDP Web Gateway 界面截图" width="720">
</p>

## 功能

- 原生 IronRDP RDP 客户端
- 原生 russh SSH 终端（密码与 keyboard-interactive 认证、PTY、窗口自适应）
- 连接页左侧 RDP、右侧 SSH 终端双卡片并排，同一时刻只允许一个活动会话
- 浏览器端鼠标、键盘、滚轮、Ctrl+Alt+Del 和中文输入法输入
- RDP 远端光标（位置、隐藏/默认状态、自定义位图光标）
- 64×64 画面分块差分、精确脏像素边界裁剪与脏块矩形合并（首帧整屏单块编码、WebP 实时档并行编码，rayon 常驻线程池）
- WebP 无损、WebP 有损、JPEG 和 PNG 编码
- 全二进制 WebSocket 协议（单字节类型标签、可变文本 raw deflate 压缩）
- AES-256-GCM 加密传输首帧凭据
- 每日动态访问路径与未知路径伪装
- SSH 主机指纹 TOFU 自动信任并记录，密钥变化时拒绝连接
- 并发会话数上限（默认 16，可用 `-max-sessions` 调整）
- xterm.js 通过 CDN 懒加载（固定版本 + SRI 校验，多 CDN 回退）
- 响应式浏览器界面与网络状态统计

## 快速开始

### 环境要求

- Rust 1.89 或更高版本
- 可访问的 Windows 远程桌面主机（RDP 功能）
- 可访问的 Linux/Unix SSH 主机（SSH 功能）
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
| `-ssh-known-hosts`, `--ssh-known-hosts` | 无 | SSH 主机指纹记录文件；不指定时仅进程内内存记录，重启后遗忘 |
| `-max-sessions`, `--max-sessions` | `16` | 并发会话数上限（1–1024），RDP 与 SSH 共用；超出时返回服务器繁忙 |
| `-h`, `--help` | | 打印用法说明 |

未知参数、缺少参数值会直接报错退出，不再静默忽略。

调试日志：

```bash
RUST_LOG=debug cargo run
```

## 使用说明

1. 打开当日入口（入口按 UTC 日期切换，北京时间每天 08:00 更新，可在服务端启动日志中查看今日路径）。
2. RDP 侧输入主机、端口（默认 3389）、用户名和密码；用户名支持 `DOMAIN\user` 和 `user@domain` 格式；选择分辨率、编码格式和质量后建立连接。
3. SSH 侧输入主机、端口（默认 22）、用户名和密码，可选终端字号后建立连接；连接成功后进入全区域终端视图，终端尺寸随窗口自动适配。
4. SSH 首次连接会自动信任并记录主机指纹（TOFU），之后若同一主机出示不同密钥将拒绝连接；可用 `-ssh-known-hosts` 指定持久化文件，便于重启后继续校验。

密码可选择保存在浏览器本地存储中（RDP 与 SSH 各自独立保存）。请仅在受信任设备上使用该选项。
若画面不够流畅，可优先使用 WebP 有损编码、将质量调到 50–70，或降低远程分辨率；WebP 无损和 PNG 通常需要更多编码时间与带宽。
SSH 终端中复制/粘贴使用 `Ctrl+Shift+C` / `Ctrl+Shift+V`，`Ctrl+C` 等控制键直接发送到远端。

## 安全说明

- 凭据不会放入 URL；浏览器使用服务端为当前进程生成的随机 AES 密钥加密首帧。
- 服务端密钥在进程启动时生成，进程重启后需要刷新页面。
- 浏览器到服务端的传输应通过可信网络或 HTTPS/WSS 反向代理保护。
- 每个 WebSocket 连接拥有独立的会话（RDP 或 SSH），画面/终端通道和输入通道互不共享；断开只会关闭本连接的会话。同一时刻只允许一个活动会话，并发会话数由 `-max-sessions` 限制（默认 16），超出时返回状态码 `0x30`（服务器繁忙）并关闭连接。
- 入站 WebSocket 消息与单帧大小限制为 256KB；连接后 10 秒内未发送认证帧会被关闭；RDP 分辨率需在 640–7680 × 480–4320 之间（全 0 回退 1920×1080），端口 0 回退默认端口，质量限制在 1–100；压缩文本解压有输出上限，防止压缩炸弹。
- 页面响应附带 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`，且不开放跨域 CORS。
- 每日路径校验只是一种入口混淆，不是认证或授权机制。
- SSH 主机指纹首次连接自动信任（TOFU）并写入 known_hosts 或日志，已记录主机密钥变化时拒绝连接；指纹校验保护的是网关到目标主机这一段链路。密码认证失败后，仅当服务器声明剩余认证方式包含 keyboard-interactive 时才再尝试该方式。
- SSH 输入命令队列有界（128 条），队列满时对 WebSocket 读取形成背压；SSH 输出会把队列中积压的连续数据合并为不超过 64KB 的帧再下发。
- russh 固定在 0.56.0 并关闭 `rsa` 特性：0.57+ 的 `rand_core` / 椭圆曲线依赖与 `ironrdp-connector` 间接依赖的 `picky` 冲突，而 0.56 的 ssh-key fork 与当前解析到的 `rsa 0.10.0-rc.18` 不兼容。SSH 支持 ed25519 / ECDSA 主机密钥与 ECDH / DH 密钥交换，不支持仅提供 RSA 主机密钥的服务器与 RSA 公钥登录。
- SSH 终端组件 xterm.js 从 CDN 懒加载，固定版本并启用 SRI（`integrity` + `crossorigin`）校验；由于页面内嵌凭据加密密钥，加载失败时会拒绝连接而不会静默降级。
- 正向暴露到公网前，应增加真实的身份认证、速率限制、审计日志、反向代理和网络隔离。

## 架构

```text
浏览器
  ├─ 左侧：加密凭据首帧 + RDP 输入 + WebSocket 二进制帧（Canvas）
  └─ 右侧：加密凭据首帧 + 终端输入/尺寸 + WebSocket 二进制帧（xterm.js）
         │
         ▼
rdp-web-gateway
  ├─ Axum HTTP/WebSocket 路由（/time{date}/ws、/time{date}/ssh）
  ├─ AES-256-GCM 凭据解密
  ├─ IronRDP 原生 RDP 会话 + 16ms 帧合并、图块脏区裁剪与图片编码
  └─ russh 原生 SSH 会话 + known_hosts TOFU 主机指纹校验
         │
         ├──────────────► Windows RDP 主机
         └──────────────► Linux / Unix SSH 主机
```

主要文件：

- `src/main.rs`：入口、CLI、路由、WebSocket 会话和图片编码
- `src/protocol.rs`：紧凑二进制协议（类型标签、状态码、压缩与编解码）
- `src/rdp_session.rs`：IronRDP 会话、输入转换、脏块差分与远端光标事件转发
- `src/ssh_session.rs`：russh SSH 会话、PTY、认证与主机指纹记录
- `src/crypto.rs`：AES-256-GCM 凭据解密
- `src/index.html`：前端页面源文件（含双卡片连接表单与 xterm.js 接入）
- `src/index_html.rs`：前端页面压缩产物（由脚本生成，编译期嵌入）
- `scripts/minify-frontend.mjs`：前端压缩脚本（esbuild + html-minifier-terser）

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
| `0x20` | SSH_DATA | `len u32, utf8 字节`（终端输入） |
| `0x21` | SSH_RESIZE | `cols u16, rows u16`（终端尺寸变化） |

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
| `0x05` | CURSOR_POS | `x u16, y u16`（远端光标热点在桌面坐标中的位置，共 5 字节） |
| `0x06` | CURSOR | `mode u8`（`0`=隐藏、`1`=默认箭头）；`mode=2` 时后跟 `hotspot_x u16, hotspot_y u16, w u16, h u16, len u32, RGBA 像素`（自定义光标位图） |
| `0x20` | SSH_OUTPUT | `len u32, 原始 PTY 字节`（终端输出） |
| `0x21` | SSH_EXIT | `code u32, len u16, detail utf8`（SSH 会话退出） |

FRAME 的每个图块：`x u16, y u16, w u16, h u16, codec u8, len u32, data`（图块头 13 字节）。`codec` 为 `1` 表示 WebP、`2` 表示 PNG、`3` 表示 JPEG。

STATUS 的 `code`：`0x01` 桌面已就绪；`0x02` SSH 会话已就绪；`0x10` RDP 连接失败、`0x11` 会话已断开、`0x12` 会话异常中断、`0x13` 会话初始化失败、`0x14` 认证参数缺失、`0x15` 认证解密失败、`0x16` RDP 启动失败；`0x20` SSH 连接失败、`0x21` SSH 认证失败、`0x22` SSH 主机密钥校验失败、`0x23` SSH 会话已断开、`0x24` SSH 会话启动失败；`0x30` 服务器繁忙（并发会话数已达上限）（`0x10` 及以上客户端视为错误并断开）。`detail` 为 UTF-8 原因文本，`flags bit0` 表示该文本经过 raw deflate 压缩。

SSH 复用同一认证帧格式（版本 1）：`width`/`height` 字段在 SSH 模式下表示终端初始 `cols`/`rows`，`codec`/`quality` 置 0 被忽略；端口为 0 时默认 22。

## 前端开发

编辑 `src/index.html` 后重新生成压缩产物并构建：

```bash
npm install             # 首次需要
npm run build:frontend  # 压缩 src/index.html 并写入 src/index_html.rs
cargo build
```

`src/index_html.rs` 由脚本生成：内联 CSS/JS 经 esbuild 压缩并混淆 JS 变量名，HTML 经 html-minifier-terser 压缩为单行（约 74KB → 42KB），随后通过 `include_str!` 编译期嵌入；请勿手动修改该文件。Actions 会校验生成的 `src/index_html.rs` 与 `src/index.html` 是否一致。SSH 终端使用 xterm.js（`@xterm/xterm@6.0.0` + `@xterm/addon-fit@0.11.0`），在首次点击"建立 SSH 连接"时从 CDN 懒加载（jsDelivr → unpkg → npmmirror 依次回退），带 SRI 校验；升级版本时需同步更新 `src/index.html` 中的版本号与 SRI 哈希。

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

每次推送提交或手动触发 Actions 时，工作流会校验前端压缩产物与 `src/index.html` 一致、运行格式检查、测试和 Clippy，并为 Linux（musl 静态链接）、macOS、Windows 构建发布包。各平台压缩包内仅包含可执行二进制文件，可在 GitHub 仓库的 Actions 运行记录中下载构建产物。

若服务器本机访问 `/healthz` 正常、外部仍连接不上，通常需要检查服务器防火墙与云平台入站规则。

推送 `v` 开头的版本标签会自动创建 GitHub Release 并附上各平台压缩包。也可以手动运行 Actions，在 `release_tag` 输入框填写版本标签（例如 `v1.0.3`）来发布；留空时只构建下载包：

```bash
git tag v0.1.1
git push origin v0.1.1
```

## 许可证

本项目使用 [MIT License](LICENSE)。
