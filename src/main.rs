use anyhow::Result;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Router,
};
use image::ImageEncoder;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tower_http::cors::CorsLayer;

mod crypto;
mod index_html;
mod protocol;
mod rdp_session;
use protocol::{
    Codec, ServerEvent, BLOCK_CODEC_JPEG, BLOCK_CODEC_PNG, BLOCK_CODEC_WEBP, S2C_FRAME,
};
use rdp_session::ConnectParams;

const FRAME_HEADER_BYTES: usize = 7;
const BLOCK_HEADER_BYTES: usize = 13;

#[derive(Clone, Debug)]
pub(crate) struct EncodedBlock {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) w: u32,
    pub(crate) h: u32,
    pub(crate) codec: u8,
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(crate) struct EncodedFrame {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) blocks: Vec<EncodedBlock>,
}

#[derive(Clone)]
pub(crate) struct EncodingOpts {
    pub(crate) codec: Codec,
    pub(crate) quality: u8,
}

/// libwebp 默认 method=4 属于高质量慢速档，1920×1080 视频帧单帧需 100–400ms；
/// method=0（实时档）在相同 quality 下快 4–13 倍，体积仅略增，更适合高频桌面刷新。
fn webp_config(lossless: bool, quality: f32) -> webp::WebPConfig {
    let mut config = webp::WebPConfig::new().expect("init libwebp config");
    config.lossless = i32::from(lossless);
    config.alpha_compression = i32::from(!lossless);
    config.quality = quality;
    config.method = 0;
    config
}

fn encode_block(rgba: &[u8], w: u32, h: u32, opts: &EncodingOpts) -> Result<Vec<u8>, String> {
    match opts.codec {
        Codec::Png => {
            let mut buf = Vec::new();
            {
                let enc = image::codecs::png::PngEncoder::new_with_quality(
                    &mut buf,
                    image::codecs::png::CompressionType::Default,
                    image::codecs::png::FilterType::Adaptive,
                );
                enc.write_image(rgba, w, h, image::ExtendedColorType::Rgba8)
                    .map_err(|e| format!("png encode: {e}"))?;
            }
            Ok(buf)
        }
        Codec::Jpeg => {
            let mut rgb = Vec::with_capacity((w * h * 3) as usize);
            let (pixels, _) = rgba.as_chunks::<4>();
            for px in pixels {
                rgb.extend_from_slice(&px[..3]);
            }
            let mut buf = Vec::new();
            {
                let enc =
                    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, opts.quality);
                enc.write_image(&rgb, w, h, image::ExtendedColorType::Rgb8)
                    .map_err(|e| format!("jpeg encode: {e}"))?;
            }
            Ok(buf)
        }
        Codec::Webp => {
            let encoder = webp::Encoder::from_rgba(rgba, w, h);
            let mem = encoder
                .encode_advanced(&webp_config(false, opts.quality as f32))
                .map_err(|e| format!("webp encode: {e:?}"))?;
            Ok(mem.to_vec())
        }
        Codec::WebpLossless => {
            let encoder = webp::Encoder::from_rgba(rgba, w, h);
            let mem = encoder
                .encode_advanced(&webp_config(true, 75.0))
                .map_err(|e| format!("webp encode: {e:?}"))?;
            Ok(mem.to_vec())
        }
    }
}

pub(crate) fn best_encode(
    rgba: &[u8],
    w: u32,
    h: u32,
    opts: &EncodingOpts,
) -> Result<EncodedBlock, String> {
    let codec = match opts.codec {
        Codec::Png => BLOCK_CODEC_PNG,
        Codec::Jpeg => BLOCK_CODEC_JPEG,
        Codec::Webp | Codec::WebpLossless => BLOCK_CODEC_WEBP,
    };
    let data = encode_block(rgba, w, h, opts)?;
    Ok(EncodedBlock {
        x: 0,
        y: 0,
        w,
        h,
        codec,
        data,
    })
}

pub(crate) struct AppState {
    crypto_key: crypto::CryptoKey,
    default_encoding: EncodingOpts,
}

pub(crate) struct SessionState {
    pub(crate) block_tx: mpsc::Sender<EncodedFrame>,
    pub(crate) status_tx: broadcast::Sender<ServerEvent>,
    pub(crate) encoding_opts: EncodingOpts,
}

impl SessionState {
    fn new(
        encoding_opts: EncodingOpts,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<EncodedFrame>,
        broadcast::Receiver<ServerEvent>,
    ) {
        let (block_tx, block_rx) = mpsc::channel(4);
        let (status_tx, status_rx) = broadcast::channel(256);
        (
            Arc::new(Self {
                block_tx,
                status_tx,
                encoding_opts,
            }),
            block_rx,
            status_rx,
        )
    }
}

/// FRAME: [tag][width u16][height u16][count u16]
/// 图块: [x u16][y u16][w u16][h u16][codec u8][len u32][data]
fn serialize_frame(frame: &EncodedFrame) -> Result<Vec<u8>, String> {
    let width = u16::try_from(frame.width).map_err(|_| "desktop width exceeds u16".to_string())?;
    let height =
        u16::try_from(frame.height).map_err(|_| "desktop height exceeds u16".to_string())?;
    let block_count =
        u16::try_from(frame.blocks.len()).map_err(|_| "too many blocks in frame".to_string())?;
    let capacity = frame
        .blocks
        .iter()
        .try_fold(FRAME_HEADER_BYTES, |size, block| {
            size.checked_add(BLOCK_HEADER_BYTES)?
                .checked_add(block.data.len())
        })
        .ok_or_else(|| "frame payload size overflow".to_string())?;

    let mut payload = Vec::with_capacity(capacity);
    payload.push(S2C_FRAME);
    payload.extend_from_slice(&width.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend_from_slice(&block_count.to_le_bytes());

    for block in &frame.blocks {
        let x = u16::try_from(block.x).map_err(|_| "block x exceeds u16".to_string())?;
        let y = u16::try_from(block.y).map_err(|_| "block y exceeds u16".to_string())?;
        let w = u16::try_from(block.w).map_err(|_| "block width exceeds u16".to_string())?;
        let h = u16::try_from(block.h).map_err(|_| "block height exceeds u16".to_string())?;
        let data_len = u32::try_from(block.data.len())
            .map_err(|_| "encoded block is too large".to_string())?;

        payload.extend_from_slice(&x.to_le_bytes());
        payload.extend_from_slice(&y.to_le_bytes());
        payload.extend_from_slice(&w.to_le_bytes());
        payload.extend_from_slice(&h.to_le_bytes());
        payload.push(block.codec);
        payload.extend_from_slice(&data_len.to_le_bytes());
        payload.extend_from_slice(&block.data);
    }

    Ok(payload)
}

pub(crate) fn code_to_scancode(code: &str) -> u32 {
    if code.len() == 4 && code.starts_with("Key") {
        let c = code.as_bytes()[3];
        if c.is_ascii_uppercase() {
            const KEY_SCANCODES: [u32; 26] = [
                0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
                0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,
            ];
            return KEY_SCANCODES[(c - b'A') as usize];
        }
    }
    if code.len() == 6 && code.starts_with("Digit") {
        let c = code.as_bytes()[5];
        if c == b'0' {
            return 0x0B;
        }
        if (b'1'..=b'9').contains(&c) {
            return (c - b'1' + 0x02) as u32;
        }
    }
    if let Some(rest) = code.strip_prefix("Numpad") {
        if let Ok(n) = rest.parse::<u32>() {
            return match n {
                0 => 0x52,
                1 => 0x4F,
                2 => 0x50,
                3 => 0x51,
                4 => 0x4B,
                5 => 0x4C,
                6 => 0x4D,
                7 => 0x47,
                8 => 0x48,
                9 => 0x49,
                _ => 0,
            };
        }
    }
    if code.starts_with("Numpad") {
        return match code {
            "NumpadDecimal" => 0x53,
            "NumpadAdd" => 0x4E,
            "NumpadSubtract" => 0x4A,
            "NumpadMultiply" => 0x37,
            "NumpadDivide" => 0x35,
            "NumpadEnter" => 0x1C,
            _ => 0,
        };
    }
    if code.len() >= 2 && code.starts_with("F") && code[1..].parse::<u32>().is_ok() {
        if let Ok(n) = code[1..].parse::<u32>() {
            return match n {
                1 => 0x3B,
                2 => 0x3C,
                3 => 0x3D,
                4 => 0x3E,
                5 => 0x3F,
                6 => 0x40,
                7 => 0x41,
                8 => 0x42,
                9 => 0x43,
                10 => 0x44,
                11 => 0x57,
                12 => 0x58,
                _ => 0,
            };
        }
    }
    match code {
        "Escape" => 0x01,
        "Backquote" => 0x29,
        "Minus" => 0x0C,
        "Equal" => 0x0D,
        "Backspace" => 0x0E,
        "Tab" => 0x0F,
        "BracketLeft" => 0x1A,
        "BracketRight" => 0x1B,
        "Backslash" => 0x2B,
        "Semicolon" => 0x27,
        "Quote" => 0x28,
        "Enter" => 0x1C,
        "Comma" => 0x33,
        "Period" => 0x34,
        "Slash" => 0x35,
        "Space" => 0x39,
        "CapsLock" => 0x3A,
        "NumLock" => 0x45,
        "ShiftLeft" => 0x2A,
        "ShiftRight" => 0x36,
        "ControlLeft" => 0x1D,
        "ControlRight" => 0x1D,
        "AltLeft" => 0x38,
        "AltRight" => 0x38,
        "MetaLeft" => 0x5B,
        "MetaRight" => 0x5C,
        "ContextMenu" => 0x5D,
        "ArrowUp" => 0x48,
        "ArrowDown" => 0x50,
        "ArrowLeft" => 0x4B,
        "ArrowRight" => 0x4D,
        "PrintScreen" => 0x37,
        "ScrollLock" => 0x46,
        "Pause" => 0x45,
        "Insert" => 0x52,
        "Home" => 0x47,
        "PageUp" => 0x49,
        "Delete" => 0x53,
        "End" => 0x4F,
        "PageDown" => 0x51,
        _ => 0,
    }
}

pub(crate) fn code_is_extended(code: &str, key: &str) -> bool {
    matches!(
        code,
        "ControlRight"
            | "AltRight"
            | "MetaLeft"
            | "MetaRight"
            | "ContextMenu"
            | "ArrowUp"
            | "ArrowDown"
            | "ArrowLeft"
            | "ArrowRight"
            | "NumpadDivide"
            | "NumpadEnter"
            | "Insert"
            | "Home"
            | "PageUp"
            | "Delete"
            | "End"
            | "PageDown"
            | "PrintScreen"
    ) || (code.starts_with("Numpad")
        && matches!(
            key,
            "Insert"
                | "End"
                | "ArrowDown"
                | "PageDown"
                | "ArrowLeft"
                | "ArrowRight"
                | "Home"
                | "ArrowUp"
                | "PageUp"
                | "Delete"
        ))
}

async fn ws_handler(
    Path(date): Path<String>,
    State(state): State<Arc<AppState>>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> impl IntoResponse {
    if !today_ok(&date) {
        return deny().into_response();
    }
    ws.on_upgrade(move |socket| handle_socket(socket, state))
        .into_response()
}

async fn read_auth_frame(
    socket: &mut axum::extract::ws::WebSocket,
    key: &crypto::CryptoKey,
) -> Option<(protocol::AuthParams, bool)> {
    loop {
        match socket.recv().await {
            Some(Ok(axum::extract::ws::Message::Binary(data)))
                if data.first() == Some(&protocol::C2S_AUTH) =>
            {
                match protocol::parse_auth_message(&data[1..], key) {
                    Ok(value) => return Some(value),
                    Err(e) => {
                        log::warn!("🔐 认证帧解密失败: {}", e);
                        let payload = protocol::encode_status(
                            protocol::STATUS_AUTH_DECRYPT_FAILED,
                            &e,
                            false,
                        );
                        let _ = socket
                            .send(axum::extract::ws::Message::Binary(payload.into()))
                            .await;
                        return None;
                    }
                }
            }
            Some(Ok(axum::extract::ws::Message::Close(_))) | None | Some(Err(_)) => return None,
            Some(Ok(_)) => {}
        }
    }
}

fn encode_server_event(event: ServerEvent, allow_compress: bool) -> (Vec<u8>, bool) {
    match event {
        ServerEvent::Status(status) => (
            protocol::encode_status(status.code, &status.detail, allow_compress),
            protocol::is_error_status(status.code),
        ),
        ServerEvent::DesktopSize(width, height) => {
            (protocol::encode_desktop_size(width, height).to_vec(), false)
        }
    }
}

async fn handle_socket(mut socket: axum::extract::ws::WebSocket, state: Arc<AppState>) {
    log::info!("🖥️ WS UPGRADE 等待加密认证帧");

    let Some((auth, client_can_inflate)) = read_auth_frame(&mut socket, &state.crypto_key).await
    else {
        return;
    };

    if auth.host.is_empty() || auth.user.is_empty() {
        let payload =
            protocol::encode_status(protocol::STATUS_AUTH_MISSING, "host/user 为空", false);
        let _ = socket
            .send(axum::extract::ws::Message::Binary(payload.into()))
            .await;
        return;
    }
    log::info!("🔐 凭据解密成功 (host={}, user={})", auth.host, auth.user);

    let encoding_opts = EncodingOpts {
        codec: auth.codec.unwrap_or(state.default_encoding.codec),
        quality: if auth.quality == 0 {
            state.default_encoding.quality
        } else {
            auth.quality
        },
    };
    log::info!(
        "🎛️ 编码: {} quality={}",
        encoding_opts.codec.as_str(),
        encoding_opts.quality
    );

    let (session_state, mut rx_block, mut rx_status) = SessionState::new(encoding_opts);
    let params = ConnectParams {
        host: auth.host,
        port: auth.port,
        user: auth.user,
        pass: auth.pass,
        width: auth.width,
        height: auth.height,
    };
    let session = match rdp_session::start_session(params, session_state).await {
        Ok(handle) => handle,
        Err(e) => {
            log::error!("启动 IronRDP 失败: {}", e);
            let payload = protocol::encode_status(
                protocol::STATUS_RDP_START_FAILED,
                &e.to_string(),
                client_can_inflate,
            );
            let _ = socket
                .send(axum::extract::ws::Message::Binary(payload.into()))
                .await;
            return;
        }
    };
    let input_tx = session.input_sender();
    let mut sent_blocks: u64 = 0;

    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    None | Some(Err(_)) | Some(Ok(axum::extract::ws::Message::Close(_))) => {
                        log::info!("🖥️ DISCONNECT (sent {})", sent_blocks);
                        break;
                    }
                    Some(Ok(axum::extract::ws::Message::Binary(data))) => {
                        match data.first().copied() {
                            Some(protocol::C2S_PING) => {
                                if data.len() >= 5 {
                                    let t = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                                    let pong = protocol::encode_pong(t);
                                    if socket
                                        .send(axum::extract::ws::Message::Binary(pong.to_vec().into()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Some(_) => {
                                if let Err(e) = rdp_session::binary_to_input(&data, &input_tx) {
                                    log::warn!("input err: {}", e);
                                }
                            }
                            None => {}
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
            res = rx_block.recv() => {
                match res {
                    Some(frame) => {
                        let block_count = frame.blocks.len() as u64;
                        let payload = match serialize_frame(&frame) {
                            Ok(payload) => payload,
                            Err(err) => {
                                log::error!("RDP 帧序列化失败: {err}");
                                continue;
                            }
                        };
                        if socket
                            .send(axum::extract::ws::Message::Binary(payload.into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        sent_blocks += block_count;
                    }
                    None => {
                        // 会话线程结束后 block_tx 会先被释放，先把残留的状态事件发完再退出
                        while let Ok(event) = rx_status.try_recv() {
                            let (payload, _) = encode_server_event(event, client_can_inflate);
                            let _ = socket
                                .send(axum::extract::ws::Message::Binary(payload.into()))
                                .await;
                        }
                        break;
                    }
                }
            }
            Ok(event) = rx_status.recv() => {
                let (payload, is_error) = encode_server_event(event, client_can_inflate);
                if socket
                    .send(axum::extract::ws::Message::Binary(payload.into()))
                    .await
                    .is_err()
                    || is_error
                {
                    break;
                }
            }
        }
    }
    session.stop().await;
    log::info!("🔌 IronRDP 会话已终止");
}

async fn not_found() -> impl IntoResponse {
    use axum::http::{header, HeaderMap, StatusCode};
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    (StatusCode::NOT_FOUND, headers, String::new())
}

fn deny() -> impl IntoResponse {
    use axum::http::{header, StatusCode};
    let body: String = String::new();
    (
        StatusCode::NOT_FOUND,
        [(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        )],
        body,
    )
}

/// 将 Unix 纪元以来的天数格式化为 `YYYYMMDD`（UTC）。
fn date_string_from_unix_days(days: i64) -> String {
    let mut y = 1970i64;
    let mut d = days.max(0);
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        let ydays = if leap { 366 } else { 365 };
        if d >= ydays {
            d -= ydays;
            y += 1;
        } else {
            break;
        }
    }
    let mdays: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let mut month = 0u32;
    for (i, &md) in mdays.iter().enumerate() {
        let this_md = if i == 1 && leap { 29 } else { md };
        if d >= this_md {
            d -= this_md;
            month = i as u32 + 1;
        } else {
            month = i as u32 + 1;
            break;
        }
    }
    let day = (d + 1) as u32;
    format!("{:04}{:02}{:02}", y, month, day)
}

/// 当前 UTC 日期，格式 `YYYYMMDD`。
fn utc_today() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    date_string_from_unix_days((now / 86400) as i64)
}

fn today_ok(date: &str) -> bool {
    date == utc_today()
}

async fn health(Path(date): Path<String>) -> impl IntoResponse {
    if !today_ok(&date) {
        return deny().into_response();
    }
    (StatusCode::OK, "OK").into_response()
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

const USAGE: &str = "\
用法: rdp-web-gateway [选项]

选项:
  -listen, --listen <地址>     监听地址，默认 :53389（等价于 0.0.0.0:53389）
  -codec, --codec <编码>       图像编码: webp-lossless | webp | jpeg | png，默认 webp-lossless
  -quality, --quality <1-100>  编码质量，默认 50
  -h, --help                   显示帮助";

#[derive(Debug)]
struct Cli {
    listen: String,
    codec: Codec,
    quality: u8,
}

fn parse_cli_from(args: &[String]) -> Result<Cli, String> {
    let mut listen = ":53389".to_string();
    let mut codec = Codec::WebpLossless;
    let mut quality: u8 = 50;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-listen" | "--listen" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} 缺少参数值"))?;
                if value.is_empty() {
                    return Err(format!("{flag} 参数值不能为空"));
                }
                listen = value.clone();
                i += 2;
            }
            "-codec" | "--codec" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} 缺少参数值"))?;
                codec = Codec::from_cli(value).ok_or_else(|| {
                    format!("不支持的编码 {value}，可选: webp-lossless, webp, jpeg, png")
                })?;
                i += 2;
            }
            "-quality" | "--quality" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} 缺少参数值"))?;
                let parsed: u8 = value
                    .parse()
                    .map_err(|_| format!("无效的质量值: {value}"))?;
                if !(1..=100).contains(&parsed) {
                    return Err(format!("质量值必须在 1-100 之间: {parsed}"));
                }
                quality = parsed;
                i += 2;
            }
            other => return Err(format!("未知参数: {other}")),
        }
    }
    Ok(Cli {
        listen,
        codec,
        quality,
    })
}

fn parse_cli() -> Result<Cli, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{USAGE}");
        std::process::exit(0);
    }
    parse_cli_from(&args)
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = parse_cli().map_err(|err| anyhow::anyhow!("{err}\n\n{USAGE}"))?;
    let listen = cli.listen;
    let encoding_opts = EncodingOpts {
        codec: cli.codec,
        quality: cli.quality,
    };

    let state = Arc::new(AppState {
        crypto_key: crypto::CryptoKey::generate(),
        default_encoding: encoding_opts.clone(),
    });

    async fn time_html(
        Path(date): axum::extract::Path<String>,
        State(state): State<Arc<AppState>>,
    ) -> impl IntoResponse {
        if !today_ok(&date) {
            return Err((StatusCode::NOT_FOUND, String::new()));
        }
        let html = index_html::html().replace("__AES_KEY_B64__", &state.crypto_key.to_b64());
        Ok((
            [
                (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    axum::http::header::CACHE_CONTROL,
                    "no-cache, no-store, must-revalidate",
                ),
            ],
            html,
        ))
    }

    let app = Router::new()
        .route("/time{date}", get(time_html))
        .route("/time{date}/health", get(health))
        .route("/healthz", get(healthz))
        .route("/time{date}/ws", get(ws_handler))
        .fallback(get(not_found))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let bind_addr = if listen.starts_with(':') {
        format!("0.0.0.0{}", listen)
    } else {
        listen.clone()
    };
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    log::info!("🚀 RDP Web Gateway 启动: http://{}", bind_addr);
    log::info!(
        "   访问路径: /timeYYYYMMDD (每日自动更新，今日: /time{})",
        utc_today()
    );
    log::info!("   RDP: IronRDP (native Rust, no subprocess)");
    log::info!(
        "   编码: {} quality={} | 传输: WebSocket binary | Delta: ON",
        encoding_opts.codec.as_str(),
        encoding_opts.quality
    );

    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_frame_channels_are_isolated() {
        let opts = EncodingOpts {
            codec: Codec::Webp,
            quality: 80,
        };
        let (first, mut first_rx, _first_status_rx) = SessionState::new(opts.clone());
        let (_second, mut second_rx, _second_status_rx) = SessionState::new(opts);

        let block = EncodedBlock {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
            codec: BLOCK_CODEC_WEBP,
            data: vec![1],
        };
        first
            .block_tx
            .try_send(EncodedFrame {
                width: 1,
                height: 1,
                blocks: vec![block.clone()],
            })
            .unwrap();

        assert_eq!(first_rx.try_recv().unwrap().blocks[0].data, block.data);
        assert!(matches!(
            second_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn frame_serialization_uses_compact_binary_layout() {
        let frame = EncodedFrame {
            width: 128,
            height: 64,
            blocks: vec![
                EncodedBlock {
                    x: 0,
                    y: 0,
                    w: 64,
                    h: 64,
                    codec: BLOCK_CODEC_WEBP,
                    data: vec![1, 2],
                },
                EncodedBlock {
                    x: 64,
                    y: 0,
                    w: 64,
                    h: 64,
                    codec: BLOCK_CODEC_PNG,
                    data: vec![3],
                },
            ],
        };

        let payload = serialize_frame(&frame).unwrap();
        assert_eq!(payload[0], S2C_FRAME);
        assert_eq!(u16::from_le_bytes(payload[1..3].try_into().unwrap()), 128);
        assert_eq!(u16::from_le_bytes(payload[3..5].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(payload[5..7].try_into().unwrap()), 2);

        // 第一个图块头：x, y, w, h, codec, len
        let first = &payload[FRAME_HEADER_BYTES..];
        assert_eq!(u16::from_le_bytes(first[0..2].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(first[2..4].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(first[4..6].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(first[6..8].try_into().unwrap()), 64);
        assert_eq!(first[8], BLOCK_CODEC_WEBP);
        assert_eq!(u32::from_le_bytes(first[9..13].try_into().unwrap()), 2);
        assert_eq!(&first[13..15], &[1, 2]);

        // 第二个图块
        let second = &first[15..];
        assert_eq!(u16::from_le_bytes(second[0..2].try_into().unwrap()), 64);
        assert_eq!(second[8], BLOCK_CODEC_PNG);
        assert_eq!(u32::from_le_bytes(second[9..13].try_into().unwrap()), 1);
        assert_eq!(&second[13..], &[3]);
        assert_eq!(payload.len(), 7 + 15 + 14);
    }

    #[test]
    fn letter_scancodes_follow_physical_keyboard_layout() {
        assert_eq!(code_to_scancode("KeyC"), 0x2E);
        assert_eq!(code_to_scancode("KeyD"), 0x20);
        assert_eq!(code_to_scancode("KeyV"), 0x2F);
    }

    #[test]
    fn numpad_digit_codes_map_to_their_scancodes() {
        assert_eq!(code_to_scancode("Numpad0"), 0x52);
        assert_eq!(code_to_scancode("Numpad1"), 0x4F);
        assert_eq!(code_to_scancode("Numpad8"), 0x48);
        assert_eq!(code_to_scancode("Numpad9"), 0x49);
        assert_eq!(code_to_scancode("NumLock"), 0x45);
        assert!(!code_is_extended("Numpad5", "Clear"));
        assert!(code_is_extended("Numpad8", "ArrowUp"));
    }

    #[test]
    fn date_string_handles_epoch_and_leap_years() {
        assert_eq!(date_string_from_unix_days(0), "19700101");
        assert_eq!(date_string_from_unix_days(19723), "20240101");
        assert_eq!(date_string_from_unix_days(19782), "20240229");
        assert_eq!(date_string_from_unix_days(19783), "20240301");
    }

    #[test]
    fn today_ok_accepts_only_current_utc_date() {
        let today = utc_today();
        assert!(today_ok(&today));
        assert!(!today_ok("19700101"));
    }

    #[test]
    fn parse_cli_uses_defaults_and_validates_flags() {
        let cli = parse_cli_from(&[]).unwrap();
        assert_eq!(cli.listen, ":53389");
        assert_eq!(cli.codec, Codec::WebpLossless);
        assert_eq!(cli.quality, 50);

        let args: Vec<String> = [
            "-listen",
            "127.0.0.1:8080",
            "-codec",
            "jpeg",
            "-quality",
            "75",
        ]
        .iter()
        .map(|arg| arg.to_string())
        .collect();
        let cli = parse_cli_from(&args).unwrap();
        assert_eq!(cli.listen, "127.0.0.1:8080");
        assert_eq!(cli.codec, Codec::Jpeg);
        assert_eq!(cli.quality, 75);

        let bad = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
            parse_cli_from(&args).unwrap_err()
        };
        assert!(bad(&["-codec", "gif"]).contains("不支持的编码"));
        assert!(bad(&["-quality", "0"]).contains("1-100"));
        assert!(bad(&["-quality", "abc"]).contains("无效"));
        assert!(bad(&["--unknown"]).contains("未知参数"));
        assert!(bad(&["-listen"]).contains("缺少参数值"));
    }
}
