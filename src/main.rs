use anyhow::Result;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Router,
};
use base64::Engine;
use image::ImageEncoder;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tower_http::cors::CorsLayer;

mod crypto;
mod index_html;
mod rdp_session;
use rdp_session::{ConnectParams, SessionHandle};

const MSG_FRAME: u32 = 0x454D5246;
const CODEC_WEBP: u32 = 1;
const CODEC_PNG: u32 = 2;
const CODEC_JPEG: u32 = 3;
const FRAME_HEADER_BYTES: usize = 16;
const BLOCK_HEADER_BYTES: usize = 24;

#[derive(Clone, Debug)]
pub(crate) struct EncodedBlock {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) w: u32,
    pub(crate) h: u32,
    pub(crate) codec: &'static str,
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
    pub(crate) codec: String,
    pub(crate) quality: u8,
}

fn encode_block(rgba: &[u8], w: u32, h: u32, opts: &EncodingOpts) -> Result<Vec<u8>, String> {
    match opts.codec.as_str() {
        "png" => {
            let mut buf = Vec::new();
            {
                let enc = image::codecs::png::PngEncoder::new_with_quality(
                    &mut buf,
                    image::codecs::png::CompressionType::Default,
                    image::codecs::png::FilterType::NoFilter,
                );
                enc.write_image(rgba, w, h, image::ExtendedColorType::Rgba8)
                    .map_err(|e| format!("png encode: {e}"))?;
            }
            Ok(buf)
        }
        "jpeg" => {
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
        "webp" => {
            let encoder = webp::Encoder::from_rgba(rgba, w, h);
            let mem = encoder.encode(opts.quality as f32);
            Ok(mem.to_vec())
        }
        _ => {
            let encoder = webp::Encoder::from_rgba(rgba, w, h);
            Ok(encoder.encode_lossless().to_vec())
        }
    }
}

pub(crate) fn best_encode(
    rgba: &[u8],
    w: u32,
    h: u32,
    opts: &EncodingOpts,
) -> Result<EncodedBlock, String> {
    let codec_str = match opts.codec.as_str() {
        "png" => "png",
        "jpeg" => "jpeg",
        "webp" | "webp-lossless" => "webp",
        _ => "webp",
    };
    let data = encode_block(rgba, w, h, opts)?;
    Ok(EncodedBlock {
        x: 0,
        y: 0,
        w,
        h,
        codec: codec_str,
        data,
    })
}

pub(crate) struct AppState {
    crypto_key: crypto::CryptoKey,
    default_encoding: EncodingOpts,
}

pub(crate) struct SessionState {
    pub(crate) block_tx: mpsc::Sender<EncodedFrame>,
    pub(crate) status_tx: broadcast::Sender<String>,
    pub(crate) encoding_opts: EncodingOpts,
}

impl SessionState {
    fn new(
        encoding_opts: EncodingOpts,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<EncodedFrame>,
        broadcast::Receiver<String>,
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

fn serialize_frame(frame: &EncodedFrame) -> Result<Vec<u8>, String> {
    let block_count =
        u32::try_from(frame.blocks.len()).map_err(|_| "too many blocks in frame".to_string())?;
    let capacity = frame
        .blocks
        .iter()
        .try_fold(FRAME_HEADER_BYTES, |size, block| {
            size.checked_add(BLOCK_HEADER_BYTES)?
                .checked_add(block.data.len())
        })
        .ok_or_else(|| "frame payload size overflow".to_string())?;

    let mut payload = Vec::with_capacity(capacity);
    payload.extend_from_slice(&MSG_FRAME.to_le_bytes());
    payload.extend_from_slice(&frame.width.to_le_bytes());
    payload.extend_from_slice(&frame.height.to_le_bytes());
    payload.extend_from_slice(&block_count.to_le_bytes());

    for block in &frame.blocks {
        let codec = match block.codec {
            "webp" => CODEC_WEBP,
            "png" => CODEC_PNG,
            "jpeg" => CODEC_JPEG,
            codec => return Err(format!("unsupported image codec: {codec}")),
        };
        let data_len = u32::try_from(block.data.len())
            .map_err(|_| "encoded block is too large".to_string())?;

        payload.extend_from_slice(&block.x.to_le_bytes());
        payload.extend_from_slice(&block.y.to_le_bytes());
        payload.extend_from_slice(&block.w.to_le_bytes());
        payload.extend_from_slice(&block.h.to_le_bytes());
        payload.extend_from_slice(&codec.to_le_bytes());
        payload.extend_from_slice(&data_len.to_le_bytes());
        payload.extend_from_slice(&block.data);
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_frame_channels_are_isolated() {
        let opts = EncodingOpts {
            codec: "webp".to_string(),
            quality: 80,
        };
        let (first, mut first_rx, _first_status_rx) = SessionState::new(opts.clone());
        let (_second, mut second_rx, _second_status_rx) = SessionState::new(opts);

        let block = EncodedBlock {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
            codec: "webp",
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
    fn frame_serialization_groups_blocks_and_preserves_codecs() {
        let frame = EncodedFrame {
            width: 128,
            height: 64,
            blocks: vec![
                EncodedBlock {
                    x: 0,
                    y: 0,
                    w: 64,
                    h: 64,
                    codec: "webp",
                    data: vec![1, 2],
                },
                EncodedBlock {
                    x: 64,
                    y: 0,
                    w: 64,
                    h: 64,
                    codec: "png",
                    data: vec![3],
                },
            ],
        };

        let payload = serialize_frame(&frame).unwrap();
        assert_eq!(
            u32::from_le_bytes(payload[0..4].try_into().unwrap()),
            MSG_FRAME
        );
        assert_eq!(u32::from_le_bytes(payload[4..8].try_into().unwrap()), 128);
        assert_eq!(u32::from_le_bytes(payload[8..12].try_into().unwrap()), 64);
        assert_eq!(u32::from_le_bytes(payload[12..16].try_into().unwrap()), 2);
        assert_eq!(
            u32::from_le_bytes(payload[32..36].try_into().unwrap()),
            CODEC_WEBP
        );
        assert_eq!(
            u32::from_le_bytes(payload[58..62].try_into().unwrap()),
            CODEC_PNG
        );
        assert_eq!(&payload[66..], &[3]);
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

fn handle_input_json(session: Option<&SessionHandle>, txt: &str) -> Result<(), String> {
    let session = session.ok_or_else(|| "RDP 未连接".to_string())?;
    rdp_session::json_to_input(txt, &session.input_sender())
}

async fn ws_handler(
    Path(date): Path<String>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> impl IntoResponse {
    if !today_ok(&date) {
        return deny().into_response();
    }
    let w: i32 = params.get("w").and_then(|v| v.parse().ok()).unwrap_or(1920);
    let h: i32 = params.get("h").and_then(|v| v.parse().ok()).unwrap_or(1080);
    let mut encoding_opts = state.default_encoding.clone();
    if let Some(codec) = params.get("codec") {
        encoding_opts.codec = codec.clone();
    }
    if let Some(quality) = params.get("quality").and_then(|v| v.parse().ok()) {
        encoding_opts.quality = quality;
    }

    let response = ws.on_upgrade(move |mut socket| async move {
        log::info!("🖥️ WS UPGRADE 等待加密认证帧");

        let (session_state, mut rx_block, mut rx_status) =
            SessionState::new(encoding_opts);
        let mut session: Option<SessionHandle> = None;
        let mut sent_blocks: u64 = 0;
        let mut authenticated = false;

        loop {
            tokio::select! {
                msg = socket.recv() => {
                    match msg {
                        None | Some(Err(_)) | Some(Ok(axum::extract::ws::Message::Close(_))) => {
                            log::info!("🖥️ DISCONNECT (sent {})", sent_blocks); break;
                        }
                        Some(Ok(axum::extract::ws::Message::Text(txt))) => {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                                if v.get("type").and_then(|x| x.as_str()) == Some("auth") && !authenticated {
                                    let payload_b64 = v.get("payload").and_then(|x| x.as_str()).unwrap_or("");
                                    match base64::engine::general_purpose::STANDARD.decode(payload_b64)
                                        .map_err(|e| e.to_string())
                                        .and_then(|raw| state.crypto_key.decrypt(&raw))
                                        .and_then(|plain| serde_json::from_str::<serde_json::Value>(&plain).map_err(|e| e.to_string()))
                                    {
                                        Ok(creds) => {
                                            let host_s = creds.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                            let port_u = creds.get("port").and_then(|x| x.as_u64()).unwrap_or(3389) as u16;
                                            let user_s = creds.get("user").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                            let pass_s = creds.get("pass").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                            if host_s.is_empty() || user_s.is_empty() {
                                                let _ = socket.send(axum::extract::ws::Message::Text(
                                                    r#"{"type":"status","msg":"认证失败: host/user 为空"}"#.into())).await;
                                                break;
                                            }
                                            log::info!("🔐 凭据解密成功 (host={}, user={})", host_s, user_s);

                                            log::info!(
                                                "🎛️ 编码: {} quality={}",
                                                session_state.encoding_opts.codec,
                                                session_state.encoding_opts.quality
                                            );

                                            let cc = ConnectParams {
                                                host: host_s, port: port_u, user: user_s, pass: pass_s,
                                                width: w as u16, height: h as u16,
                                            };
                                            match rdp_session::start_session(cc, session_state.clone()).await {
                                                Ok(handle) => {
                                                    session = Some(handle);
                                                    authenticated = true;
                                                }
                                                Err(e) => {
                                                    log::error!("启动 IronRDP 失败: {}", e);
                                                    let msg = serde_json::json!({
                                                        "type": "error",
                                                        "msg": format!("RDP 启动失败: {e}")
                                                    }).to_string();
                                                    let _ = socket.send(axum::extract::ws::Message::Text(msg.into())).await;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            log::warn!("🔐 认证帧解密失败: {}", e);
                                            let msg = format!(r#"{{"type":"status","msg":"认证失败: {}"}}"#, e.replace('"', " "));
                                            let _ = socket.send(axum::extract::ws::Message::Text(msg.into())).await;
                                        }
                                    }
                                    continue;
                                }
                                if !authenticated {
                                    continue;
                                }
                                if v.get("type").and_then(|x| x.as_str()) == Some("ping") {
                                    let t = v.get("t").cloned();
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis() as u64).unwrap_or(0);
                                    let pong = serde_json::json!({"type":"pong","t":t,"ts":now_ms}).to_string();
                                    let _ = socket.send(axum::extract::ws::Message::Text(pong.into())).await;
                                    continue;
                                }
                            }
                            if let Err(e) = handle_input_json(session.as_ref(), &txt) {
                                log::warn!("input err: {}", e);
                            }
                        }
                        Some(Ok(axum::extract::ws::Message::Binary(_))) => {}
                        _ => {}
                    }
                }
                res = rx_block.recv(), if authenticated => {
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
                            if socket.send(axum::extract::ws::Message::Binary(payload.into())).await.is_err() { break; }
                            sent_blocks += block_count;
                        }
                        None => break,
                    }
                }
                Ok(status_msg) = rx_status.recv(), if authenticated => {
                    let is_error = serde_json::from_str::<serde_json::Value>(&status_msg)
                        .ok()
                        .and_then(|msg| msg.get("type").and_then(|kind| kind.as_str()).map(|kind| kind == "error"))
                        .unwrap_or(false);
                    if socket.send(axum::extract::ws::Message::Text(status_msg.into())).await.is_err() || is_error {
                        break;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
            }
        }
        if let Some(handle) = session {
            handle.stop().await;
            log::info!("🔌 IronRDP 会话已终止");
        }
    });
    response.into_response()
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

fn today_ok(date: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = now / 86400;
    let days: i64 = days as i64;
    let mut y = 1970i64;
    let mut d = days;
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
    let today = format!("{:04}{:02}{:02}", y, month, day);
    date == today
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

fn parse_cli() -> (String, String, u8) {
    let args: Vec<String> = std::env::args().collect();
    let mut listen = ":53389".to_string();
    let mut codec = "webp-lossless".to_string();
    let mut quality: u8 = 50;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-listen" | "--listen" => {
                if i + 1 < args.len() {
                    listen = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-codec" | "--codec" => {
                if i + 1 < args.len() {
                    codec = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-quality" | "--quality" if i + 1 < args.len() => {
                quality = args[i + 1].parse().unwrap_or(50);
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    (listen, codec, quality)
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let (listen, codec, quality) = parse_cli();
    let encoding_opts = EncodingOpts {
        codec: codec.clone(),
        quality,
    };

    let state = Arc::new(AppState {
        crypto_key: crypto::CryptoKey::generate(),
        default_encoding: encoding_opts.clone(),
    });

    fn today_str() -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let days_since_epoch = now / 86400;
        let mut y: i64 = 1970;
        let mut d = days_since_epoch as i64;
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
        today_str()
    );
    log::info!("   RDP: IronRDP (native Rust, no subprocess)");
    log::info!(
        "   编码: {} quality={} | 传输: WebSocket binary | Delta: ON",
        encoding_opts.codec,
        encoding_opts.quality
    );

    axum::serve(listener, app).await?;
    Ok(())
}
