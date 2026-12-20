use std::sync::Arc;

use anyhow::Result;
use ironrdp_client::config::{ConfigBuilder, Destination};
use ironrdp_client::rdp::{RdpClient, RdpInputEvent, RdpOutputEvent};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use smallvec::SmallVec;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::{
    best_encode, code_to_scancode, EncodedBlock, EncodedFrame, EncodingOpts, SessionState,
};

const TILE: u32 = 128;

#[derive(Clone)]
pub struct ConnectParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub width: u16,
    pub height: u16,
}

pub struct SessionHandle {
    input_tx: mpsc::UnboundedSender<RdpInputEvent>,
    stop_tx: oneshot::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SessionHandle {
    pub fn input_sender(&self) -> mpsc::UnboundedSender<RdpInputEvent> {
        self.input_tx.clone()
    }

    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(());
        self.thread.take();
    }
}

fn split_user(user: &str) -> (Option<&str>, &str) {
    if let Some((domain, name)) = user.split_once('\\') {
        if !domain.is_empty() && !name.is_empty() {
            return (Some(domain), name);
        }
    }
    if let Some((name, domain)) = user.split_once('@') {
        if !name.is_empty() && !domain.is_empty() {
            return (Some(domain), name);
        }
    }
    (None, user)
}

fn error_chain<E: std::error::Error + 'static>(err: &E) -> String {
    let mut parts = vec![format!("{}", err)];
    let mut cur: &(dyn std::error::Error + 'static) = err;
    while let Some(src) = cur.source() {
        parts.push(format!("{}", src));
        cur = src;
    }
    parts.join(" <- ")
}

async fn run_client(client: RdpClient) {
    client.run().await;
}

pub async fn start_session(
    params: ConnectParams,
    state: Arc<SessionState>,
) -> Result<SessionHandle> {
    let destination = Destination::from_parts(&params.host, params.port);
    let (domain, username) = split_user(&params.user);

    let mut builder = ConfigBuilder::new()
        .with_destination(destination)
        .with_username(username)
        .with_password(&params.pass);
    if let Some(d) = domain {
        builder = builder.with_domain(d);
    }
    let config = builder
        .with_desktop_width(params.width)
        .with_desktop_height(params.height)
        .with_client_build(0x000A_0000)
        .with_client_dir("C:\\Windows\\System32")
        .with_client_name("rdp-web-gateway")
        .with_platform(MajorPlatformType::WINDOWS)
        .with_codecs(vec![])
        .build()?;

    let (out_tx, out_rx) = mpsc::channel::<RdpOutputEvent>(16);
    let client = RdpClient::new(config, out_tx);
    let input_tx = client.input_sender();
    let input_tx_for_stop = client.input_sender();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let block_tx = state.block_tx.clone();
    let status_tx = state.status_tx.clone();
    let encoding_opts = state.encoding_opts.clone();

    let forward_task = tokio::spawn(async move {
        forward_frames(out_rx, block_tx, status_tx, encoding_opts).await;
    });

    let thread = std::thread::Builder::new()
        .name("ironrdp-session".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build ironrdp runtime");
            rt.block_on(async move {
                tokio::select! {
                    _ = run_client(client) => {}
                    _ = stop_rx => {
                        let _ = input_tx_for_stop.send(RdpInputEvent::Close);
                    }
                }
            });
        })?;

    drop(forward_task);

    Ok(SessionHandle {
        input_tx,
        stop_tx,
        thread: Some(thread),
    })
}

type BlockTx = mpsc::Sender<EncodedFrame>;
type StatusTx = broadcast::Sender<String>;

async fn forward_frames(
    mut out_rx: mpsc::Receiver<RdpOutputEvent>,
    block_tx: BlockTx,
    status_tx: StatusTx,
    encoding_opts: EncodingOpts,
) {
    let mut prev: Option<(u32, u32, Vec<u32>)> = None;
    let mut ready = false;

    while let Some(event) = out_rx.recv().await {
        match event {
            RdpOutputEvent::Image {
                buffer,
                width,
                height,
            } => {
                let w = width.get() as u32;
                let h = height.get() as u32;
                if w == 0 || h == 0 {
                    continue;
                }

                if !ready {
                    ready = true;
                    let _ = status_tx.send(r#"{"type":"status","msg":"桌面已就绪"}"#.to_string());
                }

                let size_changed = prev
                    .as_ref()
                    .is_none_or(|(pw, ph, p)| *pw != w || *ph != h || p.len() != buffer.len());
                if size_changed {
                    let msg = format!(r#"{{"type":"desktop_size","w":{},"h":{}}}"#, w, h);
                    let _ = status_tx.send(msg);
                }

                let blocks = diff_to_blocks(
                    buffer.as_slice(),
                    w,
                    h,
                    size_changed,
                    prev.as_ref(),
                    &encoding_opts,
                );
                if !blocks.is_empty()
                    && block_tx
                        .send(EncodedFrame {
                            width: w,
                            height: h,
                            blocks,
                        })
                        .await
                        .is_err()
                {
                    break;
                }
                prev = Some((w, h, buffer));
            }
            RdpOutputEvent::ConnectionFailure(err) => {
                let chain = error_chain(&err);
                log::error!("❌ IronRDP 连接失败: {}", chain);
                let short = chain.split(" <- ").next().unwrap_or(&chain);
                let msg = serde_json::json!({
                    "type": "error",
                    "msg": format!("RDP 连接失败: {short}")
                })
                .to_string();
                let _ = status_tx.send(msg);
                break;
            }
            RdpOutputEvent::Terminated(reason) => {
                log::warn!("🔌 IronRDP 会话结束: {:?}", reason);
                let msg = serde_json::json!({
                    "type": "error",
                    "msg": format!("RDP 会话已断开: {reason:?}")
                })
                .to_string();
                let _ = status_tx.send(msg);
                break;
            }
            RdpOutputEvent::PointerPosition { .. }
            | RdpOutputEvent::PointerDefault
            | RdpOutputEvent::PointerHidden
            | RdpOutputEvent::PointerBitmap(_) => {}
        }
    }
}

fn diff_to_blocks(
    cur: &[u32],
    w: u32,
    h: u32,
    full: bool,
    prev: Option<&(u32, u32, Vec<u32>)>,
    opts: &EncodingOpts,
) -> Vec<EncodedBlock> {
    let mut out = Vec::new();

    if full {
        let rgba = pixels_to_rgba(cur);
        if let Ok(mut block) = best_encode(&rgba, w, h, opts) {
            block.x = 0;
            block.y = 0;
            out.push(block);
        }
        return out;
    }

    let Some((pw, ph, old)) = prev else {
        return out;
    };
    if *pw != w || *ph != h || old.len() != cur.len() {
        return out;
    }

    for ty in (0..h).step_by(TILE as usize) {
        for tx in (0..w).step_by(TILE as usize) {
            let tw = TILE.min(w - tx);
            let th = TILE.min(h - ty);
            let mut dirty = false;
            'scan: for y in ty..ty + th {
                let base = (y * w + tx) as usize;
                for x in 0..tw as usize {
                    if old[base + x] != cur[base + x] {
                        dirty = true;
                        break 'scan;
                    }
                }
            }
            if !dirty {
                continue;
            }

            let mut rgba = Vec::with_capacity((tw * th * 4) as usize);
            for y in ty..ty + th {
                let base = (y * w + tx) as usize;
                for x in 0..tw as usize {
                    let px = cur[base + x];
                    rgba.push(((px >> 16) & 0xFF) as u8);
                    rgba.push(((px >> 8) & 0xFF) as u8);
                    rgba.push((px & 0xFF) as u8);
                    rgba.push(255);
                }
            }
            if let Ok(mut block) = best_encode(&rgba, tw, th, opts) {
                block.x = tx;
                block.y = ty;
                out.push(block);
            }
        }
    }
    out
}

fn pixels_to_rgba(pixels: &[u32]) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(pixels.len() * 4);
    for &px in pixels {
        rgba.push(((px >> 16) & 0xFF) as u8);
        rgba.push(((px >> 8) & 0xFF) as u8);
        rgba.push((px & 0xFF) as u8);
        rgba.push(255);
    }
    rgba
}

pub fn json_to_input(txt: &str, tx: &mpsc::UnboundedSender<RdpInputEvent>) -> Result<(), String> {
    let msg: serde_json::Value = serde_json::from_str(txt).map_err(|e| e.to_string())?;
    let t = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let mut events: SmallVec<[FastPathInputEvent; 2]> = SmallVec::new();

    match t {
        "keydown" | "keyup" => {
            let flags = if t == "keyup" {
                KeyboardFlags::RELEASE
            } else {
                KeyboardFlags::empty()
            };
            let code = msg.get("code").and_then(|v| v.as_str()).unwrap_or("");
            let key = msg.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let sc_raw = msg.get("scancode").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let sc = if sc_raw > 0 {
                sc_raw
            } else {
                code_to_scancode(code)
            };
            let ch = key.chars().next().unwrap_or('\0');
            let unicode = if ch != '\0' && !ch.is_control() && key.chars().count() == 1 {
                ch as u32
            } else {
                0
            };

            if unicode > 0 && unicode <= u16::MAX as u32 {
                events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                    flags,
                    unicode as u16,
                ));
            } else if sc > 0 && sc <= u8::MAX as u32 {
                events.push(FastPathInputEvent::KeyboardEvent(flags, sc as u8));
            }
        }
        "mousemove" => {
            let x = msg.get("x").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let y = msg.get("y").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::MOVE,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            }));
        }
        "mousedown" | "mouseup" => {
            let down = t == "mousedown";
            let button = msg.get("button").and_then(|v| v.as_u64()).unwrap_or(0);
            let x = msg.get("x").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let y = msg.get("y").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let mut flags = match button {
                1 => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                2 => PointerFlags::RIGHT_BUTTON,
                _ => PointerFlags::LEFT_BUTTON,
            };
            if down {
                flags |= PointerFlags::DOWN;
            }
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            }));
        }
        "wheel" => {
            let scroll = msg.get("wheel").and_then(|v| v.as_i64()).unwrap_or(0) as i16;
            let x = msg.get("x").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let y = msg.get("y").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let flags = PointerFlags::VERTICAL_WHEEL;
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: scroll,
                x_position: x,
                y_position: y,
            }));
        }
        "special" => {
            let cmd = msg.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
            if matches!(cmd, "ctrraltdel" | "ctrlaltdel" | "cad") {
                for (sc, down) in [
                    (0x1D_u8, true),
                    (0x38, true),
                    (0x53, true),
                    (0x53, false),
                    (0x38, false),
                    (0x1D, false),
                ] {
                    let flags = if down {
                        KeyboardFlags::empty()
                    } else {
                        KeyboardFlags::RELEASE
                    };
                    events.push(FastPathInputEvent::KeyboardEvent(flags, sc));
                }
            }
        }
        _ => return Ok(()),
    }

    if events.is_empty() {
        return Ok(());
    }
    tx.send(RdpInputEvent::FastPath(events))
        .map_err(|e| e.to_string())
}
