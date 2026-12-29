use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use ironrdp_client::config::{ConfigBuilder, Destination};
use ironrdp_client::rdp::{RdpClient, RdpInputEvent, RdpOutputEvent};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use rayon::prelude::*;
use smallvec::SmallVec;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::protocol::{
    ByteReader, ServerEvent, StatusEvent, C2S_KEYDOWN, C2S_KEYUP, C2S_MOUSEDOWN, C2S_MOUSEMOVE,
    C2S_MOUSEUP, C2S_SPECIAL, C2S_TEXT, C2S_WHEEL, SPECIAL_CTRL_ALT_DEL, STATUS_DESKTOP_READY,
    STATUS_RDP_CONNECT_FAILED, STATUS_RDP_INIT_FAILED, STATUS_RDP_PANIC, STATUS_RDP_TERMINATED,
};
use crate::{
    best_encode, code_is_extended, code_to_scancode, EncodedBlock, EncodedFrame, EncodingOpts,
    SessionState,
};

const TILE: u32 = 64;
/// 合并脏块时单个矩形的最大边长（以图块数计），避免合并出过大的单张图片。
const MAX_MERGE_TILES: u32 = 8;
/// 增量帧攒帧窗口：把同一轮桌面刷新的多个 GraphicsUpdate 合成一帧下发，
/// 避免局域网下肉眼可见的逐块/分片刷新。约等于 60Hz 一帧的时长。
const COALESCE_WINDOW: Duration = Duration::from_millis(16);
/// 单个攒帧窗口内最多合并的更新数，防止持续高频更新时无限等待。
const MAX_COALESCE_UPDATES: usize = 8;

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
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                if thread.join().is_err() {
                    log::error!("IronRDP 会话线程异常退出");
                }
            })
            .await;
        }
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
    let panic_status_tx = state.status_tx.clone();
    let encoding_opts = state.encoding_opts.clone();

    let forward_task = tokio::spawn(async move {
        forward_frames(out_rx, block_tx, status_tx, encoding_opts).await;
    });

    let thread = std::thread::Builder::new()
        .name("ironrdp-session".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    log::error!("创建 IronRDP 运行时失败: {err}");
                    let _ = panic_status_tx.send(ServerEvent::Status(StatusEvent::new(
                        STATUS_RDP_INIT_FAILED,
                        err.to_string(),
                    )));
                    return;
                }
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rt.block_on(async move {
                    tokio::select! {
                        _ = run_client(client) => {}
                        _ = stop_rx => {
                            let _ = input_tx_for_stop.send(RdpInputEvent::Close);
                        }
                    }
                });
            }));
            if let Err(payload) = result {
                let detail = if let Some(text) = payload.downcast_ref::<&str>() {
                    (*text).to_string()
                } else if let Some(text) = payload.downcast_ref::<String>() {
                    text.clone()
                } else {
                    "unknown panic".to_string()
                };
                log::error!("IronRDP 会话线程 panic: {detail}");
                let _ = panic_status_tx.send(ServerEvent::Status(StatusEvent::new(
                    STATUS_RDP_PANIC,
                    detail,
                )));
            }
        })?;

    drop(forward_task);

    Ok(SessionHandle {
        input_tx,
        stop_tx,
        thread: Some(thread),
    })
}

type BlockTx = mpsc::Sender<EncodedFrame>;
type StatusTx = broadcast::Sender<ServerEvent>;

async fn forward_frames(
    mut out_rx: mpsc::Receiver<RdpOutputEvent>,
    block_tx: BlockTx,
    status_tx: StatusTx,
    encoding_opts: EncodingOpts,
) {
    let mut prev: Option<(u32, u32, Vec<u32>)> = None;
    let mut ready = false;
    let mut pending: Option<RdpOutputEvent> = None;

    loop {
        let event = match pending.take() {
            Some(event) => event,
            None => {
                let Some(event) = out_rx.recv().await else {
                    break;
                };
                event
            }
        };
        match event {
            RdpOutputEvent::Image {
                mut buffer,
                mut width,
                mut height,
            } => {
                // Image 携带完整帧缓冲：先排空已排队的旧帧，只保留最新一帧，
                // 避免密集更新时编码积压拖慢 IronRDP 会话和输入响应。
                let mut coalesced = 0usize;
                loop {
                    match out_rx.try_recv() {
                        Ok(RdpOutputEvent::Image {
                            buffer: newer,
                            width: nw,
                            height: nh,
                        }) => {
                            buffer = newer;
                            width = nw;
                            height = nh;
                            coalesced += 1;
                            if coalesced >= MAX_COALESCE_UPDATES {
                                break;
                            }
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let w = width.get() as u32;
                let h = height.get() as u32;
                if w == 0 || h == 0 {
                    continue;
                }

                if !ready {
                    ready = true;
                    let _ = status_tx.send(ServerEvent::Status(StatusEvent::new(
                        STATUS_DESKTOP_READY,
                        "",
                    )));
                }

                let size_changed = prev
                    .as_ref()
                    .is_none_or(|(pw, ph, p)| *pw != w || *ph != h || p.len() != buffer.len());
                if size_changed {
                    let _ = status_tx.send(ServerEvent::DesktopSize(w as u16, h as u16));
                } else if pending.is_none() {
                    // 增量帧再攒一个短窗口，把同一轮桌面刷新的多个 GraphicsUpdate
                    // 合成一帧下发，避免局域网下肉眼可见的图块逐块渲染。
                    let deadline = Instant::now() + COALESCE_WINDOW;
                    while coalesced < MAX_COALESCE_UPDATES {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(remaining, out_rx.recv()).await {
                            Ok(Some(RdpOutputEvent::Image {
                                buffer: newer,
                                width: nw,
                                height: nh,
                            })) => {
                                if nw != width || nh != height {
                                    pending = Some(RdpOutputEvent::Image {
                                        buffer: newer,
                                        width: nw,
                                        height: nh,
                                    });
                                    break;
                                }
                                buffer = newer;
                                coalesced += 1;
                            }
                            Ok(Some(other)) => {
                                pending = Some(other);
                                break;
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }

                let blocks_opts = encoding_opts.clone();
                let prev_taken = prev.take();
                let encoded = tokio::task::spawn_blocking(move || {
                    let blocks = diff_to_blocks(
                        buffer.as_slice(),
                        w,
                        h,
                        size_changed,
                        prev_taken.as_ref(),
                        &blocks_opts,
                    );
                    (blocks, (w, h, buffer))
                })
                .await;
                let (blocks, next_prev) = match encoded {
                    Ok(result) => result,
                    Err(err) => {
                        log::error!("帧编码任务失败，下一帧将整屏重绘: {err}");
                        prev = None;
                        continue;
                    }
                };
                prev = Some(next_prev);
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
            }
            RdpOutputEvent::ConnectionFailure(err) => {
                let chain = error_chain(&err);
                log::error!("❌ IronRDP 连接失败: {}", chain);
                let short = chain.split(" <- ").next().unwrap_or(&chain);
                let _ = status_tx.send(ServerEvent::Status(StatusEvent::new(
                    STATUS_RDP_CONNECT_FAILED,
                    short,
                )));
                break;
            }
            RdpOutputEvent::Terminated(reason) => {
                log::warn!("🔌 IronRDP 会话结束: {:?}", reason);
                let _ = status_tx.send(ServerEvent::Status(StatusEvent::new(
                    STATUS_RDP_TERMINATED,
                    format!("{reason:?}"),
                )));
                break;
            }
            RdpOutputEvent::PointerPosition { x, y } => {
                let _ = status_tx.send(ServerEvent::CursorPos(x, y));
            }
            RdpOutputEvent::PointerDefault => {
                let _ = status_tx.send(ServerEvent::CursorDefault);
            }
            RdpOutputEvent::PointerHidden => {
                let _ = status_tx.send(ServerEvent::CursorHidden);
            }
            RdpOutputEvent::PointerBitmap(pointer) => {
                let (width, height) = (pointer.width, pointer.height);
                let expected = usize::from(width) * usize::from(height) * 4;
                if width > 0 && height > 0 && pointer.bitmap_data.len() == expected {
                    let _ = status_tx.send(ServerEvent::CursorBitmap {
                        hotspot_x: pointer.hotspot_x,
                        hotspot_y: pointer.hotspot_y,
                        width,
                        height,
                        data: std::sync::Arc::new(pointer.bitmap_data.clone()),
                    });
                } else {
                    log::warn!(
                        "忽略异常光标位图: {}x{} len={}",
                        width,
                        height,
                        pointer.bitmap_data.len()
                    );
                }
            }
        }
    }
}

/// 返回图块内真正发生变化的像素边界 `[min_x, min_y, max_x, max_y]`（相对图块坐标，右/下开区间）。
/// 整行未变化时用切片比较快速跳过，避免逐像素扫描干净区域。
fn tile_dirty_bbox(
    cur: &[u32],
    old: &[u32],
    stride: u32,
    tx: u32,
    ty: u32,
    tw: u32,
    th: u32,
) -> Option<[u32; 4]> {
    let mut min_x = tw;
    let mut min_y = th;
    let mut max_x = 0;
    let mut max_y = 0;
    for y in ty..ty + th {
        let start = (y * stride + tx) as usize;
        let end = start + tw as usize;
        let cur_row = &cur[start..end];
        let old_row = &old[start..end];
        if cur_row == old_row {
            continue;
        }
        for (x, (&c, &o)) in cur_row.iter().zip(old_row.iter()).enumerate() {
            if c != o {
                let x = x as u32;
                let dy = y - ty;
                min_x = min_x.min(x);
                max_x = max_x.max(x + 1);
                min_y = min_y.min(dy);
                max_y = max_y.max(dy + 1);
            }
        }
    }
    (max_x > 0).then_some([min_x, min_y, max_x, max_y])
}

fn rect_rgba(cur: &[u32], stride: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
    for row in y..y + h {
        let base = (row * stride + x) as usize;
        for px in &cur[base..base + w as usize] {
            rgba.push(((px >> 16) & 0xFF) as u8);
            rgba.push(((px >> 8) & 0xFF) as u8);
            rgba.push((px & 0xFF) as u8);
            rgba.push(255);
        }
    }
    rgba
}

/// (x, y, w, h, RGBA 像素)
type RgbaRect = (u32, u32, u32, u32, Vec<u8>);

/// 常驻编码线程池，避免每帧重复创建/销毁线程。
fn encode_pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 6);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("rdp-encode-{index}"))
            .build()
            .expect("init encode thread pool")
    })
}

fn encode_rect(rect: RgbaRect, opts: &EncodingOpts) -> Option<EncodedBlock> {
    let (x, y, w, h, rgba) = rect;
    match best_encode(&rgba, w, h, opts) {
        Ok(mut block) => {
            block.x = x;
            block.y = y;
            Some(block)
        }
        Err(err) => {
            log::warn!("图块编码失败 ({x},{y} {w}x{h}): {err}");
            None
        }
    }
}

/// 面积较大且有多块时并行编码，避免视频/大面积刷新时单线程成为帧率瓶颈。
/// 按原始下标回填，保证输出图块顺序稳定。
fn encode_rects_parallel(rects: Vec<RgbaRect>, opts: &EncodingOpts) -> Vec<EncodedBlock> {
    let pixels: u64 = rects
        .iter()
        .map(|&(_, _, w, h, _)| u64::from(w) * u64::from(h))
        .sum();
    if rects.len() < 2 || pixels < 200_000 {
        return rects
            .into_iter()
            .filter_map(|rect| encode_rect(rect, opts))
            .collect();
    }
    let indexed: Vec<(usize, RgbaRect)> = rects.into_iter().enumerate().collect();
    let mut encoded: Vec<(usize, EncodedBlock)> = encode_pool().install(|| {
        indexed
            .into_par_iter()
            .filter_map(|(idx, rect)| encode_rect(rect, opts).map(|block| (idx, block)))
            .collect()
    });
    encoded.sort_unstable_by_key(|(idx, _)| *idx);
    encoded.into_iter().map(|(_, block)| block).collect()
}

/// 整屏首帧编码为单张图：编码器调用次数与浏览器解码次数最少，且压缩率最高。
/// 仅当桌面尺寸超过协议 u16 坐标上限时才退化为 64×64 分块。
fn full_frame_blocks(
    cur: &[u32],
    w: u32,
    h: u32,
    opts: &EncodingOpts,
    out: &mut Vec<EncodedBlock>,
) {
    if w <= u16::MAX as u32 && h <= u16::MAX as u32 {
        let rgba = rect_rgba(cur, w, 0, 0, w, h);
        if let Ok(mut block) = best_encode(&rgba, w, h, opts) {
            block.x = 0;
            block.y = 0;
            out.push(block);
        }
        return;
    }

    let mut rects = Vec::new();
    for ty in (0..h).step_by(TILE as usize) {
        for tx in (0..w).step_by(TILE as usize) {
            let tw = TILE.min(w - tx);
            let th = TILE.min(h - ty);
            rects.push((tx, ty, tw, th, rect_rgba(cur, w, tx, ty, tw, th)));
        }
    }
    out.extend(encode_rects_parallel(rects, opts));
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
        full_frame_blocks(cur, w, h, opts, &mut out);
        return out;
    }

    let Some((pw, ph, old)) = prev else {
        return out;
    };
    if *pw != w || *ph != h || old.len() != cur.len() {
        return out;
    }

    let cols = w.div_ceil(TILE);
    let rows = h.div_ceil(TILE);
    let mut bboxes = vec![[0u32; 4]; (cols * rows) as usize];
    let mut any_dirty = false;
    for ty in 0..rows {
        let y0 = ty * TILE;
        let th = TILE.min(h - y0);
        for tx in 0..cols {
            let x0 = tx * TILE;
            let tw = TILE.min(w - x0);
            if let Some(bbox) = tile_dirty_bbox(cur, old, w, x0, y0, tw, th) {
                bboxes[(ty * cols + tx) as usize] = bbox;
                any_dirty = true;
            }
        }
    }
    if !any_dirty {
        return out;
    }

    let is_dirty = |i: usize| bboxes[i][2] > 0;
    let mut covered = vec![false; bboxes.len()];
    let mut rects = Vec::new();
    for ty in 0..rows {
        for tx in 0..cols {
            let idx = (ty * cols + tx) as usize;
            if !is_dirty(idx) || covered[idx] {
                continue;
            }

            let mut mw = 1;
            while mw < MAX_MERGE_TILES && tx + mw < cols {
                let next = (ty * cols + tx + mw) as usize;
                if !is_dirty(next) || covered[next] {
                    break;
                }
                mw += 1;
            }
            let mut mh = 1;
            while mh < MAX_MERGE_TILES && ty + mh < rows {
                let row_ok = (tx..tx + mw).all(|x| {
                    let i = ((ty + mh) * cols + x) as usize;
                    is_dirty(i) && !covered[i]
                });
                if !row_ok {
                    break;
                }
                mh += 1;
            }

            // 合并组内只取真正变化像素的并集边界，避免把干净像素一并编码
            let mut x0 = u32::MAX;
            let mut y0 = u32::MAX;
            let mut x1 = 0u32;
            let mut y1 = 0u32;
            for y in ty..ty + mh {
                for x in tx..tx + mw {
                    let i = (y * cols + x) as usize;
                    covered[i] = true;
                    let b = bboxes[i];
                    x0 = x0.min(x * TILE + b[0]);
                    y0 = y0.min(y * TILE + b[1]);
                    x1 = x1.max(x * TILE + b[2]);
                    y1 = y1.max(y * TILE + b[3]);
                }
            }
            rects.push((
                x0,
                y0,
                x1 - x0,
                y1 - y0,
                rect_rgba(cur, w, x0, y0, x1 - x0, y1 - y0),
            ));
        }
    }
    encode_rects_parallel(rects, opts)
}

/// 解析客户端二进制输入帧并转发给 IronRDP。
pub fn binary_to_input(
    msg: &[u8],
    tx: &mpsc::UnboundedSender<RdpInputEvent>,
) -> Result<(), String> {
    let mut cur = ByteReader::new(msg);
    let tag = cur.u8()?;
    let mut events: SmallVec<[FastPathInputEvent; 2]> = SmallVec::new();

    match tag {
        C2S_MOUSEMOVE => {
            let x = cur.u16()?;
            let y = cur.u16()?;
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::MOVE,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            }));
        }
        C2S_MOUSEDOWN | C2S_MOUSEUP => {
            let button = cur.u8()?;
            let x = cur.u16()?;
            let y = cur.u16()?;
            let mut flags = match button {
                1 => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                2 => PointerFlags::RIGHT_BUTTON,
                _ => PointerFlags::LEFT_BUTTON,
            };
            if tag == C2S_MOUSEDOWN {
                flags |= PointerFlags::DOWN;
            }
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            }));
        }
        C2S_WHEEL => {
            let scroll = cur.i16()?;
            let x = cur.u16()?;
            let y = cur.u16()?;
            events.push(FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::VERTICAL_WHEEL,
                number_of_wheel_rotation_units: scroll,
                x_position: x,
                y_position: y,
            }));
        }
        C2S_KEYDOWN | C2S_KEYUP => {
            let unicode = cur.u16()?;
            let code_len = cur.u8()? as usize;
            let code = std::str::from_utf8(cur.bytes(code_len)?)
                .map_err(|e| format!("无效的按键 code: {e}"))?;
            let key_len = cur.u8()? as usize;
            let key = std::str::from_utf8(cur.bytes(key_len)?)
                .map_err(|e| format!("无效的按键 key: {e}"))?;
            let key_flags = if tag == C2S_KEYUP {
                KeyboardFlags::RELEASE
            } else {
                KeyboardFlags::empty()
            };
            if unicode > 0 {
                events.push(FastPathInputEvent::UnicodeKeyboardEvent(key_flags, unicode));
            } else {
                let sc = code_to_scancode(code);
                if sc > 0 && sc <= u8::MAX as u32 {
                    let mut scan_flags = key_flags;
                    if code_is_extended(code, key) {
                        scan_flags |= KeyboardFlags::EXTENDED;
                    }
                    events.push(FastPathInputEvent::KeyboardEvent(scan_flags, sc as u8));
                }
            }
        }
        C2S_SPECIAL => {
            let cmd = cur.u8()?;
            if cmd == SPECIAL_CTRL_ALT_DEL {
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
        C2S_TEXT => {
            let len = cur.u16()? as usize;
            let text =
                std::str::from_utf8(cur.bytes(len)?).map_err(|e| format!("无效的文本输入: {e}"))?;
            for ch in text.chars() {
                let cp = ch as u32;
                if (0x20..=0xFFFF).contains(&cp) && cp != 0x7F {
                    events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                        KeyboardFlags::empty(),
                        cp as u16,
                    ));
                    events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                        KeyboardFlags::RELEASE,
                        cp as u16,
                    ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Codec, BLOCK_CODEC_PNG};

    fn key_frame(tag: u8, unicode: u16, code: &str, key: &str) -> Vec<u8> {
        let mut msg = vec![tag];
        msg.extend_from_slice(&unicode.to_le_bytes());
        msg.push(code.len() as u8);
        msg.extend_from_slice(code.as_bytes());
        msg.push(key.len() as u8);
        msg.extend_from_slice(key.as_bytes());
        msg
    }

    fn mouse_frame(tag: u8, button: u8, x: u16, y: u16) -> Vec<u8> {
        let mut msg = vec![tag, button];
        msg.extend_from_slice(&x.to_le_bytes());
        msg.extend_from_slice(&y.to_le_bytes());
        msg
    }

    fn wheel_frame(delta: i16, x: u16, y: u16) -> Vec<u8> {
        let mut msg = vec![C2S_WHEEL];
        msg.extend_from_slice(&delta.to_le_bytes());
        msg.extend_from_slice(&x.to_le_bytes());
        msg.extend_from_slice(&y.to_le_bytes());
        msg
    }

    #[test]
    fn control_shortcut_uses_physical_scancodes() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        // 前端在 ctrl/alt/meta 组合下把 unicode 置 0，服务端按物理扫描码发送
        binary_to_input(&key_frame(C2S_KEYDOWN, 0, "KeyC", "c"), &tx).unwrap();
        binary_to_input(&key_frame(C2S_KEYUP, 0, "KeyC", "c"), &tx).unwrap();

        let Some(RdpInputEvent::FastPath(down)) = rx.try_recv().ok() else {
            panic!("expected keydown event");
        };
        assert!(matches!(
            down.as_slice(),
            [FastPathInputEvent::KeyboardEvent(flags, 0x2E)] if flags.is_empty()
        ));

        let Some(RdpInputEvent::FastPath(up)) = rx.try_recv().ok() else {
            panic!("expected keyup event");
        };
        assert!(matches!(
            up.as_slice(),
            [FastPathInputEvent::KeyboardEvent(flags, 0x2E)] if flags == &KeyboardFlags::RELEASE
        ));

        binary_to_input(&key_frame(C2S_KEYDOWN, 0, "KeyV", "v"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(paste)) = rx.try_recv().ok() else {
            panic!("expected Ctrl+V event");
        };
        assert!(matches!(
            paste.as_slice(),
            [FastPathInputEvent::KeyboardEvent(flags, 0x2F)] if flags.is_empty()
        ));
    }

    #[test]
    fn plain_text_keeps_unicode_input() {
        let (tx, mut rx) = mpsc::unbounded_channel();

        binary_to_input(&key_frame(C2S_KEYDOWN, 'a' as u16, "KeyA", "a"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected unicode input event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::UnicodeKeyboardEvent(flags, code)]
                if flags.is_empty() && *code == 'a' as u16
        ));

        binary_to_input(&key_frame(C2S_KEYDOWN, '@' as u16, "KeyQ", "@"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected AltGraph text input event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::UnicodeKeyboardEvent(flags, code)]
                if flags.is_empty() && *code == '@' as u16
        ));
    }

    #[test]
    fn navigation_keys_use_extended_scancodes() {
        let (tx, mut rx) = mpsc::unbounded_channel();

        for (code, key, scancode) in [
            ("ArrowUp", "ArrowUp", 0x48),
            ("Numpad8", "ArrowUp", 0x48),
            ("NumpadEnter", "Enter", 0x1C),
        ] {
            for (tag, expected_flags) in [
                (C2S_KEYDOWN, KeyboardFlags::EXTENDED),
                (C2S_KEYUP, KeyboardFlags::RELEASE | KeyboardFlags::EXTENDED),
            ] {
                binary_to_input(&key_frame(tag, 0, code, key), &tx).unwrap();
                let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
                    panic!("expected keyboard event for {code}");
                };
                assert!(matches!(
                    events.as_slice(),
                    [FastPathInputEvent::KeyboardEvent(flags, sc)]
                        if *flags == expected_flags && *sc == scancode
                ));
            }
        }
    }

    #[test]
    fn shifted_symbols_are_sent_as_unicode_input() {
        let (tx, mut rx) = mpsc::unbounded_channel();

        binary_to_input(&key_frame(C2S_KEYDOWN, '!' as u16, "Digit1", "!"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected shifted symbol input");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::UnicodeKeyboardEvent(flags, code)]
                if flags.is_empty() && *code == '!' as u16
        ));
    }

    #[test]
    fn text_frame_emits_unicode_events_for_each_character() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let text = "a中";
        let mut msg = vec![C2S_TEXT];
        msg.extend_from_slice(&(text.len() as u16).to_le_bytes());
        msg.extend_from_slice(text.as_bytes());

        binary_to_input(&msg, &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected text input events");
        };
        assert_eq!(events.len(), 4);
        assert!(matches!(
            events.as_slice(),
            [
                FastPathInputEvent::UnicodeKeyboardEvent(d0, 0x61),
                FastPathInputEvent::UnicodeKeyboardEvent(u0, 0x61),
                FastPathInputEvent::UnicodeKeyboardEvent(d1, 0x4E2D),
                FastPathInputEvent::UnicodeKeyboardEvent(u1, 0x4E2D),
            ] if d0.is_empty()
                && u0 == &KeyboardFlags::RELEASE
                && d1.is_empty()
                && u1 == &KeyboardFlags::RELEASE
        ));
    }

    #[test]
    fn special_frame_sends_ctrl_alt_del_sequence() {
        let (tx, mut rx) = mpsc::unbounded_channel();

        binary_to_input(&[C2S_SPECIAL, SPECIAL_CTRL_ALT_DEL], &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected cad events");
        };
        let codes: Vec<_> = events
            .iter()
            .map(|event| match event {
                FastPathInputEvent::KeyboardEvent(flags, sc) => {
                    (*sc, flags.contains(KeyboardFlags::RELEASE))
                }
                _ => panic!("unexpected event"),
            })
            .collect();
        assert_eq!(
            codes,
            [
                (0x1D, false),
                (0x38, false),
                (0x53, false),
                (0x53, true),
                (0x38, true),
                (0x1D, true),
            ]
        );
    }

    #[test]
    fn mouse_events_map_buttons_and_wheel() {
        let (tx, mut rx) = mpsc::unbounded_channel();

        binary_to_input(&mouse_frame(C2S_MOUSEDOWN, 2, 10, 20), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected mousedown event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::MouseEvent(pdu)]
                if pdu.flags == (PointerFlags::RIGHT_BUTTON | PointerFlags::DOWN)
                    && pdu.x_position == 10
                    && pdu.y_position == 20
        ));

        binary_to_input(&mouse_frame(C2S_MOUSEUP, 2, 10, 20), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected mouseup event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::MouseEvent(pdu)] if pdu.flags == PointerFlags::RIGHT_BUTTON
        ));

        binary_to_input(&wheel_frame(-1, 5, 6), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected wheel event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::MouseEvent(pdu)]
                if pdu.flags == PointerFlags::VERTICAL_WHEEL
                    && pdu.number_of_wheel_rotation_units == -1
                    && pdu.x_position == 5
                    && pdu.y_position == 6
        ));

        binary_to_input(&wheel_frame(i16::MIN, 0, 0), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected wheel event");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::MouseEvent(pdu)]
                if pdu.number_of_wheel_rotation_units == i16::MIN
        ));
    }

    fn hex(bytes: &str) -> Vec<u8> {
        (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn js_client_key_frames_match_server_parser() {
        // 由前端 buildKeyFrame 在 Node 中实际生成的帧
        let (tx, mut rx) = mpsc::unbounded_channel();

        binary_to_input(&hex("060000044b6579430163"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected Ctrl+C keydown");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::KeyboardEvent(flags, 0x2E)] if flags.is_empty()
        ));

        binary_to_input(&hex("066100044b6579410161"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected unicode a keydown");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::UnicodeKeyboardEvent(flags, 0x61)] if flags.is_empty()
        ));

        binary_to_input(&hex("070000074172726f775570074172726f775570"), &tx).unwrap();
        let Some(RdpInputEvent::FastPath(events)) = rx.try_recv().ok() else {
            panic!("expected ArrowUp keyup");
        };
        assert!(matches!(
            events.as_slice(),
            [FastPathInputEvent::KeyboardEvent(flags, 0x48)]
                if *flags == (KeyboardFlags::RELEASE | KeyboardFlags::EXTENDED)
        ));
    }

    #[test]
    fn truncated_or_unknown_frames_are_handled() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        assert!(binary_to_input(&[C2S_MOUSEMOVE, 1], &tx).is_err());
        binary_to_input(&[0x7F, 1, 2, 3], &tx).unwrap();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn diff_merges_tight_dirty_bounds_of_adjacent_tiles() {
        let width = 130;
        let height = 65;
        let previous = vec![0; (width * height) as usize];
        let mut current = previous.clone();
        current[0] = 1;
        current[64] = 1;
        current[(64 * width + 128) as usize] = 1;
        let opts = EncodingOpts {
            codec: Codec::Png,
            quality: 70,
        };

        let blocks = diff_to_blocks(
            &current,
            width,
            height,
            false,
            Some(&(width, height, previous)),
            &opts,
        );

        let positions: Vec<_> = blocks
            .iter()
            .map(|block| (block.x, block.y, block.w, block.h))
            .collect();
        assert_eq!(positions, [(0, 0, 65, 1), (128, 64, 1, 1)]);
    }

    #[test]
    fn diff_encodes_only_changed_pixels_within_a_tile() {
        let width = 130;
        let height = 65;
        let previous = vec![0; (width * height) as usize];
        let mut current = previous.clone();
        current[(30 * width + 40) as usize] = 1;
        current[(31 * width + 41) as usize] = 1;
        let opts = EncodingOpts {
            codec: Codec::Png,
            quality: 70,
        };

        let blocks = diff_to_blocks(
            &current,
            width,
            height,
            false,
            Some(&(width, height, previous)),
            &opts,
        );

        assert_eq!(
            blocks
                .iter()
                .map(|block| (block.x, block.y, block.w, block.h))
                .collect::<Vec<_>>(),
            [(40, 30, 2, 2)]
        );
    }

    #[test]
    fn merged_rectangles_are_capped_in_size() {
        let width = 64 * 10;
        let height = 64;
        let previous = vec![0; (width * height) as usize];
        let current = vec![1; (width * height) as usize];
        let opts = EncodingOpts {
            codec: Codec::Png,
            quality: 70,
        };

        let blocks = diff_to_blocks(
            &current,
            width,
            height,
            false,
            Some(&(width, height, previous)),
            &opts,
        );

        assert_eq!(
            blocks
                .iter()
                .map(|block| (block.x, block.y, block.w, block.h))
                .collect::<Vec<_>>(),
            [(0, 0, 512, 64), (512, 0, 128, 64)]
        );
    }

    #[tokio::test]
    async fn forward_frames_coalesces_burst_updates_into_one_frame() {
        use std::num::NonZeroU16;
        use tokio::time::timeout;

        let opts = EncodingOpts {
            codec: Codec::Webp,
            quality: 70,
        };
        let (state, mut rx_block, _rx_status) = SessionState::new(opts.clone());
        let (tx, rx) = mpsc::channel::<RdpOutputEvent>(16);
        let forward = tokio::spawn(forward_frames(
            rx,
            state.block_tx.clone(),
            state.status_tx.clone(),
            opts.clone(),
        ));
        let width = NonZeroU16::new(4).unwrap();
        let height = NonZeroU16::new(4).unwrap();

        tx.send(RdpOutputEvent::Image {
            buffer: vec![0; 16],
            width,
            height,
        })
        .await
        .unwrap();
        let first = timeout(Duration::from_secs(2), rx_block.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((first.width, first.height), (4, 4));

        for pixel in [1u32, 2, 3] {
            tx.send(RdpOutputEvent::Image {
                buffer: vec![pixel; 16],
                width,
                height,
            })
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }

        let merged = timeout(Duration::from_secs(2), rx_block.recv())
            .await
            .unwrap()
            .unwrap();
        let mut rgba = Vec::new();
        for _ in 0..16 {
            rgba.extend_from_slice(&[0, 0, 3, 255]);
        }
        let expected = best_encode(&rgba, 4, 4, &opts).unwrap();
        assert_eq!(merged.blocks.len(), 1);
        assert_eq!(merged.blocks[0].data, expected.data);
        assert!(timeout(Duration::from_millis(60), rx_block.recv())
            .await
            .is_err());

        drop(tx);
        let _ = timeout(Duration::from_secs(2), forward).await;
    }

    #[test]
    fn parallel_encoding_preserves_block_order_and_content() {
        let w = 512u32;
        let h = 512u32;
        let mut cur = vec![0u32; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                cur[(y * w + x) as usize] = if y < 256 { 1 } else { 2 };
            }
        }
        let opts = EncodingOpts {
            codec: Codec::Png,
            quality: 70,
        };
        let rgba1 = rect_rgba(&cur, w, 0, 0, 512, 256);
        let rgba2 = rect_rgba(&cur, w, 0, 256, 512, 256);
        let blocks = encode_rects_parallel(
            vec![
                (0, 0, 512, 256, rgba1.clone()),
                (0, 256, 512, 256, rgba2.clone()),
            ],
            &opts,
        );

        assert_eq!(blocks.len(), 2);
        assert_eq!(
            (blocks[0].x, blocks[0].y, blocks[0].w, blocks[0].h),
            (0, 0, 512, 256)
        );
        assert_eq!(
            (blocks[1].x, blocks[1].y, blocks[1].w, blocks[1].h),
            (0, 256, 512, 256)
        );
        assert_eq!(
            blocks[0].data,
            best_encode(&rgba1, 512, 256, &opts).unwrap().data
        );
        assert_eq!(
            blocks[1].data,
            best_encode(&rgba2, 512, 256, &opts).unwrap().data
        );
    }

    #[test]
    fn full_frame_is_encoded_as_single_block() {
        let width = 130;
        let height = 65;
        let current = vec![0; (width * height) as usize];
        let opts = EncodingOpts {
            codec: Codec::Png,
            quality: 70,
        };

        let blocks = diff_to_blocks(&current, width, height, true, None, &opts);

        assert_eq!(
            blocks
                .iter()
                .map(|block| (block.x, block.y, block.w, block.h, block.codec))
                .collect::<Vec<_>>(),
            [(0, 0, 130, 65, BLOCK_CODEC_PNG)]
        );
    }

    #[tokio::test]
    async fn forward_frames_forwards_pointer_events() {
        let opts = EncodingOpts {
            codec: Codec::Webp,
            quality: 70,
        };
        let (state, _rx_block, mut rx_status) = SessionState::new(opts.clone());
        let (tx, rx) = mpsc::channel::<RdpOutputEvent>(16);
        let forward = tokio::spawn(forward_frames(
            rx,
            state.block_tx.clone(),
            state.status_tx.clone(),
            opts,
        ));

        tx.send(RdpOutputEvent::PointerPosition { x: 12, y: 34 })
            .await
            .unwrap();
        tx.send(RdpOutputEvent::PointerDefault).await.unwrap();
        tx.send(RdpOutputEvent::PointerHidden).await.unwrap();

        let mut position = None;
        let mut saw_default = false;
        let mut saw_hidden = false;
        for _ in 0..3 {
            let event = tokio::time::timeout(Duration::from_secs(2), rx_status.recv())
                .await
                .unwrap()
                .unwrap();
            match event {
                ServerEvent::CursorPos(x, y) => position = Some((x, y)),
                ServerEvent::CursorDefault => saw_default = true,
                ServerEvent::CursorHidden => saw_hidden = true,
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!(position, Some((12, 34)));
        assert!(saw_default);
        assert!(saw_hidden);

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), forward).await;
    }
}
