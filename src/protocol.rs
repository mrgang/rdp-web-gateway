use std::io::{Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::crypto::CryptoKey;

/// 客户端 -> 服务端消息类型（单字节标签）。
pub(crate) const C2S_AUTH: u8 = 0x01;
pub(crate) const C2S_MOUSEMOVE: u8 = 0x02;
pub(crate) const C2S_MOUSEDOWN: u8 = 0x03;
pub(crate) const C2S_MOUSEUP: u8 = 0x04;
pub(crate) const C2S_WHEEL: u8 = 0x05;
pub(crate) const C2S_KEYDOWN: u8 = 0x06;
pub(crate) const C2S_KEYUP: u8 = 0x07;
pub(crate) const C2S_SPECIAL: u8 = 0x08;
pub(crate) const C2S_PING: u8 = 0x09;
pub(crate) const C2S_TEXT: u8 = 0x0A;

/// 服务端 -> 客户端消息类型（单字节标签）。
pub(crate) const S2C_FRAME: u8 = 0x01;
pub(crate) const S2C_STATUS: u8 = 0x02;
pub(crate) const S2C_DESKTOP_SIZE: u8 = 0x03;
pub(crate) const S2C_PONG: u8 = 0x04;

/// 认证帧标志位。
pub(crate) const AUTH_FLAG_COMPRESSED: u8 = 0x01;
/// 客户端声明支持 raw deflate 解压，服务端可据此压缩响应文本。
pub(crate) const AUTH_FLAG_CAN_INFLATE: u8 = 0x02;
pub(crate) const AUTH_VERSION: u8 = 1;

/// 特殊指令。
pub(crate) const SPECIAL_CTRL_ALT_DEL: u8 = 1;

/// 图块编码 ID（帧内使用）。
pub(crate) const BLOCK_CODEC_WEBP: u8 = 1;
pub(crate) const BLOCK_CODEC_PNG: u8 = 2;
pub(crate) const BLOCK_CODEC_JPEG: u8 = 3;

/// 状态码：0x10 及以上视为错误，客户端收到后会断开。
pub(crate) const STATUS_DESKTOP_READY: u8 = 0x01;
pub(crate) const STATUS_RDP_CONNECT_FAILED: u8 = 0x10;
pub(crate) const STATUS_RDP_TERMINATED: u8 = 0x11;
pub(crate) const STATUS_RDP_PANIC: u8 = 0x12;
pub(crate) const STATUS_RDP_INIT_FAILED: u8 = 0x13;
pub(crate) const STATUS_AUTH_MISSING: u8 = 0x14;
pub(crate) const STATUS_AUTH_DECRYPT_FAILED: u8 = 0x15;
pub(crate) const STATUS_RDP_START_FAILED: u8 = 0x16;

/// 文本载荷达到该字节数才尝试压缩，避免小消息因压缩头反而变大。
const COMPRESS_THRESHOLD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Codec {
    WebpLossless,
    Webp,
    Jpeg,
    Png,
}

impl Codec {
    pub(crate) fn from_cli(value: &str) -> Option<Self> {
        match value {
            "webp-lossless" => Some(Self::WebpLossless),
            "webp" => Some(Self::Webp),
            "jpeg" => Some(Self::Jpeg),
            "png" => Some(Self::Png),
            _ => None,
        }
    }

    pub(crate) fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::WebpLossless),
            2 => Some(Self::Webp),
            3 => Some(Self::Jpeg),
            4 => Some(Self::Png),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::WebpLossless => "webp-lossless",
            Self::Webp => "webp",
            Self::Jpeg => "jpeg",
            Self::Png => "png",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StatusEvent {
    pub(crate) code: u8,
    pub(crate) detail: String,
}

impl StatusEvent {
    pub(crate) fn new(code: u8, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// 会话线程通过广播通道发给 WebSocket 层的事件。
#[derive(Clone, Debug)]
pub(crate) enum ServerEvent {
    Status(StatusEvent),
    DesktopSize(u16, u16),
}

pub(crate) fn is_error_status(code: u8) -> bool {
    code >= 0x10
}

pub(crate) struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub(crate) fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "消息数据不完整".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, String> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn i16(&mut self) -> Result<i16, String> {
        let bytes = self.bytes(2)?;
        Ok(i16::from_le_bytes([bytes[0], bytes[1]]))
    }

    #[cfg(test)]
    pub(crate) fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "消息长度溢出".to_string())?;
        if end > self.data.len() {
            return Err("消息数据不完整".to_string());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn string(&mut self) -> Result<String, String> {
        let len = self.u16()? as usize;
        let bytes = self.bytes(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|e| format!("无效的 UTF-8 文本: {e}"))
    }
}

pub(crate) fn inflate_raw(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    DeflateDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| format!("解压失败: {e}"))?;
    Ok(out)
}

/// 将文本编码为 (flags, bytes)；允许压缩且确有收益时用 raw deflate。
pub(crate) fn encode_text(raw: &[u8], allow_compress: bool) -> (u8, Vec<u8>) {
    if allow_compress && raw.len() >= COMPRESS_THRESHOLD {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        if encoder.write_all(raw).is_ok() {
            if let Ok(compressed) = encoder.finish() {
                if compressed.len() + 8 < raw.len() {
                    return (1, compressed);
                }
            }
        }
    }
    (0, raw.to_vec())
}

#[cfg(test)]
pub(crate) fn decode_text(flags: u8, data: &[u8]) -> Result<Vec<u8>, String> {
    if flags & 1 == 0 {
        Ok(data.to_vec())
    } else {
        inflate_raw(data)
    }
}

/// STATUS: [tag][code][flags][len u32][detail bytes]
pub(crate) fn encode_status(code: u8, detail: &str, allow_compress: bool) -> Vec<u8> {
    let (flags, bytes) = encode_text(detail.as_bytes(), allow_compress);
    let mut out = Vec::with_capacity(7 + bytes.len());
    out.push(S2C_STATUS);
    out.push(code);
    out.push(flags);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&bytes);
    out
}

#[cfg(test)]
pub(crate) fn decode_status(message: &[u8]) -> Result<(u8, u8, String), String> {
    let mut cur = ByteReader::new(message);
    if cur.u8()? != S2C_STATUS {
        return Err("不是状态消息".to_string());
    }
    let code = cur.u8()?;
    let flags = cur.u8()?;
    let len = cur.u32()? as usize;
    let detail = decode_text(flags, cur.bytes(len)?)?;
    let detail = String::from_utf8(detail).map_err(|e| format!("状态文本非 UTF-8: {e}"))?;
    Ok((code, flags, detail))
}

/// PONG: [tag][t u32]
pub(crate) fn encode_pong(t: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = S2C_PONG;
    out[1..].copy_from_slice(&t.to_le_bytes());
    out
}

/// DESKTOP_SIZE: [tag][width u16][height u16]
pub(crate) fn encode_desktop_size(width: u16, height: u16) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = S2C_DESKTOP_SIZE;
    out[1..3].copy_from_slice(&width.to_le_bytes());
    out[3..5].copy_from_slice(&height.to_le_bytes());
    out
}

#[derive(Debug)]
pub(crate) struct AuthParams {
    pub(crate) width: u16,
    pub(crate) height: u16,
    /// `None` 表示使用服务端默认编码。
    pub(crate) codec: Option<Codec>,
    /// `0` 表示使用服务端默认质量。
    pub(crate) quality: u8,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
}

/// 解析认证消息体（不含首字节标签）：[flags u8][nonce 12][ciphertext][tag 16]
pub(crate) fn parse_auth_message(
    body: &[u8],
    key: &CryptoKey,
) -> Result<(AuthParams, bool), String> {
    let flags = *body.first().ok_or_else(|| "认证帧缺少标志位".to_string())?;
    let plain = key.decrypt(&body[1..])?;
    let raw = if flags & AUTH_FLAG_COMPRESSED != 0 {
        inflate_raw(&plain)?
    } else {
        plain
    };
    let params = parse_auth_plain(&raw)?;
    Ok((params, flags & AUTH_FLAG_CAN_INFLATE != 0))
}

/// 认证明文（版本 1）：
/// [version u8][width u16][height u16][codec u8][quality u8]
/// [host_len u16][host][port u16][user_len u16][user][pass_len u16][pass]
pub(crate) fn parse_auth_plain(raw: &[u8]) -> Result<AuthParams, String> {
    let mut cur = ByteReader::new(raw);
    let version = cur.u8()?;
    if version != AUTH_VERSION {
        return Err(format!("不支持的认证版本: {version}"));
    }
    let width = cur.u16()?;
    let height = cur.u16()?;
    let codec_id = cur.u8()?;
    let codec = if codec_id == 0 {
        None
    } else {
        Some(Codec::from_wire(codec_id).ok_or_else(|| format!("不支持的编码 ID: {codec_id}"))?)
    };
    let quality = cur.u8()?;
    let host = cur.string()?;
    let port = cur.u16()?;
    let user = cur.string()?;
    let pass = cur.string()?;
    if !cur.is_empty() {
        return Err("认证明文存在多余数据".to_string());
    }
    Ok(AuthParams {
        width,
        height,
        codec,
        quality,
        host,
        port,
        user,
        pass,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_string(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
    }

    fn auth_plain(params: &AuthParams) -> Vec<u8> {
        let mut out = vec![AUTH_VERSION];
        out.extend_from_slice(&params.width.to_le_bytes());
        out.extend_from_slice(&params.height.to_le_bytes());
        out.push(match params.codec {
            Some(Codec::WebpLossless) => 1,
            Some(Codec::Webp) => 2,
            Some(Codec::Jpeg) => 3,
            Some(Codec::Png) => 4,
            None => 0,
        });
        out.push(params.quality);
        push_string(&mut out, &params.host);
        out.extend_from_slice(&params.port.to_le_bytes());
        push_string(&mut out, &params.user);
        push_string(&mut out, &params.pass);
        out
    }

    fn encrypt(key: &[u8; 32], nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let ciphertext = cipher.encrypt(&Nonce::from(*nonce), plain).unwrap();
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        out
    }

    fn sample_params() -> AuthParams {
        AuthParams {
            width: 1920,
            height: 1080,
            codec: Some(Codec::Webp),
            quality: 70,
            host: "192.168.1.10".to_string(),
            port: 3389,
            user: "DOMAIN\\alice".to_string(),
            pass: "secret".to_string(),
        }
    }

    #[test]
    fn auth_message_round_trips_compact_plaintext() {
        let key = CryptoKey([7u8; 32]);
        let params = sample_params();
        let plain = auth_plain(&params);
        let mut body = vec![AUTH_FLAG_CAN_INFLATE];
        body.extend_from_slice(&encrypt(&key.0, &[3u8; 12], &plain));

        let (parsed, can_inflate) = parse_auth_message(&body, &key).unwrap();
        assert!(can_inflate);
        assert_eq!(parsed.width, 1920);
        assert_eq!(parsed.height, 1080);
        assert_eq!(parsed.codec, Some(Codec::Webp));
        assert_eq!(parsed.quality, 70);
        assert_eq!(parsed.host, "192.168.1.10");
        assert_eq!(parsed.port, 3389);
        assert_eq!(parsed.user, "DOMAIN\\alice");
        assert_eq!(parsed.pass, "secret");
    }

    #[test]
    fn auth_message_supports_compressed_plaintext() {
        let key = CryptoKey([9u8; 32]);
        let mut params = sample_params();
        params.host = "very-long-host-name.internal.example.com".to_string();
        params.pass = "p@ssw0rd-".repeat(12);
        let plain = auth_plain(&params);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&plain).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut body = vec![AUTH_FLAG_COMPRESSED];
        body.extend_from_slice(&encrypt(&key.0, &[5u8; 12], &compressed));

        let (parsed, can_inflate) = parse_auth_message(&body, &key).unwrap();
        assert!(!can_inflate);
        assert_eq!(parsed.host, params.host);
        assert_eq!(parsed.pass, params.pass);
    }

    #[test]
    fn auth_plain_rejects_bad_version_and_trailing_bytes() {
        let mut plain = auth_plain(&sample_params());
        plain[0] = 9;
        assert!(parse_auth_plain(&plain).unwrap_err().contains("版本"));

        let mut trailing = auth_plain(&sample_params());
        trailing.push(0);
        assert!(parse_auth_plain(&trailing).unwrap_err().contains("多余"));

        let mut default_codec = sample_params();
        default_codec.codec = None;
        default_codec.quality = 0;
        let parsed = parse_auth_plain(&auth_plain(&default_codec)).unwrap();
        assert_eq!(parsed.codec, None);
        assert_eq!(parsed.quality, 0);
    }

    #[test]
    fn status_messages_compress_only_when_worthwhile() {
        let short = encode_status(STATUS_RDP_CONNECT_FAILED, "超时", true);
        let (code, flags, detail) = decode_status(&short).unwrap();
        assert_eq!(code, STATUS_RDP_CONNECT_FAILED);
        assert_eq!(flags, 0);
        assert_eq!(detail, "超时");

        let long_detail =
            "RDP 连接失败: 目标主机在协商安全协议时返回了无法识别的响应，请检查网络与凭据配置。"
                .repeat(4);
        let compressed = encode_status(STATUS_RDP_CONNECT_FAILED, &long_detail, true);
        assert!(compressed.len() < long_detail.len() + 7);
        let (code, flags, detail) = decode_status(&compressed).unwrap();
        assert_eq!(code, STATUS_RDP_CONNECT_FAILED);
        assert_eq!(flags, 1);
        assert_eq!(detail, long_detail);

        let uncompressed = encode_status(STATUS_RDP_CONNECT_FAILED, &long_detail, false);
        let (_, flags, detail) = decode_status(&uncompressed).unwrap();
        assert_eq!(flags, 0);
        assert_eq!(detail, long_detail);
    }

    #[test]
    fn fixed_size_messages_match_layout() {
        assert_eq!(encode_pong(0x1122_3344), [S2C_PONG, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(
            encode_desktop_size(1920, 1080),
            [S2C_DESKTOP_SIZE, 0x80, 0x07, 0x38, 0x04]
        );
    }

    #[test]
    fn js_client_auth_frame_parses() {
        // 由前端 buildAuthFrame 在 Node 中实际生成的帧：密钥 32 字节 0x07、nonce 全 0
        let frame = hex(
            "01020000000000000000000000006058a38aff904de4e136b656ea4a7d9693de87c843e1a6571651cf850ea0543a8ca52037e6f46b8da1d98a1aec8225536a4258bff9c96e17efc9e9a559",
        );
        assert_eq!(frame[0], C2S_AUTH);
        let (parsed, can_inflate) = parse_auth_message(&frame[1..], &CryptoKey([7u8; 32])).unwrap();
        assert!(can_inflate);
        assert_eq!(parsed.width, 1920);
        assert_eq!(parsed.height, 1080);
        assert_eq!(parsed.codec, Some(Codec::Webp));
        assert_eq!(parsed.quality, 70);
        assert_eq!(parsed.host, "192.168.1.10");
        assert_eq!(parsed.port, 3389);
        assert_eq!(parsed.user, "DOMAIN\\alice");
        assert_eq!(parsed.pass, "secret");
    }

    fn hex(bytes: &str) -> Vec<u8> {
        (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn codec_maps_cli_and_wire_values() {
        for (name, wire) in [("webp-lossless", 1), ("webp", 2), ("jpeg", 3), ("png", 4)] {
            let codec = Codec::from_cli(name).unwrap();
            assert_eq!(codec.as_str(), name);
            assert_eq!(Codec::from_wire(wire), Some(codec));
        }
        assert!(Codec::from_cli("gif").is_none());
        assert!(Codec::from_wire(9).is_none());
    }
}
