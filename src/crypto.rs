use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::Engine;
use rand::RngCore;

#[derive(Clone)]
pub struct CryptoKey(pub [u8; 32]);

impl CryptoKey {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        Self(key)
    }

    pub fn to_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<String, String> {
        if data.len() < 12 + 16 {
            return Err("密文太短".to_string());
        }
        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|e| format!("初始化 cipher: {e}"))?;
        let nonce_bytes: [u8; 12] = data[..12]
            .try_into()
            .map_err(|_| "nonce 长度错误".to_string())?;
        let nonce = aes_gcm::Nonce::from(nonce_bytes);
        let plaintext = cipher
            .decrypt(&nonce, &data[12..])
            .map_err(|_| "解密失败（密钥错误或数据被篡改）".to_string())?;
        String::from_utf8(plaintext).map_err(|e| format!("明文非 UTF-8: {e}"))
    }
}
