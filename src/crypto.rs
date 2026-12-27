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

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < 12 + 16 {
            return Err("密文太短".to_string());
        }
        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|e| format!("初始化 cipher: {e}"))?;
        let nonce_bytes: [u8; 12] = data[..12]
            .try_into()
            .map_err(|_| "nonce 长度错误".to_string())?;
        let nonce = aes_gcm::Nonce::from(nonce_bytes);
        cipher
            .decrypt(&nonce, &data[12..])
            .map_err(|_| "解密失败（密钥错误或数据被篡改）".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &str) -> Vec<u8> {
        let cleaned: String = bytes.chars().filter(|c| !c.is_whitespace()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decrypts_nist_aes_256_gcm_empty_plaintext_vector() {
        // 256 位全零密钥、12 字节全零 nonce、空明文、空 AAD 的标准 GCM 测试向量。
        let key = CryptoKey([0u8; 32]);
        let tag = hex("530f8afbc74536b9a963b4f1c4cb738b");
        let mut data = vec![0u8; 12];
        data.extend_from_slice(&tag);
        assert_eq!(key.decrypt(&data).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn decrypt_rejects_wrong_key_and_short_input() {
        let key = CryptoKey([0u8; 32]);
        let wrong = CryptoKey([1u8; 32]);
        let tag = hex("530f8afbc74536b9a963b4f1c4cb738b");
        let mut data = vec![0u8; 12];
        data.extend_from_slice(&tag);
        assert!(wrong.decrypt(&data).is_err());
        assert!(key.decrypt(&[0u8; 20]).is_err());
    }

    #[test]
    fn generated_keys_are_distinct_and_base64_encoded() {
        let first = CryptoKey::generate();
        let second = CryptoKey::generate();
        assert_ne!(first.0, second.0);
        assert_eq!(first.to_b64().len(), 44);
    }
}
