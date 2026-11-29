//! 轻量 ECDSA P-256 签名与密钥派生基元（供 A2-Lite 端到端真 PFS 与节点密钥生成使用）。

use crate::protocol::fill_random;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// 生成新的 ECDSA P-256 密钥对：返回 `(32B 私钥标量, 65B 未压缩 SEC1 公钥 0x04||X||Y)`。
pub fn generate_p256_keypair() -> ([u8; 32], [u8; 65]) {
    loop {
        let mut raw = [0u8; 32];
        fill_random(&mut raw);
        if let Ok(sk) = SigningKey::from_bytes(&raw.into()) {
            let vk = VerifyingKey::from(&sk);
            let encoded = vk.to_sec1_point(false);
            let mut pk = [0u8; 65];
            pk.copy_from_slice(encoded.as_bytes());
            return (raw, pk);
        }
    }
}

/// 从 32 字节私钥派生 65 字节未压缩 SEC1 公钥。
pub fn pubkey_from_privkey(sk_bytes: &[u8; 32]) -> Result<[u8; 65], String> {
    let sk = SigningKey::from_bytes(sk_bytes.into())
        .map_err(|_| "invalid P-256 private key scalar".to_string())?;
    let vk = VerifyingKey::from(&sk);
    let encoded = vk.to_sec1_point(false);
    let mut pk = [0u8; 65];
    pk.copy_from_slice(encoded.as_bytes());
    Ok(pk)
}

/// 使用 P-256 私钥对 `SHA256(domain || canonical_bytes)` 生成固定 64 字节 `r||s` 签名。
#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn sign_p256(sk_bytes: &[u8; 32], domain: &[u8], canonical: &[u8]) -> Result<[u8; 64], String> {
    let sk = SigningKey::from_bytes(sk_bytes.into())
        .map_err(|_| "invalid P-256 signing key".to_string())?;
    let digest = domain_digest(domain, canonical);
    let sig: Signature = sk.sign(&digest);
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Ok(out)
}

/// 使用 65 字节未压缩 P-256 公钥验证固定 64 字节 `r||s` 签名。
#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
pub fn verify_p256(
    pk_bytes: &[u8; 65],
    domain: &[u8],
    canonical: &[u8],
    sig_bytes: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pk_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig_bytes) else {
        return false;
    };
    let digest = domain_digest(domain, canonical);
    vk.verify(&digest, &sig).is_ok()
}

#[cfg_attr(not(feature = "embedded-proxy"), allow(dead_code))]
fn domain_digest(domain: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(body);
    h.finalize().into()
}
