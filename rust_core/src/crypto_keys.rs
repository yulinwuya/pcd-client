//! Dual Ed25519 + FIPS 204 ML-DSA-65 device identity keys, key_id derivation,
//! and Zeroize-guarded signing/verification matching `wire_protocol_v1.md` §2.

use aws_lc_rs::constant_time;
use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65,
    ML_DSA_65_SIGNING,
};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_PUB_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizingBytes(pub Vec<u8>);

impl ZeroizingBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

pub struct GeneratedDeviceBundle {
    pub key_id: String,
    pub ed25519_seed: ZeroizingBytes,
    pub ed25519_pub: Vec<u8>,
    pub mldsa65_seed: ZeroizingBytes,
    pub mldsa65_pub: Vec<u8>,
}

/// Computes `hex_lower(SHA256("PCD-KEY-V1\x00" || ed25519_pub_32 || mldsa65_pub_1952)[0:16])`.
pub fn compute_key_id(ed25519_pub: &[u8], mldsa65_pub: &[u8]) -> Result<String, &'static str> {
    if ed25519_pub.len() != ED25519_PUB_LEN {
        return Err("ed25519_pub must be exactly 32 bytes");
    }
    if mldsa65_pub.len() != MLDSA65_PUB_LEN {
        return Err("mldsa65_pub must be exactly 1952 bytes");
    }
    let mut ctx = Context::new(&SHA256);
    ctx.update(b"PCD-KEY-V1\x00");
    ctx.update(ed25519_pub);
    ctx.update(mldsa65_pub);
    let digest = ctx.finish();
    Ok(hex::encode(&digest.as_ref()[..16]))
}

pub fn generate_device_bundle() -> Result<GeneratedDeviceBundle, String> {
    let rng = SystemRandom::new();
    let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    let mut ml_seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
    rng.fill(&mut *ed_seed)
        .map_err(|_| "CSPRNG failed for Ed25519 seed".to_string())?;
    rng.fill(&mut *ml_seed)
        .map_err(|_| "CSPRNG failed for ML-DSA-65 seed".to_string())?;

    let (key_id, ed_pub, ml_pub) = derive_from_seeds(&*ed_seed, &*ml_seed)?;
    Ok(GeneratedDeviceBundle {
        key_id,
        ed25519_seed: ZeroizingBytes(ed_seed.to_vec()),
        ed25519_pub: ed_pub,
        mldsa65_seed: ZeroizingBytes(ml_seed.to_vec()),
        mldsa65_pub: ml_pub,
    })
}

pub fn derive_from_seeds(
    ed25519_seed: &[u8],
    mldsa65_seed: &[u8],
) -> Result<(String, Vec<u8>, Vec<u8>), String> {
    if ed25519_seed.len() != ED25519_SEED_LEN {
        return Err("ed25519_seed must be exactly 32 bytes".to_string());
    }
    if mldsa65_seed.len() != MLDSA65_SEED_LEN {
        return Err("mldsa65_seed must be exactly 32 bytes".to_string());
    }
    let ed_kp = Ed25519KeyPair::from_seed_unchecked(ed25519_seed)
        .map_err(|_| "invalid Ed25519 seed".to_string())?;
    let ml_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, mldsa65_seed)
        .map_err(|_| "invalid ML-DSA-65 seed".to_string())?;

    let ed_pub = ed_kp.public_key().as_ref().to_vec();
    let ml_pub = ml_kp.public_key().as_ref().to_vec();
    let key_id = compute_key_id(&ed_pub, &ml_pub).map_err(|e| e.to_string())?;
    Ok((key_id, ed_pub, ml_pub))
}

pub fn decode_seed_b64(b64: &str, expected_len: usize, name: &str) -> Result<ZeroizingBytes, String> {
    let raw = Zeroizing::new(
        B64_STD
            .decode(b64.trim())
            .map_err(|_| format!("invalid base64 for {name}"))?,
    );
    if raw.len() != expected_len {
        return Err(format!("{name} must decode to exactly {expected_len} bytes"));
    }
    Ok(ZeroizingBytes(raw.to_vec()))
}

pub fn sign_client_challenge(
    ed25519_seed: &[u8],
    mldsa65_seed: &[u8],
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ed_kp = Ed25519KeyPair::from_seed_unchecked(ed25519_seed)
        .map_err(|_| "invalid Ed25519 seed".to_string())?;
    let ml_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, mldsa65_seed)
        .map_err(|_| "invalid ML-DSA-65 seed".to_string())?;

    let ed_sig = ed_kp.sign(message).as_ref().to_vec();
    if ed_sig.len() != ED25519_SIG_LEN {
        return Err("unexpected Ed25519 signature length".to_string());
    }
    let mut ml_sig = vec![0u8; MLDSA65_SIG_LEN];
    let sig_len = ml_kp
        .sign(message, &mut ml_sig)
        .map_err(|_| "ML-DSA-65 signing failed".to_string())?;
    if sig_len != MLDSA65_SIG_LEN {
        return Err("unexpected ML-DSA-65 signature length".to_string());
    }
    Ok((ed_sig, ml_sig))
}

pub fn verify_server_mldsa65(
    server_pub: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    if server_pub.len() != MLDSA65_PUB_LEN {
        return Err("server_mldsa65_pub must be 1952 bytes");
    }
    if signature.len() != MLDSA65_SIG_LEN {
        return Err("server_mldsa65_sig must be 3309 bytes");
    }
    let pk = UnparsedPublicKey::new(&ML_DSA_65, server_pub);
    pk.verify(message, signature)
        .map_err(|_| "server ML-DSA-65 signature verification failed")
}

#[allow(dead_code)]
pub fn verify_ed25519(pub_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    if pub_key.len() != ED25519_PUB_LEN {
        return Err("ed25519_pub must be 32 bytes");
    }
    if signature.len() != ED25519_SIG_LEN {
        return Err("ed25519_sig must be 64 bytes");
    }
    let pk = UnparsedPublicKey::new(&ED25519, pub_key);
    pk.verify(message, signature)
        .map_err(|_| "Ed25519 signature verification failed")
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn parse_hex32_strict(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("expected 64-character hex SHA-256 fingerprint");
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA-256 fingerprint contains non-hex characters");
    }
    let decoded = Zeroizing::new(
        hex::decode(trimmed).map_err(|_| "invalid hex SHA-256 fingerprint")?,
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn random_bytes_32() -> Result<[u8; 32], &'static str> {
    let rng = SystemRandom::new();
    let mut out = [0u8; 32];
    rng.fill(&mut out).map_err(|_| "CSPRNG fill failed")?;
    Ok(out)
}
