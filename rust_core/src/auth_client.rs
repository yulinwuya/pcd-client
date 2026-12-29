//! Mutual post-quantum challenge authentication strictly aligned byte-for-byte
//! with `wire_protocol_v1.md` §2.

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto_keys::{
    constant_time_eq_32, derive_from_seeds, parse_hex32_strict, random_bytes_32, sha256_bytes,
    sign_client_challenge, verify_server_mldsa65, MLDSA65_PUB_LEN, MLDSA65_SIG_LEN,
};
use crate::http1_client::send_http1_request;

#[derive(Serialize)]
struct ChallengeRequest<'a> {
    key_id: &'a str,
    client_nonce: String,
}

#[derive(Deserialize)]
struct ChallengeResponse {
    challenge_id: String,
    server_nonce: String,
    server_spki_sha256: String,
    server_mldsa65_pub: String,
    server_mldsa65_sig: String,
    expires_unix_ms: i64,
}

#[derive(Serialize)]
struct VerifyRequest<'a> {
    challenge_id: &'a str,
    key_id: &'a str,
    ed25519_sig: String,
    mldsa65_sig: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct VerifyResponse {
    session_token: String,
    key_id: String,
    key_label: String,
    expires_unix_ms: i64,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AuthSessionInfo {
    pub session_token: String,
    pub key_id: String,
    pub key_label: Option<String>,
    pub expires_unix_ms: Option<i64>,
    pub session_reused: bool,
    pub server_mldsa65_sha256: String,
    pub server_mldsa65_tofu: bool,
}

#[derive(Debug)]
pub struct AuthError {
    pub code: &'static str,
    pub message: String,
    pub http_status: Option<u16>,
}

/// Executes `POST /drive/v1/auth/challenge`, verifies server `server_spki_sha256`,
/// `server_mldsa65_pub` pin (or TOFU when omitted), expiry sanity, and pure FIPS 204
/// `ML-DSA-65` signature over `PCD-AUTH-SERVER-V1\n...`.
#[allow(clippy::too_many_arguments)]
pub fn authenticate_channel(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    host_header: &str,
    verified_spki_sha256: [u8; 32],
    expected_server_mldsa65_sha256: Option<[u8; 32]>,
    ed25519_seed: &[u8],
    mldsa65_seed: &[u8],
    reuse_session_token: Option<&str>,
    timeout: Duration,
) -> Result<AuthSessionInfo, AuthError> {
    let (key_id, _ed_pub, _ml_pub) =
        derive_from_seeds(ed25519_seed, mldsa65_seed).map_err(|e| AuthError {
            code: "INVALID_CONFIG",
            message: e,
            http_status: None,
        })?;

    let client_nonce = random_bytes_32().map_err(|e| AuthError {
        code: "CRYPTO_ERROR",
        message: e.to_string(),
        http_status: None,
    })?;
    let client_nonce_b64 = B64_STD.encode(client_nonce);
    let client_nonce_hex = hex::encode(client_nonce);

    let challenge_req = ChallengeRequest {
        key_id: &key_id,
        client_nonce: client_nonce_b64,
    };
    let req_bytes = serde_json::to_vec(&challenge_req).map_err(|e| AuthError {
        code: "INVALID_CONFIG",
        message: e.to_string(),
        http_status: None,
    })?;
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());

    let chal_resp = send_http1_request(
        stream,
        host_header,
        "POST",
        "/drive/v1/auth/challenge",
        &headers,
        None,
        Some(&req_bytes),
        None,
        None,
        false,
        None,
        None,
        timeout,
    )
    .map_err(|e| AuthError {
        code: "IO_ERROR",
        message: e,
        http_status: None,
    })?;

    if chal_resp.status != 200 {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: format!("challenge endpoint returned HTTP {}", chal_resp.status),
            http_status: Some(chal_resp.status),
        });
    }

    let chal: ChallengeResponse = serde_json::from_slice(&chal_resp.body).map_err(|e| AuthError {
        code: "AUTH_REJECTED",
        message: format!("malformed challenge JSON: {e}"),
        http_status: Some(200),
    })?;

    if chal.challenge_id.len() != 32 || !chal.challenge_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "challenge_id must be 32 hex chars".to_string(),
            http_status: Some(200),
        });
    }
    if chal.expires_unix_ms <= 0 {
        return Err(AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "challenge expires_unix_ms must be positive".to_string(),
            http_status: Some(200),
        });
    }
    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError {
            code: "AUTH_REJECTED",
            message: "system clock precedes UNIX epoch".to_string(),
            http_status: Some(200),
        })?;
    let now_ms = now_dur.as_millis() as i64;
    // Guard against grossly expired challenges (allow 60s clock skew tolerance).
    if chal.expires_unix_ms < now_ms - 60_000 {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: "challenge is already expired".to_string(),
            http_status: Some(200),
        });
    }
    let challenge_id_lower = chal.challenge_id.to_ascii_lowercase();

    let body_spki = parse_hex32_strict(&chal.server_spki_sha256).map_err(|e| AuthError {
        code: "SPKI_MISMATCH",
        message: format!("invalid server_spki_sha256 in challenge: {e}"),
        http_status: Some(200),
    })?;
    if !constant_time_eq_32(&body_spki, &verified_spki_sha256) {
        return Err(AuthError {
            code: "SPKI_MISMATCH",
            message: "challenge server_spki_sha256 does not match pinned TLS SPKI".to_string(),
            http_status: Some(200),
        });
    }
    let spki_hex = hex::encode(verified_spki_sha256);

    let server_nonce = B64_STD
        .decode(chal.server_nonce.trim())
        .map_err(|_| AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "invalid server_nonce base64".to_string(),
            http_status: Some(200),
        })?;
    if server_nonce.len() != 32 {
        return Err(AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "server_nonce must be 32 bytes".to_string(),
            http_status: Some(200),
        });
    }
    let server_nonce_hex = hex::encode(&server_nonce);

    let server_mldsa_pub = B64_STD
        .decode(chal.server_mldsa65_pub.trim())
        .map_err(|_| AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "invalid server_mldsa65_pub base64".to_string(),
            http_status: Some(200),
        })?;
    if server_mldsa_pub.len() != MLDSA65_PUB_LEN {
        return Err(AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "server_mldsa65_pub must be 1952 bytes".to_string(),
            http_status: Some(200),
        });
    }

    let actual_mldsa_sha = sha256_bytes(&server_mldsa_pub);
    let tofu_flag = match expected_server_mldsa65_sha256 {
        Some(pinned) => {
            if !constant_time_eq_32(&actual_mldsa_sha, &pinned) {
                return Err(AuthError {
                    code: "SERVER_MLDSA_INVALID",
                    message: "server ML-DSA-65 public key fingerprint mismatch".to_string(),
                    http_status: Some(200),
                });
            }
            false
        }
        None => true,
    };

    let server_mldsa_sig = B64_STD
        .decode(chal.server_mldsa65_sig.trim())
        .map_err(|_| AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "invalid server_mldsa65_sig base64".to_string(),
            http_status: Some(200),
        })?;
    if server_mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: "server_mldsa65_sig must be 3309 bytes".to_string(),
            http_status: Some(200),
        });
    }

    let server_msg = format!(
        "PCD-AUTH-SERVER-V1\n{challenge_id_lower}\n{client_nonce_hex}\n{server_nonce_hex}\n{spki_hex}"
    );
    verify_server_mldsa65(&server_mldsa_pub, server_msg.as_bytes(), &server_mldsa_sig).map_err(
        |e| AuthError {
            code: "SERVER_MLDSA_INVALID",
            message: e.to_string(),
            http_status: Some(200),
        },
    )?;

    // When reusing a bearer token across IP switch (e.g. cross-network reconnect),
    // verify token liveness on the newly verified channel and NEVER fabricate key_label or expires_unix_ms.
    if let Some(existing_tok) = reuse_session_token.map(str::trim).filter(|s| !s.is_empty()) {
        let probe = send_http1_request(
            stream,
            host_header,
            "GET",
            "/drive/v1/system/endpoints",
            &BTreeMap::new(),
            Some(existing_tok),
            None,
            None,
            None,
            false,
            None,
            None,
            timeout,
        )
        .map_err(|e| AuthError {
            code: "IO_ERROR",
            message: e,
            http_status: None,
        })?;
        if probe.status != 200 {
            return Err(AuthError {
                code: "AUTH_REJECTED",
                message: format!("reused session_token rejected with HTTP {}", probe.status),
                http_status: Some(probe.status),
            });
        }
        return Ok(AuthSessionInfo {
            session_token: existing_tok.to_string(),
            key_id,
            key_label: None,
            expires_unix_ms: None,
            session_reused: true,
            server_mldsa65_sha256: hex::encode(actual_mldsa_sha),
            server_mldsa65_tofu: tofu_flag,
        });
    }

    let client_msg = format!(
        "PCD-AUTH-CLIENT-V1\n{challenge_id_lower}\n{key_id}\n{client_nonce_hex}\n{server_nonce_hex}\n{spki_hex}"
    );
    let (ed_sig, ml_sig) = sign_client_challenge(ed25519_seed, mldsa65_seed, client_msg.as_bytes())
        .map_err(|e| AuthError {
            code: "CRYPTO_ERROR",
            message: e,
            http_status: None,
        })?;

    let verify_req = VerifyRequest {
        challenge_id: &challenge_id_lower,
        key_id: &key_id,
        ed25519_sig: B64_STD.encode(ed_sig),
        mldsa65_sig: B64_STD.encode(ml_sig),
    };
    let verify_bytes = serde_json::to_vec(&verify_req).map_err(|e| AuthError {
        code: "INVALID_CONFIG",
        message: e.to_string(),
        http_status: None,
    })?;

    let mut verify_resp = send_http1_request(
        stream,
        host_header,
        "POST",
        "/drive/v1/auth/verify",
        &headers,
        None,
        Some(&verify_bytes),
        None,
        None,
        false,
        None,
        None,
        timeout,
    )
    .map_err(|e| AuthError {
        code: "IO_ERROR",
        message: e,
        http_status: None,
    })?;

    if verify_resp.status != 200 {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: format!("verify endpoint returned HTTP {}", verify_resp.status),
            http_status: Some(verify_resp.status),
        });
    }

    let mut vr: VerifyResponse = serde_json::from_slice(&verify_resp.body).map_err(|e| AuthError {
        code: "AUTH_REJECTED",
        message: format!("malformed verify JSON: {e}"),
        http_status: Some(200),
    })?;
    // Immediately scrub raw JSON response body holding plaintext session_token.
    verify_resp.body.zeroize();
    if vr.session_token.trim().is_empty() {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: "server returned empty session_token".to_string(),
            http_status: Some(200),
        });
    }
    if vr.key_id.to_ascii_lowercase() != key_id {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: "server returned mismatched key_id in verify response".to_string(),
            http_status: Some(200),
        });
    }
    if vr.expires_unix_ms <= 0 {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: "server returned invalid expires_unix_ms".to_string(),
            http_status: Some(200),
        });
    }
    let verify_now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError {
            code: "AUTH_REJECTED",
            message: "system clock precedes UNIX epoch".to_string(),
            http_status: Some(200),
        })?;
    if vr.expires_unix_ms <= verify_now_dur.as_millis() as i64 {
        return Err(AuthError {
            code: "AUTH_REJECTED",
            message: "server returned already-expired session_token".to_string(),
            http_status: Some(200),
        });
    }

    let session_token = std::mem::take(&mut vr.session_token);
    let key_label = std::mem::take(&mut vr.key_label);
    let expires_unix_ms = vr.expires_unix_ms;
    drop(vr);

    Ok(AuthSessionInfo {
        session_token,
        key_id,
        key_label: Some(key_label),
        expires_unix_ms: Some(expires_unix_ms),
        session_reused: false,
        server_mldsa65_sha256: hex::encode(actual_mldsa_sha),
        server_mldsa65_tofu: tofu_flag,
    })
}
