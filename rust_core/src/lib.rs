//! C ABI entrypoints and Zeroize-guarded session registry for `libpcd_pqc_core`.

pub mod auth_client;
pub mod crypto_keys;
pub mod der_spki;
pub mod http1_client;
pub mod tls_channel;

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::net::{Shutdown, TcpStream};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::auth_client::authenticate_channel;
use crate::crypto_keys::{
    compute_key_id, decode_seed_b64, derive_from_seeds, generate_device_bundle, parse_hex32_strict,
    ED25519_PUB_LEN, ED25519_SEED_LEN, MLDSA65_PUB_LEN, MLDSA65_SEED_LEN,
};
use crate::http1_client::send_http1_request;
use crate::tls_channel::establish_pinned_tls;

struct ClientSession {
    stream: StreamOwned<ClientConnection, TcpStream>,
    host_header: Zeroizing<String>,
    session_token: Zeroizing<String>,
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        let _ = self.stream.sock.shutdown(Shutdown::Both);
    }
}

struct SessionEntry {
    revoked: AtomicBool,
    commit_lock: Mutex<()>,
    shutdown_sock: Mutex<Option<TcpStream>>,
    session: Mutex<Option<ClientSession>>,
}

impl SessionEntry {
    fn revoke_and_shutdown(&self) {
        {
            // Leaf mutex serializes revocation with response temp-file atomic rename.
            let _commit_guard = self.commit_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.revoked.store(true, Ordering::SeqCst);
        }
        if let Some(sock) = self
            .shutdown_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = sock.shutdown(Shutdown::Both);
        }
        // Clear inner session immediately when not currently held by an active request.
        if let Ok(mut guard) = self.session.try_lock() {
            guard.take();
        }
    }
}

struct SessionRegistry {
    next_id: AtomicU64,
    sessions: Mutex<HashMap<u64, Arc<SessionEntry>>>,
}

fn registry() -> &'static SessionRegistry {
    static REG: OnceLock<SessionRegistry> = OnceLock::new();
    REG.get_or_init(|| SessionRegistry {
        next_id: AtomicU64::new(1),
        sessions: Mutex::new(HashMap::new()),
    })
}

fn into_c_json<T: Serialize>(value: &T) -> *mut c_char {
    let json = Zeroizing::new(serde_json::to_string(value).unwrap_or_else(|_| {
        r#"{"ok":false,"error_code":"SERIALIZE_ERROR","error_message":"json encode failed"}"#
            .to_string()
    }));
    let sanitized = Zeroizing::new(json.replace('\0', ""));
    CString::new(sanitized.as_str())
        .unwrap_or_else(|_| {
            CString::new(r#"{"ok":false,"error_code":"SERIALIZE_ERROR"}"#).expect("static")
        })
        .into_raw()
}

fn err_json(
    code: &str,
    message: impl Into<String>,
    negotiated_kex: Option<String>,
    http_status: Option<u16>,
) -> *mut c_char {
    #[derive(Serialize)]
    struct ErrResp<'a> {
        ok: bool,
        error_code: &'a str,
        error_message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        negotiated_kex_group: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        http_status: Option<u16>,
    }
    into_c_json(&ErrResp {
        ok: false,
        error_code: code,
        error_message: message.into(),
        negotiated_kex_group: negotiated_kex,
        http_status,
    })
}

fn ffi_guard<F: FnOnce() -> *mut c_char>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(_) => err_json("INTERNAL_PANIC", "native core caught panic", None, None),
    }
}

unsafe fn read_c_str(ptr: *const c_char) -> Result<Zeroizing<String>, &'static str> {
    if ptr.is_null() {
        return Err("null input pointer");
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(|s| Zeroizing::new(s.to_string()))
        .map_err(|_| "invalid UTF-8 input")
}

#[no_mangle]
pub extern "C" fn pcd_version() -> *mut c_char {
    CString::new("pcd_pqc_core/1.2.0;rustls=0.23.49;aws-lc-rs=1.20.0;kex=X25519MLKEM768")
        .expect("static")
        .into_raw()
}

/// Safely frees a C string returned by this library while zeroizing its owned
/// buffer AFTER reconstructing `CString` (fixes UB from zeroing before `from_raw`).
#[no_mangle]
pub extern "C" fn pcd_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let mut owned = CString::from_raw(ptr).into_bytes_with_nul();
        owned.zeroize();
    }
}

#[no_mangle]
pub extern "C" fn pcd_generate_device_keys() -> *mut c_char {
    ffi_guard(|| {
        #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
        struct GenResp {
            #[zeroize(skip)]
            ok: bool,
            #[zeroize(skip)]
            key_id: String,
            ed25519_seed_b64: String,
            #[zeroize(skip)]
            ed25519_pub_b64: String,
            mldsa65_seed_b64: String,
            #[zeroize(skip)]
            mldsa65_pub_b64: String,
        }
        match generate_device_bundle() {
            Ok(b) => {
                let resp = GenResp {
                    ok: true,
                    key_id: b.key_id,
                    ed25519_seed_b64: B64_STD.encode(b.ed25519_seed.as_slice()),
                    ed25519_pub_b64: B64_STD.encode(&b.ed25519_pub),
                    mldsa65_seed_b64: B64_STD.encode(b.mldsa65_seed.as_slice()),
                    mldsa65_pub_b64: B64_STD.encode(&b.mldsa65_pub),
                };
                into_c_json(&resp)
            }
            Err(e) => err_json("CRYPTO_ERROR", e, None, None),
        }
    })
}

#[no_mangle]
pub extern "C" fn pcd_derive_device_keys(config_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
        struct DeriveReq {
            ed25519_seed_b64: String,
            mldsa65_seed_b64: String,
        }
        #[derive(Serialize)]
        struct DeriveResp {
            ok: bool,
            key_id: String,
            ed25519_pub_b64: String,
            mldsa65_pub_b64: String,
        }
        let raw = match unsafe { read_c_str(config_json) } {
            Ok(s) => s,
            Err(e) => return err_json("INVALID_CONFIG", e, None, None),
        };
        let req: DeriveReq = match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => return err_json("INVALID_CONFIG", e.to_string(), None, None),
        };
        drop(raw);
        let ed_seed =
            match decode_seed_b64(&req.ed25519_seed_b64, ED25519_SEED_LEN, "ed25519_seed_b64") {
                Ok(s) => s,
                Err(e) => return err_json("INVALID_CONFIG", e, None, None),
            };
        let ml_seed =
            match decode_seed_b64(&req.mldsa65_seed_b64, MLDSA65_SEED_LEN, "mldsa65_seed_b64") {
                Ok(s) => s,
                Err(e) => return err_json("INVALID_CONFIG", e, None, None),
            };
        match derive_from_seeds(ed_seed.as_slice(), ml_seed.as_slice()) {
            Ok((key_id, ed_pub, ml_pub)) => into_c_json(&DeriveResp {
                ok: true,
                key_id,
                ed25519_pub_b64: B64_STD.encode(ed_pub),
                mldsa65_pub_b64: B64_STD.encode(ml_pub),
            }),
            Err(e) => err_json("CRYPTO_ERROR", e, None, None),
        }
    })
}

#[no_mangle]
pub extern "C" fn pcd_compute_key_id(config_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        #[derive(Deserialize)]
        struct KeyIdReq {
            ed25519_pub_b64: String,
            mldsa65_pub_b64: String,
        }
        #[derive(Serialize)]
        struct KeyIdResp {
            ok: bool,
            key_id: String,
        }
        let raw = match unsafe { read_c_str(config_json) } {
            Ok(s) => s,
            Err(e) => return err_json("INVALID_CONFIG", e, None, None),
        };
        let req: KeyIdReq = match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => return err_json("INVALID_CONFIG", e.to_string(), None, None),
        };
        let ed_pub = match B64_STD.decode(req.ed25519_pub_b64.trim()) {
            Ok(b) if b.len() == ED25519_PUB_LEN => b,
            _ => {
                return err_json(
                    "INVALID_CONFIG",
                    "ed25519_pub_b64 must decode to 32 bytes",
                    None,
                    None,
                )
            }
        };
        let ml_pub = match B64_STD.decode(req.mldsa65_pub_b64.trim()) {
            Ok(b) if b.len() == MLDSA65_PUB_LEN => b,
            _ => {
                return err_json(
                    "INVALID_CONFIG",
                    "mldsa65_pub_b64 must decode to 1952 bytes",
                    None,
                    None,
                )
            }
        };
        match compute_key_id(&ed_pub, &ml_pub) {
            Ok(key_id) => into_c_json(&KeyIdResp { ok: true, key_id }),
            Err(e) => err_json("INVALID_CONFIG", e, None, None),
        }
    })
}

#[no_mangle]
pub extern "C" fn pcd_connect_and_auth(config_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
        struct ConnectReq {
            #[zeroize(skip)]
            dial_host: String,
            #[zeroize(skip)]
            dial_port: u16,
            #[serde(default)]
            #[zeroize(skip)]
            use_bridge: bool,
            #[serde(default)]
            bridge_auth_token_hex: Option<String>,
            #[zeroize(skip)]
            endpoint_display: String,
            #[zeroize(skip)]
            route_kind: String,
            #[zeroize(skip)]
            server_spki_sha256: String,
            #[serde(default)]
            #[zeroize(skip)]
            expected_server_mldsa65_sha256: Option<String>,
            ed25519_seed_b64: String,
            mldsa65_seed_b64: String,
            #[serde(default = "default_timeout_ms")]
            #[zeroize(skip)]
            timeout_ms: u64,
            #[serde(default)]
            existing_session_token: Option<String>,
        }
        #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
        struct ConnectResp {
            #[zeroize(skip)]
            ok: bool,
            #[zeroize(skip)]
            session_handle: u64,
            #[zeroize(skip)]
            endpoint: String,
            #[zeroize(skip)]
            route_kind: String,
            #[zeroize(skip)]
            verified_spki_sha256: String,
            #[zeroize(skip)]
            server_mldsa65_sha256: String,
            #[zeroize(skip)]
            server_mldsa65_tofu: bool,
            #[zeroize(skip)]
            protocol_version: String,
            #[zeroize(skip)]
            negotiated_kex_group: String,
            #[zeroize(skip)]
            negotiated_kex_group_id: u16,
            #[zeroize(skip)]
            negotiated_cipher_suite: String,
            #[zeroize(skip)]
            server_mldsa_verified: bool,
            #[zeroize(skip)]
            key_id: String,
            #[zeroize(skip)]
            #[serde(skip_serializing_if = "Option::is_none")]
            key_label: Option<String>,
            #[zeroize(skip)]
            #[serde(skip_serializing_if = "Option::is_none")]
            session_expires_unix_ms: Option<i64>,
            #[zeroize(skip)]
            session_reused: bool,
            session_token: String,
        }
        fn default_timeout_ms() -> u64 {
            8000
        }

        let raw = match unsafe { read_c_str(config_json) } {
            Ok(s) => s,
            Err(e) => return err_json("INVALID_CONFIG", e, None, None),
        };
        let req: ConnectReq = match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => return err_json("INVALID_CONFIG", e.to_string(), None, None),
        };
        drop(raw);

        let expected_spki = match parse_hex32_strict(&req.server_spki_sha256) {
            Ok(s) => s,
            Err(e) => return err_json("SPKI_MISMATCH", e, None, None),
        };
        let expected_mldsa_pin = match req
            .expected_server_mldsa65_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => match parse_hex32_strict(hex_str) {
                Ok(p) => Some(p),
                Err(e) => return err_json("SERVER_MLDSA_INVALID", e, None, None),
            },
            None => None,
        };

        let ed_seed =
            match decode_seed_b64(&req.ed25519_seed_b64, ED25519_SEED_LEN, "ed25519_seed_b64") {
                Ok(s) => s,
                Err(e) => return err_json("INVALID_CONFIG", e, None, None),
            };
        let ml_seed =
            match decode_seed_b64(&req.mldsa65_seed_b64, MLDSA65_SEED_LEN, "mldsa65_seed_b64") {
                Ok(s) => s,
                Err(e) => return err_json("INVALID_CONFIG", e, None, None),
            };

        let timeout = Duration::from_millis(req.timeout_ms.clamp(200, 60_000));
        let (mut stream, tls_info) = match establish_pinned_tls(
            &req.dial_host,
            req.dial_port,
            req.use_bridge,
            req.bridge_auth_token_hex.as_deref(),
            expected_spki,
            timeout,
        ) {
            Ok(v) => v,
            Err(e) => return err_json(e.code, e.message, e.negotiated_kex_group, None),
        };

        let host_header = req.endpoint_display.trim().to_string();
        let auth_info = match authenticate_channel(
            &mut stream,
            &host_header,
            expected_spki,
            expected_mldsa_pin,
            ed_seed.as_slice(),
            ml_seed.as_slice(),
            req.existing_session_token.as_deref(),
            timeout,
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = stream.sock.shutdown(Shutdown::Both);
                return err_json(
                    e.code,
                    e.message,
                    Some(tls_info.negotiated_kex_group),
                    e.http_status,
                );
            }
        };

        let shutdown_sock = match stream.sock.try_clone() {
            Ok(s) => Some(s),
            Err(e) => {
                let _ = stream.sock.shutdown(Shutdown::Both);
                return err_json(
                    "IO_ERROR",
                    format!("failed to clone shutdown socket: {e}"),
                    Some(tls_info.negotiated_kex_group),
                    None,
                );
            }
        };
        let handle_id = registry().next_id.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(SessionEntry {
            revoked: AtomicBool::new(false),
            commit_lock: Mutex::new(()),
            shutdown_sock: Mutex::new(shutdown_sock),
            session: Mutex::new(Some(ClientSession {
                stream,
                host_header: Zeroizing::new(host_header),
                session_token: Zeroizing::new(auth_info.session_token.clone()),
            })),
        });
        registry()
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle_id, entry);

        let resp = ConnectResp {
            ok: true,
            session_handle: handle_id,
            endpoint: req.endpoint_display.clone(),
            route_kind: req.route_kind.clone(),
            verified_spki_sha256: tls_info.verified_spki_sha256_hex,
            server_mldsa65_sha256: auth_info.server_mldsa65_sha256.clone(),
            server_mldsa65_tofu: auth_info.server_mldsa65_tofu,
            protocol_version: tls_info.protocol_version,
            negotiated_kex_group: tls_info.negotiated_kex_group,
            negotiated_kex_group_id: tls_info.negotiated_kex_group_id,
            negotiated_cipher_suite: tls_info.negotiated_cipher_suite,
            server_mldsa_verified: true,
            key_id: auth_info.key_id.clone(),
            key_label: auth_info.key_label.clone(),
            session_expires_unix_ms: auth_info.expires_unix_ms,
            session_reused: auth_info.session_reused,
            session_token: auth_info.session_token.clone(),
        };
        into_c_json(&resp)
    })
}

#[no_mangle]
pub extern "C" fn pcd_http_request(handle_id: u64, req_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        #[derive(Deserialize)]
        struct HttpReq {
            method: String,
            path: String,
            #[serde(default)]
            headers: BTreeMap<String, String>,
            #[serde(default)]
            body_b64: Option<String>,
            #[serde(default)]
            body_file_path: Option<String>,
            #[serde(default)]
            response_file_path: Option<String>,
            #[serde(default)]
            compute_response_sha256: bool,
            #[serde(default = "default_io_timeout_ms")]
            timeout_ms: u64,
        }
        #[derive(Serialize)]
        struct HttpResp<'a> {
            ok: bool,
            status: u16,
            headers: BTreeMap<String, String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            body_b64: Option<&'a str>,
            bytes_written: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            sha256_hex: Option<String>,
            connection_closed: bool,
            if_range_200_oversized: bool,
        }
        fn default_io_timeout_ms() -> u64 {
            15_000
        }

        let raw = match unsafe { read_c_str(req_json) } {
            Ok(s) => s,
            Err(e) => return err_json("INVALID_CONFIG", e, None, None),
        };
        let req: HttpReq = match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => return err_json("INVALID_CONFIG", e.to_string(), None, None),
        };
        drop(raw);
        let body_bytes = match req.body_b64.as_deref() {
            Some(b64) => match B64_STD.decode(b64) {
                Ok(b) => Some(b),
                Err(_) => return err_json("INVALID_CONFIG", "invalid body_b64", None, None),
            },
            None => None,
        };

        let entry = {
            let map = registry().sessions.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(&handle_id) {
                Some(s) => Arc::clone(s),
                None => {
                    return err_json(
                        "SESSION_CLOSED",
                        "session handle not found or closed",
                        None,
                        None,
                    )
                }
            }
        };

        if entry.revoked.load(Ordering::SeqCst) {
            return err_json("SESSION_CLOSED", "session handle revoked", None, None);
        }

        let timeout = Duration::from_millis(req.timeout_ms.clamp(200, 300_000));
        let mut close_now = false;
        let res = {
            let mut guard = entry.session.lock().unwrap_or_else(|e| e.into_inner());
            if entry.revoked.load(Ordering::SeqCst) {
                guard.take();
                return err_json("SESSION_CLOSED", "session handle revoked", None, None);
            }
            let Some(sess) = guard.as_mut() else {
                return err_json("SESSION_CLOSED", "session handle closed", None, None);
            };
            let host = sess.host_header.clone();
            let token = sess.session_token.clone();
            let outcome = send_http1_request(
                &mut sess.stream,
                &host,
                &req.method,
                &req.path,
                &req.headers,
                Some(&token),
                body_bytes.as_deref(),
                req.body_file_path.as_deref(),
                req.response_file_path.as_deref(),
                req.compute_response_sha256,
                Some(&entry.revoked),
                Some(&entry.commit_lock),
                timeout,
            );
            if entry.revoked.load(Ordering::SeqCst) {
                guard.take();
                return err_json("SESSION_CLOSED", "session revoked mid-request", None, None);
            }
            if outcome.is_err() || outcome.as_ref().map(|r| r.connection_close).unwrap_or(false) {
                // Drop session INSIDE mutex before any queued caller acquires it.
                entry.revoked.store(true, Ordering::SeqCst);
                guard.take();
                close_now = true;
            }
            outcome
        };

        if close_now {
            registry()
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&handle_id);
        }

        match res {
            Ok(r) => {
                let write_body = req.response_file_path.is_some()
                    && (200..300).contains(&r.status)
                    && req.method.trim().to_ascii_uppercase() != "HEAD";
                let body_b64 = if write_body || r.if_range_200_oversized {
                    None
                } else {
                    Some(Zeroizing::new(B64_STD.encode(&*r.body)))
                };
                into_c_json(&HttpResp {
                    ok: true,
                    status: r.status,
                    headers: r.headers,
                    body_b64: body_b64.as_ref().map(|z| z.as_str()),
                    bytes_written: r.bytes_written,
                    sha256_hex: r.sha256_hex,
                    connection_closed: r.connection_close,
                    if_range_200_oversized: r.if_range_200_oversized,
                })
            }
            Err(e) if e.starts_with("SESSION_CLOSED") => err_json("SESSION_CLOSED", e, None, None),
            Err(e) => err_json("IO_ERROR", e, None, None),
        }
    })
}

#[no_mangle]
pub extern "C" fn pcd_session_close(handle_id: u64) -> i32 {
    let removed = registry()
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&handle_id);
    if let Some(entry) = removed {
        entry.revoke_and_shutdown();
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn pcd_zeroize_all() -> i32 {
    let entries: Vec<Arc<SessionEntry>> = {
        let mut map = registry().sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, v)| v).collect()
    };
    let count = entries.len() as i32;
    for entry in entries {
        entry.revoke_and_shutdown();
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_keys::{sign_client_challenge, verify_ed25519, verify_server_mldsa65};
    use crate::der_spki::spki_sha256;

    #[test]
    fn dual_keys_generate_derive_and_sign_roundtrip() {
        let b = generate_device_bundle().expect("generate");
        assert_eq!(b.key_id.len(), 32);
        assert_eq!(b.ed25519_pub.len(), ED25519_PUB_LEN);
        assert_eq!(b.mldsa65_pub.len(), MLDSA65_PUB_LEN);

        let (kid2, ed2, ml2) =
            derive_from_seeds(b.ed25519_seed.as_slice(), b.mldsa65_seed.as_slice())
                .expect("derive");
        assert_eq!(kid2, b.key_id);
        assert_eq!(ed2, b.ed25519_pub);
        assert_eq!(ml2, b.mldsa65_pub);

        let msg = b"PCD-AUTH-CLIENT-V1\nabc";
        let (ed_sig, ml_sig) =
            sign_client_challenge(b.ed25519_seed.as_slice(), b.mldsa65_seed.as_slice(), msg)
                .expect("sign");
        verify_ed25519(&b.ed25519_pub, msg, &ed_sig).expect("ed verify");
        verify_server_mldsa65(&b.mldsa65_pub, msg, &ml_sig).expect("ml verify");
        assert!(verify_server_mldsa65(&b.mldsa65_pub, b"tampered", &ml_sig).is_err());
    }

    #[test]
    fn bridge_token_rejects_missing_or_short_hex() {
        let err = establish_pinned_tls(
            "127.0.0.1",
            443,
            true,
            None,
            [0u8; 32],
            Duration::from_millis(500),
        );
        assert_eq!(err.unwrap_err().code, "BRIDGE_TOKEN_INVALID");

        let err2 = establish_pinned_tls(
            "127.0.0.1",
            443,
            true,
            Some("deadbeef"),
            [0u8; 32],
            Duration::from_millis(500),
        );
        assert_eq!(err2.unwrap_err().code, "BRIDGE_TOKEN_INVALID");
    }

    #[test]
    fn ffi_free_string_zeroizes_safely_without_ub() {
        let ptr = pcd_generate_device_keys();
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().expect("utf8");
        assert!(s.contains("\"ok\":true"));
        pcd_free_string(ptr);
        pcd_free_string(std::ptr::null_mut());
    }

    #[test]
    fn der_spki_rejects_garbage() {
        assert!(spki_sha256(b"").is_err());
        assert!(spki_sha256(b"\x30\x00").is_err());
    }
}
