//! Minimal strict HTTP/1.1 client running directly over a pinned `rustls` TLS 1.3
//! `StreamOwned<ClientConnection, TcpStream>`.
//! Hardened against header/chunk OOM, CRLF/control smuggling, duplicate headers,
//! unframed keep-alive desync, interim 1xx responses, premature file truncation,
//! and symlink clobbering.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConnection, StreamOwned};
use zeroize::Zeroizing;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_LINE_BYTES: usize = 8 * 1024;
pub const MAX_TRAILER_BYTES: usize = 16 * 1024;
pub const MAX_IN_MEMORY_BODY_BYTES: usize = 32 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

pub struct HttpResponseData {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Zeroizing<Vec<u8>>,
    pub bytes_written: u64,
    pub sha256_hex: Option<String>,
    pub connection_close: bool,
    pub if_range_200_oversized: bool,
}

fn validate_header_token(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty()
        || name
            .bytes()
            .any(|b| b <= 0x20 || b == b':' || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(format!("invalid HTTP header name: {name}"));
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid HTTP header value for {name}"));
    }
    Ok(())
}

/// Reads a single line ending in `\n` without allocating past `max_bytes`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    stream_deadline: Instant,
    tcp: &TcpStream,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::<u8>::with_capacity(128.min(max_bytes));
    loop {
        let rem = stream_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("HTTP response deadline exceeded".to_string());
        }
        let _ = tcp.set_read_timeout(Some(rem));
        let buf = reader
            .fill_buf()
            .map_err(|e| format!("read HTTP line failed: {e}"))?;
        if buf.is_empty() {
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err("HTTP line exceeded maximum allowed length".to_string());
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        } else {
            let take = buf.len();
            if out.len() + take > max_bytes {
                return Err("HTTP line exceeded maximum allowed length".to_string());
            }
            out.extend_from_slice(buf);
            reader.consume(take);
        }
    }
    Ok(out)
}

fn create_exclusive_temp_file(dest: &Path) -> Result<(File, std::path::PathBuf), String> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err("refusing to overwrite symlink destination".to_string());
        }
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid response file path".to_string())?;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 8];
    rng.fill(&mut nonce)
        .map_err(|_| "CSPRNG failed for temp filename".to_string())?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(nonce)));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("create exclusive temp response file failed: {e}"))?;
    Ok((file, tmp_path))
}

fn commit_temp_response_file(
    tmp_p: &Path,
    dest: &Path,
    revoked: Option<&AtomicBool>,
    commit_lock: Option<&Mutex<()>>,
) -> Result<(), String> {
    let rename_res = {
        // Serialize revocation flag check and atomic rename under shared leaf mutex.
        let _guard = commit_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        if revoked.map(|r| r.load(Ordering::SeqCst)).unwrap_or(false) {
            let _ = fs::remove_file(tmp_p);
            return Err("SESSION_CLOSED: session revoked before atomic rename".to_string());
        }
        fs::rename(tmp_p, dest)
    };
    if let Err(e) = rename_res {
        let _ = fs::remove_file(tmp_p);
        return Err(format!("atomic rename response file failed: {e}"));
    }
    #[cfg(unix)]
    {
        let parent = dest.parent().unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn send_http1_request(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    host_header: &str,
    method: &str,
    path: &str,
    extra_headers: &BTreeMap<String, String>,
    bearer_token: Option<&str>,
    memory_body: Option<&[u8]>,
    body_file_path: Option<&str>,
    response_file_path: Option<&str>,
    compute_response_sha256: bool,
    revoked: Option<&AtomicBool>,
    commit_lock: Option<&Mutex<()>>,
    timeout: Duration,
) -> Result<HttpResponseData, String> {
    let deadline = Instant::now() + timeout;
    let method_upper = method.trim().to_ascii_uppercase();
    if method_upper.is_empty() || method_upper.bytes().any(|b| !b.is_ascii_alphabetic()) {
        return Err("invalid HTTP method".to_string());
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid HTTP request target path".to_string());
    }
    validate_header_token("Host", host_header)?;

    let mut upload_file: Option<File> = None;
    let body_len: u64 = if let Some(fp) = body_file_path {
        let f = File::open(fp).map_err(|e| format!("open upload body file failed: {e}"))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat upload body file failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("upload body path is not a regular file".to_string());
        }
        upload_file = Some(f);
        meta.len()
    } else if let Some(b) = memory_body {
        b.len() as u64
    } else {
        0
    };

    // Deduplicate headers case-insensitively and ALWAYS enforce measured Content-Length.
    // Keep Authorization header strictly in a Zeroizing wrapper outside BTreeMap.
    let mut normalized_headers = BTreeMap::<String, String>::new();
    let mut auth_header_val: Option<Zeroizing<String>> = None;
    for (k, v) in extra_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" || kl == "connection" || kl == "transfer-encoding" || kl == "content-length" {
            continue;
        }
        validate_header_token(k, v)?;
        if kl == "authorization" {
            auth_header_val = Some(Zeroizing::new(v.clone()));
            continue;
        }
        normalized_headers.insert(kl, v.clone());
    }
    if auth_header_val.is_none() {
        if let Some(tok) = bearer_token {
            let auth_val = Zeroizing::new(format!("Bearer {tok}"));
            validate_header_token("Authorization", auth_val.as_str())?;
            auth_header_val = Some(auth_val);
        }
    }
    let has_range_and_if_range = normalized_headers.contains_key("range")
        && normalized_headers.contains_key("if-range");

    let mut head = Zeroizing::new(String::with_capacity(512));
    head.push_str(&format!("{method_upper} {path} HTTP/1.1\r\n"));
    head.push_str(&format!("Host: {host_header}\r\n"));
    head.push_str("Connection: keep-alive\r\n");
    for (k, v) in &normalized_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(ref auth_val) = auth_header_val {
        head.push_str("authorization: ");
        head.push_str(auth_val.as_str());
        head.push_str("\r\n");
    }
    drop(auth_header_val);
    if body_len > 0 || matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH") {
        head.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    head.push_str("\r\n");

    let rem_w = deadline.saturating_duration_since(Instant::now());
    if rem_w.is_zero() {
        return Err("HTTP request deadline exceeded".to_string());
    }
    let _ = stream.sock.set_write_timeout(Some(rem_w));
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write HTTP headers failed: {e}"))?;
    drop(head);

    if let Some(f) = upload_file {
        // Strictly bound read to declared body_len even if file grows mid-upload.
        let mut limited = f.take(body_len);
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut sent = 0u64;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("HTTP upload deadline exceeded".to_string());
            }
            let _ = stream.sock.set_write_timeout(Some(rem));
            let n = limited
                .read(&mut buf)
                .map_err(|e| format!("read upload body file failed: {e}"))?;
            if n == 0 {
                break;
            }
            stream
                .write_all(&buf[..n])
                .map_err(|e| format!("write upload body chunk failed: {e}"))?;
            sent += n as u64;
        }
        if sent != body_len {
            return Err("upload body file shrank mid-stream".to_string());
        }
    } else if let Some(b) = memory_body {
        if !b.is_empty() {
            stream
                .write_all(b)
                .map_err(|e| format!("write HTTP body failed: {e}"))?;
        }
    }
    stream
        .flush()
        .map_err(|e| format!("flush HTTP request failed: {e}"))?;

    // Copy socket fd handle solely for read_timeout updates while BufReader borrows stream.
    let timeout_sock = stream
        .sock
        .try_clone()
        .map_err(|e| format!("clone socket handle failed: {e}"))?;
    let mut reader = BufReader::with_capacity(16 * 1024, stream);

    let (version, status, headers) = loop {
        let mut total_header_bytes = 0usize;
        let status_bytes = read_line_bounded(&mut reader, MAX_LINE_BYTES, deadline, &timeout_sock)?;
        if status_bytes.is_empty() {
            return Err("CONNECTION_CLOSED: server returned EOF before status line".to_string());
        }
        total_header_bytes += status_bytes.len();
        let status_line = std::str::from_utf8(&status_bytes)
            .map_err(|_| "invalid UTF-8 in HTTP status line".to_string())?
            .trim_end_matches(&['\r', '\n'][..]);
        let mut parts = status_line.splitn(3, ' ');
        let ver = parts.next().unwrap_or("").to_string();
        if !ver.starts_with("HTTP/1.") {
            return Err(format!("unexpected HTTP version: {ver}"));
        }
        let code: u16 = parts
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| format!("invalid HTTP status code in: {status_line}"))?;

        let mut hdrs = BTreeMap::<String, String>::new();
        loop {
            let line_bytes =
                read_line_bounded(&mut reader, MAX_LINE_BYTES, deadline, &timeout_sock)?;
            if line_bytes.is_empty() {
                return Err("server closed connection mid-headers".to_string());
            }
            total_header_bytes += line_bytes.len();
            if total_header_bytes > MAX_HEADER_BYTES {
                return Err("HTTP response headers exceeded 64 KiB cap".to_string());
            }
            if line_bytes == b"\r\n" || line_bytes == b"\n" {
                break;
            }
            let line = std::str::from_utf8(&line_bytes)
                .map_err(|_| "invalid UTF-8 in HTTP header".to_string())?
                .trim_end_matches(&['\r', '\n'][..]);
            if let Some((k, v)) = line.split_once(':') {
                let key_lower = k.trim().to_ascii_lowercase();
                let val_trimmed = v.trim().to_string();
                hdrs.entry(key_lower)
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(&val_trimmed);
                    })
                    .or_insert(val_trimmed);
            }
        }
        // RFC 9110: skip 1xx interim informational responses (except 101 Switching Protocols).
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        break (ver, code, hdrs);
    };

    let mut connection_close = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false)
        || version == "HTTP/1.0";

    let is_head = method_upper == "HEAD";
    let no_body_status = is_head || status == 204 || status == 304 || status == 101;
    let is_2xx = (200..300).contains(&status);

    // Protect Range + If-Range callers from buffering >32 MiB HTTP 200 mismatch bodies.
    let if_range_200_candidate =
        response_file_path.is_none() && status == 200 && !no_body_status && has_range_and_if_range;
    if if_range_200_candidate {
        if let Some(cl_str) = headers.get("content-length") {
            if let Ok(cl) = cl_str.trim().parse::<u64>() {
                if cl > MAX_IN_MEMORY_BODY_BYTES as u64 {
                    connection_close = true;
                    return Ok(HttpResponseData {
                        status,
                        headers,
                        body: Zeroizing::new(Vec::new()),
                        bytes_written: 0,
                        sha256_hex: None,
                        connection_close,
                        if_range_200_oversized: true,
                    });
                }
            }
        }
    }

    let mut body_out = Zeroizing::new(Vec::<u8>::new());
    let mut if_range_200_oversized = false;
    let mut temp_file_state: Option<(File, std::path::PathBuf, std::path::PathBuf)> = None;
    if let Some(out_path) = response_file_path {
        if is_2xx && !no_body_status {
            let dest = Path::new(out_path).to_path_buf();
            let (tmp_f, tmp_p) = create_exclusive_temp_file(&dest)?;
            temp_file_state = Some((tmp_f, tmp_p, dest));
        }
    }

    let mut hasher = if compute_response_sha256 {
        Some(Context::new(&SHA256))
    } else {
        None
    };
    let mut bytes_written = 0u64;

    let read_res = (|| -> Result<(), String> {
        let mut push_chunk = |chunk: &[u8]| -> Result<bool, String> {
            if chunk.is_empty() {
                return Ok(false);
            }
            if let Some(ref mut h) = hasher {
                h.update(chunk);
            }
            if let Some((ref mut f, _, _)) = temp_file_state {
                f.write_all(chunk)
                    .map_err(|e| format!("write response file chunk failed: {e}"))?;
            } else {
                if body_out.len() + chunk.len() > MAX_IN_MEMORY_BODY_BYTES {
                    if if_range_200_candidate {
                        return Ok(true);
                    }
                    return Err("HTTP response body exceeded 32 MiB in-memory cap".to_string());
                }
                body_out.extend_from_slice(chunk);
            }
            bytes_written += chunk.len() as u64;
            Ok(false)
        };

        if !no_body_status {
            if let Some(te) = headers.get("transfer-encoding") {
                let te_lower = te.trim().to_ascii_lowercase();
                if te_lower != "chunked" {
                    return Err(format!("unsupported Transfer-Encoding: {te}"));
                }
                loop {
                    let size_bytes =
                        read_line_bounded(&mut reader, MAX_LINE_BYTES, deadline, &timeout_sock)?;
                    if size_bytes.is_empty() {
                        return Err("truncated chunked response".to_string());
                    }
                    let size_str = std::str::from_utf8(&size_bytes)
                        .map_err(|_| "invalid UTF-8 in chunk size".to_string())?
                        .trim_end_matches(&['\r', '\n'][..])
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim();
                    let chunk_len = usize::from_str_radix(size_str, 16)
                        .map_err(|_| format!("invalid chunk length: {size_str}"))?;
                    if chunk_len == 0 {
                        let mut trailer_total = 0usize;
                        loop {
                            let tbytes = read_line_bounded(
                                &mut reader,
                                MAX_LINE_BYTES,
                                deadline,
                                &timeout_sock,
                            )?;
                            if tbytes.is_empty() {
                                return Err("truncated chunked trailer".to_string());
                            }
                            trailer_total += tbytes.len();
                            if trailer_total > MAX_TRAILER_BYTES {
                                return Err("chunked trailers exceeded 16 KiB cap".to_string());
                            }
                            if tbytes == b"\r\n" || tbytes == b"\n" {
                                break;
                            }
                        }
                        break;
                    }
                    let mut remaining = chunk_len;
                    let mut buf = vec![0u8; STREAM_CHUNK_BYTES.min(chunk_len)];
                    while remaining > 0 {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err("chunked response deadline exceeded".to_string());
                        }
                        let _ = timeout_sock.set_read_timeout(Some(rem));
                        let want = remaining.min(buf.len());
                        reader
                            .read_exact(&mut buf[..want])
                            .map_err(|e| format!("read chunk payload failed: {e}"))?;
                        if push_chunk(&buf[..want])? {
                            if_range_200_oversized = true;
                            return Ok(());
                        }
                        remaining -= want;
                    }
                    let mut crlf = [0u8; 2];
                    reader
                        .read_exact(&mut crlf)
                        .map_err(|e| format!("read chunk CRLF failed: {e}"))?;
                    if &crlf != b"\r\n" {
                        return Err("malformed chunk terminator".to_string());
                    }
                }
            } else if let Some(cl_str) = headers.get("content-length") {
                let content_len: u64 = cl_str
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid Content-Length: {cl_str}"))?;
                let mut remaining = content_len;
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                while remaining > 0 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err("HTTP body deadline exceeded".to_string());
                    }
                    let _ = timeout_sock.set_read_timeout(Some(rem));
                    let want = (remaining as usize).min(buf.len());
                    let n = reader
                        .read(&mut buf[..want])
                        .map_err(|e| format!("read HTTP body failed: {e}"))?;
                    if n == 0 {
                        return Err("truncated HTTP body before Content-Length".to_string());
                    }
                    if push_chunk(&buf[..n])? {
                        if_range_200_oversized = true;
                        return Ok(());
                    }
                    remaining -= n as u64;
                }
            } else if connection_close {
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err("close-delimited HTTP body deadline exceeded".to_string());
                    }
                    let _ = timeout_sock.set_read_timeout(Some(rem));
                    let n = reader
                        .read(&mut buf)
                        .map_err(|e| format!("read close-delimited body failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    if push_chunk(&buf[..n])? {
                        if_range_200_oversized = true;
                        return Ok(());
                    }
                }
            } else {
                // RFC 9112: unframed HTTP/1.1 keep-alive response without CL/chunked/close desynchronizes stream.
                return Err("unframed HTTP/1.1 keep-alive response missing Content-Length/chunked".to_string());
            }
        }
        Ok(())
    })();

    if let Err(err) = read_res {
        if let Some((f, tmp_p, _)) = temp_file_state {
            drop(f);
            let _ = fs::remove_file(tmp_p);
        }
        return Err(err);
    }

    if if_range_200_oversized {
        connection_close = true;
        body_out.clear();
        return Ok(HttpResponseData {
            status,
            headers,
            body: body_out,
            bytes_written: 0,
            sha256_hex: None,
            connection_close,
            if_range_200_oversized: true,
        });
    }

    if let Some((f, tmp_p, dest)) = temp_file_state {
        if let Err(e) = f.sync_all().map_err(|e| format!("sync response temp file failed: {e}")) {
            drop(f);
            let _ = fs::remove_file(tmp_p);
            return Err(e);
        }
        drop(f);
        commit_temp_response_file(&tmp_p, &dest, revoked, commit_lock)?;
    }

    let sha256_hex = hasher.map(|h| hex::encode(h.finish().as_ref()));

    Ok(HttpResponseData {
        status,
        headers,
        body: body_out,
        bytes_written,
        sha256_hex,
        connection_close,
        if_range_200_oversized: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_temp_response_file_aborts_and_removes_tmp_when_revoked() {
        let dir = std::env::temp_dir().join(format!("pcd_revoke_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let dest = dir.join("out.bin");
        let (mut tmp_f, tmp_p) = create_exclusive_temp_file(&dest).expect("create tmp");
        tmp_f.write_all(b"secret").expect("write tmp");
        tmp_f.sync_all().expect("sync tmp");
        drop(tmp_f);

        let revoked = AtomicBool::new(true);
        let lock = Mutex::new(());
        let err = commit_temp_response_file(&tmp_p, &dest, Some(&revoked), Some(&lock))
            .expect_err("must fail");
        assert!(err.starts_with("SESSION_CLOSED"));
        assert!(!dest.exists(), "destination must not exist after revoke");
        assert!(!tmp_p.exists(), "temp file must be removed after revoke");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_temp_response_file_succeeds_when_not_revoked() {
        let dir = std::env::temp_dir().join(format!("pcd_commit_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let dest = dir.join("out.bin");
        let (mut tmp_f, tmp_p) = create_exclusive_temp_file(&dest).expect("create tmp");
        tmp_f.write_all(b"verified").expect("write tmp");
        tmp_f.sync_all().expect("sync tmp");
        drop(tmp_f);

        let revoked = AtomicBool::new(false);
        let lock = Mutex::new(());
        commit_temp_response_file(&tmp_p, &dest, Some(&revoked), Some(&lock))
            .expect("commit must succeed");
        assert_eq!(fs::read(&dest).expect("read dest"), b"verified");
        assert!(!tmp_p.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
