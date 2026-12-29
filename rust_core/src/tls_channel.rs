//! TLS 1.3-only post-quantum (`X25519MLKEM768` / `0x11ec`) channel with:
//! - `Resumption::disabled()` (immune to PSK / ticket resumption vulnerabilities)
//! - Custom `ServerCertVerifier` bypassing ALL system and user root CAs
//! - Constant-time 32-byte `SERVER_SPKI_SHA256` leaf certificate pinning
//! - Post-handshake `negotiated_key_exchange_group()` readback enforcement
//! - Mandatory 16-byte (32-hex) one-time handshake token when using `DirectTunnelBridge`

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{aws_lc_rs as tls_aws_lc_rs, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, NamedGroup,
    ProtocolVersion, SignatureScheme, StreamOwned,
};
use zeroize::Zeroizing;

use crate::crypto_keys::constant_time_eq_32;
use crate::der_spki::spki_sha256;

pub const EXPECTED_KEX_GROUP_NAME: &str = "X25519MLKEM768";
pub const EXPECTED_KEX_GROUP_ID: u16 = 0x11ec; // 4588

#[derive(Debug)]
pub struct ChannelError {
    pub code: &'static str,
    pub message: String,
    pub negotiated_kex_group: Option<String>,
}

impl ChannelError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            negotiated_kex_group: None,
        }
    }
}

#[derive(Debug)]
struct SpkiPinVerifier {
    expected_spki_sha256: [u8; 32],
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_spki = spki_sha256(end_entity.as_ref())
            .map_err(|e| TlsError::General(format!("SPKI_PARSE_ERROR: {e}")))?;
        if !constant_time_eq_32(&actual_spki, &self.expected_spki_sha256) {
            return Err(TlsError::General("SPKI_PIN_MISMATCH".to_string()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS12_FORBIDDEN".to_string()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
pub struct PinnedTlsInfo {
    pub protocol_version: String,
    pub negotiated_kex_group: String,
    pub negotiated_kex_group_id: u16,
    pub negotiated_cipher_suite: String,
    pub verified_spki_sha256_hex: String,
}

/// Validates and decodes the mandatory 16-byte (32-hex) DirectTunnelBridge token.
fn parse_bridge_token_hex(raw: Option<&str>) -> Result<Zeroizing<[u8; 16]>, ChannelError> {
    let hex_str = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ChannelError::new(
                "BRIDGE_TOKEN_INVALID",
                "DirectTunnelBridge handshake token is missing (Fail-Closed)",
            )
        })?;
    if hex_str.len() != 32 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChannelError::new(
            "BRIDGE_TOKEN_INVALID",
            "DirectTunnelBridge handshake token must be exactly 32 hex chars (16 bytes)",
        ));
    }
    let decoded = Zeroizing::new(hex::decode(hex_str).map_err(|_| {
        ChannelError::new(
            "BRIDGE_TOKEN_INVALID",
            "DirectTunnelBridge handshake token hex decode failed",
        )
    })?);
    let mut token = Zeroizing::new([0u8; 16]);
    token.copy_from_slice(&decoded);
    Ok(token)
}

fn build_client_config(expected_spki_sha256: [u8; 32]) -> Result<Arc<ClientConfig>, ChannelError> {
    let mut provider: CryptoProvider = tls_aws_lc_rs::default_provider();
    provider.kx_groups = vec![tls_aws_lc_rs::kx_group::X25519MLKEM768];
    let supported_algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(SpkiPinVerifier {
        expected_spki_sha256,
        supported_algs,
    });

    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ChannelError::new("TLS_CONFIG_ERROR", e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    // Immune to RUSTSEC-2026-0349: explicitly disable TLS session tickets & PSK resumption.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

fn resolve_sni_name(dial_host: &str) -> ServerName<'static> {
    let trimmed = dial_host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ServerName::IpAddress(ip.into());
    }
    ServerName::try_from(trimmed.to_string())
        .unwrap_or_else(|_| ServerName::try_from("pcd-server".to_string()).expect("static SNI"))
}

pub fn establish_pinned_tls(
    dial_host: &str,
    dial_port: u16,
    use_bridge: bool,
    bridge_auth_token_hex: Option<&str>,
    expected_spki_sha256: [u8; 32],
    timeout: Duration,
) -> Result<(StreamOwned<ClientConnection, TcpStream>, PinnedTlsInfo), ChannelError> {
    if dial_port == 0 {
        return Err(ChannelError::new("INVALID_CONFIG", "dial_port must be 1..65535"));
    }

    let deadline = Instant::now() + timeout;

    // Fail-closed token validation BEFORE opening any TCP socket when bridge mode is enabled.
    let bridge_token_opt = if use_bridge {
        Some(parse_bridge_token_hex(bridge_auth_token_hex)?)
    } else {
        None
    };

    let target_addr = if use_bridge {
        format!("127.0.0.1:{dial_port}")
    } else if dial_host.contains(':') && !dial_host.starts_with('[') {
        format!("[{dial_host}]:{dial_port}")
    } else {
        format!("{dial_host}:{dial_port}")
    };

    let addrs: Vec<_> = target_addr
        .to_socket_addrs()
        .map_err(|e| ChannelError::new("IO_ERROR", format!("address resolve failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ChannelError::new("IO_ERROR", "no resolved socket address"));
    }

    // Try all resolved addresses (IPv4/IPv6 fallback) within overall deadline.
    let mut tcp_opt = None;
    let mut last_err = String::new();
    for sock_addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err = "connect deadline exceeded".to_string();
            break;
        }
        match TcpStream::connect_timeout(&sock_addr, remaining) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    let mut tcp = tcp_opt
        .ok_or_else(|| ChannelError::new("IO_ERROR", format!("TCP connect failed: {last_err}")))?;
    let _ = tcp.set_nodelay(true);

    // Mandatory 16-byte one-time bridge handshake token BEFORE TLS ClientHello.
    if let Some(token) = bridge_token_opt {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ChannelError::new("IO_ERROR", "deadline exceeded before bridge token"));
        }
        let _ = tcp.set_write_timeout(Some(rem));
        tcp.write_all(&*token).and_then(|()| tcp.flush()).map_err(|e| {
            ChannelError::new(
                "BRIDGE_TOKEN_INVALID",
                format!("failed to send DirectTunnelBridge token: {e}"),
            )
        })?;
    }

    let config = build_client_config(expected_spki_sha256)?;
    let sni = resolve_sni_name(dial_host);
    let mut conn = ClientConnection::new(config, sni)
        .map_err(|e| ChannelError::new("TLS_CONFIG_ERROR", e.to_string()))?;

    while conn.is_handshaking() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ChannelError::new("TLS_HANDSHAKE_FAILED", "TLS handshake deadline exceeded"));
        }
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        if let Err(err) = conn.complete_io(&mut tcp) {
            let msg = err.to_string();
            let code = if msg.contains("SPKI_PIN_MISMATCH") || msg.contains("SPKI_PARSE_ERROR") {
                "SPKI_MISMATCH"
            } else if msg.contains("TLS12_FORBIDDEN") {
                "KEX_DOWNGRADE"
            } else {
                "TLS_HANDSHAKE_FAILED"
            };
            return Err(ChannelError::new(code, format!("TLS handshake rejected: {msg}")));
        }
    }

    let proto = conn.protocol_version();
    if proto != Some(ProtocolVersion::TLSv1_3) {
        return Err(ChannelError {
            code: "KEX_DOWNGRADE",
            message: format!("negotiated TLS version is not TLS 1.3: {proto:?}"),
            negotiated_kex_group: None,
        });
    }

    let kex_group = conn.negotiated_key_exchange_group();
    let (group_name, group_id) = match kex_group {
        Some(g) => (g.name(), u16::from(g.name())),
        None => {
            return Err(ChannelError::new(
                "KEX_DOWNGRADE",
                "negotiated key exchange group unavailable",
            ));
        }
    };
    if group_name != NamedGroup::X25519MLKEM768 || group_id != EXPECTED_KEX_GROUP_ID {
        return Err(ChannelError {
            code: "KEX_DOWNGRADE",
            message: format!(
                "rejected non-hybrid key exchange group: {group_name:?} (0x{group_id:04x})"
            ),
            negotiated_kex_group: Some(format!("{group_name:?}")),
        });
    }

    let cipher = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "UNKNOWN".to_string());

    let info = PinnedTlsInfo {
        protocol_version: "TLSv1_3".to_string(),
        negotiated_kex_group: EXPECTED_KEX_GROUP_NAME.to_string(),
        negotiated_kex_group_id: group_id,
        negotiated_cipher_suite: cipher,
        verified_spki_sha256_hex: hex::encode(expected_spki_sha256),
    };

    Ok((StreamOwned::new(conn, tcp), info))
}
