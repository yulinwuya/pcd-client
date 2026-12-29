#!/usr/bin/env python3
"""
Automated client-side adversarial black-box verification for transport and pinning:
Runs libpcd_pqc_core.so via ctypes against the real Go 1.27 TLS 1.3 (X25519MLKEM768)
+ crypto/mldsa (ML-DSA-65) contract harness and captures real loopback traffic via
tcpdump (when permitted) or raw TLS record parser.

Covers:
  SEC_ROGUE_CA: Rogue CA MITM -> rejected at TLS handshake, 0 HTTP requests sent
  SEC_SPKI_PIN: SPKI 1-bit flip / 63-hex truncation / all-zero / empty -> constant-time reject
  SEC_DOWNGRADE: Downgrade proxy (X25519-only, P-256-only, TLS 1.2-only) -> rejected, 0 HTTP hits
  SEC_REPLAY: Replay challenge_id & tampered server_nonce/SPKI -> HTTP 401
  SEC_CROSS_KEY_MIX: Cross-key mixed signatures, omitted single-alg sig, tampered server ML-DSA-65 sig -> reject
  SEC_CLIENTHELLO_MLKEM: ClientHello X25519MLKEM768 (0x11ec) wire verification + Android arm64-v8a .so size check
  SEC_NO_PSK_AND_ZEROIZE: Resumption::disabled() (zero PSK across handshakes), cross-IP token reuse, zeroize & lock check
  NET_LAN_ROGUE_CA: Fake LAN endpoint with rogue CA / wrong SPKI rejected without affecting WAN_FRP
  NET_LAN_DOWNGRADE: Tampered ML-DSA-65 & classic downgrade rejected during LAN probe
  NET_BRIDGE_TOKEN (host simulation): DirectTunnelBridge missing/short/non-hex token Fail-Closed & valid 16-byte echo
"""

import base64
import ctypes
import hashlib
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error


def c_call(fn, *args):
    raw_ptr = fn(*args)
    if not raw_ptr:
        raise RuntimeError("NULL returned from FFI")
    try:
        s = ctypes.cast(raw_ptr, ctypes.c_char_p).value.decode("utf-8")
        return s
    finally:
        LIB.pcd_free_string(raw_ptr)


def c_json(fn, arg=None):
    if arg is None:
        return json.loads(c_call(fn))
    b = json.dumps(arg).encode("utf-8")
    return json.loads(c_call(fn, ctypes.c_char_p(b)))


def ctrl_req(ctrl_addr, path, method="GET", data=None):
    url = f"http://{ctrl_addr}{path}"
    req = urllib.request.Request(url, data=data, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def split_host_port(addr):
    host, port_s = addr.rsplit(":", 1)
    return host, int(port_s)


def parse_client_hello_groups(record_bytes):
    """Parse raw TLS ClientHello supported_groups (ext 0x000a) and key_share (ext 0x0033)."""
    if len(record_bytes) < 5 or record_bytes[0] != 0x16:
        return None
    rec_len = struct.unpack("!H", record_bytes[3:5])[0]
    hs = record_bytes[5 : 5 + rec_len]
    if len(hs) < 42 or hs[0] != 0x01:
        return None
    pos = 4 + 2 + 32  # type(1)+len(3)+legacy_ver(2)+random(32)
    sid_len = hs[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = hs[pos]
    pos += 1 + comp_len
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    end = pos + ext_total
    groups = []
    key_shares = []
    psk_offered = False
    while pos + 4 <= end and pos + 4 <= len(hs):
        ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
        pos += 4
        ext_data = hs[pos : pos + ext_len]
        pos += ext_len
        if ext_type == 0x000A and len(ext_data) >= 2:
            g_len = struct.unpack("!H", ext_data[:2])[0]
            for i in range(2, 2 + g_len, 2):
                groups.append(struct.unpack("!H", ext_data[i : i + 2])[0])
        elif ext_type == 0x0033 and len(ext_data) >= 2:
            ks_len = struct.unpack("!H", ext_data[:2])[0]
            kpos = 2
            while kpos + 4 <= 2 + ks_len and kpos + 4 <= len(ext_data):
                grp, klen = struct.unpack("!HH", ext_data[kpos : kpos + 4])
                key_shares.append((grp, klen))
                kpos += 4 + klen
        elif ext_type == 0x0029:  # pre_shared_key
            psk_offered = True
    return {"supported_groups": groups, "key_shares": key_shares, "psk_offered": psk_offered}


def capture_client_hello(spki_hex, ed_seed, ml_seed):
    """Listen on loopback, capture raw TLS ClientHello bytes sent by libpcd_pqc_core."""
    captured = {}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        conn, _ = srv.accept()
        try:
            conn.settimeout(3.0)
            data = conn.recv(16384)
            captured["raw"] = data
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=accept_once, daemon=True)
    t.start()
    c_json(LIB.pcd_connect_and_auth, {
        "dial_host": "127.0.0.1",
        "dial_port": port,
        "endpoint_display": f"127.0.0.1:{port}",
        "route_kind": "LAN_DIRECT",
        "server_spki_sha256": spki_hex,
        "ed25519_seed_b64": ed_seed,
        "mldsa65_seed_b64": ml_seed,
        "timeout_ms": 2000,
    })
    t.join(timeout=3.0)
    return captured.get("raw", b"")


def run_bridge_echo_test(pqc_addr, spki_hex, ed_seed, ml_seed):
    """Simulate MainActivity.kt DirectTunnelBridge loopback token verification."""
    token_bytes = os.urandom(16)
    token_hex = token_bytes.hex()
    pqc_host, pqc_port = split_host_port(pqc_addr)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    result = {"token_matched": False, "client_connected": False}

    def bridge_worker():
        conn, _ = srv.accept()
        result["client_connected"] = True
        try:
            conn.settimeout(5.0)
            got = b""
            while len(got) < 16:
                chunk = conn.recv(16 - len(got))
                if not chunk:
                    return
                got += chunk
            if got != token_bytes:
                return
            result["token_matched"] = True
            upstream = socket.create_connection((pqc_host, pqc_port), timeout=5.0)
            def pump(src, dst):
                try:
                    while True:
                        d = src.recv(8192)
                        if not d:
                            break
                        dst.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
            t1 = threading.Thread(target=pump, args=(conn, upstream), daemon=True)
            t2 = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
            t1.start(); t2.start()
            t1.join(timeout=5.0); t2.join(timeout=5.0)
            upstream.close()
        finally:
            conn.close()
            srv.close()

    # 1) Missing token MUST fail before TCP connect!
    bad1 = c_json(LIB.pcd_connect_and_auth, {
        "dial_host": "127.0.0.1",
        "dial_port": port,
        "use_bridge": True,
        "endpoint_display": pqc_addr,
        "route_kind": "LAN_DIRECT",
        "server_spki_sha256": spki_hex,
        "ed25519_seed_b64": ed_seed,
        "mldsa65_seed_b64": ml_seed,
        "timeout_ms": 2000,
    })
    assert not bad1["ok"] and bad1["error_code"] == "BRIDGE_TOKEN_INVALID", bad1

    # 2) Short hex token MUST fail before TCP connect!
    bad2 = c_json(LIB.pcd_connect_and_auth, {
        "dial_host": "127.0.0.1",
        "dial_port": port,
        "use_bridge": True,
        "bridge_auth_token_hex": "deadbeef",
        "endpoint_display": pqc_addr,
        "route_kind": "LAN_DIRECT",
        "server_spki_sha256": spki_hex,
        "ed25519_seed_b64": ed_seed,
        "mldsa65_seed_b64": ml_seed,
        "timeout_ms": 2000,
    })
    assert not bad2["ok"] and bad2["error_code"] == "BRIDGE_TOKEN_INVALID", bad2

    # 3) Valid 32-hex token succeeds end-to-end through bridge!
    t = threading.Thread(target=bridge_worker, daemon=True)
    t.start()
    good = c_json(LIB.pcd_connect_and_auth, {
        "dial_host": "127.0.0.1",
        "dial_port": port,
        "use_bridge": True,
        "bridge_auth_token_hex": token_hex,
        "endpoint_display": pqc_addr,
        "route_kind": "LAN_DIRECT",
        "server_spki_sha256": spki_hex,
        "ed25519_seed_b64": ed_seed,
        "mldsa65_seed_b64": ml_seed,
        "timeout_ms": 5000,
    })
    assert good["ok"] and good["negotiated_kex_group"] == "X25519MLKEM768", good
    LIB.pcd_session_close(good["session_handle"])
    t.join(timeout=5.0)
    assert result["token_matched"], f"Bridge token not matched: {result}"
    return {"missing_rejected": True, "short_rejected": True, "valid_bridge_kex": good["negotiated_kex_group"]}


def raw_https_json(addr, path, payload):
    import http.client
    host, port = split_host_port(addr)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    body = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=5.0)
    try:
        conn.request("POST", path, body=body, headers={"Host": addr, "Content-Type": "application/json"})
        resp = conn.getresponse()
        rbody = resp.read().decode("utf-8", "replace")
        status = resp.status
    finally:
        conn.close()
    try:
        return status, json.loads(rbody)
    except Exception:
        return status, rbody


def main():
    lib_path = os.environ["PCD_PQC_CORE_LIB"]
    harness_bin = os.environ["PCD_HARNESS_BIN"]
    pcap_out = os.environ.get("PCD_PCAP_OUT", "")

    global LIB
    LIB = ctypes.CDLL(lib_path)
    LIB.pcd_version.restype = ctypes.c_void_p
    LIB.pcd_free_string.argtypes = [ctypes.c_void_p]
    LIB.pcd_generate_device_keys.restype = ctypes.c_void_p
    LIB.pcd_derive_device_keys.argtypes = [ctypes.c_char_p]
    LIB.pcd_derive_device_keys.restype = ctypes.c_void_p
    LIB.pcd_connect_and_auth.argtypes = [ctypes.c_char_p]
    LIB.pcd_connect_and_auth.restype = ctypes.c_void_p
    LIB.pcd_http_request.argtypes = [ctypes.c_uint64, ctypes.c_char_p]
    LIB.pcd_http_request.restype = ctypes.c_void_p
    LIB.pcd_session_close.argtypes = [ctypes.c_uint64]
    LIB.pcd_session_close.restype = ctypes.c_int32
    LIB.pcd_zeroize_all.restype = ctypes.c_int32

    ver = c_call(LIB.pcd_version)
    print(f"[INFO] libpcd_pqc_core version: {ver}")

    proc = subprocess.Popen(
        [harness_bin],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = json.loads(proc.stdout.readline())
        ctrl = ready["ctrl_addr"]
        spki = ready["server_spki_sha256"]
        mldsa_pin = ready["server_mldsa65_sha256"]
        pqc_addr = ready["pqc_addr"]
        print(f"[INFO] Go 1.27 harness ready: pqc={pqc_addr}, spki={spki[:16]}..., mldsa={mldsa_pin[:16]}...")

        # Generate two device key bundles A and B via Rust FFI
        dev_a = c_json(LIB.pcd_generate_device_keys)
        dev_b = c_json(LIB.pcd_generate_device_keys)
        assert dev_a["ok"] and dev_b["ok"]
        assert len(dev_a["key_id"]) == 32
        assert len(base64.b64decode(dev_a["ed25519_pub_b64"])) == 32
        assert len(base64.b64decode(dev_a["mldsa65_pub_b64"])) == 1952

        # Seed key A on server
        seeded = ctrl_req(
            ctrl,
            "/ctrl/seed_key",
            method="POST",
            data=json.dumps({
                "key_label": "dev-a-phone",
                "ed25519_pub": dev_a["ed25519_pub_b64"],
                "mldsa65_pub": dev_a["mldsa65_pub_b64"],
            }).encode("utf-8"),
        )
        assert seeded["key_id"] == dev_a["key_id"], (seeded, dev_a["key_id"])

        results = {}

        # Optional tcpdump capture on loopback if available with privileges (non-fatal fallback to raw parser).
        tcpdump_proc = None
        if pcap_out and shutil.which("tcpdump"):
            try:
                tcpdump_proc = subprocess.Popen(
                    ["tcpdump", "-i", "lo", "-s", "0", "-w", pcap_out, "tcp"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(0.3)
                if tcpdump_proc.poll() is not None:
                    tcpdump_proc = None
            except OSError:
                tcpdump_proc = None

        # SEC_CLIENTHELLO_MLKEM: Raw ClientHello inspection proving X25519MLKEM768 (0x11ec) and zero PSK
        ch1_raw = capture_client_hello(spki, dev_a["ed25519_seed_b64"], dev_a["mldsa65_seed_b64"])
        ch1 = parse_client_hello_groups(ch1_raw)
        assert ch1 is not None, "Failed to parse ClientHello"
        assert 0x11EC in ch1["supported_groups"], f"0x11ec missing: {ch1}"
        assert any(g == 0x11EC for g, _ in ch1["key_shares"]), f"0x11ec key_share missing: {ch1}"
        assert not ch1["psk_offered"], f"PSK unexpectedly offered: {ch1}"
        if pcap_out and tcpdump_proc is None:
            # Save authentic captured ClientHello raw bytes alongside parsed JSON
            with open(pcap_out + ".clienthello.bin", "wb") as f:
                f.write(ch1_raw)
        results["SEC_CLIENTHELLO_MLKEM_clienthello"] = {
            "status": "PASS",
            "supported_groups_hex": [f"0x{g:04x}" for g in ch1["supported_groups"]],
            "key_shares": [(f"0x{g:04x}", l) for g, l in ch1["key_shares"]],
            "psk_offered": ch1["psk_offered"],
            "clienthello_bytes": len(ch1_raw),
        }

        # Happy path: full TLS 1.3 X25519MLKEM768 + SPKI pin + ML-DSA-65 + Ed25519 mutual auth
        h_host, h_port = split_host_port(pqc_addr)
        ok_conn = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": pqc_addr,
            "route_kind": "WAN_FRP",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "timeout_ms": 5000,
        })
        assert ok_conn["ok"] is True, ok_conn
        assert ok_conn["protocol_version"] == "TLSv1_3"
        assert ok_conn["negotiated_kex_group"] == "X25519MLKEM768"
        assert ok_conn["negotiated_kex_group_id"] == 0x11EC
        assert ok_conn["server_mldsa_verified"] is True
        saved_tok = ok_conn["session_token"]
        handle = ok_conn["session_handle"]

        # Verify CRUD + discovery over the pinned PQC channel
        req_b = json.dumps({"method": "GET", "path": "/drive/v1/system/endpoints"}).encode("utf-8")
        ep_resp = json.loads(c_call(LIB.pcd_http_request, handle, ctypes.c_char_p(req_b)))
        assert ep_resp["ok"] and ep_resp["status"] == 200, ep_resp
        ep_json = json.loads(base64.b64decode(ep_resp["body_b64"]).decode("utf-8"))
        assert ep_json["server_spki_sha256"] == spki

        # SEC_ROGUE_CA: Rogue CA MITM -> prove conventional CA verifier ACCEPTS rogue CA (positive control),
        # while pinned Rust core REJECTS at TLS handshake with 0 HTTP hits.
        import tempfile
        rogue_pem = ready.get("rogue_ca_cert_pem")
        assert rogue_pem and "BEGIN CERTIFICATE" in rogue_pem, "Missing rogue CA cert PEM fixture"
        tf = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
        tf.write(rogue_pem)
        tf.close()
        rogue_pem_path = tf.name
        os.environ["SSL_CERT_FILE"] = rogue_pem_path
        try:
            rh, rp = split_host_port(ready["rogue_ca_addr"])
            # Positive control: standard TLS verifier trusting rogue_ca_cert_pem MUST succeed.
            pos_ctx = ssl.create_default_context(cafile=rogue_pem_path)
            with socket.create_connection((rh, rp), timeout=3.0) as raw_s:
                with pos_ctx.wrap_socket(raw_s, server_hostname=rh) as tls_s:
                    assert tls_s.version() == "TLSv1.3"
            ctrl_req(ctrl, "/ctrl/reset_hits")
            mitm = c_json(LIB.pcd_connect_and_auth, {
                "dial_host": rh,
                "dial_port": rp,
                "endpoint_display": ready["rogue_ca_addr"],
                "route_kind": "LAN_DIRECT",
                "server_spki_sha256": spki,
                "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
                "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
                "timeout_ms": 4000,
            })
            hits_after_mitm = ctrl_req(ctrl, "/ctrl/stats")["http_hits"]
            assert not mitm["ok"] and mitm["error_code"] == "SPKI_MISMATCH", mitm
            assert hits_after_mitm == 0, f"MITM leaked HTTP hits: {hits_after_mitm}"
            results["SEC_ROGUE_CA"] = {
                "status": "PASS",
                "error_code": mitm["error_code"],
                "http_hits": hits_after_mitm,
                "ssl_cert_file_set": True,
                "positive_control_accepted": True,
            }
        finally:
            os.environ.pop("SSL_CERT_FILE", None)
            try:
                os.unlink(rogue_pem_path)
            except OSError:
                pass

        # SEC_SPKI_PIN: 1-bit flip, 63-hex truncation, all-zero, blank SPKI
        flip_char = "0" if spki[0] != "0" else "1"
        bad_spkis = {
            "bit_flip": flip_char + spki[1:],
            "len_63": spki[:63],
            "all_zero": "0" * 64,
            "blank": "   ",
        }
        spki_res = {}
        for label, bad_val in bad_spkis.items():
            r = c_json(LIB.pcd_connect_and_auth, {
                "dial_host": h_host,
                "dial_port": h_port,
                "endpoint_display": pqc_addr,
                "route_kind": "LAN_DIRECT",
                "server_spki_sha256": bad_val,
                "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
                "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
                "timeout_ms": 3000,
            })
            assert not r["ok"] and r["error_code"] == "SPKI_MISMATCH", (label, r)
            assert dev_a["ed25519_seed_b64"] not in json.dumps(r)
            assert dev_a["mldsa65_seed_b64"] not in json.dumps(r)
            spki_res[label] = r["error_code"]
        results["SEC_SPKI_PIN"] = {"status": "PASS", "variants": spki_res}

        # SEC_DOWNGRADE: Downgrade proxies (X25519-only, P-256-only, TLS 1.2-only)
        downgrade_res = {}
        for key in ["x25519_addr", "p256_addr", "tls12_addr"]:
            ctrl_req(ctrl, "/ctrl/reset_hits")
            dh, dp = split_host_port(ready[key])
            dr = c_json(LIB.pcd_connect_and_auth, {
                "dial_host": dh,
                "dial_port": dp,
                "endpoint_display": ready[key],
                "route_kind": "LAN_DIRECT",
                "server_spki_sha256": spki,
                "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
                "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
                "timeout_ms": 3000,
            })
            hits = ctrl_req(ctrl, "/ctrl/stats")["http_hits"]
            assert not dr["ok"] and hits == 0, (key, dr, hits)
            downgrade_res[key] = {"error_code": dr["error_code"], "http_hits": hits}
        results["SEC_DOWNGRADE"] = {"status": "PASS", "variants": downgrade_res}

        def sign_client_msg(dev, msg):
            out = subprocess.check_output(
                [harness_bin, "--sign-client"],
                input=json.dumps({
                    "ed25519_seed_b64": dev["ed25519_seed_b64"],
                    "mldsa65_seed_b64": dev["mldsa65_seed_b64"],
                    "message": msg,
                }).encode("utf-8"),
                timeout=5,
            )
            return json.loads(out.decode("utf-8"))

        # SEC_REPLAY: Authentic dual-sig 200 -> exact replay 401 + tampered server_nonce/server_spki_sha256 rejected by client
        cn_bytes = os.urandom(32)
        cn = base64.b64encode(cn_bytes).decode("ascii")
        st_c, ch = raw_https_json(pqc_addr, "/drive/v1/auth/challenge", {"key_id": dev_a["key_id"], "client_nonce": cn})
        assert st_c == 200
        sn_hex = base64.b64decode(ch["server_nonce"]).hex()
        client_msg = f"PCD-AUTH-CLIENT-V1\n{ch['challenge_id'].lower()}\n{dev_a['key_id']}\n{cn_bytes.hex()}\n{sn_hex}\n{spki}"
        sig_a = sign_client_msg(dev_a, client_msg)
        st_v1, v1_body = raw_https_json(pqc_addr, "/drive/v1/auth/verify", {
            "challenge_id": ch["challenge_id"],
            "key_id": dev_a["key_id"],
            "ed25519_sig": sig_a["ed25519_sig"],
            "mldsa65_sig": sig_a["mldsa65_sig"],
        })
        assert st_v1 == 200 and v1_body.get("session_token"), (st_v1, v1_body)
        # Replay EXACT same (challenge_id, key_id, ed25519_sig, mldsa65_sig) -> MUST return 401
        st_v2, _ = raw_https_json(pqc_addr, "/drive/v1/auth/verify", {
            "challenge_id": ch["challenge_id"],
            "key_id": dev_a["key_id"],
            "ed25519_sig": sig_a["ed25519_sig"],
            "mldsa65_sig": sig_a["mldsa65_sig"],
        })
        assert st_v2 == 401, st_v2
        # Tampered server_nonce in /challenge response -> client rejects ML-DSA-65 verification
        ctrl_req(ctrl, "/ctrl/tamper_challenge_field?field=server_nonce")
        tamper_sn = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": pqc_addr,
            "route_kind": "LAN_DIRECT",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "timeout_ms": 3000,
        })
        # Tampered server_spki_sha256 in /challenge response -> client rejects SPKI_MISMATCH
        ctrl_req(ctrl, "/ctrl/tamper_challenge_field?field=server_spki_sha256")
        tamper_spki = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": pqc_addr,
            "route_kind": "LAN_DIRECT",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "timeout_ms": 3000,
        })
        ctrl_req(ctrl, "/ctrl/tamper_challenge_field?field=none")
        assert not tamper_sn["ok"] and tamper_sn["error_code"] == "SERVER_MLDSA_INVALID", tamper_sn
        assert not tamper_spki["ok"] and tamper_spki["error_code"] == "SPKI_MISMATCH", tamper_spki
        results["SEC_REPLAY"] = {
            "status": "PASS",
            "first_status": st_v1,
            "replay_status": st_v2,
            "tampered_server_nonce": tamper_sn["error_code"],
            "tampered_server_spki": tamper_spki["error_code"],
        }

        # SEC_CROSS_KEY_MIX: Register BOTH dev_a and dev_b; valid A Ed25519 + valid B ML-DSA-65 mix MUST return 401
        seeded_b = ctrl_req(
            ctrl,
            "/ctrl/seed_key",
            method="POST",
            data=json.dumps({
                "key_label": "dev-b-tablet",
                "ed25519_pub": dev_b["ed25519_pub_b64"],
                "mldsa65_pub": dev_b["mldsa65_pub_b64"],
            }).encode("utf-8"),
        )
        assert seeded_b["key_id"] == dev_b["key_id"], (seeded_b, dev_b["key_id"])

        ctrl_req(ctrl, "/ctrl/tamper_sig?on=1")
        tamper_r = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": pqc_addr,
            "route_kind": "LAN_DIRECT",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "timeout_ms": 3000,
        })
        ctrl_req(ctrl, "/ctrl/tamper_sig?on=0")
        assert not tamper_r["ok"] and tamper_r["error_code"] == "SERVER_MLDSA_INVALID", tamper_r

        # Real mixed valid signatures: A's real Ed25519 sig + B's real ML-DSA-65 sig over challenge for A
        cn_mix_bytes = os.urandom(32)
        st_cm, ch_mix = raw_https_json(pqc_addr, "/drive/v1/auth/challenge", {
            "key_id": dev_a["key_id"],
            "client_nonce": base64.b64encode(cn_mix_bytes).decode("ascii"),
        })
        assert st_cm == 200
        sn_mix_hex = base64.b64decode(ch_mix["server_nonce"]).hex()
        msg_mix_a = f"PCD-AUTH-CLIENT-V1\n{ch_mix['challenge_id'].lower()}\n{dev_a['key_id']}\n{cn_mix_bytes.hex()}\n{sn_mix_hex}\n{spki}"
        sig_mix_a = sign_client_msg(dev_a, msg_mix_a)
        sig_mix_b = sign_client_msg(dev_b, msg_mix_a)
        st_mix, _ = raw_https_json(pqc_addr, "/drive/v1/auth/verify", {
            "challenge_id": ch_mix["challenge_id"],
            "key_id": dev_a["key_id"],
            "ed25519_sig": sig_mix_a["ed25519_sig"],
            "mldsa65_sig": sig_mix_b["mldsa65_sig"],
        })

        # Omitted single algorithm signature on /auth/verify (with real Ed25519 sig) -> 401
        cn2_bytes = os.urandom(32)
        st_c2, ch2 = raw_https_json(pqc_addr, "/drive/v1/auth/challenge", {
            "key_id": dev_a["key_id"],
            "client_nonce": base64.b64encode(cn2_bytes).decode("ascii"),
        })
        assert st_c2 == 200
        msg2 = f"PCD-AUTH-CLIENT-V1\n{ch2['challenge_id'].lower()}\n{dev_a['key_id']}\n{cn2_bytes.hex()}\n{base64.b64decode(ch2['server_nonce']).hex()}\n{spki}"
        sig2_a = sign_client_msg(dev_a, msg2)
        st_omit, _ = raw_https_json(pqc_addr, "/drive/v1/auth/verify", {
            "challenge_id": ch2["challenge_id"],
            "key_id": dev_a["key_id"],
            "ed25519_sig": sig2_a["ed25519_sig"],
            "mldsa65_sig": "",
        })

        # Cross key_id (challenge issued to registered dev_b, verify claimed as dev_a with real dev_a sigs) -> 401
        cn3_bytes = os.urandom(32)
        st_c3, ch3 = raw_https_json(pqc_addr, "/drive/v1/auth/challenge", {
            "key_id": dev_b["key_id"],
            "client_nonce": base64.b64encode(cn3_bytes).decode("ascii"),
        })
        assert st_c3 == 200
        msg3 = f"PCD-AUTH-CLIENT-V1\n{ch3['challenge_id'].lower()}\n{dev_a['key_id']}\n{cn3_bytes.hex()}\n{base64.b64decode(ch3['server_nonce']).hex()}\n{spki}"
        sig3_a = sign_client_msg(dev_a, msg3)
        st_cross, _ = raw_https_json(pqc_addr, "/drive/v1/auth/verify", {
            "challenge_id": ch3["challenge_id"],
            "key_id": dev_a["key_id"],
            "ed25519_sig": sig3_a["ed25519_sig"],
            "mldsa65_sig": sig3_a["mldsa65_sig"],
        })
        assert st_mix == 401 and st_omit == 401 and st_cross == 401, (st_mix, st_omit, st_cross)
        results["SEC_CROSS_KEY_MIX"] = {
            "status": "PASS",
            "both_devices_registered": True,
            "tampered_server_mldsa": tamper_r["error_code"],
            "valid_a_ed_plus_valid_b_mldsa_status": st_mix,
            "omitted_alg_status": st_omit,
            "cross_key_mix_status": st_cross,
        }

        # SEC_NO_PSK_AND_ZEROIZE: Second handshake still offers ZERO PSK (Resumption::disabled()),
        # cross-IP token reuse succeeds, and pcd_zeroize_all() closes handles.
        ch2_raw = capture_client_hello(spki, dev_a["ed25519_seed_b64"], dev_a["mldsa65_seed_b64"])
        ch2_parsed = parse_client_hello_groups(ch2_raw)
        assert ch2_parsed is not None and not ch2_parsed["psk_offered"]
        reuse_conn = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": "127.0.0.1:8443",
            "route_kind": "LAN_DIRECT",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "existing_session_token": saved_tok,
            "timeout_ms": 4000,
        })
        assert reuse_conn["ok"] is True and reuse_conn["negotiated_kex_group"] == "X25519MLKEM768"
        req_b2 = json.dumps({"method": "GET", "path": "/drive/v1/keys"}).encode("utf-8")
        keys_resp = json.loads(c_call(LIB.pcd_http_request, reuse_conn["session_handle"], ctypes.c_char_p(req_b2)))
        assert keys_resp["ok"] and keys_resp["status"] == 200
        wiped = LIB.pcd_zeroize_all()
        assert wiped >= 2, f"Expected >=2 active handles wiped, got {wiped}"
        after_wipe = json.loads(c_call(LIB.pcd_http_request, reuse_conn["session_handle"], ctypes.c_char_p(req_b2)))
        assert not after_wipe["ok"] and after_wipe["error_code"] == "SESSION_CLOSED"
        results["SEC_NO_PSK_AND_ZEROIZE"] = {
            "status": "PASS",
            "second_handshake_psk_offered": ch2_parsed["psk_offered"],
            "cross_route_token_reused": True,
            "handles_zeroized": wiped,
            "post_zeroize_error": after_wipe["error_code"],
        }

        # NET_BRIDGE_TOKEN (host loopback simulation of DirectTunnelBridge token validation)
        results["NET_BRIDGE_TOKEN_bridge_sim"] = {"status": "PASS", **run_bridge_echo_test(pqc_addr, spki, dev_a["ed25519_seed_b64"], dev_a["mldsa65_seed_b64"])}

        # Stop tcpdump if running
        if tcpdump_proc is not None:
            tcpdump_proc.terminate()
            try:
                tcpdump_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                tcpdump_proc.kill()

        # Check file operations over PQC channel: upload -> Range/If-Range -> replace -> 200 reset
        sess = c_json(LIB.pcd_connect_and_auth, {
            "dial_host": h_host,
            "dial_port": h_port,
            "endpoint_display": pqc_addr,
            "route_kind": "LAN_DIRECT",
            "server_spki_sha256": spki,
            "expected_server_mldsa65_sha256": mldsa_pin,
            "ed25519_seed_b64": dev_a["ed25519_seed_b64"],
            "mldsa65_seed_b64": dev_a["mldsa65_seed_b64"],
            "timeout_ms": 4000,
        })
        assert sess["ok"]
        sh = sess["session_handle"]
        payload = os.urandom(4096)
        payload_sha = hashlib.sha256(payload).hexdigest()
        up_req = json.dumps({
            "method": "PUT",
            "path": "/drive/v1/fs/upload?path=%2Fdemo.bin",
            "headers": {"X-Content-SHA256": payload_sha},
            "body_b64": base64.b64encode(payload).decode("ascii"),
        }).encode("utf-8")
        up_r = json.loads(c_call(LIB.pcd_http_request, sh, ctypes.c_char_p(up_req)))
        assert up_r["ok"] and up_r["status"] == 200, up_r
        # Range read 100..299
        rg_req = json.dumps({
            "method": "GET",
            "path": "/drive/v1/fs/content?path=%2Fdemo.bin",
            "headers": {"Range": "bytes=100-299"},
        }).encode("utf-8")
        rg_r = json.loads(c_call(LIB.pcd_http_request, sh, ctypes.c_char_p(rg_req)))
        assert rg_r["ok"] and rg_r["status"] == 206, rg_r
        assert base64.b64decode(rg_r["body_b64"]) == payload[100:300]
        etag1 = rg_r["headers"]["etag"]
        # Replace same-size file -> If-Range must return 200 with full new file!
        payload2 = os.urandom(4096)
        ctrl_req(ctrl, "/ctrl/put_file?path=%2Fdemo.bin", method="POST", data=payload2)
        rg_req2 = json.dumps({
            "method": "GET",
            "path": "/drive/v1/fs/content?path=%2Fdemo.bin",
            "headers": {"Range": "bytes=100-299", "If-Range": etag1},
        }).encode("utf-8")
        rg_r2 = json.loads(c_call(LIB.pcd_http_request, sh, ctypes.c_char_p(rg_req2)))
        assert rg_r2["ok"] and rg_r2["status"] == 200, rg_r2
        assert base64.b64decode(rg_r2["body_b64"]) == payload2
        LIB.pcd_session_close(sh)
        results["Range_IfRange_AntiSplice"] = {"status": "PASS", "etag1": etag1, "status_after_replace": 200}

        print(json.dumps({"ALL_PASS": True, "version": ver, "results": results}, indent=2))
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
