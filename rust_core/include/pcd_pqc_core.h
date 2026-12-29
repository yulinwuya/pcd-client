#ifndef PCD_PQC_CORE_H
#define PCD_PQC_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns library version metadata as a heap-allocated UTF-8 string. Caller must free with pcd_free_string. */
char* pcd_version(void);

/* Zeroizes and frees a UTF-8 string previously returned by this library. Safe on NULL. */
void pcd_free_string(char* ptr);

/* Generates a fresh Ed25519 + FIPS 204 ML-DSA-65 device key bundle (JSON). */
char* pcd_generate_device_keys(void);

/* Derives public keys and key_id from 32-byte Ed25519 and ML-DSA-65 seeds (JSON input). */
char* pcd_derive_device_keys(const char* config_json);

/* Computes PCD-KEY-V1 key_id (32 lowercase hex) from raw Ed25519 (32B) and ML-DSA-65 (1952B) public keys (JSON input). */
char* pcd_compute_key_id(const char* config_json);

/* Dials TCP (optionally via DirectTunnelBridge loopback with mandatory 16-byte hex token),
 * executes TLS 1.3 X25519MLKEM768 handshake with constant-time SPKI SHA-256 pinning and
 * Resumption::disabled(), verifies server ML-DSA-65 challenge signature, and completes
 * client Ed25519 + ML-DSA-65 dual-sign authentication (JSON input/output). */
char* pcd_connect_and_auth(const char* config_json);

/* Executes an HTTP/1.1 request over an authenticated PinnedPqChannel handle (JSON input/output). */
char* pcd_http_request(uint64_t handle_id, const char* req_json);

/* Closes and zeroizes a single session handle. Returns 1 if found and closed, 0 otherwise. */
int32_t pcd_session_close(uint64_t handle_id);

/* Closes and zeroizes ALL active session handles (app lock / identity switch). Returns count closed. */
int32_t pcd_zeroize_all(void);

#ifdef __cplusplus
}
#endif

#endif /* PCD_PQC_CORE_H */
