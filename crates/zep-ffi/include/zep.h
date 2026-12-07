#ifndef ZEP_FFI_H
#define ZEP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ZEP wire constants & error codes matching zep-wire::ErrorCode. */
#define ZEP_ABI_VERSION 4u
#define ZEP_HEADER_SIZE 32u

#define ZEP_FLAG_E2EE            0x01u
#define ZEP_FLAG_COMPRESSED_ZSTD 0x02u
#define ZEP_FLAG_END_STREAM      0x04u
#define ZEP_FLAG_PRIORITY_HIGH   0x08u
#define ZEP_FLAG_BATCH_DAG       0x10u
#define ZEP_FLAG_SLAB            0x20u
#define ZEP_FLAG_CODEC_CANON     0x40u
#define ZEP_FLAG_TYPED_RESULT    0x80u

#define ZEP_OK                         0
#define ZEP_ERR_INVALID_MAGIC          1
#define ZEP_ERR_UNSUPPORTED_VERSION    2
#define ZEP_ERR_INVALID_OPCODE         3
#define ZEP_ERR_INVALID_LANE           4
#define ZEP_ERR_BAD_CRC                5
#define ZEP_ERR_PAYLOAD_TOO_LARGE      6
#define ZEP_ERR_INVALID_STATE          7
#define ZEP_ERR_AUTH_DENIED            8
#define ZEP_ERR_SCHEMA_DRIFT           9
#define ZEP_ERR_CAP_NOT_FOUND         10
#define ZEP_ERR_EXEC_FAILED           11
#define ZEP_ERR_DECODE_ERROR          12
#define ZEP_ERR_FLOW_CONTROL          13
#define ZEP_ERR_CRYPTO_ERROR          14
#define ZEP_ERR_REPLAY_DETECTED       15
#define ZEP_ERR_TOKEN_EXPIRED         16
#define ZEP_ERR_SCOPE_DENIED          17
#define ZEP_ERR_LEASE_EXPIRED         18
#define ZEP_ERR_JOB_NOT_FOUND         19
#define ZEP_ERR_APPROVAL_DENIED       20
#define ZEP_ERR_APPROVAL_REQUIRED     21

/* Opaque handle for a native sandboxed ZEP capability worker. */
typedef struct ZepWorkerHandle ZepWorkerHandle;

/* Opaque handle for an authenticated remote ZEP client (zep+quic://, zep+wss://, zep+shm://). */
typedef struct ZepClientHandle ZepClientHandle;

/* Returns the ZEP C-ABI revision (4; binary-compatible across ZEP v4/v5). */
uint32_t zep_abi_version(void);

/* Generates a CSPRNG Ed25519 keypair into out_secret32[32] and out_public32[32]. Returns 0 on success. */
int32_t zep_generate_keypair(uint8_t *out_secret32, uint8_t *out_public32);

/* Computes the 32-byte BLAKE3 digest of data[0..len] into out32. Returns 0 on success. */
int32_t zep_blake3_hash(const uint8_t *data, size_t len, uint8_t *out32);

/* Encodes a 32-byte little-endian ZEP wire header with hardware CRC32C into out32. */
int32_t zep_frame_encode_header(
    uint8_t opcode,
    uint8_t flags,
    uint8_t lane,
    uint32_t stream_id,
    uint32_t payload_len,
    uint64_t seq,
    uint32_t epoch,
    uint8_t *out32
);

/* Decodes and validates a 32-byte ZEP wire header. Returns 0 or positive ZEP_ERR_*. */
int32_t zep_frame_decode_header(
    const uint8_t *in32,
    uint8_t *out_opcode,
    uint8_t *out_flags,
    uint8_t *out_lane,
    uint32_t *out_stream_id,
    uint32_t *out_payload_len,
    uint64_t *out_seq,
    uint32_t *out_epoch
);

/* Creates a sandboxed native PC-Control ZEP worker rooted at UTF-8 path root_ptr[0..root_len]. */
ZepWorkerHandle *zep_worker_new(const uint8_t *root_ptr, size_t root_len);

/* Releases a worker created by zep_worker_new. */
void zep_worker_free(ZepWorkerHandle *handle);

/* Returns ZEP-Canon encoded CapIndexPayload. Free with zep_buffer_free. */
int32_t zep_worker_cap_index_canon(
    const ZepWorkerHandle *handle,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Executes a ZEP-Canon ExecRequest with mandatory BLAKE3 pin; returns ZEP-Canon TypedResultPayload. */
int32_t zep_worker_exec_canon(
    const ZepWorkerHandle *handle,
    const uint8_t *req_ptr,
    size_t req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Executes a ZEP-Canon ExecDagRequest with mandatory per-step BLAKE3 pins. */
int32_t zep_worker_exec_dag_canon(
    const ZepWorkerHandle *handle,
    const uint8_t *req_ptr,
    size_t req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Connects an authenticated remote ZEP client (Noise_IK E2EE + ZPOP PoP) to uri_ptr[0..uri_len].
 * Pass cert_der_ptr == NULL / cert_der_len == 0 to validate TLS 1.3 via Mozilla WebPKI roots.
 * Returns NULL on failure. Free with zep_client_free. */
ZepClientHandle *zep_client_connect(
    const uint8_t *uri_ptr,
    size_t uri_len,
    const uint8_t *noise_pub32,
    const uint8_t *holder_secret32,
    const uint8_t *token_ptr,
    size_t token_len,
    const uint8_t *cert_der_ptr,
    size_t cert_der_len
);

/* Gracefully closes and frees a remote client created by zep_client_connect. */
void zep_client_free(ZepClientHandle *handle);

/* Sends an encrypted HEARTBEAT frame and returns the echoed bytes. Free with zep_buffer_free. */
int32_t zep_client_heartbeat(
    const ZepClientHandle *handle,
    const uint8_t *data_ptr,
    size_t data_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Fetches the remote daemon's token-scoped ZEP-Canon CapIndexPayload. Free with zep_buffer_free. */
int32_t zep_client_cap_index_canon(
    const ZepClientHandle *handle,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Executes a ZEP-Canon ExecRequest over Noise_IK E2EE; returns ZEP-Canon TypedResultPayload. */
int32_t zep_client_exec_canon(
    const ZepClientHandle *handle,
    const uint8_t *req_ptr,
    size_t req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Executes a ZEP-Canon ExecDagRequest over Noise_IK E2EE; returns ZEP-Canon TypedResultPayload. */
int32_t zep_client_exec_dag_canon(
    const ZepClientHandle *handle,
    const uint8_t *req_ptr,
    size_t req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Frees a buffer returned by any zep_worker_* or zep_client_* function. */
void zep_buffer_free(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ZEP_FFI_H */
