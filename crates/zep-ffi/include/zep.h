#ifndef ZEP_FFI_H
#define ZEP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle for a native sandboxed ZEP capability worker. */
typedef struct ZepWorkerHandle ZepWorkerHandle;

/* Returns the ZEP C-ABI version (4 for ZEP v4.0). */
uint32_t zep_abi_version(void);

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

/* Decodes and validates a 32-byte ZEP wire header. Returns 0 or positive ErrorCode. */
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

/* Frees a buffer returned by any zep_worker_* function. */
void zep_buffer_free(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ZEP_FFI_H */
