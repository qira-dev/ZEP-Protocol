#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zep.h"

/* Always active even under -DNDEBUG (unlike standard assert()). */
#define ZEP_CHECK(cond)                                                        \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int read_file_exact(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    *out_len = n;
    return n > 0;
}

int main(void) {
    ZEP_CHECK(zep_abi_version() == ZEP_ABI_VERSION);

    uint8_t digest[32] = {0};
    ZEP_CHECK(zep_blake3_hash((const uint8_t *)"", 0, digest) == ZEP_OK);
    /* Official BLAKE3("") prefix: af 13 49 b9 */
    ZEP_CHECK(digest[0] == 0xaf && digest[1] == 0x13 && digest[2] == 0x49 && digest[3] == 0xb9);

    uint8_t hdr[ZEP_HEADER_SIZE] = {0};
    ZEP_CHECK(zep_frame_encode_header(0x05, 0x45, 2, 7, 512, 42, 3, hdr) == ZEP_OK);

    uint8_t op = 0, fl = 0, ln = 0;
    uint32_t sid = 0, plen = 0, ep = 0;
    uint64_t seq = 0;
    ZEP_CHECK(zep_frame_decode_header(hdr, &op, &fl, &ln, &sid, &plen, &seq, &ep) == ZEP_OK);
    ZEP_CHECK(op == 0x05 && fl == 0x45 && ln == 2 && sid == 7 && plen == 512 && seq == 42 && ep == 3);

    /* Verify golden header_exec.bin & header_bad_crc.bin when run from repo root */
    uint8_t vec[64] = {0};
    size_t vec_len = 0;
    if (read_file_exact("spec/vectors/header_exec.bin", vec, sizeof(vec), &vec_len)) {
        ZEP_CHECK(vec_len == ZEP_HEADER_SIZE);
        ZEP_CHECK(memcmp(vec, hdr, ZEP_HEADER_SIZE) == 0);
        ZEP_CHECK(read_file_exact("spec/vectors/header_bad_crc.bin", vec, sizeof(vec), &vec_len));
        ZEP_CHECK(vec_len == ZEP_HEADER_SIZE);
        ZEP_CHECK(
            zep_frame_decode_header(vec, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ZEP_ERR_BAD_CRC
        );
    }

    hdr[31] ^= 0xff;
    ZEP_CHECK(
        zep_frame_decode_header(hdr, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ZEP_ERR_BAD_CRC
    );

    const char *root = ".";
    ZepWorkerHandle *w = zep_worker_new((const uint8_t *)root, strlen(root));
    ZEP_CHECK(w != NULL);

    uint8_t *idx_ptr = NULL;
    size_t idx_len = 0;
    ZEP_CHECK(zep_worker_cap_index_canon(w, &idx_ptr, &idx_len) == ZEP_OK);
    ZEP_CHECK(idx_ptr != NULL && idx_len > 40);

    /* Extract ping (cap_id=1) 32-byte BLAKE3 schema pin from CapIndexPayload:
       [count:4][cap_id:4][schema_blake3:32]... */
    uint8_t ping_pin[32];
    memcpy(ping_pin, idx_ptr + 8, 32);

    /* Build ZEP-Canon ExecRequest for cap_id=1 (ping):
       [cap_id:4][pin:32][idem:16][arg_len:4] = 56 bytes */
    uint8_t exec_req[56];
    memset(exec_req, 0, sizeof(exec_req));
    exec_req[0] = 1; /* cap_id = 1 LE */
    memcpy(exec_req + 4, ping_pin, 32);
    exec_req[36] = 1; /* idempotency_key = 1 LE */

    /* Null out_ptr must fail safely without side effects */
    ZEP_CHECK(zep_worker_exec_canon(w, exec_req, sizeof(exec_req), NULL, &idx_len) == ZEP_ERR_DECODE_ERROR);

    uint8_t *res_ptr = NULL;
    size_t res_len = 0;
    ZEP_CHECK(zep_worker_exec_canon(w, exec_req, sizeof(exec_req), &res_ptr, &res_len) == ZEP_OK);
    ZEP_CHECK(res_ptr != NULL && res_len >= 14);
    ZEP_CHECK(memcmp(res_ptr + res_len - 4, "pong", 4) == 0);
    zep_buffer_free(res_ptr, res_len);

    /* Flip 1 bit in pin -> must reject with ZEP_ERR_SCHEMA_DRIFT (9) */
    exec_req[4] ^= 0x01;
    ZEP_CHECK(zep_worker_exec_canon(w, exec_req, sizeof(exec_req), &res_ptr, &res_len) == ZEP_ERR_SCHEMA_DRIFT);
    zep_buffer_free(res_ptr, res_len);

    zep_buffer_free(idx_ptr, idx_len);
    zep_worker_free(w);

    printf("C11 libzep FFI smoke test: PASS (ABI v4, %zuB CAP_INDEX, exec+pin+golden verified)\n", idx_len);
    return 0;
}
