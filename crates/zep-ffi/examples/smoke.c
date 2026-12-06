#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "zep.h"

int main(void) {
    assert(zep_abi_version() == 4);

    uint8_t digest[32] = {0};
    assert(zep_blake3_hash((const uint8_t *)"", 0, digest) == 0);
    /* Official BLAKE3("") prefix: af 13 49 b9 */
    assert(digest[0] == 0xaf && digest[1] == 0x13 && digest[2] == 0x49 && digest[3] == 0xb9);

    uint8_t hdr[32] = {0};
    assert(zep_frame_encode_header(0x05, 0x45, 2, 7, 512, 42, 3, hdr) == 0);

    uint8_t op = 0, fl = 0, ln = 0;
    uint32_t sid = 0, plen = 0, ep = 0;
    uint64_t seq = 0;
    assert(zep_frame_decode_header(hdr, &op, &fl, &ln, &sid, &plen, &seq, &ep) == 0);
    assert(op == 0x05 && fl == 0x45 && ln == 2 && sid == 7 && plen == 512 && seq == 42 && ep == 3);

    hdr[31] ^= 0xff;
    assert(zep_frame_decode_header(hdr, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 5); /* BadCrc */

    const char *root = ".";
    ZepWorkerHandle *w = zep_worker_new((const uint8_t *)root, strlen(root));
    assert(w != NULL);

    uint8_t *idx_ptr = NULL;
    size_t idx_len = 0;
    assert(zep_worker_cap_index_canon(w, &idx_ptr, &idx_len) == 0);
    assert(idx_ptr != NULL && idx_len > 32);

    zep_buffer_free(idx_ptr, idx_len);
    zep_worker_free(w);

    printf("C11 libzep FFI smoke test: PASS (ABI v4, %zuB CAP_INDEX)\n", idx_len);
    return 0;
}
