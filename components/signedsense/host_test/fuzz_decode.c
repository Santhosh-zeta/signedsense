/* libFuzzer target for the record decoder. SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <string.h>

#include "signedsense/ss_record.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ss_record_t rec;
    uint8_t sig[SS_SIG_LEN];
    if (ss_record_decode(data, size, &rec, sig) == SS_OK) {
        /* Anything accepted must re-encode to the same bytes. */
        uint8_t body[SS_RECORD_MAX_LEN];
        size_t len = 0;
        if (ss_record_encode_body(&rec, body, sizeof(body), &len) != SS_OK || len + SS_SIG_LEN != size ||
            memcmp(body, data, len) != 0 || memcmp(sig, data + len, SS_SIG_LEN) != 0) {
            __builtin_trap();
        }
    }
    return 0;
}
