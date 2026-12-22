/*
 * The device side of SignedSense: keeps the chain state and produces signed
 * records, following section 5 of docs/SPEC.md.
 *
 * The logger never touches hardware itself. It calls a signer (where the key
 * lives) and a store (where the chain state persists). Ports for ESP-IDF are in
 * signedsense_esp.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>

#include "signedsense/ss_record.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Where the private key lives. Both functions return 0 on success. */
typedef struct {
    void *ctx;
    /* Write the 65-byte uncompressed public key. */
    int (*get_public_key)(void *ctx, uint8_t public_key[SS_PUBKEY_LEN]);
    /* ECDSA P-256 over a 32-byte digest; write r || s, 32 bytes each, big-endian. */
    int (*sign_digest)(void *ctx, const uint8_t digest[SS_DIGEST_LEN], uint8_t signature[SS_SIG_LEN]);
} ss_signer_t;

typedef struct {
    uint32_t boot;
    uint32_t next_seq;
    bool has_head;
    uint8_t head[SS_DIGEST_LEN];
} ss_chain_state_t;

/* Where the chain state persists across power cuts. Both return 0 on success. */
typedef struct {
    void *ctx;
    /* Set *found to false (and return 0) when no state has ever been saved. */
    int (*load)(void *ctx, ss_chain_state_t *state, bool *found);
    /* Must be durable when it returns 0: the record is emitted right after. */
    int (*save)(void *ctx, const ss_chain_state_t *state);
} ss_store_t;

typedef struct {
    ss_signer_t signer;
    ss_store_t store;
    ss_chain_state_t state;
    uint8_t public_key[SS_PUBKEY_LEN];
    uint8_t key_id[SS_KEY_ID_LEN];
    bool started;
} ss_logger_t;

/*
 * Call once per boot. Loads the chain state, increments the boot counter and
 * saves it before any record is made.
 */
ss_err_t ss_logger_begin(ss_logger_t *lg, const ss_signer_t *signer, const ss_store_t *store);

/*
 * Make one signed record. `flags` may contain only SS_FLAG_TIME_SYNCED and
 * SS_FLAG_SENSOR_FAULT; the logger sets the others. On success the record is
 * in `out` (SS_RECORD_LEN(count) bytes) and the new chain state is already
 * saved, so the caller may emit it. On failure nothing must be emitted.
 */
ss_err_t ss_logger_sign(ss_logger_t *lg, int64_t time_ms, uint8_t flags, const ss_reading_t *readings,
                        uint8_t count, uint8_t *out, size_t cap, size_t *out_len);

/* Convenience: sign and format as an "ss1:" line in one call. */
ss_err_t ss_logger_sign_line(ss_logger_t *lg, int64_t time_ms, uint8_t flags, const ss_reading_t *readings,
                             uint8_t count, char *line, size_t cap, size_t *line_len);

/* Digest of the last record made, for a receiver to keep as an anchor. */
ss_err_t ss_logger_head(const ss_logger_t *lg, uint8_t head[SS_DIGEST_LEN]);

#ifdef __cplusplus
}
#endif
