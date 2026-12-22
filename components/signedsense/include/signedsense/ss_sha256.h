/*
 * Small, portable SHA-256 (FIPS 180-4). Records are a few hundred bytes a
 * minute, so speed does not matter and a self-contained hash keeps the core
 * free of crypto-library version churn.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t block[64];
    size_t block_len;
} ss_sha256_ctx_t;

void ss_sha256_init(ss_sha256_ctx_t *ctx);
void ss_sha256_update(ss_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void ss_sha256_final(ss_sha256_ctx_t *ctx, uint8_t out[32]);
void ss_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
