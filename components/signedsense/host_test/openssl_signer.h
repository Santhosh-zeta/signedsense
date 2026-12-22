/* Test-only signer backed by OpenSSL. Never on a device. SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <openssl/evp.h>

#include "signedsense/ss_logger.h"

typedef struct {
    EVP_PKEY *pkey;
    int fail_next; /* make the next sign call fail, for tests */
} ossl_signer_ctx_t;

/* Load a P-256 key from a 64-character hex private scalar, or generate one when hex is NULL. */
int ossl_signer_init(ossl_signer_ctx_t *ctx, ss_signer_t *signer, const char *hex);
void ossl_signer_free(ossl_signer_ctx_t *ctx);

/* Verify a raw r||s signature over a digest with a 65-byte public key. 1 = valid. */
int ossl_verify(const uint8_t pub[65], const uint8_t digest[32], const uint8_t sig[64]);
