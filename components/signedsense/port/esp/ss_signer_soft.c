/*
 * Software signer: a P-256 key in NVS, used through PSA Crypto.
 * Development only unless flash encryption and NVS encryption protect it.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "esp_log.h"
#include "psa/crypto.h"
#include "signedsense_esp.h"

static const char *TAG = "signedsense";

#define KEY_NAME "sk"

static int get_public_key(void *vctx, uint8_t pub[SS_PUBKEY_LEN])
{
    signedsense_soft_signer_t *ctx = vctx;
    size_t len = 0;
    psa_status_t st = psa_export_public_key((psa_key_id_t)ctx->key, pub, SS_PUBKEY_LEN, &len);
    return (st == PSA_SUCCESS && len == SS_PUBKEY_LEN) ? 0 : -1;
}

static int sign_digest(void *vctx, const uint8_t digest[SS_DIGEST_LEN], uint8_t sig[SS_SIG_LEN])
{
    signedsense_soft_signer_t *ctx = vctx;
    size_t len = 0;
    /* PSA writes ECDSA signatures as raw r || s, which is exactly the SignedSense layout. */
    psa_status_t st = psa_sign_hash((psa_key_id_t)ctx->key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, SS_DIGEST_LEN,
                                    sig, SS_SIG_LEN, &len);
    return (st == PSA_SUCCESS && len == SS_SIG_LEN) ? 0 : -1;
}

static void key_attributes(psa_key_attributes_t *attr, psa_key_usage_t usage)
{
    *attr = psa_key_attributes_init();
    psa_set_key_type(attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(attr, 256);
    psa_set_key_usage_flags(attr, usage);
    psa_set_key_algorithm(attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
}

esp_err_t signedsense_soft_signer_init(signedsense_soft_signer_t *ctx, ss_signer_t *signer, const char *ns)
{
    if (ctx == NULL || signer == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (psa_crypto_init() != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    nvs_handle_t h;
    esp_err_t err = nvs_open(ns ? ns : CONFIG_SIGNEDSENSE_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }

    uint8_t sk[32];
    size_t sk_len = sizeof(sk);
    psa_key_attributes_t attr;
    err = nvs_get_blob(h, KEY_NAME, sk, &sk_len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        psa_key_id_t tmp = 0;
        key_attributes(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
        if (psa_generate_key(&attr, &tmp) != PSA_SUCCESS ||
            psa_export_key(tmp, sk, sizeof(sk), &sk_len) != PSA_SUCCESS || sk_len != sizeof(sk)) {
            psa_destroy_key(tmp);
            err = ESP_FAIL;
            goto out;
        }
        psa_destroy_key(tmp);
        err = nvs_set_blob(h, KEY_NAME, sk, sizeof(sk));
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        if (err != ESP_OK) {
            goto out;
        }
        ESP_LOGW(TAG, "made a new software signing key; keep it for development only");
    } else if (err != ESP_OK || sk_len != sizeof(sk)) {
        ESP_LOGE(TAG, "stored signing key is unreadable");
        err = ESP_ERR_INVALID_STATE;
        goto out;
    }

    /* The working copy can sign but not be exported again. */
    psa_key_id_t key = 0;
    key_attributes(&attr, PSA_KEY_USAGE_SIGN_HASH);
    if (psa_import_key(&attr, sk, sizeof(sk), &key) != PSA_SUCCESS) {
        err = ESP_FAIL;
        goto out;
    }
    ctx->key = (uint32_t)key;
    signer->ctx = ctx;
    signer->get_public_key = get_public_key;
    signer->sign_digest = sign_digest;
    err = ESP_OK;
out:
    ss_memzero(sk, sizeof(sk));
    nvs_close(h);
    return err;
}

void signedsense_soft_signer_deinit(signedsense_soft_signer_t *ctx)
{
    if (ctx != NULL && ctx->key != 0) {
        psa_destroy_key((psa_key_id_t)ctx->key);
        ctx->key = 0;
    }
}
