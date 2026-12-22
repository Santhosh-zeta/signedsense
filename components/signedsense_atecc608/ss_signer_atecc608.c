/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "cryptoauthlib.h"
#include "esp_log.h"
#include "sdkconfig.h"
#include "signedsense_atecc608.h"

static const char *TAG = "signedsense";

static int get_public_key(void *vctx, uint8_t pub[SS_PUBKEY_LEN])
{
    signedsense_atecc608_t *ctx = vctx;
    memcpy(pub, ctx->public_key, SS_PUBKEY_LEN);
    return 0;
}

static int sign_digest(void *vctx, const uint8_t digest[SS_DIGEST_LEN], uint8_t sig[SS_SIG_LEN])
{
    signedsense_atecc608_t *ctx = vctx;
    /* The chip signs the 32-byte digest with the slot key and returns r || s. */
    ATCA_STATUS st = atcab_sign(ctx->key_slot, digest, sig);
    if (st != ATCA_SUCCESS) {
        ESP_LOGE(TAG, "ATECC608 sign failed: 0x%02x", (unsigned)st);
        return -1;
    }
    return 0;
}

esp_err_t signedsense_atecc608_init(signedsense_atecc608_t *ctx, ss_signer_t *signer,
                                    const signedsense_atecc608_config_t *cfg)
{
    if (ctx == NULL || signer == NULL || cfg == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    ATCAIfaceCfg iface = cfg_ateccx08a_i2c_default;
    iface.atcai2c.address = cfg->i2c_address;
    iface.atcai2c.bus = cfg->i2c_bus;
    iface.atcai2c.baud = cfg->i2c_baud;
    ATCA_STATUS st = atcab_init(&iface);
    if (st != ATCA_SUCCESS) {
        ESP_LOGE(TAG, "ATECC608 not found at 0x%02x: 0x%02x", cfg->i2c_address, (unsigned)st);
        return ESP_ERR_NOT_FOUND;
    }
    bool config_locked = false;
    bool data_locked = false;
    if (atcab_is_locked(LOCK_ZONE_CONFIG, &config_locked) != ATCA_SUCCESS ||
        atcab_is_locked(LOCK_ZONE_DATA, &data_locked) != ATCA_SUCCESS) {
        return ESP_FAIL;
    }
    if (!config_locked || !data_locked) {
        ESP_LOGE(TAG, "ATECC608 is not provisioned and locked; see docs/HARDWARE.md");
        return ESP_ERR_INVALID_STATE;
    }
    uint8_t xy[64];
    st = atcab_get_pubkey(cfg->key_slot, xy);
    if (st != ATCA_SUCCESS) {
        ESP_LOGE(TAG, "ATECC608 slot %u has no usable key: 0x%02x", (unsigned)cfg->key_slot, (unsigned)st);
        return ESP_FAIL;
    }
    ctx->public_key[0] = 0x04;
    memcpy(ctx->public_key + 1, xy, sizeof(xy));
    ctx->key_slot = cfg->key_slot;
    signer->ctx = ctx;
    signer->get_public_key = get_public_key;
    signer->sign_digest = sign_digest;
    return ESP_OK;
}
