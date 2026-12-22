/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "esp_log.h"
#include "signedsense_esp.h"

static const char *TAG = "signedsense";

#define STATE_KEY "chain"
#define STATE_VERSION 1u
#define STATE_LEN 42u /* version 1, boot 4, next_seq 4, has_head 1, head 32 */

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int load(void *vctx, ss_chain_state_t *st, bool *found)
{
    signedsense_nvs_store_t *ctx = vctx;
    uint8_t buf[STATE_LEN];
    size_t len = sizeof(buf);
    esp_err_t err = nvs_get_blob(ctx->handle, STATE_KEY, buf, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        *found = false;
        return 0;
    }
    if (err != ESP_OK || len != STATE_LEN || buf[0] != STATE_VERSION || buf[9] > 1) {
        /* Refuse rather than start over: a silent restart would hide the old chain. */
        ESP_LOGE(TAG, "stored chain state is unreadable (%s); not starting a new chain", esp_err_to_name(err));
        return -1;
    }
    st->boot = get_u32(buf + 1);
    st->next_seq = get_u32(buf + 5);
    st->has_head = buf[9] == 1;
    memcpy(st->head, buf + 10, SS_DIGEST_LEN);
    *found = true;
    return 0;
}

static int save(void *vctx, const ss_chain_state_t *st)
{
    signedsense_nvs_store_t *ctx = vctx;
    uint8_t buf[STATE_LEN];
    buf[0] = STATE_VERSION;
    put_u32(buf + 1, st->boot);
    put_u32(buf + 5, st->next_seq);
    buf[9] = st->has_head ? 1 : 0;
    memcpy(buf + 10, st->head, SS_DIGEST_LEN);
    esp_err_t err = nvs_set_blob(ctx->handle, STATE_KEY, buf, sizeof(buf));
    if (err == ESP_OK) {
        err = nvs_commit(ctx->handle);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "saving chain state failed: %s", esp_err_to_name(err));
        return -1;
    }
    return 0;
}

esp_err_t signedsense_nvs_store_init(signedsense_nvs_store_t *ctx, ss_store_t *store, const char *ns)
{
    if (ctx == NULL || store == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = nvs_open(ns ? ns : CONFIG_SIGNEDSENSE_NVS_NAMESPACE, NVS_READWRITE, &ctx->handle);
    if (err != ESP_OK) {
        return err;
    }
    store->ctx = ctx;
    store->load = load;
    store->save = save;
    return ESP_OK;
}

void signedsense_nvs_store_deinit(signedsense_nvs_store_t *ctx)
{
    if (ctx != NULL) {
        nvs_close(ctx->handle);
    }
}
