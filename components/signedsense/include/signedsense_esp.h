/*
 * ESP-IDF ports for SignedSense: an NVS chain-state store and a software signer.
 * The ATECC608 signer lives in the separate component signedsense_atecc608.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "signedsense/ss_logger.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    nvs_handle_t handle;
} signedsense_nvs_store_t;

/*
 * Chain state in NVS. nvs_flash_init() must have run. `ns` may be NULL for
 * CONFIG_SIGNEDSENSE_NVS_NAMESPACE. Each record costs one small NVS write;
 * at one record a minute that is far below the flash wear limit.
 */
esp_err_t signedsense_nvs_store_init(signedsense_nvs_store_t *ctx, ss_store_t *store, const char *ns);
void signedsense_nvs_store_deinit(signedsense_nvs_store_t *ctx);

#if CONFIG_SIGNEDSENSE_SOFT_SIGNER
typedef struct {
    uint32_t key; /* psa_key_id_t */
} signedsense_soft_signer_t;

/*
 * A P-256 key in NVS, made on first use. Development only unless flash
 * encryption and NVS encryption are on: see docs/HARDWARE.md.
 */
esp_err_t signedsense_soft_signer_init(signedsense_soft_signer_t *ctx, ss_signer_t *signer, const char *ns);
void signedsense_soft_signer_deinit(signedsense_soft_signer_t *ctx);
#endif

/* Print the "ss1-key:" line and the fingerprint, so the key can be pinned. */
void signedsense_print_identity(const ss_logger_t *lg);

/* Wall-clock time in ms, or 0 while the clock has clearly never been set (before 2024). */
int64_t signedsense_wall_time_ms(void);

#ifdef __cplusplus
}
#endif
