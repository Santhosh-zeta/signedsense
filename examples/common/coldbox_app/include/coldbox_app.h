/* Shared logic of the coldbox examples. SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <stdbool.h>

#include "esp_err.h"
#include "signedsense/ss_logger.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialise NVS, erasing it only when ESP-IDF says the partition must be reformatted. */
esp_err_t coldbox_nvs_init(void);

/* Start the chain with the given signer and log signed readings forever. */
void coldbox_run(const ss_signer_t *signer);

/* Sensor: returns true and the temperature in hundredths of a degree, or false on failure. */
bool coldbox_read_temperature(uint32_t index, int32_t *centi_celsius);

/* Connect to Wi-Fi and set the clock by NTP, if configured. Returns true when the clock is synced. */
bool coldbox_sync_time(void);

#ifdef __cplusplus
}
#endif
