/*
 * SignedSense signer backed by a Microchip ATECC608 secure element.
 * The private key is generated inside the chip and cannot be read out, so a
 * copied flash image cannot be used to forge records.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdint.h>

#include "esp_err.h"
#include "signedsense/ss_logger.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t i2c_address; /* 8-bit form, see Kconfig */
    uint8_t i2c_bus;
    uint32_t i2c_baud;
    uint16_t key_slot;
} signedsense_atecc608_config_t;

#define SIGNEDSENSE_ATECC608_CONFIG_DEFAULT()                                                    \
    {                                                                                            \
        .i2c_address = CONFIG_SIGNEDSENSE_ATECC608_I2C_ADDRESS, .i2c_bus = 0, .i2c_baud = 100000, \
        .key_slot = CONFIG_SIGNEDSENSE_ATECC608_KEY_SLOT,                                        \
    }

typedef struct {
    uint16_t key_slot;
    uint8_t public_key[SS_PUBKEY_LEN];
} signedsense_atecc608_t;

/*
 * Connects to the chip, checks that its configuration and data zones are
 * locked (an unlocked chip offers no protection), and reads the slot's public
 * key. Returns ESP_ERR_INVALID_STATE for an unprovisioned chip.
 */
esp_err_t signedsense_atecc608_init(signedsense_atecc608_t *ctx, ss_signer_t *signer,
                                    const signedsense_atecc608_config_t *cfg);

#ifdef __cplusplus
}
#endif
