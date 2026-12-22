/*
 * Coldbox with a software key. The key lives in NVS, so this build is for
 * development; see ../coldbox_atecc608 for a key that never leaves a chip.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "coldbox_app.h"
#include "esp_err.h"
#include "signedsense_esp.h"

void app_main(void)
{
    static signedsense_soft_signer_t soft;
    static ss_signer_t signer;
    ESP_ERROR_CHECK(coldbox_nvs_init());
    ESP_ERROR_CHECK(signedsense_soft_signer_init(&soft, &signer, NULL));
    coldbox_run(&signer);
}
