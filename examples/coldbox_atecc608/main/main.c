/*
 * Coldbox with the key inside an ATECC608 secure element.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "coldbox_app.h"
#include "esp_err.h"
#include "signedsense_atecc608.h"

void app_main(void)
{
    static signedsense_atecc608_t atecc;
    static ss_signer_t signer;
    signedsense_atecc608_config_t cfg = SIGNEDSENSE_ATECC608_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(coldbox_nvs_init());
    ESP_ERROR_CHECK(signedsense_atecc608_init(&atecc, &signer, &cfg));
    coldbox_run(&signer);
}
