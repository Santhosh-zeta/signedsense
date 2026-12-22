/*
 * Coldbox: a vaccine-fridge logger that signs every reading.
 * Each record is printed as an "ss1:" line; capture the serial output and run
 *   signedsense verify capture.txt -k keyring.json
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>

#include "coldbox_app.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "signedsense_esp.h"

static const char *TAG = "coldbox";

esp_err_t coldbox_nvs_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* Erasing NVS erases the chain state too; verifiers will report a chain restart. */
        ESP_LOGW(TAG, "NVS must be reformatted (%s); the signing chain restarts", esp_err_to_name(err));
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    return err;
}

void coldbox_run(const ss_signer_t *signer)
{
    static signedsense_nvs_store_t nvs_store;
    static ss_store_t store;
    static ss_logger_t logger;

    ESP_ERROR_CHECK(signedsense_nvs_store_init(&nvs_store, &store, NULL));
    ss_err_t err = ss_logger_begin(&logger, signer, &store);
    if (err != SS_OK) {
        ESP_LOGE(TAG, "cannot start the signing chain: %s", ss_err_str(err));
        abort();
    }
    signedsense_print_identity(&logger);

    bool synced = coldbox_sync_time();
    ESP_LOGI(TAG, "clock %s, a reading every %d s", synced ? "synced" : "not synced", CONFIG_COLDBOX_INTERVAL_S);

    static char line[SS_LINE_MAX_LEN];
    TickType_t last = xTaskGetTickCount();
    for (uint32_t i = 0;; i++) {
        ss_reading_t readings[1];
        uint8_t count = 0;
        uint8_t flags = synced ? SS_FLAG_TIME_SYNCED : 0;
        int32_t centi = 0;
        if (coldbox_read_temperature(i, &centi)) {
            readings[count++] = (ss_reading_t){.channel = 0, .quantity = SS_Q_TEMPERATURE, .exponent = -2, .mantissa = centi};
        } else {
            flags |= SS_FLAG_SENSOR_FAULT;
        }
        size_t len = 0;
        err = ss_logger_sign_line(&logger, signedsense_wall_time_ms(), flags, readings, count, line, sizeof(line), &len);
        if (err == SS_OK) {
            printf("%s\n", line);
        } else {
            /* Nothing was emitted and the chain did not advance; the next reading tries again. */
            ESP_LOGE(TAG, "record %lu not signed: %s", (unsigned long)i, ss_err_str(err));
        }
        vTaskDelayUntil(&last, pdMS_TO_TICKS(CONFIG_COLDBOX_INTERVAL_S * 1000));
    }
}
