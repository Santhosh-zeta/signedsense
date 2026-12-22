/* SPDX-License-Identifier: Apache-2.0 */
#include <math.h>

#include "coldbox_app.h"
#include "sdkconfig.h"

#if CONFIG_COLDBOX_SENSOR_CHIP
#include "driver/temperature_sensor.h"
#include "esp_log.h"

bool coldbox_read_temperature(uint32_t index, int32_t *centi_celsius)
{
    (void)index;
    static temperature_sensor_handle_t sensor;
    if (sensor == NULL) {
        temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
        if (temperature_sensor_install(&cfg, &sensor) != ESP_OK || temperature_sensor_enable(sensor) != ESP_OK) {
            sensor = NULL;
            return false;
        }
    }
    float c = 0;
    if (temperature_sensor_get_celsius(sensor, &c) != ESP_OK) {
        return false;
    }
    *centi_celsius = (int32_t)lroundf(c * 100.0f);
    return true;
}

#else /* simulated fridge */

bool coldbox_read_temperature(uint32_t index, int32_t *centi_celsius)
{
    /* Compressor cycling around 5 C with a 90-reading period. */
    double t = 5.0 + 0.8 * sin(2.0 * M_PI * (double)index / 90.0);
#if CONFIG_COLDBOX_SIM_EXCURSION
    if (index >= 60 && index < 120) {
        t += 20.0 * (1.0 - exp(-(double)(index - 60) / 15.0));
    } else if (index >= 120 && index < 160) {
        t += 20.0 * (1.0 - exp(-60.0 / 15.0)) * exp(-(double)(index - 120) / 6.0);
    }
#endif
    *centi_celsius = (int32_t)lround(t * 100.0);
    return true;
}

#endif
