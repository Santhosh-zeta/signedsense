idf_component_register(SRCS "coldbox_app.c" "coldbox_sensor.c" "coldbox_time.c"
                       INCLUDE_DIRS "include"
                       REQUIRES signedsense
                       PRIV_REQUIRES nvs_flash esp_driver_tsens esp_wifi esp_netif esp_event log freertos)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
