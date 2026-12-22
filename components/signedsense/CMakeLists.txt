set(srcs
    "src/ss_record.c"
    "src/ss_sha256.c"
    "src/ss_logger.c"
    "port/esp/ss_store_nvs.c"
    "port/esp/ss_esp.c")

if(CONFIG_SIGNEDSENSE_SOFT_SIGNER)
    list(APPEND srcs "port/esp/ss_signer_soft.c")
endif()

idf_component_register(SRCS ${srcs}
                       INCLUDE_DIRS "include"
                       REQUIRES nvs_flash
                       PRIV_REQUIRES mbedtls log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
# The portable core is held to the same strict warnings as on the host.
set_source_files_properties(src/ss_record.c src/ss_sha256.c src/ss_logger.c
                            PROPERTIES COMPILE_OPTIONS "-Wconversion;-Wsign-conversion;-Wshadow")
