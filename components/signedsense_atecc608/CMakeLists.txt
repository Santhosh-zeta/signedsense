idf_component_register(SRCS "ss_signer_atecc608.c"
                       INCLUDE_DIRS "include"
                       REQUIRES signedsense
                       PRIV_REQUIRES esp-cryptoauthlib log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
