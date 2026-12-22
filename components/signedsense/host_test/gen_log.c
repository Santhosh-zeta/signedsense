/*
 * Writes a log made by the C logger, for the cross-implementation test:
 * the Python verifier must accept it. Usage: ss_gen_log OUT_FILE [records] [reboot_every]
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>

#include "mem_store.h"
#include "openssl_signer.h"
#include "signedsense/ss_logger.h"

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s OUT_FILE [records] [reboot_every]\n", argv[0]);
        return 2;
    }
    int n = argc > 2 ? atoi(argv[2]) : 50;
    int reboot_every = argc > 3 ? atoi(argv[3]) : 0;
    ossl_signer_ctx_t sctx;
    ss_signer_t signer;
    mem_store_t mem;
    ss_store_t store;
    ss_logger_t lg;
    if (ossl_signer_init(&sctx, &signer, NULL) != 0) {
        return 1;
    }
    mem_store_init(&mem, &store);
    FILE *f = fopen(argv[1], "w");
    if (f == NULL || ss_logger_begin(&lg, &signer, &store) != SS_OK) {
        return 1;
    }
    char line[SS_LINE_MAX_LEN];
    size_t len;
    if (ss_format_key_line(lg.public_key, line, sizeof(line), &len) != SS_OK) {
        return 1;
    }
    fprintf(f, "%s\n", line);
    for (int i = 0; i < n; i++) {
        if (reboot_every > 0 && i > 0 && i % reboot_every == 0 && ss_logger_begin(&lg, &signer, &store) != SS_OK) {
            return 1;
        }
        ss_reading_t rd[2] = {{0, SS_Q_TEMPERATURE, -2, 400 + i}, {1, SS_Q_RELATIVE_HUMIDITY, -1, 550 - i}};
        ss_err_t err = ss_logger_sign_line(&lg, 1764547200000LL + (int64_t)i * 60000, SS_FLAG_TIME_SYNCED, rd, 2, line,
                                           sizeof(line), &len);
        if (err != SS_OK) {
            fprintf(stderr, "sign: %s\n", ss_err_str(err));
            return 1;
        }
        fprintf(f, "I (%d) coldbox: %s\n", i * 1000, line);
    }
    fclose(f);
    ossl_signer_free(&sctx);
    return 0;
}
