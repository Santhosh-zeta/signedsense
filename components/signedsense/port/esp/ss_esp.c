/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <sys/time.h>

#include "signedsense_esp.h"

void signedsense_print_identity(const ss_logger_t *lg)
{
    char line[SS_KEY_LINE_MAX_LEN];
    char fp[65];
    if (lg == NULL || ss_format_key_line(lg->public_key, line, sizeof(line), NULL) != SS_OK ||
        ss_fingerprint_hex(lg->public_key, fp) != SS_OK) {
        return;
    }
    /* Plain printf, so the line is not wrapped in log colour codes. */
    printf("%s\n", line);
    printf("signedsense: device fingerprint %s\n", fp);
    printf("signedsense: boot %lu\n", (unsigned long)lg->state.boot);
}

int64_t signedsense_wall_time_ms(void)
{
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0;
    }
    int64_t ms = (int64_t)tv.tv_sec * 1000 + (int64_t)(tv.tv_usec / 1000);
    /* 2024-01-01T00:00:00Z: anything earlier means the clock was never set. */
    return ms < 1704067200000LL ? 0 : ms;
}
