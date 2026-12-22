/* In-memory chain state store with failure injection, for tests. SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "signedsense/ss_logger.h"

typedef struct {
    ss_chain_state_t state;
    bool has_state;
    int fail_load;
    int fail_save; /* fail the next N saves */
    int saves;
} mem_store_t;

void mem_store_init(mem_store_t *m, ss_store_t *store);
