/* SPDX-License-Identifier: Apache-2.0 */
#include "mem_store.h"

#include <string.h>

static int load(void *ctx, ss_chain_state_t *st, bool *found)
{
    mem_store_t *m = ctx;
    if (m->fail_load) {
        return -1;
    }
    *found = m->has_state;
    if (m->has_state) {
        *st = m->state;
    }
    return 0;
}

static int save(void *ctx, const ss_chain_state_t *st)
{
    mem_store_t *m = ctx;
    if (m->fail_save > 0) {
        m->fail_save--;
        return -1;
    }
    m->state = *st;
    m->has_state = true;
    m->saves++;
    return 0;
}

void mem_store_init(mem_store_t *m, ss_store_t *store)
{
    memset(m, 0, sizeof(*m));
    store->ctx = m;
    store->load = load;
    store->save = save;
}
