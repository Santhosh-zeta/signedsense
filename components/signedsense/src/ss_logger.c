/* SPDX-License-Identifier: Apache-2.0 */
#include "signedsense/ss_logger.h"

#include <string.h>

ss_err_t ss_logger_begin(ss_logger_t *lg, const ss_signer_t *signer, const ss_store_t *store)
{
    if (lg == NULL || signer == NULL || store == NULL || signer->get_public_key == NULL ||
        signer->sign_digest == NULL || store->load == NULL || store->save == NULL) {
        return SS_ERR_ARG;
    }
    memset(lg, 0, sizeof(*lg));
    lg->signer = *signer;
    lg->store = *store;

    if (lg->signer.get_public_key(lg->signer.ctx, lg->public_key) != 0) {
        return SS_ERR_SIGN;
    }
    ss_err_t err = ss_key_id(lg->public_key, lg->key_id);
    if (err != SS_OK) {
        return err;
    }

    ss_chain_state_t st;
    bool found = false;
    memset(&st, 0, sizeof(st));
    if (lg->store.load(lg->store.ctx, &st, &found) != 0) {
        /* A state that exists but cannot be read must not be silently replaced:
         * starting a fresh chain would hide whatever came before. */
        return SS_ERR_STORE;
    }
    if (!found) {
        memset(&st, 0, sizeof(st));
    }
    if (st.boot == UINT32_MAX) {
        return SS_ERR_EXHAUSTED;
    }
    st.boot += 1u;
    st.next_seq = 0;
    if (lg->store.save(lg->store.ctx, &st) != 0) {
        return SS_ERR_STORE;
    }
    lg->state = st;
    lg->started = true;
    return SS_OK;
}

ss_err_t ss_logger_sign(ss_logger_t *lg, int64_t time_ms, uint8_t flags, const ss_reading_t *readings,
                        uint8_t count, uint8_t *out, size_t cap, size_t *out_len)
{
    if (lg == NULL || out == NULL || count > SS_MAX_READINGS || (count > 0 && readings == NULL)) {
        return SS_ERR_ARG;
    }
    if ((flags & ~(uint8_t)(SS_FLAG_TIME_SYNCED | SS_FLAG_SENSOR_FAULT)) != 0) {
        return SS_ERR_ARG;
    }
    if (!lg->started) {
        return SS_ERR_STATE;
    }
    if (cap < SS_RECORD_LEN(count)) {
        return SS_ERR_BUFFER;
    }
    if (lg->state.next_seq == UINT32_MAX) {
        /* The record would be allowed, but the next one could never be numbered. Reboot. */
        return SS_ERR_EXHAUSTED;
    }

    ss_record_t rec;
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.key_id, lg->key_id, SS_KEY_ID_LEN);
    rec.boot = lg->state.boot;
    rec.seq = lg->state.next_seq;
    rec.time_ms = time_ms;
    rec.flags = flags;
    if (rec.seq == 0) {
        rec.flags |= SS_FLAG_BOOT_START;
    }
    if (lg->state.has_head) {
        memcpy(rec.prev, lg->state.head, SS_DIGEST_LEN);
    } else {
        rec.flags |= SS_FLAG_CHAIN_START;
    }
    rec.count = count;
    if (count > 0) {
        memcpy(rec.readings, readings, (size_t)count * sizeof(ss_reading_t));
    }

    size_t body_len = 0;
    ss_err_t err = ss_record_encode_body(&rec, out, cap, &body_len);
    if (err != SS_OK) {
        return err;
    }
    uint8_t digest[SS_DIGEST_LEN];
    ss_record_digest(out, body_len, digest);
    if (lg->signer.sign_digest(lg->signer.ctx, digest, out + body_len) != 0) {
        ss_memzero(out, cap < SS_RECORD_LEN(count) ? cap : SS_RECORD_LEN(count));
        return SS_ERR_SIGN;
    }

    /* SPEC section 5: persist before the record can leave the device. */
    ss_chain_state_t next = lg->state;
    next.next_seq += 1u;
    next.has_head = true;
    memcpy(next.head, digest, SS_DIGEST_LEN);
    if (lg->store.save(lg->store.ctx, &next) != 0) {
        ss_memzero(out, SS_RECORD_LEN(count));
        return SS_ERR_STORE;
    }
    lg->state = next;
    if (out_len != NULL) {
        *out_len = SS_RECORD_LEN(count);
    }
    return SS_OK;
}

ss_err_t ss_logger_sign_line(ss_logger_t *lg, int64_t time_ms, uint8_t flags, const ss_reading_t *readings,
                             uint8_t count, char *line, size_t cap, size_t *line_len)
{
    if (line == NULL || cap < 4u + SS_BASE64_LEN(SS_RECORD_LEN(count)) + 1u) {
        return SS_ERR_BUFFER;
    }
    uint8_t buf[SS_RECORD_MAX_LEN];
    size_t len = 0;
    ss_err_t err = ss_logger_sign(lg, time_ms, flags, readings, count, buf, sizeof(buf), &len);
    if (err != SS_OK) {
        return err;
    }
    return ss_format_line(buf, len, line, cap, line_len);
}

ss_err_t ss_logger_head(const ss_logger_t *lg, uint8_t head[SS_DIGEST_LEN])
{
    if (lg == NULL || head == NULL) {
        return SS_ERR_ARG;
    }
    if (!lg->started || !lg->state.has_head) {
        return SS_ERR_STATE;
    }
    memcpy(head, lg->state.head, SS_DIGEST_LEN);
    return SS_OK;
}
