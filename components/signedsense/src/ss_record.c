/* SPDX-License-Identifier: Apache-2.0 */
#include "signedsense/ss_record.h"

#include <string.h>

#include "signedsense/ss_sha256.h"

static const uint8_t DOMAIN[22] = {'S', 'i', 'g', 'n', 'e', 'd', 'S', 'e', 'n', 's', 'e', ' ',
                                   'r', 'e', 'c', 'o', 'r', 'd', ' ', 'v', '1', 0};

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v >> 32));
    put_u32(p + 4, (uint32_t)v);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get_u64(const uint8_t *p)
{
    return ((uint64_t)get_u32(p) << 32) | (uint64_t)get_u32(p + 4);
}

static int is_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

ss_err_t ss_record_encode_body(const ss_record_t *rec, uint8_t *out, size_t cap, size_t *out_len)
{
    if (rec == NULL || out == NULL || rec->count > SS_MAX_READINGS) {
        return SS_ERR_ARG;
    }
    size_t len = SS_RECORD_LEN(rec->count) - SS_SIG_LEN;
    if (cap < len) {
        return SS_ERR_BUFFER;
    }
    out[0] = 'S';
    out[1] = 'S';
    out[2] = SS_VERSION;
    out[3] = SS_ALG_ECDSA_P256_SHA256;
    memcpy(out + 4, rec->key_id, SS_KEY_ID_LEN);
    put_u32(out + 12, rec->boot);
    put_u32(out + 16, rec->seq);
    put_u64(out + 20, (uint64_t)rec->time_ms);
    out[28] = rec->flags;
    out[29] = rec->count;
    memcpy(out + 30, rec->prev, SS_DIGEST_LEN);
    uint8_t *p = out + SS_HEADER_LEN;
    for (uint8_t i = 0; i < rec->count; i++) {
        const ss_reading_t *r = &rec->readings[i];
        p[0] = r->channel;
        p[1] = r->quantity;
        p[2] = (uint8_t)r->exponent;
        p[3] = 0;
        put_u32(p + 4, (uint32_t)r->mantissa);
        p += SS_READING_LEN;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return SS_OK;
}

void ss_record_digest(const uint8_t *body, size_t body_len, uint8_t digest[SS_DIGEST_LEN])
{
    ss_sha256_ctx_t ctx;
    ss_sha256_init(&ctx);
    ss_sha256_update(&ctx, DOMAIN, sizeof(DOMAIN));
    ss_sha256_update(&ctx, body, body_len);
    ss_sha256_final(&ctx, digest);
}

ss_err_t ss_record_decode(const uint8_t *data, size_t len, ss_record_t *rec, uint8_t signature[SS_SIG_LEN])
{
    if (data == NULL || rec == NULL) {
        return SS_ERR_ARG;
    }
    if (len < SS_RECORD_LEN(0) || data[0] != 'S' || data[1] != 'S' || data[2] != SS_VERSION ||
        data[3] != SS_ALG_ECDSA_P256_SHA256) {
        return SS_ERR_FORMAT;
    }
    uint8_t count = data[29];
    if (count > SS_MAX_READINGS || len != SS_RECORD_LEN(count)) {
        return SS_ERR_FORMAT;
    }
    uint8_t flags = data[28];
    uint32_t boot = get_u32(data + 12);
    uint32_t seq = get_u32(data + 16);
    const uint8_t *prev = data + 30;
    int prev_zero = is_zero(prev, SS_DIGEST_LEN);
    if ((flags & SS_FLAGS_RESERVED) != 0 || boot == 0 || ((flags & SS_FLAG_BOOT_START) != 0) != (seq == 0) ||
        ((flags & SS_FLAG_CHAIN_START) != 0) != (prev_zero != 0)) {
        return SS_ERR_FORMAT;
    }
    memset(rec, 0, sizeof(*rec));
    memcpy(rec->key_id, data + 4, SS_KEY_ID_LEN);
    rec->boot = boot;
    rec->seq = seq;
    rec->time_ms = (int64_t)get_u64(data + 20);
    rec->flags = flags;
    rec->count = count;
    memcpy(rec->prev, prev, SS_DIGEST_LEN);
    const uint8_t *p = data + SS_HEADER_LEN;
    for (uint8_t i = 0; i < count; i++) {
        if (p[3] != 0) {
            return SS_ERR_FORMAT;
        }
        rec->readings[i].channel = p[0];
        rec->readings[i].quantity = p[1];
        rec->readings[i].exponent = (int8_t)p[2];
        rec->readings[i].mantissa = (int32_t)get_u32(p + 4);
        p += SS_READING_LEN;
    }
    if (signature != NULL) {
        memcpy(signature, p, SS_SIG_LEN);
    }
    return SS_OK;
}

ss_err_t ss_key_id(const uint8_t public_key[SS_PUBKEY_LEN], uint8_t key_id[SS_KEY_ID_LEN])
{
    if (public_key == NULL || key_id == NULL || public_key[0] != 0x04) {
        return SS_ERR_KEY;
    }
    uint8_t h[32];
    ss_sha256(public_key, SS_PUBKEY_LEN, h);
    memcpy(key_id, h, SS_KEY_ID_LEN);
    return SS_OK;
}

ss_err_t ss_fingerprint_hex(const uint8_t public_key[SS_PUBKEY_LEN], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    if (public_key == NULL || out == NULL || public_key[0] != 0x04) {
        return SS_ERR_KEY;
    }
    uint8_t h[32];
    ss_sha256(public_key, SS_PUBKEY_LEN, h);
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hex[h[i] >> 4];
        out[2 * i + 1] = hex[h[i] & 0x0f];
    }
    out[64] = '\0';
    return SS_OK;
}

ss_err_t ss_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap, size_t *out_len)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if ((in == NULL && len != 0) || out == NULL) {
        return SS_ERR_ARG;
    }
    size_t need = SS_BASE64_LEN(len);
    if (cap < need + 1u) {
        return SS_ERR_BUFFER;
    }
    size_t o = 0;
    size_t i = 0;
    for (; i + 3 <= len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = T[(v >> 6) & 63];
        out[o++] = T[v & 63];
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = T[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return SS_OK;
}

static ss_err_t prefixed(const char *prefix, size_t plen, const uint8_t *data, size_t len, char *out, size_t cap,
                         size_t *out_len)
{
    if (out == NULL || cap < plen) {
        return SS_ERR_BUFFER;
    }
    memcpy(out, prefix, plen);
    size_t n = 0;
    ss_err_t err = ss_base64_encode(data, len, out + plen, cap - plen, &n);
    if (err != SS_OK) {
        out[0] = '\0';
        return err;
    }
    if (out_len != NULL) {
        *out_len = plen + n;
    }
    return SS_OK;
}

ss_err_t ss_format_line(const uint8_t *record, size_t record_len, char *out, size_t cap, size_t *out_len)
{
    if (record == NULL || record_len < SS_RECORD_LEN(0) || record_len > SS_RECORD_MAX_LEN) {
        return SS_ERR_ARG;
    }
    return prefixed(SS_LINE_PREFIX, 4, record, record_len, out, cap, out_len);
}

ss_err_t ss_format_key_line(const uint8_t public_key[SS_PUBKEY_LEN], char *out, size_t cap, size_t *out_len)
{
    if (public_key == NULL || public_key[0] != 0x04) {
        return SS_ERR_KEY;
    }
    return prefixed(SS_KEY_LINE_PREFIX, 8, public_key, SS_PUBKEY_LEN, out, cap, out_len);
}

void ss_memzero(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

const char *ss_err_str(ss_err_t err)
{
    switch (err) {
    case SS_OK:
        return "ok";
    case SS_ERR_ARG:
        return "bad argument";
    case SS_ERR_BUFFER:
        return "buffer too small";
    case SS_ERR_SIGN:
        return "signing failed";
    case SS_ERR_STORE:
        return "chain state could not be loaded or saved";
    case SS_ERR_STATE:
        return "logger not started";
    case SS_ERR_EXHAUSTED:
        return "counter exhausted";
    case SS_ERR_FORMAT:
        return "not a canonical v1 record";
    case SS_ERR_KEY:
        return "unusable public key";
    }
    return "unknown error";
}
