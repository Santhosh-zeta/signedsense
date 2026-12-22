/* Host tests for the portable SignedSense core. SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mem_store.h"
#include "openssl_signer.h"
#include "signedsense/ss_logger.h"
#include "signedsense/ss_record.h"
#include "signedsense/ss_sha256.h"
#include "vectors_gen.h"

static int failures;
static int checks;

#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                    \
    } while (0)

static void to_hex(const uint8_t *b, size_t n, char *out)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = h[b[i] >> 4];
        out[2 * i + 1] = h[b[i] & 15];
    }
    out[2 * n] = 0;
}

static size_t from_hex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2;
    if (n > cap) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static void test_sha256_nist(void)
{
    struct {
        const char *msg;
        const char *hex;
    } v[] = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        {"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
         "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t d[32];
        char hex[65];
        ss_sha256((const uint8_t *)v[i].msg, strlen(v[i].msg), d);
        to_hex(d, 32, hex);
        CHECK(strcmp(hex, v[i].hex) == 0);
    }
    /* One million 'a', fed in uneven pieces. */
    ss_sha256_ctx_t ctx;
    ss_sha256_init(&ctx);
    uint8_t a[997];
    memset(a, 'a', sizeof(a));
    size_t left = 1000000;
    while (left) {
        size_t n = left < sizeof(a) ? left : sizeof(a);
        ss_sha256_update(&ctx, a, n);
        left -= n;
    }
    uint8_t d[32];
    char hex[65];
    ss_sha256_final(&ctx, d);
    to_hex(d, 32, hex);
    CHECK(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
}

static void test_vectors(void)
{
    uint8_t pub[65];
    CHECK(from_hex(SSV_PUBKEY_HEX, pub, sizeof(pub)) == 65);
    uint8_t kid[8];
    char kid_hex[17];
    CHECK(ss_key_id(pub, kid) == SS_OK);
    to_hex(kid, 8, kid_hex);
    CHECK(strcmp(kid_hex, SSV_KEY_ID_HEX) == 0);

    for (size_t i = 0; i < SSV_VECTOR_COUNT; i++) {
        const ssv_vector_t *v = &SSV_VECTORS[i];
        uint8_t body[SS_RECORD_MAX_LEN];
        size_t body_len = 0;
        char hex[2 * SS_RECORD_MAX_LEN + 1];
        CHECK(ss_record_encode_body(&v->rec, body, sizeof(body), &body_len) == SS_OK);
        to_hex(body, body_len, hex);
        CHECK(strcmp(hex, v->body_hex) == 0);
        uint8_t digest[32];
        ss_record_digest(body, body_len, digest);
        to_hex(digest, 32, hex);
        CHECK(strcmp(hex, v->digest_hex) == 0);

        uint8_t raw[SS_RECORD_MAX_LEN];
        size_t raw_len = from_hex(v->record_hex, raw, sizeof(raw));
        ss_record_t back;
        uint8_t sig[64];
        CHECK(ss_record_decode(raw, raw_len, &back, sig) == SS_OK);
        CHECK(memcmp(&back, &v->rec, sizeof(back)) == 0);
        CHECK(ossl_verify(pub, digest, sig) == 1);

        char line[SS_LINE_MAX_LEN];
        size_t line_len = 0;
        CHECK(ss_format_line(raw, raw_len, line, sizeof(line), &line_len) == SS_OK);
        CHECK(strcmp(line, v->line) == 0 && line_len == strlen(v->line));
    }
}

static void test_decode_rejects(void)
{
    const ssv_vector_t *v = &SSV_VECTORS[1];
    uint8_t raw[SS_RECORD_MAX_LEN];
    size_t n = from_hex(v->record_hex, raw, sizeof(raw));
    ss_record_t r;
    uint8_t m[SS_RECORD_MAX_LEN];

    CHECK(ss_record_decode(raw, n - 1, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[0] = 'X';
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[2] = 2;
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[3] = 0xF6; /* unknown signature algorithm */
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[28] |= 0x10;
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[29] = 33;
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[SS_HEADER_LEN + 3] = 1; /* reserved reading byte */
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    m[28] |= SS_FLAG_BOOT_START; /* seq is 1 */
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    memset(m + 12, 0, 4); /* boot 0 */
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    memcpy(m, raw, n);
    memset(m + 30, 0, 32); /* zero prev without CHAIN_START */
    CHECK(ss_record_decode(m, n, &r, NULL) == SS_ERR_FORMAT);
    CHECK(ss_record_decode(raw, n, &r, NULL) == SS_OK);
}

static void test_base64(void)
{
    struct {
        const char *in;
        const char *out;
    } v[] = {{"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="},
             {"foobar", "Zm9vYmFy"}};
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        char out[16];
        size_t n = 99;
        CHECK(ss_base64_encode((const uint8_t *)v[i].in, strlen(v[i].in), out, sizeof(out), &n) == SS_OK);
        CHECK(strcmp(out, v[i].out) == 0 && n == strlen(v[i].out));
    }
    char tiny[4];
    CHECK(ss_base64_encode((const uint8_t *)"foo", 3, tiny, sizeof(tiny), NULL) == SS_ERR_BUFFER);
}

typedef struct {
    ss_logger_t lg;
    ossl_signer_ctx_t sctx;
    ss_signer_t signer;
    mem_store_t mem;
    ss_store_t store;
} rig_t;

static void rig_init(rig_t *r)
{
    memset(r, 0, sizeof(*r));
    CHECK(ossl_signer_init(&r->sctx, &r->signer, SSV_PRIVATE_SCALAR_HEX) == 0);
    mem_store_init(&r->mem, &r->store);
}

static ss_err_t one(rig_t *r, uint8_t *out, size_t *len, int32_t value)
{
    ss_reading_t rd = {0, SS_Q_TEMPERATURE, -2, value};
    return ss_logger_sign(&r->lg, 1764547200000LL + value, SS_FLAG_TIME_SYNCED, &rd, 1, out, SS_RECORD_MAX_LEN, len);
}

static void test_logger_chain(void)
{
    rig_t r;
    rig_init(&r);
    uint8_t a[SS_RECORD_MAX_LEN], b[SS_RECORD_MAX_LEN];
    size_t al = 0, bl = 0;
    ss_record_t ra, rb;
    uint8_t sig[64], digest[32];

    CHECK(one(&r, a, &al, 1) == SS_ERR_STATE); /* not started */
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_OK);
    CHECK(r.mem.state.boot == 1 && r.mem.state.next_seq == 0 && !r.mem.state.has_head);
    CHECK(one(&r, a, &al, 1) == SS_OK && al == SS_RECORD_LEN(1));
    CHECK(ss_record_decode(a, al, &ra, sig) == SS_OK);
    CHECK(ra.boot == 1 && ra.seq == 0);
    CHECK(ra.flags == (SS_FLAG_TIME_SYNCED | SS_FLAG_BOOT_START | SS_FLAG_CHAIN_START));
    ss_record_digest(a, al - SS_SIG_LEN, digest);
    CHECK(ossl_verify(r.lg.public_key, digest, sig) == 1);
    CHECK(r.mem.state.next_seq == 1 && r.mem.state.has_head && memcmp(r.mem.state.head, digest, 32) == 0);

    CHECK(one(&r, b, &bl, 2) == SS_OK);
    CHECK(ss_record_decode(b, bl, &rb, sig) == SS_OK);
    CHECK(rb.seq == 1 && rb.flags == SS_FLAG_TIME_SYNCED && memcmp(rb.prev, digest, 32) == 0);

    /* Reboot: same store, new logger. */
    uint8_t head[32];
    CHECK(ss_logger_head(&r.lg, head) == SS_OK);
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_OK);
    CHECK(one(&r, a, &al, 3) == SS_OK);
    CHECK(ss_record_decode(a, al, &ra, NULL) == SS_OK);
    CHECK(ra.boot == 2 && ra.seq == 0 && ra.flags == (SS_FLAG_TIME_SYNCED | SS_FLAG_BOOT_START));
    CHECK(memcmp(ra.prev, head, 32) == 0);
    ossl_signer_free(&r.sctx);
}

static void test_logger_failures(void)
{
    rig_t r;
    rig_init(&r);
    uint8_t out[SS_RECORD_MAX_LEN];
    size_t len = 0;

    r.mem.fail_load = 1;
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_ERR_STORE);
    r.mem.fail_load = 0;
    r.mem.fail_save = 1;
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_ERR_STORE);
    CHECK(!r.lg.started);
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_OK);

    /* A failed save must not advance the chain or leave a record behind. */
    r.mem.fail_save = 1;
    memset(out, 0xAA, sizeof(out));
    CHECK(one(&r, out, &len, 1) == SS_ERR_STORE);
    CHECK(r.lg.state.next_seq == 0 && !r.lg.state.has_head);
    uint8_t zero[SS_RECORD_LEN(1)] = {0};
    CHECK(memcmp(out, zero, sizeof(zero)) == 0);
    CHECK(one(&r, out, &len, 1) == SS_OK);
    ss_record_t rec;
    CHECK(ss_record_decode(out, len, &rec, NULL) == SS_OK && rec.seq == 0);

    /* A failed signature does not advance either. */
    r.sctx.fail_next = 1;
    CHECK(one(&r, out, &len, 2) == SS_ERR_SIGN);
    CHECK(r.lg.state.next_seq == 1);

    /* Arguments. */
    ss_reading_t rd[SS_MAX_READINGS + 1];
    memset(rd, 0, sizeof(rd));
    CHECK(ss_logger_sign(&r.lg, 0, 0, rd, SS_MAX_READINGS + 1, out, sizeof(out), &len) == SS_ERR_ARG);
    CHECK(ss_logger_sign(&r.lg, 0, SS_FLAG_CHAIN_START, rd, 1, out, sizeof(out), &len) == SS_ERR_ARG);
    CHECK(ss_logger_sign(&r.lg, 0, 0, rd, 1, out, SS_RECORD_LEN(1) - 1, &len) == SS_ERR_BUFFER);
    CHECK(ss_logger_sign(&r.lg, 0, 0, rd, SS_MAX_READINGS, out, sizeof(out), &len) == SS_OK);
    CHECK(len == SS_RECORD_MAX_LEN);

    /* Counters. */
    r.lg.state.next_seq = UINT32_MAX;
    CHECK(one(&r, out, &len, 3) == SS_ERR_EXHAUSTED);
    r.mem.state.boot = UINT32_MAX;
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_ERR_EXHAUSTED);
    ossl_signer_free(&r.sctx);
}

static void test_lines(void)
{
    rig_t r;
    rig_init(&r);
    CHECK(ss_logger_begin(&r.lg, &r.signer, &r.store) == SS_OK);
    char line[SS_LINE_MAX_LEN];
    size_t n = 0;
    ss_reading_t rd = {0, SS_Q_TEMPERATURE, -2, 437};
    CHECK(ss_logger_sign_line(&r.lg, 0, 0, &rd, 1, line, sizeof(line), &n) == SS_OK);
    CHECK(strncmp(line, "ss1:", 4) == 0 && n == strlen(line) && n == 4 + SS_BASE64_LEN(SS_RECORD_LEN(1)));
    char small[20];
    CHECK(ss_logger_sign_line(&r.lg, 0, 0, &rd, 1, small, sizeof(small), &n) == SS_ERR_BUFFER);
    char key_line[SS_KEY_LINE_MAX_LEN];
    CHECK(ss_format_key_line(r.lg.public_key, key_line, sizeof(key_line), &n) == SS_OK);
    CHECK(strncmp(key_line, "ss1-key:", 8) == 0 && n == 8 + 88);
    char fp[65];
    CHECK(ss_fingerprint_hex(r.lg.public_key, fp) == SS_OK && strlen(fp) == 64);
    ossl_signer_free(&r.sctx);
}

int main(void)
{
    test_sha256_nist();
    test_vectors();
    test_decode_rejects();
    test_base64();
    test_logger_chain();
    test_logger_failures();
    test_lines();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
