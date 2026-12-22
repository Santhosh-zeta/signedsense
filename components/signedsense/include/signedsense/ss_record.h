/*
 * SignedSense record format v1 (docs/SPEC.md).
 *
 * Portable C99: no heap, no platform headers. Used by the ESP-IDF component
 * and by the host tests.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SS_VERSION 1u
#define SS_ALG_ECDSA_P256_SHA256 1u

#define SS_HEADER_LEN 62u
#define SS_READING_LEN 8u
#define SS_SIG_LEN 64u
#define SS_DIGEST_LEN 32u
#define SS_KEY_ID_LEN 8u
#define SS_PUBKEY_LEN 65u
#define SS_MAX_READINGS 32u
#define SS_RECORD_LEN(count) (SS_HEADER_LEN + (size_t)(count) * SS_READING_LEN + SS_SIG_LEN)
#define SS_RECORD_MAX_LEN SS_RECORD_LEN(SS_MAX_READINGS)

/* "ss1:" + base64 of the largest record + NUL. */
#define SS_LINE_PREFIX "ss1:"
#define SS_KEY_LINE_PREFIX "ss1-key:"
#define SS_BASE64_LEN(n) ((((size_t)(n) + 2u) / 3u) * 4u)
#define SS_LINE_MAX_LEN (4u + SS_BASE64_LEN(SS_RECORD_MAX_LEN) + 1u)
#define SS_KEY_LINE_MAX_LEN (8u + SS_BASE64_LEN(SS_PUBKEY_LEN) + 1u)

typedef enum {
    SS_FLAG_TIME_SYNCED = 0x01,
    SS_FLAG_BOOT_START = 0x02,
    SS_FLAG_CHAIN_START = 0x04,
    SS_FLAG_SENSOR_FAULT = 0x08,
} ss_flag_t;

#define SS_FLAGS_RESERVED 0xF0u

typedef enum {
    SS_Q_UNSPECIFIED = 0,
    SS_Q_TEMPERATURE = 1,       /* degree Celsius */
    SS_Q_RELATIVE_HUMIDITY = 2, /* percent */
    SS_Q_PRESSURE = 3,          /* pascal */
    SS_Q_VOLTAGE = 4,           /* volt */
    SS_Q_CURRENT = 5,           /* ampere */
    SS_Q_ILLUMINANCE = 6,       /* lux */
    SS_Q_CONTACT = 7,           /* 1 = open, 0 = closed */
    SS_Q_BATTERY = 8,           /* percent */
    SS_Q_CO2 = 9,               /* ppm */
    SS_Q_PM2_5 = 10,            /* microgram per cubic metre */
    SS_Q_WATER_LEVEL = 11,      /* metre */
} ss_quantity_t;

typedef enum {
    SS_OK = 0,
    SS_ERR_ARG = -1,      /* bad argument */
    SS_ERR_BUFFER = -2,   /* output buffer too small */
    SS_ERR_SIGN = -3,     /* the signer failed */
    SS_ERR_STORE = -4,    /* chain state could not be loaded or saved */
    SS_ERR_STATE = -5,    /* logger not started, or used in the wrong order */
    SS_ERR_EXHAUSTED = -6, /* boot or sequence counter would wrap */
    SS_ERR_FORMAT = -7,   /* bytes are not a canonical v1 record */
    SS_ERR_KEY = -8,      /* public key unusable */
} ss_err_t;

/* value = mantissa x 10^exponent, in the quantity's unit. */
typedef struct {
    uint8_t channel;
    uint8_t quantity;
    int8_t exponent;
    int32_t mantissa;
} ss_reading_t;

typedef struct {
    uint8_t key_id[SS_KEY_ID_LEN];
    uint32_t boot;
    uint32_t seq;
    int64_t time_ms;
    uint8_t flags;
    uint8_t count;
    uint8_t prev[SS_DIGEST_LEN];
    ss_reading_t readings[SS_MAX_READINGS];
} ss_record_t;

/* Encode the body (everything but the signature). Writes SS_RECORD_LEN(count) - SS_SIG_LEN bytes. */
ss_err_t ss_record_encode_body(const ss_record_t *rec, uint8_t *out, size_t cap, size_t *out_len);

/* digest = SHA-256("SignedSense record v1\0" || body). */
void ss_record_digest(const uint8_t *body, size_t body_len, uint8_t digest[SS_DIGEST_LEN]);

/* Parse one record. Rejects anything that is not exactly one canonical v1 record
 * using SS_ALG_ECDSA_P256_SHA256, the only algorithm this library signs with. */
ss_err_t ss_record_decode(const uint8_t *data, size_t len, ss_record_t *rec, uint8_t signature[SS_SIG_LEN]);

/* key_id = first 8 bytes of SHA-256(public key). The key must be 65-byte uncompressed SEC1. */
ss_err_t ss_key_id(const uint8_t public_key[SS_PUBKEY_LEN], uint8_t key_id[SS_KEY_ID_LEN]);

/* Fingerprint for people to compare: hex of SHA-256(public key), 64 characters + NUL. */
ss_err_t ss_fingerprint_hex(const uint8_t public_key[SS_PUBKEY_LEN], char out[65]);

/* "ss1:<base64>" with a NUL terminator and no newline. */
ss_err_t ss_format_line(const uint8_t *record, size_t record_len, char *out, size_t cap, size_t *out_len);

/* "ss1-key:<base64>" with a NUL terminator and no newline. */
ss_err_t ss_format_key_line(const uint8_t public_key[SS_PUBKEY_LEN], char *out, size_t cap, size_t *out_len);

/* Standard base64 with padding; out must hold SS_BASE64_LEN(len) + 1 bytes. */
ss_err_t ss_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap, size_t *out_len);

/* Overwrite memory in a way the compiler will not remove. */
void ss_memzero(void *p, size_t n);

const char *ss_err_str(ss_err_t err);

#ifdef __cplusplus
}
#endif
