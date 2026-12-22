/* SPDX-License-Identifier: Apache-2.0 */
#include "openssl_signer.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/param_build.h>
#include <string.h>

static int get_pub(void *vctx, uint8_t pub[65])
{
    ossl_signer_ctx_t *ctx = vctx;
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(ctx->pkey, OSSL_PKEY_PARAM_PUB_KEY, pub, 65, &len) != 1 || len != 65) {
        return -1;
    }
    return 0;
}

static int sign(void *vctx, const uint8_t digest[32], uint8_t sig[64])
{
    ossl_signer_ctx_t *ctx = vctx;
    if (ctx->fail_next) {
        ctx->fail_next = 0;
        return -1;
    }
    int rc = -1;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(ctx->pkey, NULL);
    unsigned char der[80];
    size_t der_len = sizeof(der);
    ECDSA_SIG *es = NULL;
    if (pctx == NULL || EVP_PKEY_sign_init(pctx) != 1 || EVP_PKEY_sign(pctx, der, &der_len, digest, 32) != 1) {
        goto out;
    }
    const unsigned char *p = der;
    es = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
    if (es == NULL) {
        goto out;
    }
    if (BN_bn2binpad(ECDSA_SIG_get0_r(es), sig, 32) != 32 || BN_bn2binpad(ECDSA_SIG_get0_s(es), sig + 32, 32) != 32) {
        goto out;
    }
    rc = 0;
out:
    ECDSA_SIG_free(es);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

int ossl_signer_init(ossl_signer_ctx_t *ctx, ss_signer_t *signer, const char *hex)
{
    memset(ctx, 0, sizeof(*ctx));
    if (hex == NULL) {
        ctx->pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    } else {
        BIGNUM *priv = NULL;
        EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
        EC_POINT *point = EC_POINT_new(group);
        unsigned char pub[65];
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM *params = NULL;
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (BN_hex2bn(&priv, hex) == 0 || EC_POINT_mul(group, point, priv, NULL, NULL, NULL) != 1 ||
            EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, pub, sizeof(pub), NULL) != 65 ||
            OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) != 1 ||
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub)) != 1 ||
            (params = OSSL_PARAM_BLD_to_param(bld)) == NULL || EVP_PKEY_fromdata_init(kctx) != 1 ||
            EVP_PKEY_fromdata(kctx, &ctx->pkey, EVP_PKEY_KEYPAIR, params) != 1) {
            ctx->pkey = NULL;
        }
        EVP_PKEY_CTX_free(kctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        EC_POINT_free(point);
        EC_GROUP_free(group);
        BN_clear_free(priv);
    }
    if (ctx->pkey == NULL) {
        return -1;
    }
    signer->ctx = ctx;
    signer->get_public_key = get_pub;
    signer->sign_digest = sign;
    return 0;
}

void ossl_signer_free(ossl_signer_ctx_t *ctx)
{
    EVP_PKEY_free(ctx->pkey);
    ctx->pkey = NULL;
}

int ossl_verify(const uint8_t pub[65], const uint8_t digest[32], const uint8_t sig[64])
{
    int ok = 0;
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *vctx = NULL;
    ECDSA_SIG *es = ECDSA_SIG_new();
    unsigned char *der = NULL;
    BIGNUM *r = BN_bin2bn(sig, 32, NULL);
    BIGNUM *s = BN_bin2bn(sig + 32, 32, NULL);
    if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, 65) != 1 ||
        (params = OSSL_PARAM_BLD_to_param(bld)) == NULL || EVP_PKEY_fromdata_init(kctx) != 1 ||
        EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1 || ECDSA_SIG_set0(es, r, s) != 1) {
        goto out;
    }
    r = s = NULL;
    int der_len = i2d_ECDSA_SIG(es, &der);
    vctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (der_len <= 0 || vctx == NULL || EVP_PKEY_verify_init(vctx) != 1) {
        goto out;
    }
    ok = EVP_PKEY_verify(vctx, der, (size_t)der_len, digest, 32) == 1;
out:
    BN_free(r);
    BN_free(s);
    OPENSSL_free(der);
    ECDSA_SIG_free(es);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}
