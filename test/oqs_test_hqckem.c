// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * Tests the HQC + ML-KEM hybrid TLS groups of
 * draft-preussmattsson-tls-hqckem: the share and secret sizes, the order of
 * the components on the wire, the TLS group capability, the length checks of
 * received shares and the ML-KEM encapsulation key check.
 *
 * Usage: oqs_test_hqckem <modulename> <configfile>
 */

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/prov_ssl.h>
#include <openssl/provider.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "oqs/oqs.h"
#include "test_common.h"

/* As in oqsprov_capabilities.c, for OpenSSL versions without DTLS 1.3 */
#ifndef DTLS1_3_VERSION
#define DTLS1_3_VERSION 0xFEFC
#endif

#define MAX_COMPONENTS 3
/* Large enough for the shared secret of any component */
#define MAX_COMPONENT_SECRET 64
/* Large enough for the shared secret of any group */
#define MAX_GROUP_SECRET (MAX_COMPONENTS * MAX_COMPONENT_SECRET)

typedef struct {
    const char *group;     /* TLS group = keymgmt/KEM algorithm name */
    const char *comp[3];   /* wire order; "X25519"/"X448" = ECDH */
    const char *liboqs[2]; /* liboqs ids that must be enabled, else skip */
    size_t client_share, server_share, shared_secret; /* draft Table 1 */
} hqckem_case;

static const hqckem_case cases[] = {
    {"HQCKEM192MLKEM768",
     {"hqc3", "ML-KEM-768"},
     {OQS_KEM_alg_hqc_3, OQS_KEM_alg_ml_kem_768},
     5698,
     10066,
     64},
    {"HQCKEM256MLKEM1024",
     {"hqc5", "ML-KEM-1024"},
     {OQS_KEM_alg_hqc_5, OQS_KEM_alg_ml_kem_1024},
     8805,
     15989,
     64},
    {"HQCKEM192MLKEM768X25519",
     {"hqc3", "ML-KEM-768", "X25519"},
     {OQS_KEM_alg_hqc_3, OQS_KEM_alg_ml_kem_768},
     5730,
     10098,
     96},
    {"HQCKEM256MLKEM1024X448",
     {"hqc5", "ML-KEM-1024", "X448"},
     {OQS_KEM_alg_hqc_5, OQS_KEM_alg_ml_kem_1024},
     8861,
     16045,
     120},
};

#define nelem(a) (sizeof(a) / sizeof((a)[0]))

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *oqsprov = NULL;

/* Prints why a check failed */
static void note(const char *fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    fputs("    ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static size_t ncomp(const hqckem_case *c) {
    size_t n = 0;

    while (n < MAX_COMPONENTS && c->comp[n] != NULL)
        n++;
    return n;
}

static int is_ecdh(const char *comp) {
    return strcmp(comp, "X25519") == 0 || strcmp(comp, "X448") == 0;
}

static int is_mlkem(const char *comp) {
    return strncmp(comp, "ML-KEM-", strlen("ML-KEM-")) == 0;
}

/* Algorithm of a standalone component key. From OpenSSL 3.5 on, oqsprovider
 * disables its own ML-KEM, so the ML-KEM part of a group is checked against
 * OpenSSL's independent implementation. */
static const char *component_alg(const char *comp) {
#if OPENSSL_VERSION_NUMBER < 0x30500000L
    if (strcmp(comp, "ML-KEM-768") == 0)
        return "mlkem768";
    if (strcmp(comp, "ML-KEM-1024") == 0)
        return "mlkem1024";
#endif
    return comp;
}

static int case_available(const hqckem_case *c) {
    size_t i;

    for (i = 0; i < nelem(c->liboqs); i++)
        if (c->liboqs[i] != NULL && !OQS_KEM_alg_is_enabled(c->liboqs[i]))
            return 0;
    return 1;
}

/* Generates a key pair of a group */
static EVP_PKEY *group_keygen(const char *group) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *key = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, group, OQSPROV_PROPQ);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_generate(ctx, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

/* Makes a group key without key material, as a TLS server does before it
 * sets the client's share */
static EVP_PKEY *group_empty_key(const char *group) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *key = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, group, OQSPROV_PROPQ);
    if (ctx == NULL || EVP_PKEY_paramgen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_group_name(ctx, group) <= 0 ||
        EVP_PKEY_paramgen(ctx, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

/* Encapsulates to a group key. The caller frees *ct and *ss. */
static int group_encaps(EVP_PKEY *key, unsigned char **ct, size_t *ctlen,
                        unsigned char **ss, size_t *sslen) {
    EVP_PKEY_CTX *ctx;
    int ok;

    *ct = *ss = NULL;
    ok = (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ)) !=
             NULL &&
         EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
         EVP_PKEY_encapsulate(ctx, NULL, ctlen, NULL, sslen) > 0 &&
         (*ct = OPENSSL_malloc(*ctlen)) != NULL &&
         (*ss = OPENSSL_malloc(*sslen)) != NULL &&
         EVP_PKEY_encapsulate(ctx, *ct, ctlen, *ss, sslen) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        OPENSSL_free(*ct);
        OPENSSL_free(*ss);
        *ct = *ss = NULL;
    }
    return ok;
}

/* Decapsulates with a group key: returns what EVP_PKEY_decapsulate returns */
static int group_decaps(EVP_PKEY *key, const unsigned char *ct, size_t ctlen,
                        unsigned char *ss, size_t *sslen) {
    EVP_PKEY_CTX *ctx;
    int ret = 0;

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
    if (ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0)
        ret = EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* Generates a standalone key of a component and returns the lengths of its
 * encoded public key, ciphertext and shared secret, and if pk is not NULL
 * its encoded public key, which the caller frees. For ECDH the ciphertext is
 * the ephemeral public key, and X25519 and X448 secrets are as long as their
 * public keys. */
static EVP_PKEY *component_keygen(const char *comp, unsigned char **pk,
                                  size_t *pklen, size_t *ctlen, size_t *sslen) {
    EVP_PKEY *key;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *enc = NULL;
    int ok = 0;

    key = EVP_PKEY_Q_keygen(libctx, NULL, component_alg(comp));
    if (key == NULL ||
        (*pklen = EVP_PKEY_get1_encoded_public_key(key, &enc)) == 0)
        goto end;
    if (is_ecdh(comp)) {
        *ctlen = *sslen = *pklen;
        ok = 1;
    } else {
        ok = (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL)) != NULL &&
             EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
             EVP_PKEY_encapsulate(ctx, NULL, ctlen, NULL, sslen) > 0;
    }

end:
    EVP_PKEY_CTX_free(ctx);
    if (ok && pk != NULL) {
        *pk = enc;
        enc = NULL;
    }
    OPENSSL_free(enc);
    if (!ok) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    return key;
}

/* Encapsulates to the encoded public key of a component */
static int component_encaps(const char *comp, const unsigned char *pk,
                            size_t pklen, unsigned char *ct, size_t *ctlen,
                            unsigned char *ss, size_t *sslen) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *peer = NULL, *eph = NULL;
    int ok;

    if (is_ecdh(comp)) {
        ok = (peer = EVP_PKEY_new_raw_public_key_ex(libctx, comp, NULL, pk,
                                                    pklen)) != NULL &&
             (eph = EVP_PKEY_Q_keygen(libctx, NULL, comp)) != NULL &&
             (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, eph, NULL)) != NULL &&
             EVP_PKEY_derive_init(ctx) > 0 &&
             EVP_PKEY_derive_set_peer(ctx, peer) > 0 &&
             EVP_PKEY_derive(ctx, ss, sslen) > 0 &&
             EVP_PKEY_get_raw_public_key(eph, ct, ctlen) > 0;
    } else {
        /* A throwaway key without key material takes the public key */
        ok = (ctx = EVP_PKEY_CTX_new_from_name(libctx, component_alg(comp),
                                               NULL)) != NULL &&
             EVP_PKEY_paramgen_init(ctx) > 0 &&
             EVP_PKEY_paramgen(ctx, &peer) > 0 &&
             EVP_PKEY_set1_encoded_public_key(peer, pk, pklen) > 0;
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
        ok = ok &&
             (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, peer, NULL)) != NULL &&
             EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
             EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) > 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(eph);
    return ok;
}

/* Decapsulates a component ciphertext with a standalone component key */
static int component_decaps(EVP_PKEY *sk, const char *comp,
                            const unsigned char *ct, size_t ctlen,
                            unsigned char *ss, size_t *sslen) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *peer = NULL;
    int ok;

    if (is_ecdh(comp)) {
        ok = (peer = EVP_PKEY_new_raw_public_key_ex(libctx, comp, NULL, ct,
                                                    ctlen)) != NULL &&
             (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, sk, NULL)) != NULL &&
             EVP_PKEY_derive_init(ctx) > 0 &&
             EVP_PKEY_derive_set_peer(ctx, peer) > 0 &&
             EVP_PKEY_derive(ctx, ss, sslen) > 0;
    } else {
        ok = (ctx = EVP_PKEY_CTX_new_from_pkey(libctx, sk, NULL)) != NULL &&
             EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
             EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) > 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return ok;
}

/* The shares and the shared secret have the lengths of draft Table 1, and
 * decapsulation returns the encapsulated secret. */
static int test_sizes(const hqckem_case *c) {
    EVP_PKEY *key = NULL;
    unsigned char *pk = NULL, *ct = NULL, *ss = NULL;
    unsigned char ss2[MAX_GROUP_SECRET];
    size_t pklen, ctlen = 0, sslen = 0, ss2len = sizeof(ss2);
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL) {
        note("key generation failed");
        goto end;
    }
    pklen = EVP_PKEY_get1_encoded_public_key(key, &pk);
    if (pklen != c->client_share) {
        note("client share is %zu bytes, expected %zu", pklen, c->client_share);
        goto end;
    }
    if (!group_encaps(key, &ct, &ctlen, &ss, &sslen)) {
        note("encapsulation failed");
        goto end;
    }
    if (ctlen != c->server_share || sslen != c->shared_secret) {
        note("server share and secret are %zu and %zu bytes, expected %zu "
             "and %zu",
             ctlen, sslen, c->server_share, c->shared_secret);
        goto end;
    }
    if (group_decaps(key, ct, ctlen, ss2, &ss2len) <= 0 || ss2len != sslen ||
        memcmp(ss, ss2, sslen) != 0) {
        note("decapsulation does not return the encapsulated secret");
        goto end;
    }
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_free(key);
    return ok;
}

/* Encapsulation to the concatenated component public keys gives the
 * concatenation of what each component's ciphertext decapsulates to. */
static int test_encaps_order(const hqckem_case *c) {
    size_t n = ncomp(c), i, off, cpklen = 0, ctlen = 0, sslen = 0;
    EVP_PKEY *comp_keys[MAX_COMPONENTS] = {NULL};
    unsigned char *comp_pk[MAX_COMPONENTS] = {NULL};
    size_t comp_pklen[MAX_COMPONENTS], comp_ctlen[MAX_COMPONENTS],
        comp_sslen[MAX_COMPONENTS];
    unsigned char *cpk = NULL, *ct = NULL, *ss = NULL;
    size_t ctoff = 0, ssoff = 0;
    EVP_PKEY *key = NULL;
    int ok = 0;

    for (i = 0; i < n; i++) {
        comp_keys[i] = component_keygen(c->comp[i], &comp_pk[i], &comp_pklen[i],
                                        &comp_ctlen[i], &comp_sslen[i]);
        if (comp_keys[i] == NULL) {
            note("%s: key generation failed", c->comp[i]);
            goto end;
        }
        cpklen += comp_pklen[i];
    }
    if ((cpk = OPENSSL_malloc(cpklen)) == NULL) {
        note("memory allocation failed");
        goto end;
    }
    for (i = 0, off = 0; i < n; off += comp_pklen[i], i++)
        memcpy(cpk + off, comp_pk[i], comp_pklen[i]);

    if ((key = group_empty_key(c->group)) == NULL ||
        EVP_PKEY_set1_encoded_public_key(key, cpk, cpklen) != 1) {
        note("setting the concatenated public keys failed");
        goto end;
    }
    if (!group_encaps(key, &ct, &ctlen, &ss, &sslen)) {
        note("encapsulation failed");
        goto end;
    }
    for (i = 0; i < n; ctoff += comp_ctlen[i], ssoff += comp_sslen[i], i++) {
        unsigned char comp_ss[MAX_COMPONENT_SECRET];
        size_t comp_sslen_out = sizeof(comp_ss);
        int match;

        if (ctoff + comp_ctlen[i] > ctlen || ssoff + comp_sslen[i] > sslen) {
            note("server share or secret too short for %s", c->comp[i]);
            goto end;
        }
        match = component_decaps(comp_keys[i], c->comp[i], ct + ctoff,
                                 comp_ctlen[i], comp_ss, &comp_sslen_out) &&
                comp_sslen_out == comp_sslen[i] &&
                memcmp(comp_ss, ss + ssoff, comp_sslen_out) == 0;
        OPENSSL_cleanse(comp_ss, sizeof(comp_ss));
        if (!match) {
            note("%s: ciphertext %zu does not decapsulate to secret %zu",
                 c->comp[i], i, i);
            goto end;
        }
    }
    if (ctoff != ctlen || ssoff != sslen) {
        note("server share or secret longer than its components");
        goto end;
    }
    ok = 1;

end:
    for (i = 0; i < n; i++) {
        EVP_PKEY_free(comp_keys[i]);
        OPENSSL_free(comp_pk[i]);
    }
    OPENSSL_free(cpk);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    EVP_PKEY_free(key);
    return ok;
}

/* Decapsulation of the concatenated component ciphertexts, each made with
 * the component's slice of the group public key, gives the concatenation of
 * the component secrets. */
static int test_decaps_order(const hqckem_case *c) {
    size_t n = ncomp(c), i, cpklen, pklen = 0, ctlen = 0, sslen = 0;
    size_t comp_pklen[MAX_COMPONENTS], comp_ctlen[MAX_COMPONENTS],
        comp_sslen[MAX_COMPONENTS];
    size_t pkoff = 0, ctoff = 0, ssoff = 0, ss2len;
    unsigned char *cpk = NULL, *ct = NULL, *ss = NULL;
    unsigned char ss2[MAX_GROUP_SECRET];
    EVP_PKEY *key = NULL, *tmp;
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL) {
        note("key generation failed");
        goto end;
    }
    cpklen = EVP_PKEY_get1_encoded_public_key(key, &cpk);
    for (i = 0; i < n; i++) {
        tmp = component_keygen(c->comp[i], NULL, &comp_pklen[i], &comp_ctlen[i],
                               &comp_sslen[i]);
        if (tmp == NULL) {
            note("%s: key generation failed", c->comp[i]);
            goto end;
        }
        EVP_PKEY_free(tmp);
        pklen += comp_pklen[i];
        ctlen += comp_ctlen[i];
        sslen += comp_sslen[i];
    }
    if (cpklen != pklen) {
        note("client share is %zu bytes, its components %zu", cpklen, pklen);
        goto end;
    }
    if (sslen > sizeof(ss2)) {
        note("shared secret of %zu bytes does not fit the %zu byte buffer",
             sslen, sizeof(ss2));
        goto end;
    }
    if ((ct = OPENSSL_malloc(ctlen)) == NULL ||
        (ss = OPENSSL_malloc(sslen)) == NULL) {
        note("memory allocation failed");
        goto end;
    }
    for (i = 0; i < n; i++) {
        size_t comp_ctlen_out = comp_ctlen[i], comp_sslen_out = comp_sslen[i];

        if (!component_encaps(c->comp[i], cpk + pkoff, comp_pklen[i],
                              ct + ctoff, &comp_ctlen_out, ss + ssoff,
                              &comp_sslen_out) ||
            comp_ctlen_out != comp_ctlen[i] ||
            comp_sslen_out != comp_sslen[i]) {
            note("%s: encapsulation to public key slice %zu failed", c->comp[i],
                 i);
            goto end;
        }
        pkoff += comp_pklen[i];
        ctoff += comp_ctlen[i];
        ssoff += comp_sslen[i];
    }
    ss2len = sizeof(ss2);
    if (group_decaps(key, ct, ctlen, ss2, &ss2len) <= 0 || ss2len != sslen ||
        memcmp(ss, ss2, sslen) != 0) {
        note("decapsulation does not give the concatenated component secrets");
        goto end;
    }
    ok = 1;

end:
    OPENSSL_free(cpk);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_free(key);
    return ok;
}

typedef struct {
    const hqckem_case *c;
    int found;
    int ok;
} group_capability;

static int check_group_capability(const OSSL_PARAM params[], void *arg) {
    group_capability *cap = arg;
    const hqckem_case *c = cap->c;
    const OSSL_PARAM *p;
    const char *name = NULL, *alg = NULL, *env;
    char envname[64];
    unsigned int id = 0, bits = 0;
    int mintls = -1, maxtls = -1, mindtls = -1, maxdtls = -1, is_kem = -1;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    if (p == NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &name) ||
        strcmp(name, c->group) != 0)
        return 1;
    cap->found++;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ALG);
    if (p == NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &alg) ||
        strcmp(alg, c->group) != 0) {
        note("group algorithm is %s", alg != NULL ? alg : "missing");
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS);
    if (p == NULL || !OSSL_PARAM_get_int(p, &mintls) ||
        mintls != TLS1_3_VERSION) {
        note("minimum TLS version is %#x", mintls);
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MAX_TLS);
    if (p == NULL || !OSSL_PARAM_get_int(p, &maxtls) || maxtls != 0) {
        note("maximum TLS version is %#x", maxtls);
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS);
    if (p == NULL || !OSSL_PARAM_get_int(p, &maxdtls) || maxdtls != 0) {
        note("maximum DTLS version is %#x", maxdtls);
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params,
                                OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS);
    if (p == NULL || !OSSL_PARAM_get_uint(p, &bits) ||
        bits != (strncmp(c->group, "HQCKEM192", 9) == 0 ? 192u : 256u)) {
        note("security bits are %u", bits);
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS);
    if (p == NULL || !OSSL_PARAM_get_int(p, &mindtls) ||
        mindtls != DTLS1_3_VERSION) {
        note("minimum DTLS version is %#x", mindtls);
        cap->ok = 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_IS_KEM);
    if (p == NULL || !OSSL_PARAM_get_int(p, &is_kem) || is_kem != 1) {
        note("is_kem is %d", is_kem);
        cap->ok = 0;
    }

    snprintf(envname, sizeof(envname), "OQS_CODEPOINT_%s", c->group);
    env = getenv(envname);
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    if (p == NULL || !OSSL_PARAM_get_uint(p, &id)) {
        note("group id missing");
        cap->ok = 0;
    } else if (env != NULL && id != (unsigned int)atoi(env)) {
        note("group id is %u, expected %s from %s", id, env, envname);
        cap->ok = 0;
    } else if (env == NULL && (id < 0xFE00 || id > 0xFEFF)) {
        note("group id %u is not in the private use range", id);
        cap->ok = 0;
    }
    return 1;
}

/* oqsprovider advertises the group for TLS 1.3 and DTLS 1.3 as a KEM, under
 * its code point. */
static int test_group_capability(const hqckem_case *c) {
    group_capability cap = {c, 0, 1};

    if (!OSSL_PROVIDER_get_capabilities(oqsprov, "TLS-GROUP",
                                        check_group_capability, &cap)) {
        note("getting the TLS-GROUP capability failed");
        return 0;
    }
    if (cap.found != 1) {
        note("TLS-GROUP entry found %d times", cap.found);
        return 0;
    }
    return cap.ok;
}

/* Shares one byte shorter or longer than draft Table 1 are rejected. */
static int test_reject_bad_length(const hqckem_case *c) {
    EVP_PKEY *key = NULL, *fresh = NULL;
    unsigned char *pk = NULL, *ct = NULL, *ss = NULL;
    unsigned char *longpk = NULL, *longct = NULL;
    unsigned char ss2[MAX_GROUP_SECRET];
    size_t pklen, ctlen = 0, sslen = 0, ss2len;
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL ||
        (fresh = group_empty_key(c->group)) == NULL) {
        note("key generation failed");
        goto end;
    }
    pklen = EVP_PKEY_get1_encoded_public_key(key, &pk);
    if (pklen != c->client_share ||
        !group_encaps(key, &ct, &ctlen, &ss, &sslen) ||
        ctlen != c->server_share) {
        note("making valid shares failed");
        goto end;
    }
    if ((longpk = OPENSSL_zalloc(pklen + 1)) == NULL ||
        (longct = OPENSSL_zalloc(ctlen + 1)) == NULL) {
        note("memory allocation failed");
        goto end;
    }
    memcpy(longpk, pk, pklen);
    memcpy(longct, ct, ctlen);

    if (EVP_PKEY_set1_encoded_public_key(fresh, pk, pklen - 1) > 0 ||
        EVP_PKEY_set1_encoded_public_key(fresh, longpk, pklen + 1) > 0) {
        note("client share of the wrong length accepted");
        goto end;
    }
    ss2len = sizeof(ss2);
    if (group_decaps(key, ct, ctlen - 1, ss2, &ss2len) > 0) {
        note("server share of %zu bytes accepted", ctlen - 1);
        goto end;
    }
    ss2len = sizeof(ss2);
    if (group_decaps(key, longct, ctlen + 1, ss2, &ss2len) > 0) {
        note("server share of %zu bytes accepted", ctlen + 1);
        goto end;
    }
    ERR_clear_error(); /* the expected failures raised errors */
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(ct);
    OPENSSL_free(longpk);
    OPENSSL_free(longct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_free(key);
    EVP_PKEY_free(fresh);
    return ok;
}

/* A client share whose ML-KEM encapsulation key fails the FIPS 203 section
 * 7.2 modulus check is rejected; the unmodified share is accepted. */
static int test_mlkem_ek_check(const hqckem_case *c) {
    size_t n = ncomp(c), i, off = 0, pklen = 0;
    size_t comp_pklen, comp_ctlen, comp_sslen;
    unsigned char *pk = NULL, *bad = NULL;
    EVP_PKEY *key = NULL, *fresh = NULL, *tmp;
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL ||
        (pklen = EVP_PKEY_get1_encoded_public_key(key, &pk)) == 0) {
        note("key generation failed");
        goto end;
    }
    for (i = 0; i < n; i++, off += comp_pklen) {
        tmp = component_keygen(c->comp[i], NULL, &comp_pklen, &comp_ctlen,
                               &comp_sslen);
        if (tmp == NULL) {
            note("%s: key generation failed", c->comp[i]);
            goto end;
        }
        EVP_PKEY_free(tmp);
        if (!is_mlkem(c->comp[i]))
            continue;
        if (off + comp_pklen > pklen) {
            note("%s: public key slice %zu is beyond the client share",
                 c->comp[i], i);
            goto end;
        }
        if ((bad = OPENSSL_memdup(pk, pklen)) == NULL ||
            (fresh = group_empty_key(c->group)) == NULL) {
            note("memory allocation or key generation failed");
            goto end;
        }
        /* The first coefficient becomes 4095, not less than q = 3329 */
        bad[off] = 0xFF;
        bad[off + 1] |= 0x0F;
        if (EVP_PKEY_set1_encoded_public_key(fresh, bad, pklen) > 0) {
            note("%s key with a coefficient of 4095 accepted", c->comp[i]);
            goto end;
        }
        ERR_clear_error(); /* the expected failure raised errors */
        if (EVP_PKEY_set1_encoded_public_key(fresh, pk, pklen) != 1) {
            note("valid client share rejected");
            goto end;
        }
        OPENSSL_free(bad);
        bad = NULL;
        EVP_PKEY_free(fresh);
        fresh = NULL;
    }
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(bad);
    EVP_PKEY_free(key);
    EVP_PKEY_free(fresh);
    return ok;
}

/* A client share whose ECDH public key is all zero (a small-order point,
 * which gives an all-zero shared secret) is not encapsulated to. Groups
 * without an ECDH component pass trivially. */
static int test_ecdh_zero(const hqckem_case *c) {
    size_t n = ncomp(c), pklen = 0, eclen;
    unsigned char *pk = NULL, *ct = NULL, *ss = NULL;
    size_t ctlen = 0, sslen = 0;
    EVP_PKEY *key = NULL, *fresh = NULL;
    int ok = 0;

    if (!is_ecdh(c->comp[n - 1]))
        return 1;
    eclen = strcmp(c->comp[n - 1], "X25519") == 0 ? 32 : 56;
    if ((key = group_keygen(c->group)) == NULL ||
        (pklen = EVP_PKEY_get1_encoded_public_key(key, &pk)) <= eclen ||
        (fresh = group_empty_key(c->group)) == NULL) {
        note("key generation failed");
        goto end;
    }
    memset(pk + pklen - eclen, 0, eclen);
    if (EVP_PKEY_set1_encoded_public_key(fresh, pk, pklen) != 1) {
        note("client share with a zero ECDH public key not set");
        goto end;
    }
    if (group_encaps(fresh, &ct, &ctlen, &ss, &sslen)) {
        note("encapsulation to a zero %s public key succeeded", c->comp[n - 1]);
        goto end;
    }
    ERR_clear_error(); /* the expected failure raised errors */
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    EVP_PKEY_free(key);
    EVP_PKEY_free(fresh);
    return ok;
}

/* A server share whose ECDH public key is all zero (a small-order point) is
 * not decapsulated: decapsulation fails and the output secret is all zero.
 * The ML-KEM and HQC slices are valid here, and
 * would decapsulate with implicit rejection anyway. Groups without an ECDH
 * component pass trivially. */
static int test_ecdh_zero_decaps(const hqckem_case *c) {
    size_t n = ncomp(c), eclen, ctlen = 0, sslen = 0, ss2len, i;
    unsigned char *ct = NULL, *ss = NULL;
    unsigned char ss2[MAX_GROUP_SECRET];
    EVP_PKEY *key = NULL;
    int ok = 0;

    if (!is_ecdh(c->comp[n - 1]))
        return 1;
    eclen = strcmp(c->comp[n - 1], "X25519") == 0 ? 32 : 56;
    if ((key = group_keygen(c->group)) == NULL ||
        !group_encaps(key, &ct, &ctlen, &ss, &sslen) ||
        ctlen != c->server_share || ctlen <= eclen) {
        note("key generation or encapsulation failed");
        goto end;
    }
    memset(ct + ctlen - eclen, 0, eclen);
    memset(ss2, 0xA5, sizeof(ss2));
    ss2len = sizeof(ss2);
    if (group_decaps(key, ct, ctlen, ss2, &ss2len) > 0) {
        note("decapsulation of a zero %s public key succeeded", c->comp[n - 1]);
        goto end;
    }
    ERR_clear_error(); /* the expected failure raised errors */
    /* The provider clears the secret of the group, not the rest of the buffer
     */
    for (i = 0; i < c->shared_secret; i++)
        if (ss2[i] != 0) {
            note("output secret byte %zu is %#x, not zero, after failure", i,
                 ss2[i]);
            goto end;
        }
    ok = 1;

end:
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    EVP_PKEY_free(key);
    return ok;
}

/* Imports a key with EVP_PKEY_fromdata. Returns 1 if it succeeds. */
static int try_import(const char *group, int selection,
                      const unsigned char *pub, size_t publen,
                      const unsigned char *priv, size_t privlen) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[3], *p = params;
    int ok;

    if (pub != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                 (unsigned char *)pub, publen);
    if (priv != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, (unsigned char *)priv, privlen);
    *p = OSSL_PARAM_construct_end();
    ok = (ctx = EVP_PKEY_CTX_new_from_name(libctx, group, OQSPROV_PROPQ)) !=
             NULL &&
         EVP_PKEY_fromdata_init(ctx) > 0 &&
         EVP_PKEY_fromdata(ctx, &key, selection, params) > 0;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

/* Importing a key (EVP_PKEY_fromdata) fails for a public key one byte short,
 * for an ML-KEM encapsulation key that fails the modulus check, and for a
 * private key without a public key; a valid key pair imports. */
static int test_import(const hqckem_case *c) {
    size_t n = ncomp(c), i, off = 0, pklen = 0, skbuflen = 0, skbuf_got = 0;
    size_t comp_pklen, comp_ctlen, comp_sslen;
    unsigned char *pk = NULL, *bad = NULL, *sk = NULL;
    EVP_PKEY *key = NULL, *tmp;
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL ||
        (pklen = EVP_PKEY_get1_encoded_public_key(key, &pk)) == 0 ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0,
                                         &skbuflen) ||
        (sk = OPENSSL_secure_malloc(skbuflen)) == NULL ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, sk,
                                         skbuflen, &skbuf_got)) {
        note("key generation or private key export failed");
        goto end;
    }
    if (!try_import(c->group, EVP_PKEY_KEYPAIR, pk, pklen, sk, skbuf_got)) {
        note("valid key pair not imported");
        goto end;
    }
    if (try_import(c->group, EVP_PKEY_PUBLIC_KEY, pk, pklen - 1, NULL, 0)) {
        note("public key one byte short imported");
        goto end;
    }
    if (try_import(c->group, EVP_PKEY_KEYPAIR, NULL, 0, sk, skbuf_got)) {
        note("private key without a public key imported");
        goto end;
    }
    for (i = 0; i < n; i++, off += comp_pklen) {
        tmp = component_keygen(c->comp[i], NULL, &comp_pklen, &comp_ctlen,
                               &comp_sslen);
        if (tmp == NULL) {
            note("%s: key generation failed", c->comp[i]);
            goto end;
        }
        EVP_PKEY_free(tmp);
        if (!is_mlkem(c->comp[i]))
            continue;
        if (off + comp_pklen > pklen) {
            note("%s: public key slice %zu is beyond the client share",
                 c->comp[i], i);
            goto end;
        }
        if ((bad = OPENSSL_memdup(pk, pklen)) == NULL) {
            note("memory allocation failed");
            goto end;
        }
        /* The first coefficient becomes 4095, not less than q = 3329 */
        bad[off] = 0xFF;
        bad[off + 1] |= 0x0F;
        if (try_import(c->group, EVP_PKEY_PUBLIC_KEY, bad, pklen, NULL, 0)) {
            note("%s key with a coefficient of 4095 imported", c->comp[i]);
            goto end;
        }
        OPENSSL_free(bad);
        bad = NULL;
    }
    ERR_clear_error(); /* the expected failures raised errors */
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(bad);
    OPENSSL_secure_clear_free(sk, skbuflen);
    EVP_PKEY_free(key);
    return ok;
}

/* A rejected client share (of the wrong length) set on a full key pair leaves
 * the key as it was: decapsulation still returns the original secret. */
static int test_rejected_set_keeps_key(const hqckem_case *c) {
    EVP_PKEY *key = NULL;
    unsigned char *pk = NULL, *pk2 = NULL, *ct = NULL, *ss = NULL;
    unsigned char ss2[MAX_GROUP_SECRET];
    size_t pklen, pk2len, ctlen = 0, sslen = 0, ss2len = sizeof(ss2);
    int ok = 0;

    if ((key = group_keygen(c->group)) == NULL ||
        (pklen = EVP_PKEY_get1_encoded_public_key(key, &pk)) == 0 ||
        !group_encaps(key, &ct, &ctlen, &ss, &sslen)) {
        note("key generation or encapsulation failed");
        goto end;
    }
    if (EVP_PKEY_set1_encoded_public_key(key, pk, pklen - 1) > 0) {
        note("client share one byte short accepted");
        goto end;
    }
    ERR_clear_error(); /* the expected failure raised errors */
    pk2len = EVP_PKEY_get1_encoded_public_key(key, &pk2);
    if (pk2len != pklen || memcmp(pk, pk2, pklen) != 0) {
        note("public key changed by a rejected set");
        goto end;
    }
    if (group_decaps(key, ct, ctlen, ss2, &ss2len) <= 0 || ss2len != sslen ||
        memcmp(ss, ss2, sslen) != 0) {
        note("decapsulation after a rejected set does not return the secret");
        goto end;
    }
    ok = 1;

end:
    OPENSSL_free(pk);
    OPENSSL_free(pk2);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, ss != NULL ? sslen : 0);
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_free(key);
    return ok;
}

static const struct {
    const char *name;
    int (*run)(const hqckem_case *c);
} checks[] = {
    {"sizes", test_sizes},
    {"encapsulation order", test_encaps_order},
    {"decapsulation order", test_decaps_order},
    {"TLS group capability", test_group_capability},
    {"bad share lengths", test_reject_bad_length},
    {"ML-KEM encapsulation key check", test_mlkem_ek_check},
    {"zero ECDH public key", test_ecdh_zero},
    {"zero ECDH ciphertext", test_ecdh_zero_decaps},
    {"import", test_import},
    {"rejected set keeps the key", test_rejected_set_keeps_key},
};

int main(int argc, char *argv[]) {
    OSSL_PROVIDER *defprov;
    size_t i, j;
    int errcnt = 0, test = 0;

    T((libctx = OSSL_LIB_CTX_new()) != NULL);
    T(argc == 3);

    defprov = load_default_provider(libctx);
    oqsprov = load_oqs_provider(libctx, argv[1], argv[2]);

    for (i = 0; i < nelem(cases); i++) {
        const hqckem_case *c = &cases[i];

        if (!case_available(c)) {
            fprintf(stderr,
                    cBLUE "  %s skipped: liboqs component not enabled" cNORM
                          "\n",
                    c->group);
            continue;
        }
        for (j = 0; j < nelem(checks); j++) {
            if (checks[j].run(c)) {
                fprintf(stderr, cGREEN "  %s: %s passed" cNORM "\n", c->group,
                        checks[j].name);
            } else {
                fprintf(stderr, cRED "  %s: %s failed" cNORM "\n", c->group,
                        checks[j].name);
                ERR_print_errors_fp(stderr);
                errcnt++;
            }
            ERR_clear_error();
        }
    }

    OSSL_PROVIDER_unload(oqsprov);
    OSSL_PROVIDER_unload(defprov);
    OSSL_LIB_CTX_free(libctx);

    TEST_ASSERT(errcnt == 0)
    return !test;
}
