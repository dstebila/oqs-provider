// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * OQS OpenSSL 3 provider
 *
 * Multi-component hybrid KEMs: TLS groups whose shares and shared secret are
 * the concatenations, in a fixed order, of those of two or three component
 * KEMs, such as the HQC + ML-KEM groups of draft-preussmattsson-tls-hqckem.
 * Each group has its own key management; all groups share one KEM. The groups
 * are defined at the end of this file, generated from 'multi_hybrids' in
 * oqs-template/generate.yml.
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <string.h>

#include "oqs_prov.h"

#define MULTIKEM_MAX_COMPONENTS 3

typedef enum { MULTIKEM_OQS, MULTIKEM_X25519, MULTIKEM_X448 } multikem_kind;

typedef struct {
    multikem_kind kind;
    const char *oqs_alg; /* NULL for ECDH */
} OQSX_MULTIKEM_COMPONENT;

typedef struct {
    const char *name; /* TLS group and algorithm name */
    int bit_security;
    size_t ncomp;                                          /* 1..3 */
    OQSX_MULTIKEM_COMPONENT comp[MULTIKEM_MAX_COMPONENTS]; /* wire order */
} OQSX_MULTIKEM_GROUP;

typedef struct {
    const OQSX_MULTIKEM_GROUP *grp;
    OSSL_LIB_CTX *libctx;
    char *propq;
#ifdef OQS_PROVIDER_NOATOMIC
    CRYPTO_RWLOCK *lock;
#endif
#ifndef OQS_PROVIDER_NOATOMIC
    _Atomic
#endif
        int references;
    OQS_KEM *kem[MULTIKEM_MAX_COMPONENTS]; /* NULL for ECDH */
    size_t pk_len[MULTIKEM_MAX_COMPONENTS];
    size_t sk_len[MULTIKEM_MAX_COMPONENTS];
    size_t ct_len[MULTIKEM_MAX_COMPONENTS];
    size_t ss_len[MULTIKEM_MAX_COMPONENTS];
    unsigned char *pub;  /* public keys in wire order, or NULL */
    size_t publen;       /* sum of pk_len */
    unsigned char *priv; /* private keys in wire order, secure heap, or NULL */
    size_t privlen;      /* sum of sk_len */
} OQSX_MULTIKEM_KEY;

typedef struct {
    const OQSX_MULTIKEM_GROUP *grp;
    OSSL_LIB_CTX *libctx;
    char *propq;
    int selection;
} OQSX_MULTIKEM_GEN_CTX;

/* Curve name and key and secret length (bytes) of an ECDH component */
static const char *multikem_curve(multikem_kind kind, size_t *len) {
    *len = (kind == MULTIKEM_X25519) ? 32 : 56;
    return (kind == MULTIKEM_X25519) ? "X25519" : "X448";
}

static size_t multikem_sum(const size_t len[], size_t n) {
    size_t i, sum = 0;

    for (i = 0; i < n; i++)
        sum += len[i];
    return sum;
}

/// Key lifecycle

/* Frees a key and all it holds, whatever its reference count */
static void multikem_key_destroy(OQSX_MULTIKEM_KEY *key) {
    size_t i;

    OPENSSL_secure_clear_free(key->priv, key->privlen);
    OPENSSL_free(key->pub);
    for (i = 0; i < MULTIKEM_MAX_COMPONENTS; i++)
        OQS_KEM_free(key->kem[i]);
    OPENSSL_free(key->propq);
#ifdef OQS_PROVIDER_NOATOMIC
    CRYPTO_THREAD_lock_free(key->lock);
#endif
    OPENSSL_free(key);
}

/* Makes a key of a group, without key material */
static OQSX_MULTIKEM_KEY *multikem_key_new(OSSL_LIB_CTX *libctx,
                                           const char *propq,
                                           const OQSX_MULTIKEM_GROUP *grp) {
    OQSX_MULTIKEM_KEY *key = OPENSSL_zalloc(sizeof(*key));
    size_t i;

    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        return NULL;
    }
#ifdef OQS_PROVIDER_NOATOMIC
    if ((key->lock = CRYPTO_THREAD_lock_new()) == NULL) {
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        goto err;
    }
#endif
    key->references = 1;
    key->grp = grp;
    key->libctx = libctx;
    if (propq != NULL && (key->propq = OPENSSL_strdup(propq)) == NULL) {
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    for (i = 0; i < grp->ncomp; i++) {
        OQS_KEM *kem;

        if (grp->comp[i].kind != MULTIKEM_OQS) {
            size_t len;

            /* ECDH: the keys, the ephemeral public key (the ciphertext) and
             * the shared secret are all as long as the curve's public key */
            multikem_curve(grp->comp[i].kind, &len);
            key->pk_len[i] = key->sk_len[i] = key->ct_len[i] = key->ss_len[i] =
                len;
            continue;
        }
        if ((kem = key->kem[i] = OQS_KEM_new(grp->comp[i].oqs_alg)) == NULL) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_LIB_CREATE_ERR);
            goto err;
        }
        key->pk_len[i] = kem->length_public_key;
        key->sk_len[i] = kem->length_secret_key;
        key->ct_len[i] = kem->length_ciphertext;
        key->ss_len[i] = kem->length_shared_secret;
    }
    key->publen = multikem_sum(key->pk_len, grp->ncomp);
    key->privlen = multikem_sum(key->sk_len, grp->ncomp);
    return key;

err:
    multikem_key_destroy(key);
    return NULL;
}

static void multikem_key_free(void *vkey) {
    OQSX_MULTIKEM_KEY *key = vkey;
    int refcnt;

    if (key == NULL)
        return;
#ifndef OQS_PROVIDER_NOATOMIC
    refcnt =
        atomic_fetch_sub_explicit(&key->references, 1, memory_order_relaxed) -
        1;
    if (refcnt == 0)
        atomic_thread_fence(memory_order_acquire);
#else
    CRYPTO_atomic_add(&key->references, -1, &refcnt, key->lock);
#endif
    if (refcnt > 0)
        return;
    multikem_key_destroy(key);
}

static int multikem_key_up_ref(OQSX_MULTIKEM_KEY *key) {
    int refcnt;

#ifndef OQS_PROVIDER_NOATOMIC
    refcnt =
        atomic_fetch_add_explicit(&key->references, 1, memory_order_relaxed) +
        1;
#else
    CRYPTO_atomic_add(&key->references, 1, &refcnt, key->lock);
#endif
    return refcnt > 1;
}

static void multikem_key_drop_private(OQSX_MULTIKEM_KEY *key) {
    OPENSSL_secure_clear_free(key->priv, key->privlen);
    key->priv = NULL;
}

/* Checks a public key received from outside: its length, and the
 * encapsulation key of each ML-KEM component */
static int multikem_check_public(const OQSX_MULTIKEM_KEY *key,
                                 const unsigned char *pub, size_t publen) {
    size_t i, off = 0;

    if (publen != key->publen) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_SIZE);
        return 0;
    }
    for (i = 0; i < key->grp->ncomp; off += key->pk_len[i], i++) {
        const char *alg = key->grp->comp[i].oqs_alg;

        if (alg != NULL && strncmp(alg, "ML-KEM-", strlen("ML-KEM-")) == 0 &&
            !oqsx_mlkem_ek_check(pub + off, key->pk_len[i])) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_KEY);
            return 0;
        }
    }
    return 1;
}

/* FIPS 203, section 7.2: each 12-bit coefficient of the encoded vector of an
 * encapsulation key must be less than q = 3329 */
int oqsx_mlkem_ek_check(const unsigned char *ek, size_t eklen) {
    size_t i, k;

    if (ek == NULL || eklen < 32 || (eklen - 32) % 384 != 0)
        return 0;
    k = (eklen - 32) / 384;
    if (k < 2 || k > 4)
        return 0;
    for (i = 0; i < 384 * k; i += 3) {
        uint16_t c0 = ek[i] | ((uint16_t)(ek[i + 1] & 0x0F) << 8);
        uint16_t c1 = (ek[i + 1] >> 4) | ((uint16_t)ek[i + 2] << 4);

        if (c0 >= 3329 || c1 >= 3329)
            return 0;
    }
    return 1;
}

/// ECDH components

/* True if the buffer is all zero, compared in constant time with zeros. A
 * buffer of more than 64 bytes is never expected, and counts as all zero so
 * that it is rejected */
static int multikem_all_zero(const unsigned char *buf, size_t len) {
    static const unsigned char zeros[64] = {0};

    return len > sizeof(zeros) || CRYPTO_memcmp(buf, zeros, len) == 0;
}

/* Generates the key pair of ECDH component i into its slices of the public
 * and private keys */
static int multikem_ecdh_keygen(const OQSX_MULTIKEM_KEY *key, size_t i,
                                unsigned char *pk, unsigned char *sk) {
    size_t len, pklen = key->pk_len[i], sklen = key->sk_len[i];
    EVP_PKEY *pkey;
    int ok;

    pkey = EVP_PKEY_Q_keygen(key->libctx, key->propq,
                             multikem_curve(key->grp->comp[i].kind, &len));
    ok = pkey != NULL && EVP_PKEY_get_raw_public_key(pkey, pk, &pklen) > 0 &&
         pklen == key->pk_len[i] &&
         EVP_PKEY_get_raw_private_key(pkey, sk, &sklen) > 0 &&
         sklen == key->sk_len[i];
    EVP_PKEY_free(pkey);
    if (!ok)
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
    return ok;
}

/* Derives the secret of ECDH component i from a private and a public key into
 * ss (ss_len[i] bytes), and rejects an all-zero secret */
static int multikem_ecdh_derive(const OQSX_MULTIKEM_KEY *key, size_t i,
                                EVP_PKEY *priv, EVP_PKEY *peer,
                                unsigned char *ss) {
    EVP_PKEY_CTX *ctx;
    size_t sslen = key->ss_len[i];
    int ok;

    ok = (ctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, priv, key->propq)) !=
             NULL &&
         EVP_PKEY_derive_init(ctx) > 0 &&
         EVP_PKEY_derive_set_peer(ctx, peer) > 0 &&
         EVP_PKEY_derive(ctx, ss, &sslen) > 0 && sslen == key->ss_len[i] &&
         !multikem_all_zero(ss, sslen);
    EVP_PKEY_CTX_free(ctx);
    if (!ok)
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
    return ok;
}

/* Encapsulation to the public key pk of ECDH component i: ct is the public
 * key of a fresh ephemeral key, which lives only in this call */
static int multikem_ecdh_encaps(const OQSX_MULTIKEM_KEY *key, size_t i,
                                const unsigned char *pk, unsigned char *ct,
                                unsigned char *ss) {
    const char *curve;
    size_t len, ctlen = key->ct_len[i];
    EVP_PKEY *peer, *eph = NULL;
    int ok;

    curve = multikem_curve(key->grp->comp[i].kind, &len);
    peer = EVP_PKEY_new_raw_public_key_ex(key->libctx, curve, key->propq, pk,
                                          key->pk_len[i]);
    ok = peer != NULL &&
         (eph = EVP_PKEY_Q_keygen(key->libctx, key->propq, curve)) != NULL &&
         EVP_PKEY_get_raw_public_key(eph, ct, &ctlen) > 0 &&
         ctlen == key->ct_len[i] && multikem_ecdh_derive(key, i, eph, peer, ss);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(peer);
    if (!ok)
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
    return ok;
}

/* Decapsulation of ct with the private key sk of ECDH component i */
static int multikem_ecdh_decaps(const OQSX_MULTIKEM_KEY *key, size_t i,
                                const unsigned char *sk,
                                const unsigned char *ct, unsigned char *ss) {
    const char *curve;
    size_t len;
    EVP_PKEY *priv, *peer = NULL;
    int ok;

    curve = multikem_curve(key->grp->comp[i].kind, &len);
    priv = EVP_PKEY_new_raw_private_key_ex(key->libctx, curve, key->propq, sk,
                                           key->sk_len[i]);
    ok = priv != NULL &&
         (peer = EVP_PKEY_new_raw_public_key_ex(key->libctx, curve, key->propq,
                                                ct, key->ct_len[i])) != NULL &&
         multikem_ecdh_derive(key, i, priv, peer, ss);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    if (!ok)
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
    return ok;
}

/// Key generation

static ossl_unused void multikem_gen_cleanup(void *vgctx) {
    OQSX_MULTIKEM_GEN_CTX *gctx = vgctx;

    if (gctx == NULL)
        return;
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

static ossl_unused int multikem_gen_set_params(void *vgctx,
                                               const OSSL_PARAM params[]) {
    OQSX_MULTIKEM_GEN_CTX *gctx = vgctx;
    const OSSL_PARAM *p;
    char *propq;

    if (gctx == NULL)
        return 0;
    /* OSSL_PKEY_PARAM_GROUP_NAME is accepted and ignored: the key management
     * serves a single group */
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_PROPERTIES);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING ||
            (propq = OPENSSL_strdup(p->data)) == NULL)
            return 0;
        OPENSSL_free(gctx->propq);
        gctx->propq = propq;
    }
    return 1;
}

static ossl_unused const OSSL_PARAM *
multikem_gen_settable_params(void *vgctx, void *provctx) {
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END};

    return settable;
}

static ossl_unused void *multikem_gen_init(void *provctx, int selection,
                                           const OSSL_PARAM params[],
                                           const OQSX_MULTIKEM_GROUP *grp) {
    OQSX_MULTIKEM_GEN_CTX *gctx = OPENSSL_zalloc(sizeof(*gctx));

    if (gctx == NULL) {
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    gctx->grp = grp;
    gctx->libctx = PROV_OQS_LIBCTX_OF(provctx);
    gctx->selection = selection;
    if (!multikem_gen_set_params(gctx, params)) {
        multikem_gen_cleanup(gctx);
        return NULL;
    }
    return gctx;
}

static ossl_unused void *multikem_gen(void *vgctx, OSSL_CALLBACK *cb,
                                      void *cbarg) {
    OQSX_MULTIKEM_GEN_CTX *gctx = vgctx;
    OQSX_MULTIKEM_KEY *key;
    size_t i, pkoff = 0, skoff = 0;

    if (gctx == NULL ||
        (key = multikem_key_new(gctx->libctx, gctx->propq, gctx->grp)) == NULL)
        return NULL;
    /* Without the key pair selection (EVP_PKEY_paramgen, as a TLS server
     * uses before it sets the client's share) the key has no material */
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;

    if ((key->pub = OPENSSL_malloc(key->publen)) == NULL ||
        (key->priv = OPENSSL_secure_malloc(key->privlen)) == NULL) {
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    for (i = 0; i < key->grp->ncomp; i++) {
        if (key->kem[i] == NULL
                ? !multikem_ecdh_keygen(key, i, key->pub + pkoff,
                                        key->priv + skoff)
                : OQS_KEM_keypair(key->kem[i], key->pub + pkoff,
                                  key->priv + skoff) != OQS_SUCCESS) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
            goto err;
        }
        pkoff += key->pk_len[i];
        skoff += key->sk_len[i];
    }
    return key;

err:
    multikem_key_free(key);
    return NULL;
}

/// Key management

static ossl_unused int multikem_has(const void *vkey, int selection) {
    const OQSX_MULTIKEM_KEY *key = vkey;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pub == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->priv == NULL)
        return 0;
    return 1;
}

/* A part present in one key only does not match */
static int multikem_part_match(const unsigned char *a, const unsigned char *b,
                               size_t len) {
    if (a == NULL || b == NULL)
        return a == b;
    return CRYPTO_memcmp(a, b, len) == 0;
}

static ossl_unused int multikem_match(const void *vkey1, const void *vkey2,
                                      int selection) {
    const OQSX_MULTIKEM_KEY *key1 = vkey1, *key2 = vkey2;

    if (key1 == NULL || key2 == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if (key1->grp != key2->grp)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 &&
        !multikem_part_match(key1->pub, key2->pub, key1->publen))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
        !multikem_part_match(key1->priv, key2->priv, key1->privlen))
        return 0;
    return 1;
}

static ossl_unused int multikem_get_params(void *vkey, OSSL_PARAM params[]) {
    OQSX_MULTIKEM_KEY *key = vkey;
    OSSL_PARAM *p;

    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, key->grp->bit_security))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) !=
            NULL &&
        !OSSL_PARAM_set_int(p, key->grp->bit_security))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL &&
        !OSSL_PARAM_set_int(p, (int)multikem_sum(key->ss_len, key->grp->ncomp)))
        return 0;
    /* Key material the key does not have is not returned */
    if (key->pub != NULL) {
        if ((p = OSSL_PARAM_locate(
                 params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL &&
            !OSSL_PARAM_set_octet_string(p, key->pub, key->publen))
            return 0;
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL &&
            !OSSL_PARAM_set_octet_string(p, key->pub, key->publen))
            return 0;
    }
    if (key->priv != NULL &&
        (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL &&
        !OSSL_PARAM_set_octet_string(p, key->priv, key->privlen))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PROPERTIES)) != NULL &&
        !OSSL_PARAM_set_utf8_string(p, key->propq != NULL ? key->propq : ""))
        return 0;
    return 1;
}

static ossl_unused const OSSL_PARAM *multikem_gettable_params(void *provctx) {
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END};

    return gettable;
}

static ossl_unused int multikem_set_params(void *vkey,
                                           const OSSL_PARAM params[]) {
    OQSX_MULTIKEM_KEY *key = vkey;
    const OSSL_PARAM *p;
    char *propq = NULL;
    unsigned char *copy = NULL;

    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    /* All or nothing: everything is validated and duplicated first */
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING ||
            (propq = OPENSSL_strdup(p->data)) == NULL)
            return 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL) {
        const void *pub;
        size_t publen;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &pub, &publen)) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_ENCODING);
            goto err;
        }
        if (!multikem_check_public(key, pub, publen) ||
            (copy = OPENSSL_memdup(pub, publen)) == NULL)
            goto err;
    }
    if (propq != NULL) {
        OPENSSL_free(key->propq);
        key->propq = propq;
    }
    if (copy != NULL) {
        /* A new public key does not go with the old private key */
        OPENSSL_free(key->pub);
        key->pub = copy;
        multikem_key_drop_private(key);
    }
    return 1;

err:
    OPENSSL_free(propq);
    return 0;
}

static ossl_unused const OSSL_PARAM *multikem_settable_params(void *provctx) {
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END};

    return settable;
}

static ossl_unused int multikem_import(void *vkey, int selection,
                                       const OSSL_PARAM params[]) {
    OQSX_MULTIKEM_KEY *key = vkey;
    const OSSL_PARAM *pubp, *privp = NULL;
    const void *pub, *priv = NULL;
    size_t publen, privlen = 0;
    unsigned char *newpub, *newpriv = NULL;

    if (key == NULL || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    pubp = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        privp = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    /* There is always a public key, also with a private key */
    if (pubp == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if (!OSSL_PARAM_get_octet_string_ptr(pubp, &pub, &publen) ||
        (privp != NULL &&
         !OSSL_PARAM_get_octet_string_ptr(privp, &priv, &privlen))) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_ENCODING);
        return 0;
    }
    if (!multikem_check_public(key, pub, publen))
        return 0;
    if (privp != NULL && privlen != key->privlen) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_SIZE);
        return 0;
    }

    if ((newpub = OPENSSL_memdup(pub, publen)) == NULL)
        return 0;
    if (privp != NULL) {
        if ((newpriv = OPENSSL_secure_malloc(privlen)) == NULL) {
            OPENSSL_free(newpub);
            return 0;
        }
        memcpy(newpriv, priv, privlen);
    }
    OPENSSL_free(key->pub);
    key->pub = newpub;
    multikem_key_drop_private(key);
    key->priv = newpriv;
    return 1;
}

/* The key material is passed to the callback in place, so the provider makes
 * no copy of the private key that would need cleansing */
static ossl_unused int multikem_export(void *vkey, int selection,
                                       OSSL_CALLBACK *param_cb, void *cbarg) {
    OQSX_MULTIKEM_KEY *key = vkey;
    OSSL_PARAM params[3], *p = params;

    if (key == NULL || param_cb == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 && key->pub != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                 key->pub, key->publen);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->priv != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                 key->priv, key->privlen);
    *p = OSSL_PARAM_construct_end();
    return param_cb(params, cbarg);
}

static ossl_unused const OSSL_PARAM *multikem_imexport_types(int selection) {
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END};

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)
        return types;
    return NULL;
}

/// KEM

typedef struct {
    OSSL_LIB_CTX *libctx;
    OQSX_MULTIKEM_KEY *key;
} PROV_OQS_MULTIKEM_CTX;

static void *multikem_newctx(void *provctx) {
    PROV_OQS_MULTIKEM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->libctx = PROV_OQS_LIBCTX_OF(provctx);
    return ctx;
}

static void multikem_freectx(void *vctx) {
    PROV_OQS_MULTIKEM_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    multikem_key_free(ctx->key);
    OPENSSL_free(ctx);
}

static int multikem_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    PROV_OQS_MULTIKEM_CTX *ctx = vctx;

    if (ctx == NULL || vkey == NULL || !multikem_key_up_ref(vkey))
        return 0;
    multikem_key_free(ctx->key);
    ctx->key = vkey;
    return 1;
}

static int multikem_encaps(void *vctx, unsigned char *out, size_t *outlen,
                           unsigned char *secret, size_t *secretlen) {
    PROV_OQS_MULTIKEM_CTX *ctx = vctx;
    const OQSX_MULTIKEM_KEY *key = ctx->key;
    size_t i, ctlen, sslen, pkoff = 0, ctoff = 0, ssoff = 0;

    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    ctlen = multikem_sum(key->ct_len, key->grp->ncomp);
    sslen = multikem_sum(key->ss_len, key->grp->ncomp);
    if (out == NULL) {
        if (outlen == NULL && secretlen == NULL)
            return 0;
        if (outlen != NULL)
            *outlen = ctlen;
        if (secretlen != NULL)
            *secretlen = sslen;
        return 1;
    }
    if (key->pub == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_KEY);
        return 0;
    }
    if (secret == NULL || outlen == NULL || secretlen == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if (*outlen < ctlen || *secretlen < sslen) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_BUFFER_LENGTH_WRONG);
        return 0;
    }

    for (i = 0; i < key->grp->ncomp; i++) {
        if (key->kem[i] == NULL
                ? !multikem_ecdh_encaps(key, i, key->pub + pkoff, out + ctoff,
                                        secret + ssoff)
                : OQS_KEM_encaps(key->kem[i], out + ctoff, secret + ssoff,
                                 key->pub + pkoff) != OQS_SUCCESS) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
            goto err;
        }
        pkoff += key->pk_len[i];
        ctoff += key->ct_len[i];
        ssoff += key->ss_len[i];
    }
    *outlen = ctlen;
    *secretlen = sslen;
    return 1;

err:
    OPENSSL_cleanse(secret, sslen);
    return 0;
}

static int multikem_decaps(void *vctx, unsigned char *out, size_t *outlen,
                           const unsigned char *in, size_t inlen) {
    PROV_OQS_MULTIKEM_CTX *ctx = vctx;
    const OQSX_MULTIKEM_KEY *key = ctx->key;
    size_t i, ctlen, sslen, skoff = 0, ctoff = 0, ssoff = 0;

    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    if (key->priv == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_NO_PRIVATE_KEY);
        return 0;
    }
    ctlen = multikem_sum(key->ct_len, key->grp->ncomp);
    sslen = multikem_sum(key->ss_len, key->grp->ncomp);
    if (out == NULL) {
        if (outlen == NULL)
            return 0;
        *outlen = sslen;
        return 1;
    }
    if (in == NULL || inlen != ctlen) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_INVALID_SIZE);
        return 0;
    }
    if (outlen == NULL || *outlen < sslen) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_BUFFER_LENGTH_WRONG);
        return 0;
    }

    for (i = 0; i < key->grp->ncomp; i++) {
        if (key->kem[i] == NULL
                ? !multikem_ecdh_decaps(key, i, key->priv + skoff, in + ctoff,
                                        out + ssoff)
                : OQS_KEM_decaps(key->kem[i], out + ssoff, in + ctoff,
                                 key->priv + skoff) != OQS_SUCCESS) {
            ERR_raise(ERR_LIB_USER, OQSPROV_R_INTERNAL_ERROR);
            goto err;
        }
        skoff += key->sk_len[i];
        ctoff += key->ct_len[i];
        ssoff += key->ss_len[i];
    }
    *outlen = sslen;
    return 1;

err:
    OPENSSL_cleanse(out, sslen);
    return 0;
}

const OSSL_DISPATCH oqs_multikem_kem_functions[] = {
    {OSSL_FUNC_KEM_NEWCTX, (void (*)(void))multikem_newctx},
    {OSSL_FUNC_KEM_FREECTX, (void (*)(void))multikem_freectx},
    {OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))multikem_init},
    {OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))multikem_encaps},
    {OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))multikem_init},
    {OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))multikem_decaps},
    {0, NULL}};

/// Groups

/* Defines the key management oqs_multikem_<tok>_keymgmt_functions of the
 * group multikem_<tok> */
#define MAKE_MULTIKEM_KEYMGMT_FUNCTIONS(tok)                                   \
    static void *multikem_##tok##_new(void *provctx) {                         \
        return multikem_key_new(PROV_OQS_LIBCTX_OF(provctx), NULL,             \
                                &multikem_##tok);                              \
    }                                                                          \
                                                                               \
    static void *multikem_##tok##_gen_init(void *provctx, int selection,       \
                                           const OSSL_PARAM params[]) {        \
        return multikem_gen_init(provctx, selection, params, &multikem_##tok); \
    }                                                                          \
                                                                               \
    const OSSL_DISPATCH oqs_multikem_##tok##_keymgmt_functions[] = {           \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))multikem_##tok##_new},         \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))multikem_key_free},           \
        {OSSL_FUNC_KEYMGMT_GEN_INIT,                                           \
         (void (*)(void))multikem_##tok##_gen_init},                           \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))multikem_gen_set_params},                             \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))multikem_gen_settable_params},                        \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))multikem_gen},                 \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))multikem_gen_cleanup}, \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))multikem_has},                 \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))multikem_match},             \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))multikem_get_params},   \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))multikem_gettable_params},                            \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))multikem_set_params},   \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))multikem_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))multikem_import},           \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                       \
         (void (*)(void))multikem_imexport_types},                             \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))multikem_export},           \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                       \
         (void (*)(void))multikem_imexport_types},                             \
        {0, NULL}};

///// OQS_TEMPLATE_FRAGMENT_MULTIKEM_GROUPS_START
#if defined(OQS_ENABLE_KEM_hqc_3) && defined(OQS_ENABLE_KEM_ml_kem_768)
static const OQSX_MULTIKEM_GROUP multikem_HQCKEM192MLKEM768 = {
    "HQCKEM192MLKEM768",
    192,
    2,
    {{MULTIKEM_OQS, OQS_KEM_alg_hqc_3},
     {MULTIKEM_OQS, OQS_KEM_alg_ml_kem_768}}};
MAKE_MULTIKEM_KEYMGMT_FUNCTIONS(HQCKEM192MLKEM768)
#endif
#if defined(OQS_ENABLE_KEM_hqc_3) && defined(OQS_ENABLE_KEM_ml_kem_768)
static const OQSX_MULTIKEM_GROUP multikem_HQCKEM192MLKEM768X25519 = {
    "HQCKEM192MLKEM768X25519",
    192,
    3,
    {{MULTIKEM_OQS, OQS_KEM_alg_hqc_3},
     {MULTIKEM_OQS, OQS_KEM_alg_ml_kem_768},
     {MULTIKEM_X25519, NULL}}};
MAKE_MULTIKEM_KEYMGMT_FUNCTIONS(HQCKEM192MLKEM768X25519)
#endif
#if defined(OQS_ENABLE_KEM_hqc_5) && defined(OQS_ENABLE_KEM_ml_kem_1024)
static const OQSX_MULTIKEM_GROUP multikem_HQCKEM256MLKEM1024 = {
    "HQCKEM256MLKEM1024",
    256,
    2,
    {{MULTIKEM_OQS, OQS_KEM_alg_hqc_5},
     {MULTIKEM_OQS, OQS_KEM_alg_ml_kem_1024}}};
MAKE_MULTIKEM_KEYMGMT_FUNCTIONS(HQCKEM256MLKEM1024)
#endif
#if defined(OQS_ENABLE_KEM_hqc_5) && defined(OQS_ENABLE_KEM_ml_kem_1024)
static const OQSX_MULTIKEM_GROUP multikem_HQCKEM256MLKEM1024X448 = {
    "HQCKEM256MLKEM1024X448",
    256,
    3,
    {{MULTIKEM_OQS, OQS_KEM_alg_hqc_5},
     {MULTIKEM_OQS, OQS_KEM_alg_ml_kem_1024},
     {MULTIKEM_X448, NULL}}};
MAKE_MULTIKEM_KEYMGMT_FUNCTIONS(HQCKEM256MLKEM1024X448)
#endif
///// OQS_TEMPLATE_FRAGMENT_MULTIKEM_GROUPS_END
