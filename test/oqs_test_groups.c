// SPDX-License-Identifier: Apache-2.0 AND MIT

#include <ctype.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>

#include "test_common.h"
#include "tlstest_helpers.h"

#ifdef _WIN32
#define strcasecmp _stricmp
#endif

static OSSL_LIB_CTX *libctx = NULL;
static char *modulename = NULL;
static char *configfile = NULL;
static char *cert = NULL;
static char *privkey = NULL;
static char *certsdir = NULL;

char *test_mk_file_path(const char *dir, const char *file) {
#ifndef OPENSSL_SYS_VMS
    const char *sep = "/";
#else
    const char *sep = "";
#endif
    size_t len = strlen(dir) + strlen(sep) + strlen(file) + 1;
    char *full_file = OPENSSL_zalloc(len);

    if (full_file != NULL) {
        OPENSSL_strlcpy(full_file, dir, len);
        OPENSSL_strlcat(full_file, sep, len);
        OPENSSL_strlcat(full_file, file, len);
    }

    return full_file;
}

static int test_oqs_groups(const char *group_name, int dtls_flag) {
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int ret = 1, testresult = 0;

    if (!alg_is_enabled(group_name)) {
        fprintf(stderr, "Not testing disabled algorithm %s.\n", group_name);
        return 1;
    }
    testresult =
        create_tls1_3_ctx_pair(libctx, &sctx, &cctx, cert, privkey, dtls_flag);
    if (!testresult) {
        ret = -1;
        goto err;
    }

    testresult =
        create_tls_objects(sctx, cctx, &serverssl, &clientssl, dtls_flag);

    if (!testresult) {
        ret = -2;
        goto err;
    }

    testresult = SSL_set1_groups_list(serverssl, group_name);
    if (!testresult) {
        ret = -3;
        goto err;
    }

    testresult = SSL_set1_groups_list(clientssl, group_name);
    if (!testresult) {
        ret = -4;
        goto err;
    }

    testresult = create_tls_connection(serverssl, clientssl, SSL_ERROR_NONE);
    if (!testresult) {
        ret = -5;
        goto err;
    }

err:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return ret;
}

static int test_group(const OSSL_PARAM params[], void *data) {
    int ret = 1;
    int *errcnt = (int *)data, *mintls = NULL;
    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    if (p == NULL || p->data_type != OSSL_PARAM_UTF8_STRING) {
        ret = -1;
        goto err;
    }

    char *group_name = OPENSSL_strdup(p->data);

    if (group_name == NULL)
        return 0;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS);
    if (p == NULL || p->data_type != OSSL_PARAM_INTEGER) {
        ret = -1;
        goto err;
    }

    mintls = (int *)p->data;
    if (*mintls == -1) {
        fprintf(stderr,
                cYELLOW "  TLS-KEM handshake test skipped: %s" cNORM "\n",
                group_name);
        goto err;
    }

    ret = test_oqs_groups(group_name, 0);

    if (ret >= 0) {
        fprintf(stderr,
                cGREEN "  TLS-KEM handshake test succeeded: %s" cNORM "\n",
                group_name);
    } else {
        fprintf(stderr,
                cRED
                "  TLS-KEM handshake test failed: %s, return code: %d" cNORM
                "\n",
                group_name, ret);
        ERR_print_errors_fp(stderr);
        (*errcnt)++;
    }

#if !defined(OPENSSL_NO_DTLS1_3) && defined(DTLS1_3_VERSION)
    ret = test_oqs_groups(group_name, 1);

    if (ret >= 0) {
        fprintf(stderr,
                cGREEN "  DTLS-KEM handshake test succeeded: %s" cNORM "\n",
                group_name);
    } else {
        fprintf(stderr,
                cRED
                "  DTLS-KEM handshake test failed: %s, return code: %d" cNORM
                "\n",
                group_name, ret);
        ERR_print_errors_fp(stderr);
        (*errcnt)++;
    }
#endif

err:
    OPENSSL_free(group_name);
    return ret;
}

#define MAX_GROUP_IDS 1024

typedef struct {
    unsigned int ids[MAX_GROUP_IDS];
    size_t n;
    int errcnt;
} group_ids;

static int collect_group_id(const OSSL_PARAM params[], void *data) {
    group_ids *g = data;
    const OSSL_PARAM *p;
    const char *name = "(unnamed)";
    unsigned int id = 0;
    size_t i;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    if (p != NULL)
        OSSL_PARAM_get_utf8_string_ptr(p, &name);
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    if (p == NULL || !OSSL_PARAM_get_uint(p, &id) || id == 0) {
        fprintf(stderr, cRED "  TLS group %s has no group id" cNORM "\n", name);
        g->errcnt++;
        return 1;
    }
    for (i = 0; i < g->n; i++) {
        if (g->ids[i] == id) {
            fprintf(stderr,
                    cRED "  TLS group id %u of %s is not unique" cNORM "\n", id,
                    name);
            g->errcnt++;
            return 1;
        }
    }
    if (g->n == MAX_GROUP_IDS) {
        fprintf(stderr, cRED "  More than %d TLS groups" cNORM "\n",
                MAX_GROUP_IDS);
        g->errcnt++;
        return 0;
    }
    g->ids[g->n++] = id;
    return 1;
}

/* Every TLS group of oqsprovider has a non-zero group id of its own. */
static int test_group_ids_unique(OSSL_PROVIDER *oqsprov) {
    group_ids g = {{0}, 0, 0};

    if (!OSSL_PROVIDER_get_capabilities(oqsprov, "TLS-GROUP", collect_group_id,
                                        &g))
        g.errcnt++;
    if (g.errcnt == 0)
        fprintf(stderr,
                cGREEN "  TLS group ids unique: %zu groups checked" cNORM "\n",
                g.n);
    return g.errcnt;
}

static int check_group_code_point(const OSSL_PARAM params[], void *data) {
    int *errcnt = data;
    const OSSL_PARAM *p;
    const char *name = NULL;
    unsigned int id = 0, expected = 0;
    char envname[256] = "OQS_CODEPOINT_";
    const char *override;
    size_t i, len;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    if (p == NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &name) ||
        name == NULL) {
        fprintf(stderr, cRED "  TLS group without a name" cNORM "\n");
        (*errcnt)++;
        return 1;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    if (p == NULL || !OSSL_PARAM_get_uint(p, &id)) {
        fprintf(stderr, cRED "  TLS group %s has no group id" cNORM "\n", name);
        (*errcnt)++;
        return 1;
    }
    for (i = 0; kGroupCodePoints[i].name != NULL; i++)
        if (!strcasecmp(kGroupCodePoints[i].name, name))
            break;
    if (kGroupCodePoints[i].name == NULL) {
        fprintf(stderr,
                cRED "  TLS group %s is not in the table of code points" cNORM
                     "\n",
                name);
        (*errcnt)++;
        return 1;
    }
    expected = kGroupCodePoints[i].code_point;
    /* The provider takes overrides from the environment, parsed by atoi */
    len = strlen(envname);
    if (strlen(name) + len + 1 > sizeof(envname)) {
        fprintf(stderr, cRED "  TLS group name %s too long" cNORM "\n", name);
        (*errcnt)++;
        return 1;
    }
    for (i = 0; name[i] != '\0'; i++)
        envname[len + i] = (char)toupper((unsigned char)name[i]);
    envname[len + i] = '\0';
    override = getenv(envname);
    if (override != NULL)
        expected = (unsigned int)atoi(override);
    if (id != expected) {
        fprintf(stderr,
                cRED "  TLS group %s has group id %u, expected %u" cNORM "\n",
                name, id, expected);
        (*errcnt)++;
    }
    return 1;
}

/* Every TLS group that oqsprovider reports has its expected group id. */
static int test_group_code_points(OSSL_PROVIDER *oqsprov) {
    int errcnt = 0;

    if (!OSSL_PROVIDER_get_capabilities(oqsprov, "TLS-GROUP",
                                        check_group_code_point, &errcnt))
        errcnt++;
    if (errcnt == 0)
        fprintf(stderr,
                cGREEN "  TLS group code points as expected" cNORM "\n");
    return errcnt;
}

static int test_provider_groups(OSSL_PROVIDER *provider, void *vctx) {
    const char *provname = OSSL_PROVIDER_get0_name(provider);

    if (!strcmp(provname, PROVIDER_NAME_OQS))
        return OSSL_PROVIDER_get_capabilities(provider, "TLS-GROUP", test_group,
                                              vctx);
    else
        return 1;
}

int main(int argc, char *argv[]) {
    size_t i;
    int errcnt = 0, test = 0;
    OSSL_PROVIDER *oqsprov = NULL;

    T((libctx = OSSL_LIB_CTX_new()) != NULL);
    T(argc == 4);
    modulename = argv[1];
    configfile = argv[2];
    certsdir = argv[3];

    T(cert = test_mk_file_path(certsdir, "servercert.pem"));
    T(privkey = test_mk_file_path(certsdir, "serverkey.pem"));

    oqsprov = load_oqs_provider(libctx, modulename, configfile);

    T(OSSL_PROVIDER_available(libctx, "default"));
    T(OSSL_PROVIDER_available(libctx, modulename));

    T(OSSL_PROVIDER_do_all(libctx, test_provider_groups, &errcnt));
    errcnt += test_group_ids_unique(oqsprov);
    errcnt += test_group_code_points(oqsprov);

    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OSSL_PROVIDER_unload(oqsprov);
    OSSL_LIB_CTX_free(libctx);
    TEST_ASSERT(errcnt == 0)
    return !test;
}
