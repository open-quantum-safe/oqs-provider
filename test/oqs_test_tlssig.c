// SPDX-License-Identifier: Apache-2.0 AND MIT

#include <errno.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/trace.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "test_common.h"
#include "tlstest_helpers.h"

static OSSL_LIB_CTX *libctx = NULL;
static char *modulename = NULL;
static char *configfile = NULL;
static char *certsdir = NULL;

#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
/* An OpenSSL server only considers the first MAX_SIGALGS signature algorithms
   a client offers, and an explicit client list holds at most
   MAX_CLIENT_SIGALGS (MAX_SIGALGS and TLS_MAX_SIGALGCNT in OpenSSL's
   ssl/t1_lib.c). While all algorithms fit, the client offers its default
   list. With more, it offers OpenSSL's own algorithms and a chunk of
   oqsprovider's, so that the server still chooses among many algorithms. */
#define MAX_SIGALGS 128
#define MAX_CLIENT_SIGALGS 62

/* OpenSSL's own signature algorithms, colon-separated */
static char *ossl_sigalgs = NULL;
static size_t ossl_sigalgs_num = 0;
/* oqsprovider's signature algorithms, in the order the client offers them */
static char **oqs_sigalgs = NULL;
static size_t oqs_sigalgs_num = 0;
static int collect_failed = 0;

static int append_sigalg(char **list, const char *name) {
    size_t len = *list == NULL ? 0 : strlen(*list);
    char *p = OPENSSL_realloc(*list, len + strlen(name) + 2);

    if (p == NULL)
        return 0;
    if (len > 0)
        p[len++] = ':';
    strcpy(p + len, name);
    *list = p;
    return 1;
}

static int collect_sigalg(const OSSL_PARAM params[], void *data) {
    const char *provname = data;
    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_NAME);
    char **sigalgs;

    if (p == NULL || p->data_type != OSSL_PARAM_UTF8_STRING)
        goto err;
    if (strcmp(provname, PROVIDER_NAME_OQS)) {
        if (!append_sigalg(&ossl_sigalgs, p->data))
            goto err;
        ossl_sigalgs_num++;
        return 1;
    }
    sigalgs = OPENSSL_realloc(oqs_sigalgs,
                              (oqs_sigalgs_num + 1) * sizeof(*oqs_sigalgs));
    if (sigalgs == NULL)
        goto err;
    oqs_sigalgs = sigalgs;
    if ((oqs_sigalgs[oqs_sigalgs_num] = OPENSSL_strdup(p->data)) == NULL)
        goto err;
    oqs_sigalgs_num++;
    return 1;

err:
    collect_failed = 1;
    return 0;
}

static int collect_provider_sigalgs(OSSL_PROVIDER *provider, void *vctx) {
    /* Providers without this capability may report failure: not an error */
    OSSL_PROVIDER_get_capabilities(provider, "TLS-SIGALG", collect_sigalg,
                                   (void *)OSSL_PROVIDER_get0_name(provider));
    return 1;
}

/* Collects the signature algorithms the client offers by default: OpenSSL's
   built-in ones first, then those of the providers. */
static int collect_sigalgs(void) {
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    const char *p;

    if ((ossl_sigalgs = SSL_get1_builtin_sigalgs(libctx)) == NULL)
        return 0;
    if (*ossl_sigalgs != '\0')
        for (ossl_sigalgs_num = 1, p = ossl_sigalgs; *p != '\0'; p++)
            if (*p == ':')
                ossl_sigalgs_num++;
    return OSSL_PROVIDER_do_all(libctx, collect_provider_sigalgs, NULL) &&
           !collect_failed;
#else
    /* Built-in algorithms cannot be listed: keep the default list */
    return 1;
#endif
}

/* OpenSSL's own signature algorithms and the chunk of oqsprovider's that
   holds sig_name */
static char *sigalgs_chunk(const char *sig_name) {
    size_t i, first, room = MAX_CLIENT_SIGALGS - ossl_sigalgs_num;
    char *list = NULL;

    if (ossl_sigalgs_num >= MAX_CLIENT_SIGALGS)
        return NULL;
    for (i = 0; i < oqs_sigalgs_num && strcmp(oqs_sigalgs[i], sig_name); i++)
        ;
    if (i == oqs_sigalgs_num)
        return NULL;
    if (ossl_sigalgs_num > 0 && !append_sigalg(&list, ossl_sigalgs))
        return NULL;
    for (first = i - i % room, i = first;
         i < oqs_sigalgs_num && i < first + room; i++)
        if (!append_sigalg(&list, oqs_sigalgs[i])) {
            OPENSSL_free(list);
            return NULL;
        }
    return list;
}

static int test_oqs_tlssig(const char *sig_name, int dtls_flag) {
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    int ret = 1, testresult = 0;
    char certpath[300];
    char privkeypath[300];
#ifndef OPENSSL_SYS_VMS
    const char *sep = "/";
#else
    const char *sep = "";
#endif

    if (!alg_is_enabled(sig_name)) {
        fprintf(stderr, "Not testing disabled algorithm %s.\n", sig_name);
        return 1;
    }

    sprintf(certpath, "%s%s%s%s", certsdir, sep, sig_name, "_srv.crt");
    sprintf(privkeypath, "%s%s%s%s", certsdir, sep, sig_name, "_srv.key");
    /* ensure certsdir exists */
    if (mkdir(certsdir, 0700)) {
        if (errno != EEXIST) {
            fprintf(stderr, "Couldn't create certsdir %s: Err = %d\n", certsdir,
                    errno);
            ret = -1;
            goto err;
        }
    }
    if (!create_cert_key(libctx, (char *)sig_name, certpath, privkeypath)) {
        fprintf(stderr, "Cert/keygen failed for %s at %s/%s\n", sig_name,
                certpath, privkeypath);
        ret = -1;
        goto err;
    }

    testresult = create_tls1_3_ctx_pair(libctx, &sctx, &cctx, certpath,
                                        privkeypath, dtls_flag);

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

    /* Certificates of some algorithms, e.g. QR-UOV, exceed the certificate
       chain size OpenSSL accepts from a peer by default */
    SSL_set_max_cert_list(clientssl, 10 * SSL_MAX_CERT_LIST_DEFAULT);

    if (ossl_sigalgs_num + oqs_sigalgs_num > MAX_SIGALGS) {
        char *sigalgs = sigalgs_chunk(sig_name);

        testresult =
            sigalgs != NULL && SSL_set1_sigalgs_list(clientssl, sigalgs);
        OPENSSL_free(sigalgs);
        if (!testresult) {
            ret = -3;
            goto err;
        }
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

/* reactivate when EVP_SIGNATURE_do_all_provided doesn't crash any more:
static void test_oqs_sigs(EVP_SIGNATURE *evpsig, void *vp) {
        OSSL_PROVIDER* prov = EVP_SIGNATURE_get0_provider(evpsig);
        if (!strcmp(OSSL_PROVIDER_get0_name(prov), "oqsprovider")) {
                fprintf(stderr, "Commencing test of %s:\n",
EVP_SIGNATURE_get0_name(evpsig));
                test_oqs_tlssig(EVP_SIGNATURE_get0_name(evpsig));
        }
}
*/

static int test_signature(const OSSL_PARAM params[], void *data) {
    int ret = 1;
    int *errcnt = (int *)data, *mintls = NULL;
    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_NAME);
    if (p == NULL || p->data_type != OSSL_PARAM_UTF8_STRING) {
        ret = -1;
        goto err;
    }

    char *sigalg_name = OPENSSL_strdup(p->data);

    if (sigalg_name == NULL)
        return 0;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS);
    if (p == NULL || p->data_type != OSSL_PARAM_INTEGER) {
        ret = -1;
        goto err;
    }

    mintls = (int *)p->data;
    if (*mintls == -1) {
        /* Regression test for #784: the provider must not advertise sigalgs
           that cannot be used in TLS (min_tls == -1) in its TLS-SIGALG
           capability list. */
        fprintf(
            stderr,
            cRED
            "  TLS-SIG capability wrongly advertised (min_tls == -1): %s" cNORM
            "\n",
            sigalg_name);
        (*errcnt)++;
        ret = -1;
        goto err;
    }

    ret = test_oqs_tlssig(sigalg_name, 0);

    if (ret >= 0) {
        fprintf(stderr,
                cGREEN "  TLS-SIG handshake test succeeded: %s" cNORM "\n",
                sigalg_name);
    } else {
        fprintf(stderr,
                cRED
                "  TLS-SIG handshake test failed: %s, return code: %d" cNORM
                "\n",
                sigalg_name, ret);
        ERR_print_errors_fp(stderr);
        (*errcnt)++;
    }

#if !defined(OPENSSL_NO_DTLS1_3) && defined(DTLS1_3_VERSION)
    ret = test_oqs_tlssig(sigalg_name, 1);

    if (ret >= 0) {
        fprintf(stderr,
                cGREEN "  DTLS-SIG handshake test succeeded: %s" cNORM "\n",
                sigalg_name);
    } else {
        fprintf(stderr,
                cRED
                "  DTLS-SIG handshake test failed: %s, return code: %d" cNORM
                "\n",
                sigalg_name, ret);
        ERR_print_errors_fp(stderr);
        (*errcnt)++;
    }
#endif

err:
    OPENSSL_free(sigalg_name);
    return ret;
}

static int test_provider_signatures(OSSL_PROVIDER *provider, void *vctx) {
    const char *provname = OSSL_PROVIDER_get0_name(provider);

    if (!strcmp(provname, PROVIDER_NAME_OQS))
        return OSSL_PROVIDER_get_capabilities(provider, "TLS-SIGALG",
                                              test_signature, vctx);
    else
        return 1;
}
#endif /* OSSL_CAPABILITY_TLS_SIGALG_NAME */

int main(int argc, char *argv[]) {
    size_t i;
    int errcnt = 0, test = 0;
    OSSL_PROVIDER *oqsprov = NULL;

#ifndef OPENSSL_NO_TRACE
    fprintf(stderr,
            "Full tracing enabled via openssl config 'enable-trace'.\n");
    BIO *err = BIO_new_fp(stderr, BIO_NOCLOSE | BIO_FP_TEXT);
    OSSL_trace_set_channel(OSSL_TRACE_CATEGORY_ALL, err);
#endif

    T((libctx = OSSL_LIB_CTX_new()) != NULL);
    T(argc == 4);
    modulename = argv[1];
    configfile = argv[2];
    certsdir = argv[3];

    oqsprov = load_oqs_provider(libctx, modulename, configfile);

    T(OSSL_PROVIDER_available(libctx, "default"));
    T(OSSL_PROVIDER_available(libctx, modulename));

#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    T(collect_sigalgs());
    if (ossl_sigalgs_num + oqs_sigalgs_num > MAX_SIGALGS)
        fprintf(stderr,
                "%zu signature algorithms exceed the %d an OpenSSL server "
                "considers: offering OpenSSL's %zu with chunks of "
                "oqsprovider's %zu\n",
                ossl_sigalgs_num + oqs_sigalgs_num, MAX_SIGALGS,
                ossl_sigalgs_num, oqs_sigalgs_num);
    // crashes: EVP_SIGNATURE_do_all_provided(libctx, test_oqs_sigs, &errcnt);
    OSSL_PROVIDER_do_all(libctx, test_provider_signatures, &errcnt);

    OPENSSL_free(ossl_sigalgs);
    for (i = 0; i < oqs_sigalgs_num; i++)
        OPENSSL_free(oqs_sigalgs[i]);
    OPENSSL_free(oqs_sigalgs);
#else
    fprintf(stderr,
            "TLS-SIG handshake test not enabled. Update OpenSSL to more "
            "current version.\n");
#endif

    OSSL_PROVIDER_unload(oqsprov);
    OSSL_LIB_CTX_free(libctx);
    TEST_ASSERT(errcnt == 0)
    return !test;
}
