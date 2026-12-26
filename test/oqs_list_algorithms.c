// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * Lists the algorithms that oqsprovider and OpenSSL's default provider
 * register when loaded together, one per line and tab-separated:
 *
 *   openssl    <version>
 *   <provider> kem|signature <names, colon-separated>
 *   <provider> group|sigalg  <TLS name> <code point>
 *
 * This is the input of scripts/check_algorithms.py.
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdio.h>

#include "test_common.h"

typedef struct {
    const char *provider;
    const char *kind;
    const char *name_param;
    const char *code_point_param;
} CAPABILITY_CTX;

static int print_capability(const OSSL_PARAM params[], void *arg) {
    const CAPABILITY_CTX *ctx = arg;
    const OSSL_PARAM *name = OSSL_PARAM_locate_const(params, ctx->name_param);
    const OSSL_PARAM *id =
        OSSL_PARAM_locate_const(params, ctx->code_point_param);
    unsigned int code_point;

    T(name != NULL && name->data_type == OSSL_PARAM_UTF8_STRING);
    T(id != NULL && OSSL_PARAM_get_uint(id, &code_point));
    printf("%s\t%s\t%s\t0x%04x\n", ctx->provider, ctx->kind,
           (const char *)name->data, code_point);
    return 1;
}

static void list_operation(const OSSL_PROVIDER *prov, int operation,
                           const char *kind) {
    int no_cache = 0;
    const OSSL_ALGORITHM *algs =
        OSSL_PROVIDER_query_operation(prov, operation, &no_cache);
    const OSSL_ALGORITHM *alg;

    for (alg = algs; alg != NULL && alg->algorithm_names != NULL; alg++)
        printf("%s\t%s\t%s\n", OSSL_PROVIDER_get0_name(prov), kind,
               alg->algorithm_names);
    OSSL_PROVIDER_unquery_operation(prov, operation, algs);
}

static void list_provider(const OSSL_PROVIDER *prov, int has_sigalgs) {
    CAPABILITY_CTX group = {OSSL_PROVIDER_get0_name(prov), "group",
                            OSSL_CAPABILITY_TLS_GROUP_NAME,
                            OSSL_CAPABILITY_TLS_GROUP_ID};
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    CAPABILITY_CTX sigalg = {OSSL_PROVIDER_get0_name(prov), "sigalg",
                             OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,
                             OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT};
#endif

    list_operation(prov, OSSL_OP_KEM, "kem");
    list_operation(prov, OSSL_OP_SIGNATURE, "signature");
    T(OSSL_PROVIDER_get_capabilities(prov, "TLS-GROUP", print_capability,
                                     &group));
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    T(OSSL_PROVIDER_get_capabilities(prov, "TLS-SIGALG", print_capability,
                                     &sigalg) ||
      !has_sigalgs);
#endif
}

int main(int argc, char *argv[]) {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *oqsprov, *defprov;

    T(argc == 3);
    T((libctx = OSSL_LIB_CTX_new()) != NULL);
    oqsprov = load_oqs_provider(libctx, argv[1], argv[2]);
    T((defprov = load_default_provider(libctx)) != NULL);

    /* The full version tells development versions ("-dev") from releases */
    printf("openssl\t%s\n", OpenSSL_version(OPENSSL_FULL_VERSION_STRING));
    list_provider(oqsprov, 1);
    /* The default provider has no TLS-SIGALG capability before OpenSSL 3.5 */
    list_provider(defprov, OPENSSL_VERSION_PREREQ(3, 5));

    OSSL_PROVIDER_unload(defprov);
    OSSL_PROVIDER_unload(oqsprov);
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
