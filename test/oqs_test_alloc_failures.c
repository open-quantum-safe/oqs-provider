// SPDX-License-Identifier: Apache-2.0 AND MIT

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <string.h>

#include "oqs/oqs.h"
#include "test_common.h"
#include "tlstest_helpers.h"

// If this is updated, update the reference in CMakeLists.txt
#define EXIT_SKIP 77

static OSSL_LIB_CTX *libctx = NULL;
static char *modulename = NULL;
static char *configfile = NULL;

// The file containing the mallocs we want to fail
static const char *target_file = "";

// We want the nth malloc to fail (0-indexed)
static long fail_nth = -1;
// Used to count allocations
static long hits = 0;

void *test_malloc(size_t num, const char *file, int line) {
    if (file && strstr(file, target_file) != NULL) {
        if (hits++ == fail_nth) {
            fprintf(stderr, cGREEN "   Injecting malloc failure at %s:%d\n",
                    file, line);
            return NULL;
        }
    }
    return malloc(num);
}

void *test_realloc(void *addr, size_t num, const char *file, int line) {
    return realloc(addr, num);
}

void test_free(void *addr, const char *file, int line) { free(addr); }

int test_alloc_failures(const char *algname) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    int testresult = 1;

    if (!alg_is_enabled(algname)) {
        fprintf(stderr, "Not testing disabled algorithm %s.\n", algname);
        return 1;
    }

    if (OSSL_PROVIDER_available(libctx, "default")) {
        testresult &= (ctx = EVP_PKEY_CTX_new_from_name(
                           libctx, algname, OQSPROV_PROPQ)) != NULL &&
                      EVP_PKEY_keygen_init(ctx) && EVP_PKEY_generate(ctx, &key);
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return testresult;
}

static int prepare_sig_dupctx_source(EVP_PKEY *key, const unsigned char *msg,
                                     size_t msglen, int set_ctx_str,
                                     const char *ctx_str, size_t ctx_str_len,
                                     EVP_MD_CTX **out_mdctx) {
    EVP_MD_CTX *mdctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char aid_buf[256];
    OSSL_PARAM aid_params[2];

    *out_mdctx = NULL;
    if ((mdctx = EVP_MD_CTX_new()) == NULL)
        goto err;
    if (EVP_DigestSignInit_ex(mdctx, &pctx, NULL, libctx, OQSPROV_PROPQ, key,
                              NULL) != 1)
        goto err;

    /* Populate poqs_sigctx->aid via get_ctx_params */
    aid_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_ALGORITHM_ID, aid_buf, sizeof(aid_buf));
    aid_params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_get_params(pctx, aid_params) != 1)
        goto err;

#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
    if (set_ctx_str) {
        OSSL_PARAM ctx_params[2];
        ctx_params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str, ctx_str_len);
        ctx_params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(pctx, ctx_params) != 1)
            goto err;
    }
#else
    (void)set_ctx_str;
    (void)ctx_str;
    (void)ctx_str_len;
#endif

    if (msg != NULL && msglen > 0) {
        if (EVP_DigestSignUpdate(mdctx, msg, msglen) != 1)
            goto err;
    }

    *out_mdctx = mdctx;
    return 1;

err:
    EVP_MD_CTX_free(mdctx);
    return 0;
}

static int test_sig_dupctx_alloc_failures(const char *algname) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *mdctx = NULL;
    EVP_MD_CTX *mdctx_dup = NULL;
    const unsigned char msg[] = "dupctx allocation failure regression test";
    const char ctx_str[] = "test-context";
    int use_ctx_str = 0;
    long allocs = 0;
    const char *prev_target = target_file;

    if (!alg_is_enabled(algname)) {
        fprintf(stderr, "Not testing disabled algorithm %s.\n", algname);
        return 0;
    }
    if (is_signature_algorithm_hybrid(algname) &&
        !OSSL_PROVIDER_available(libctx, "default")) {
        return 0;
    }

    fprintf(stderr,
            cGREEN "  Testing dupctx allocation failures for %s\n" cNORM,
            algname);

    fail_nth = -1;
    target_file = "";
    T((ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ)) !=
      NULL);
    T(EVP_PKEY_keygen_init(ctx) == 1);
    T(EVP_PKEY_generate(ctx, &key) == 1);

#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
    use_ctx_str = does_signature_algorithm_support_ctx_str(algname);
#endif

    T(prepare_sig_dupctx_source(key, msg, sizeof(msg), use_ctx_str, ctx_str,
                                sizeof(ctx_str) - 1, &mdctx) == 1);

    /* Count allocations inside oqs_sig.c during context duplication */
    T((mdctx_dup = EVP_MD_CTX_new()) != NULL);
    target_file = "oqs_sig.c";
    hits = 0;
    fail_nth = -1;
    T(EVP_MD_CTX_copy_ex(mdctx_dup, mdctx) == 1);
    allocs = hits;
    target_file = "";
    EVP_MD_CTX_free(mdctx_dup);
    mdctx_dup = NULL;

    if (allocs == 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
        target_file = prev_target;
        return 0;
    }

    /* Fail each allocation inside oqs_sig_dupctx and ensure srcctx survives */
    for (long i = 0; i < allocs; ++i) {
        size_t siglen = 0;
        unsigned char *sig = NULL;
        EVP_MD_CTX *vctx = NULL;
        EVP_PKEY_CTX *vpctx = NULL;
        int copy_ok = 0;

        T((mdctx_dup = EVP_MD_CTX_new()) != NULL);
        target_file = "oqs_sig.c";
        hits = 0;
        fail_nth = i;
        copy_ok = EVP_MD_CTX_copy_ex(mdctx_dup, mdctx);
        fail_nth = -1;
        target_file = "";

        T(copy_ok == 0);
        EVP_MD_CTX_free(mdctx_dup);
        mdctx_dup = NULL;

        T(EVP_DigestSignFinal(mdctx, NULL, &siglen) == 1);
        T((sig = OPENSSL_malloc(siglen)) != NULL);
        T(EVP_DigestSignFinal(mdctx, sig, &siglen) == 1);

        T((vctx = EVP_MD_CTX_new()) != NULL);
        T(EVP_DigestVerifyInit_ex(vctx, &vpctx, NULL, libctx, OQSPROV_PROPQ,
                                  key, NULL) == 1);
#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
        if (use_ctx_str) {
            OSSL_PARAM ctx_params[2];
            ctx_params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str,
                sizeof(ctx_str) - 1);
            ctx_params[1] = OSSL_PARAM_construct_end();
            T(EVP_PKEY_CTX_set_params(vpctx, ctx_params) == 1);
        }
#endif
        T(EVP_DigestVerifyUpdate(vctx, msg, sizeof(msg)) == 1);
        T(EVP_DigestVerifyFinal(vctx, sig, siglen) == 1);
        EVP_MD_CTX_free(vctx);
        OPENSSL_free(sig);
    }

    EVP_MD_CTX_free(mdctx);
    mdctx = NULL;

    /* Test failed internal dup during EVP_DigestSignFinal */
    for (long i = 0; i < allocs; ++i) {
        EVP_MD_CTX *mdctx2 = NULL;
        size_t siglen = 0;
        unsigned char *sig = NULL;

        T(prepare_sig_dupctx_source(key, msg, sizeof(msg), use_ctx_str, ctx_str,
                                    sizeof(ctx_str) - 1, &mdctx2) == 1);
        T(EVP_DigestSignFinal(mdctx2, NULL, &siglen) == 1);
        T((sig = OPENSSL_malloc(siglen)) != NULL);

        target_file = "oqs_sig.c";
        hits = 0;
        fail_nth = i;
        (void)EVP_DigestSignFinal(mdctx2, sig, &siglen);
        fail_nth = -1;
        target_file = "";

        EVP_MD_CTX_free(mdctx2);
        OPENSSL_free(sig);
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    target_file = prev_target;
    return 1;
}

// This test is meant to crash with either a NULL pointer access or
// some address sanitizer error if malloc failures aren't handled
int main(int argc, char *argv[]) {
    int query_nocache;
    OSSL_PROVIDER *oqsprov = NULL;
    const OSSL_ALGORITHM *algs;
    int work_done = 0;

    T(CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free) == 1);

    T((libctx = OSSL_LIB_CTX_new()) != NULL);
    T(argc == 3);
    modulename = argv[1];
    configfile = argv[2];

    oqsprov = load_oqs_provider(libctx, modulename, configfile);

    // Test the hybrid signature functions
    algs = OSSL_PROVIDER_query_operation(oqsprov, OSSL_OP_SIGNATURE,
                                         &query_nocache);

    // We only want to insert malloc failures in oqsprov_keys.c
    target_file = "oqsprov_keys.c";

    for (; algs && algs->algorithm_names != NULL; ++algs) {
        const char *name = algs->algorithm_names;
        if (!is_signature_algorithm_hybrid(name))
            continue;

        fprintf(stderr, cGREEN "  Testing signature algorithm %s\n" cNORM,
                name);
        // This counts the number of allocations in the target file
        hits = 0;
        fail_nth = -1;
        test_alloc_failures(name);
        long allocs = hits;
        if (allocs == 0)
            continue;

        work_done = 1;

        for (fail_nth = 0; fail_nth < allocs; ++fail_nth) {
            hits = 0;
            test_alloc_failures(name);
        }
    }

    // Make sure we don't fail any mallocs in OSSL_PROVIDER_query_operation
    fail_nth = -1;

    // Now test the hybrid kem functions
    algs = OSSL_PROVIDER_query_operation(oqsprov, OSSL_OP_KEM, &query_nocache);
    for (; algs && algs->algorithm_names != NULL; ++algs) {
        const char *name = algs->algorithm_names;
        if (!is_kem_algorithm_hybrid(name))
            continue;

        fprintf(stderr, cGREEN "  Testing kem algorithm %s\n" cNORM, name);
        // This counts the number of allocations in the target file
        hits = 0;
        fail_nth = -1;
        test_alloc_failures(name);
        long allocs = hits;
        if (allocs == 0)
            continue;

        work_done = 1;

        for (fail_nth = 0; fail_nth < allocs; ++fail_nth) {
            hits = 0;
            test_alloc_failures(name);
        }
    }

    fail_nth = -1;
    target_file = "";

    // Test oqs_sig_dupctx allocation failures on a plain and hybrid signature
    algs = OSSL_PROVIDER_query_operation(oqsprov, OSSL_OP_SIGNATURE,
                                         &query_nocache);
    if (algs) {
        const char *plain_fallback = NULL;
        const char *plain_ctx = NULL;
        const char *hybrid_fallback = NULL;
        const char *hybrid_ctx = NULL;

        for (; algs->algorithm_names != NULL; ++algs) {
            const char *name = algs->algorithm_names;
            int is_hyb;
            int has_ctx = 0;

            if (!alg_is_enabled(name))
                continue;
            is_hyb = is_signature_algorithm_hybrid(name);
#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
            has_ctx = does_signature_algorithm_support_ctx_str(name);
#endif
            if (is_hyb) {
                if (hybrid_fallback == NULL)
                    hybrid_fallback = name;
                if (has_ctx && hybrid_ctx == NULL)
                    hybrid_ctx = name;
            } else {
                if (plain_fallback == NULL)
                    plain_fallback = name;
                if (has_ctx && plain_ctx == NULL)
                    plain_ctx = name;
            }
        }
        const char *plain_alg = plain_ctx ? plain_ctx : plain_fallback;
        const char *hybrid_alg = hybrid_ctx ? hybrid_ctx : hybrid_fallback;
        if (plain_alg != NULL)
            work_done |= test_sig_dupctx_alloc_failures(plain_alg);
        if (hybrid_alg != NULL)
            work_done |= test_sig_dupctx_alloc_failures(hybrid_alg);
    }

    if (!work_done)
        fprintf(stderr,
                cYELLOW "  No allocations intercepted in %s.\n"
                        "  Nothing can be tested, skipping.\n" cNORM,
                target_file);

    OSSL_PROVIDER_unload(oqsprov);
    OSSL_LIB_CTX_free(libctx);
    return work_done ? EXIT_SUCCESS : EXIT_SKIP;
}
