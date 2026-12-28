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

static int test_sig_dupctx_alloc_failures(const char *algname) {
    EVP_PKEY_CTX *ctx = NULL, *pctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *src = NULL, *dup = NULL;
    const unsigned char msg[] = "dupctx test";
    unsigned char aid_buf[256];
    OSSL_PARAM params[2];
    long allocs = 0;

    fprintf(stderr,
            cGREEN "  Testing dupctx allocation failures for %s\n" cNORM,
            algname);

    fail_nth = -1;
    T((ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ)) !=
      NULL);
    T(EVP_PKEY_keygen_init(ctx) == 1);
    T(EVP_PKEY_generate(ctx, &key) == 1);

    T((src = EVP_MD_CTX_new()) != NULL);
    T(EVP_DigestSignInit_ex(src, &pctx, NULL, libctx, OQSPROV_PROPQ, key,
                            NULL) == 1);

    /* Populate aid, optional context_string, and mddata on src */
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_ALGORITHM_ID, aid_buf, sizeof(aid_buf));
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_PKEY_CTX_get_params(pctx, params) == 1);

#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
    if (does_signature_algorithm_support_ctx_str(algname)) {
        const char ctx_str[] = "test-context";
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str,
            sizeof(ctx_str) - 1);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_PKEY_CTX_set_params(pctx, params) == 1);
    }
#endif
    T(EVP_DigestSignUpdate(src, msg, sizeof(msg)) == 1);

    target_file = "oqs_sig.c";
    T((dup = EVP_MD_CTX_new()) != NULL);
    hits = 0;
    T(EVP_MD_CTX_copy_ex(dup, src) == 1);
    allocs = hits;
    EVP_MD_CTX_free(dup);

    for (long i = 0; i < allocs; ++i) {
        T((dup = EVP_MD_CTX_new()) != NULL);
        hits = 0;
        fail_nth = i;
        int ok = EVP_MD_CTX_copy_ex(dup, src);
        fail_nth = -1;
        T(hits > i && ok == 0);
        EVP_MD_CTX_free(dup);
        ERR_clear_error();

        /* Ensure src remains valid and independently duplicable */
        T((dup = EVP_MD_CTX_new()) != NULL);
        T(EVP_MD_CTX_copy_ex(dup, src) == 1);
        EVP_MD_CTX_free(dup);
    }

    EVP_MD_CTX_free(src);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return allocs > 0;
}

static int is_ec_hybrid_name(const char *name) {
    return strncmp(name, "p256_", 5) == 0 || strncmp(name, "p384_", 5) == 0 ||
           strncmp(name, "p521_", 5) == 0 || strncmp(name, "bp256_", 6) == 0 ||
           strncmp(name, "bp384_", 6) == 0 || strncmp(name, "bp512_", 6) == 0 ||
           strncmp(name, "SecP256r1", 9) == 0 ||
           strncmp(name, "SecP384r1", 9) == 0 ||
           strncmp(name, "SecP521r1", 9) == 0;
}

/* Returns 1 if tested & passed, 0 if skipped (unavailable), -1 on failure. */
static int test_hybrid_classical_keygen_alloc_failures(const char *algname,
                                                       int is_kem) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    long allocs = 0;
    long injected = 0;
    int failed = 0;

    if (!alg_is_enabled(algname) || !OSSL_PROVIDER_available(libctx, "default"))
        return 0;

    /* Measure allocations strictly inside EVP_PKEY_generate(). */
    if ((ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ)) ==
            NULL ||
        EVP_PKEY_keygen_init(ctx) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    target_file = "ec_kmgmt.c";
    fail_nth = -1;
    hits = 0;
    if (EVP_PKEY_generate(ctx, &key) != 1) {
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    allocs = hits;
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    key = NULL;
    ctx = NULL;

    if (allocs == 0)
        return 0;

    fprintf(stderr,
            cGREEN "  Testing classical keygen alloc failures for %s "
                   "(%ld allocs)\n" cNORM,
            algname, allocs);

    for (long i = 0; i < allocs; ++i) {
        T((ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ)) !=
          NULL);
        T(EVP_PKEY_keygen_init(ctx) == 1);
        key = NULL;
        target_file = "ec_kmgmt.c";
        hits = 0;
        fail_nth = i;
        int ok = EVP_PKEY_generate(ctx, &key);
        fail_nth = -1;
        if (hits > i) {
            injected++;
        }
        /* If an allocation failed during classical keygen, keygen must fail
         * cleanly rather than returning a half-initialized hybrid key. */
        if (hits > i && ok == 1) {
            int broken = (key == NULL);
            if (!broken) {
                unsigned char *pub = NULL;
                size_t publen = EVP_PKEY_get1_encoded_public_key(key, &pub);
                if (publen == 0 || pub == NULL) {
                    broken = 1;
                } else if (!is_kem) {
                    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
                    const unsigned char msg[] = "test";
                    size_t siglen = 0;
                    if (!mctx ||
                        EVP_DigestSignInit_ex(mctx, NULL, NULL, libctx,
                                              OQSPROV_PROPQ, key, NULL) != 1 ||
                        EVP_DigestSign(mctx, NULL, &siglen, msg, sizeof(msg)) !=
                            1) {
                        broken = 1;
                    } else {
                        unsigned char *sig = malloc(siglen);
                        if (!sig || EVP_DigestSign(mctx, sig, &siglen, msg,
                                                   sizeof(msg)) != 1) {
                            broken = 1;
                        }
                        free(sig);
                    }
                    EVP_MD_CTX_free(mctx);
                } else {
                    EVP_PKEY_CTX *ectx =
                        EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
                    size_t ctlen = 0, sslen = 0;
                    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) != 1 ||
                        EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL,
                                             &sslen) != 1) {
                        broken = 1;
                    } else {
                        unsigned char *ct = malloc(ctlen);
                        unsigned char *ss = malloc(sslen);
                        if (!ct || !ss ||
                            EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss,
                                                 &sslen) != 1) {
                            broken = 1;
                        }
                        free(ct);
                        free(ss);
                    }
                    EVP_PKEY_CTX_free(ectx);
                }
                OPENSSL_free(pub);
            }
            if (broken) {
                fprintf(stderr,
                        cRED "  Classical keygen alloc failure #%ld for %s "
                             "returned success with broken key!\n" cNORM,
                        i, algname);
                failed = 1;
            }
        }
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
    }
    if (injected == 0) {
        fprintf(stderr,
                cRED "  No classical keygen allocation failure injected for "
                     "%s\n" cNORM,
                algname);
        return -1;
    }
    return failed ? -1 : 1;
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
    const char *dupctx_alg = NULL;
    int dupctx_has_ctx = 0;
    int has_default = OSSL_PROVIDER_available(libctx, "default");

    for (; algs && algs->algorithm_names != NULL; ++algs) {
        const char *name = algs->algorithm_names;
        if (alg_is_enabled(name) &&
            (!is_signature_algorithm_hybrid(name) || has_default)) {
            int has_ctx = 0;
#if (OPENSSL_VERSION_PREREQ(3, 2) && defined(OQS_VERSION_MINOR) &&             \
     (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14))
            has_ctx = does_signature_algorithm_support_ctx_str(name);
#endif
            if (dupctx_alg == NULL || (!dupctx_has_ctx && has_ctx)) {
                dupctx_alg = name;
                dupctx_has_ctx = has_ctx;
            }
        }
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

    if (dupctx_alg != NULL)
        work_done |= test_sig_dupctx_alloc_failures(dupctx_alg);

    /* Exercise classical keygen failure return handling on one enabled EC
     * hybrid sig and one enabled EC hybrid KEM (supports both STD builds using
     * SecP256r1MLKEM* and full builds using p256_* / p384_* / p521_*). */
    int hyb_sig_found = 0, hyb_kem_found = 0;
    int hyb_sig_rc = 0, hyb_kem_rc = 0;
    algs = OSSL_PROVIDER_query_operation(oqsprov, OSSL_OP_SIGNATURE,
                                         &query_nocache);
    for (; algs && algs->algorithm_names != NULL; ++algs) {
        const char *name = algs->algorithm_names;
        if (is_ec_hybrid_name(name) && alg_is_enabled(name)) {
            hyb_sig_found = 1;
            hyb_sig_rc = test_hybrid_classical_keygen_alloc_failures(name, 0);
            if (hyb_sig_rc != 0)
                break;
        }
    }
    algs = OSSL_PROVIDER_query_operation(oqsprov, OSSL_OP_KEM, &query_nocache);
    for (; algs && algs->algorithm_names != NULL; ++algs) {
        const char *name = algs->algorithm_names;
        if (is_ec_hybrid_name(name) && alg_is_enabled(name)) {
            hyb_kem_found = 1;
            hyb_kem_rc = test_hybrid_classical_keygen_alloc_failures(name, 1);
            if (hyb_kem_rc != 0)
                break;
        }
    }
    if (hyb_sig_rc < 0 || hyb_kem_rc < 0)
        exit(EXIT_FAILURE);
    if (OSSL_PROVIDER_available(libctx, "default") &&
        ((hyb_sig_found && hyb_sig_rc == 0) ||
         (hyb_kem_found && hyb_kem_rc == 0))) {
        fprintf(stderr,
                cRED "  Hybrid classical keygen alloc test did not execute "
                     "(sig_found=%d sig_rc=%d kem_found=%d kem_rc=%d)\n" cNORM,
                hyb_sig_found, hyb_sig_rc, hyb_kem_found, hyb_kem_rc);
        exit(EXIT_FAILURE);
    }
    if (hyb_sig_rc > 0 || hyb_kem_rc > 0)
        work_done = 1;

    if (!work_done)
        fprintf(stderr,
                cYELLOW "  No allocations intercepted in %s.\n"
                        "  Nothing can be tested, skipping.\n" cNORM,
                target_file);

    OSSL_PROVIDER_unload(oqsprov);
    OSSL_LIB_CTX_free(libctx);
    return work_done ? EXIT_SUCCESS : EXIT_SKIP;
}
