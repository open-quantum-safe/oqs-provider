// SPDX-License-Identifier: Apache-2.0 AND MIT
//
// Verifies the OQS_CEDE_HYBRIDS environment variable, which makes oqsprovider
// withdraw all hybrid algorithms so that another provider can serve them.
//
// For every operation and for the TLS groups and signature algorithms, an
// instance loaded with the variable set must offer no hybrid
// (kHybridKEMAlgorithms and kHybridSignatureAlgorithms in test_common.c) and
// as many other algorithms as an instance loaded without it.
//
// Usage: oqs_test_cede_hybrids <modulename> <oqs.cnf>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <stdlib.h>
#include <string.h>

#include "test_common.h"

#ifdef _WIN32
#define setenv(name, value, overwrite) _putenv_s(name, value)
#define unsetenv(name) _putenv_s(name, "")
#endif

static const int ops[] = {OSSL_OP_SIGNATURE, OSSL_OP_KEM, OSSL_OP_KEYMGMT,
                          OSSL_OP_ENCODER, OSSL_OP_DECODER};
#define NOPS (sizeof(ops) / sizeof(ops[0]))
#define NCOUNTS (NOPS + 2) /* plus TLS groups and TLS signature algorithms */

typedef struct {
    int hybrids[NCOUNTS], others[NCOUNTS];
} counts;

// fill the counts structure based on algorithm name (hybrid/non-hybrid)
static void count(counts *c, size_t i, const char *name) {
    if (is_kem_algorithm_hybrid(name) || is_signature_algorithm_hybrid(name))
        c->hybrids[i]++;
    else
        c->others[i]++;
}

typedef struct {
    counts *c;
    size_t i;
    const char *key;
} cap_arg;

static int count_cap(const OSSL_PARAM params[], void *arg) {
    cap_arg *a = arg;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, a->key);
    const char *name = NULL;

    if (p == NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &name))
        return 0;
    count(a->c, a->i, name);
    return 1;
}

/* Counts the algorithms behind a TLS capability into slot i */
static void count_caps(OSSL_PROVIDER *prov, const char *capability,
                       const char *key, counts *c, size_t i) {
    cap_arg a = {c, i, key};

    T(OSSL_PROVIDER_get_capabilities(prov, capability, count_cap, &a));
}

#ifdef OQS_PROVIDER_STATIC
extern OSSL_provider_init_fn oqs_provider_init;
#endif

/* Loads oqsprovider in a new library context and counts hybrid and other
 * algorithms per operation and TLS capability. A statically linked provider
 * is registered as built-in first, so that the configuration applies to it
 * too. */
static void survey(const char *modulename, const char *cnf, counts *c) {
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *prov;
    const OSSL_ALGORITHM *algs, *alg;
    size_t i;
    int no_cache = 0;

    T((ctx = OSSL_LIB_CTX_new()) != NULL);
#ifdef OQS_PROVIDER_STATIC
    T(OSSL_PROVIDER_add_builtin(ctx, modulename, oqs_provider_init));
#endif
    T(OSSL_LIB_CTX_load_config(ctx, cnf));
    T((prov = OSSL_PROVIDER_load(ctx, modulename)) != NULL);

    memset(c, 0, sizeof(*c));
    for (i = 0; i < NOPS; i++) {
        algs = OSSL_PROVIDER_query_operation(prov, ops[i], &no_cache);
        for (alg = algs; alg != NULL && alg->algorithm_names != NULL; alg++)
            count(c, i, alg->algorithm_names);
        OSSL_PROVIDER_unquery_operation(prov, ops[i], algs);
    }
    // now add counts of TLS-GROUP algs
    count_caps(prov, "TLS-GROUP", OSSL_CAPABILITY_TLS_GROUP_ALG, c, NOPS);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    // now add counts of TLS-SIGALG algs (only since OpenSSL 3.2 when the define
    // was introduced)
    count_caps(prov, "TLS-SIGALG", OSSL_CAPABILITY_TLS_SIGALG_NAME, c,
               NOPS + 1);
#endif

    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
}

int main(int argc, char *argv[]) {
    counts ref, ceded;
    size_t i;
    int errors = 0, vacuous;

    if (argc != 3) {
        fprintf(stderr, "Usage: %s <modulename> <oqs.cnf>\n", argv[0]);
        return EXIT_FAILURE;
    }
    T(unsetenv("OQS_CEDE_HYBRIDS") == 0);
    survey(argv[1], argv[2], &ref);
    /* reference: hybrids offered, so that the checks are not vacuous */
    vacuous =
        ref.hybrids[0] == 0 || ref.hybrids[1] == 0 || ref.hybrids[NOPS] == 0;
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    vacuous = vacuous || ref.hybrids[NOPS + 1] == 0;
#endif
    if (vacuous) {
        fprintf(stderr, cRED "reference offers no hybrid" cNORM "\n");
        errors++;
    }

    T(setenv("OQS_CEDE_HYBRIDS", "1", 1) == 0);
    survey(argv[1], argv[2], &ceded);
    T(unsetenv("OQS_CEDE_HYBRIDS") == 0);
    for (i = 0; i < NCOUNTS; i++)
        if (ceded.hybrids[i] != 0 || ceded.others[i] != ref.others[i]) {
            fprintf(stderr,
                    cRED
                    "table %zu: %d hybrids, %d others (expected 0, %d)" cNORM
                    "\n",
                    i, ceded.hybrids[i], ceded.others[i], ref.others[i]);
            errors++;
        }

    if (errors == 0)
        fprintf(stderr, cGREEN "All cede-hybrids tests passed" cNORM "\n");
    return errors == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
