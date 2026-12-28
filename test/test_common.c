// SPDX-License-Identifier: Apache-2.0 AND MIT

#include "test_common.h"

#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <string.h>

///// OQS_TEMPLATE_FRAGMENT_HYBRID_SIG_ALGS_START

/** \brief List of hybrid signature algorithms. */
const char *kHybridSignatureAlgorithms[] = {
    "p256_mldsa44",
    "rsa3072_mldsa44",
    "p384_mldsa65",
    "p521_mldsa87",
    "p256_falcon512",
    "rsa3072_falcon512",
    "p256_falconpadded512",
    "rsa3072_falconpadded512",
    "p521_falcon1024",
    "p521_falconpadded1024",
    "p256_mayo1",
    "p256_mayo2",
    "p384_mayo3",
    "p521_mayo5",
    "p256_ov_is_pkc",
    "p256_ov_ip_pkc",
    "p256_ov_is_pkc_skc",
    "p256_ov_ip_pkc_skc",
    "p256_snova1k",
    "p256_snova1b",
    "p256_snova1s",
    "p384_snova3k",
    "p384_snova3b",
    "p384_snova3s",
    "p521_snova5k",
    "p521_snova5b",
    "p521_snova5s",
    "p256_mqom3cat1gf16fastct",
    "p384_mqom3cat3gf16fastct",
    "p521_mqom3cat5gf16fastct",
    "p256_faest128f",
    "p384_faest192f",
    "p521_faest256f",
    "p256_sdith3l1gf2fast",
    "p384_sdith3l3gf2fast",
    "p521_sdith3l5gf2fast",
    "p256_sqisignp3243",
    "p384_sqisignp50027",
    "p521_sqisignp66417",
    "p256_qruov1q31l10shake",
    "p384_qruov3q31l10shake",
    "p521_qruov5q31l10shake",
    NULL,
};
///// OQS_TEMPLATE_FRAGMENT_HYBRID_SIG_ALGS_END

typedef struct {
    char *oqsname;
    char *alg_name;
} oqs_naming_dict;

///// OQS_TEMPLATE_FRAGMENT_CTX_STR_SIG_ALGS_START

#define SIGS_DICT_LEN 94

/** \brief Mapping of signature algorithm with PQ naming in liboqs */
oqs_naming_dict kOQSNameMapSignatureAlgorithms[SIGS_DICT_LEN] = {

    {OQS_SIG_alg_ml_dsa_44, "mldsa44"},
    {OQS_SIG_alg_ml_dsa_44, "p256_mldsa44"},
    {OQS_SIG_alg_ml_dsa_44, "rsa3072_mldsa44"},
    {OQS_SIG_alg_ml_dsa_65, "mldsa65"},
    {OQS_SIG_alg_ml_dsa_65, "p384_mldsa65"},
    {OQS_SIG_alg_ml_dsa_87, "mldsa87"},
    {OQS_SIG_alg_ml_dsa_87, "p521_mldsa87"},
    {OQS_SIG_alg_falcon_512, "falcon512"},
    {OQS_SIG_alg_falcon_512, "p256_falcon512"},
    {OQS_SIG_alg_falcon_512, "rsa3072_falcon512"},
    {OQS_SIG_alg_falcon_padded_512, "falconpadded512"},
    {OQS_SIG_alg_falcon_padded_512, "p256_falconpadded512"},
    {OQS_SIG_alg_falcon_padded_512, "rsa3072_falconpadded512"},
    {OQS_SIG_alg_falcon_1024, "falcon1024"},
    {OQS_SIG_alg_falcon_1024, "p521_falcon1024"},
    {OQS_SIG_alg_falcon_padded_1024, "falconpadded1024"},
    {OQS_SIG_alg_falcon_padded_1024, "p521_falconpadded1024"},
    {OQS_SIG_alg_mayo_1, "mayo1"},
    {OQS_SIG_alg_mayo_1, "p256_mayo1"},
    {OQS_SIG_alg_mayo_2, "mayo2"},
    {OQS_SIG_alg_mayo_2, "p256_mayo2"},
    {OQS_SIG_alg_mayo_3, "mayo3"},
    {OQS_SIG_alg_mayo_3, "p384_mayo3"},
    {OQS_SIG_alg_mayo_5, "mayo5"},
    {OQS_SIG_alg_mayo_5, "p521_mayo5"},
    {OQS_SIG_alg_cross_rsdp_128_balanced, "crossrsdp128balanced"},
    {OQS_SIG_alg_uov_ov_Is_pkc, "ov_is_pkc"},
    {OQS_SIG_alg_uov_ov_Is_pkc, "p256_ov_is_pkc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc, "ov_ip_pkc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc, "p256_ov_ip_pkc"},
    {OQS_SIG_alg_uov_ov_Is_pkc_skc, "ov_is_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Is_pkc_skc, "p256_ov_is_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc_skc, "ov_ip_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc_skc, "p256_ov_ip_pkc_skc"},
    {OQS_SIG_alg_snova_SNOVA_I_K, "snova1k"},
    {OQS_SIG_alg_snova_SNOVA_I_K, "p256_snova1k"},
    {OQS_SIG_alg_snova_SNOVA_I_B, "snova1b"},
    {OQS_SIG_alg_snova_SNOVA_I_B, "p256_snova1b"},
    {OQS_SIG_alg_snova_SNOVA_I_S, "snova1s"},
    {OQS_SIG_alg_snova_SNOVA_I_S, "p256_snova1s"},
    {OQS_SIG_alg_snova_SNOVA_III_K, "snova3k"},
    {OQS_SIG_alg_snova_SNOVA_III_K, "p384_snova3k"},
    {OQS_SIG_alg_snova_SNOVA_III_B, "snova3b"},
    {OQS_SIG_alg_snova_SNOVA_III_B, "p384_snova3b"},
    {OQS_SIG_alg_snova_SNOVA_III_S, "snova3s"},
    {OQS_SIG_alg_snova_SNOVA_III_S, "p384_snova3s"},
    {OQS_SIG_alg_snova_SNOVA_V_K, "snova5k"},
    {OQS_SIG_alg_snova_SNOVA_V_K, "p521_snova5k"},
    {OQS_SIG_alg_snova_SNOVA_V_B, "snova5b"},
    {OQS_SIG_alg_snova_SNOVA_V_B, "p521_snova5b"},
    {OQS_SIG_alg_snova_SNOVA_V_S, "snova5s"},
    {OQS_SIG_alg_snova_SNOVA_V_S, "p521_snova5s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_128s, "slhdsasha2128s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_128f, "slhdsasha2128f"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_192s, "slhdsasha2192s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_192f, "slhdsasha2192f"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_256s, "slhdsasha2256s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_256f, "slhdsasha2256f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_128s, "slhdsashake128s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_128f, "slhdsashake128f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_192s, "slhdsashake192s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_192f, "slhdsashake192f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_256s, "slhdsashake256s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_256f, "slhdsashake256f"},
    {OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct, "mqom3cat1gf16fastct"},
    {OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct, "p256_mqom3cat1gf16fastct"},
    {OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct, "mqom3cat3gf16fastct"},
    {OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct, "p384_mqom3cat3gf16fastct"},
    {OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct, "mqom3cat5gf16fastct"},
    {OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct, "p521_mqom3cat5gf16fastct"},
    {OQS_SIG_alg_faest_128f, "faest128f"},
    {OQS_SIG_alg_faest_128f, "p256_faest128f"},
    {OQS_SIG_alg_faest_192f, "faest192f"},
    {OQS_SIG_alg_faest_192f, "p384_faest192f"},
    {OQS_SIG_alg_faest_256f, "faest256f"},
    {OQS_SIG_alg_faest_256f, "p521_faest256f"},
    {OQS_SIG_alg_sdith_l1_gf2_fast, "sdith3l1gf2fast"},
    {OQS_SIG_alg_sdith_l1_gf2_fast, "p256_sdith3l1gf2fast"},
    {OQS_SIG_alg_sdith_l3_gf2_fast, "sdith3l3gf2fast"},
    {OQS_SIG_alg_sdith_l3_gf2_fast, "p384_sdith3l3gf2fast"},
    {OQS_SIG_alg_sdith_l5_gf2_fast, "sdith3l5gf2fast"},
    {OQS_SIG_alg_sdith_l5_gf2_fast, "p521_sdith3l5gf2fast"},
    {OQS_SIG_alg_sqisign_p324_3, "sqisignp3243"},
    {OQS_SIG_alg_sqisign_p324_3, "p256_sqisignp3243"},
    {OQS_SIG_alg_sqisign_p500_27, "sqisignp50027"},
    {OQS_SIG_alg_sqisign_p500_27, "p384_sqisignp50027"},
    {OQS_SIG_alg_sqisign_p664_17, "sqisignp66417"},
    {OQS_SIG_alg_sqisign_p664_17, "p521_sqisignp66417"},
    {OQS_SIG_alg_qruov_1q31L10shake, "qruov1q31l10shake"},
    {OQS_SIG_alg_qruov_1q31L10shake, "p256_qruov1q31l10shake"},
    {OQS_SIG_alg_qruov_3q31L10shake, "qruov3q31l10shake"},
    {OQS_SIG_alg_qruov_3q31L10shake, "p384_qruov3q31l10shake"},
    {OQS_SIG_alg_qruov_5q31L10shake, "qruov5q31l10shake"},
    {OQS_SIG_alg_qruov_5q31L10shake, "p521_qruov5q31l10shake"},
};
///// OQS_TEMPLATE_FRAGMENT_CTX_STR_SIG_ALGS_END

///// OQS_TEMPLATE_FRAGMENT_HYBRID_KEM_ALGS_START

/** \brief List of hybrid KEMs. */
const char *kHybridKEMAlgorithms[] = {
    "p256_efrodo640aes",   "x25519_efrodo640aes",
    "p256_efrodo640shake", "x25519_efrodo640shake",
    "p384_efrodo976aes",   "x448_efrodo976aes",
    "p384_efrodo976shake", "x448_efrodo976shake",
    "p521_efrodo1344aes",  "p521_efrodo1344shake",
    "p256_frodo640aes",    "x25519_frodo640aes",
    "p256_frodo640shake",  "x25519_frodo640shake",
    "p384_frodo976aes",    "x448_frodo976aes",
    "p384_frodo976shake",  "x448_frodo976shake",
    "p521_frodo1344aes",   "p521_frodo1344shake",
    "SecP256r1MLKEM512",   "x25519_mlkem512",
    "bp256_mlkem512",      "p384_mlkem768",
    "x448_mlkem768",       "bp384_mlkem768",
    "X25519MLKEM768",      "SecP256r1MLKEM768",
    "p521_mlkem1024",      "SecP384r1MLKEM1024",
    "bp512_mlkem1024",     "p256_bikel1",
    "x25519_bikel1",       "p384_bikel3",
    "x448_bikel3",         "p521_bikel5",
    "p256_hqc1",           "x25519_hqc1",
    "p384_hqc3",           "x448_hqc3",
    "p521_hqc5",           NULL,
};

/** \brief Mapping of hybrid KEMs with the PQ naming in liboqs. */
const oqs_naming_dict kOQSNameMapHybridKEMAlgorithms[] = {
    {OQS_KEM_alg_efrodokem_640_aes, "p256_efrodo640aes"},
    {OQS_KEM_alg_efrodokem_640_aes, "x25519_efrodo640aes"},
    {OQS_KEM_alg_efrodokem_640_shake, "p256_efrodo640shake"},
    {OQS_KEM_alg_efrodokem_640_shake, "x25519_efrodo640shake"},
    {OQS_KEM_alg_efrodokem_976_aes, "p384_efrodo976aes"},
    {OQS_KEM_alg_efrodokem_976_aes, "x448_efrodo976aes"},
    {OQS_KEM_alg_efrodokem_976_shake, "p384_efrodo976shake"},
    {OQS_KEM_alg_efrodokem_976_shake, "x448_efrodo976shake"},
    {OQS_KEM_alg_efrodokem_1344_aes, "p521_efrodo1344aes"},
    {OQS_KEM_alg_efrodokem_1344_shake, "p521_efrodo1344shake"},
    {OQS_KEM_alg_frodokem_640_aes, "p256_frodo640aes"},
    {OQS_KEM_alg_frodokem_640_aes, "x25519_frodo640aes"},
    {OQS_KEM_alg_frodokem_640_shake, "p256_frodo640shake"},
    {OQS_KEM_alg_frodokem_640_shake, "x25519_frodo640shake"},
    {OQS_KEM_alg_frodokem_976_aes, "p384_frodo976aes"},
    {OQS_KEM_alg_frodokem_976_aes, "x448_frodo976aes"},
    {OQS_KEM_alg_frodokem_976_shake, "p384_frodo976shake"},
    {OQS_KEM_alg_frodokem_976_shake, "x448_frodo976shake"},
    {OQS_KEM_alg_frodokem_1344_aes, "p521_frodo1344aes"},
    {OQS_KEM_alg_frodokem_1344_shake, "p521_frodo1344shake"},
    {OQS_KEM_alg_ml_kem_512, "SecP256r1MLKEM512"},
    {OQS_KEM_alg_ml_kem_512, "x25519_mlkem512"},
    {OQS_KEM_alg_ml_kem_512, "bp256_mlkem512"},
    {OQS_KEM_alg_ml_kem_768, "p384_mlkem768"},
    {OQS_KEM_alg_ml_kem_768, "x448_mlkem768"},
    {OQS_KEM_alg_ml_kem_768, "bp384_mlkem768"},
    {OQS_KEM_alg_ml_kem_768, "X25519MLKEM768"},
    {OQS_KEM_alg_ml_kem_768, "SecP256r1MLKEM768"},
    {OQS_KEM_alg_ml_kem_1024, "p521_mlkem1024"},
    {OQS_KEM_alg_ml_kem_1024, "SecP384r1MLKEM1024"},
    {OQS_KEM_alg_ml_kem_1024, "bp512_mlkem1024"},
    {OQS_KEM_alg_bike_l1, "p256_bikel1"},
    {OQS_KEM_alg_bike_l1, "x25519_bikel1"},
    {OQS_KEM_alg_bike_l3, "p384_bikel3"},
    {OQS_KEM_alg_bike_l3, "x448_bikel3"},
    {OQS_KEM_alg_bike_l5, "p521_bikel5"},
    {OQS_KEM_alg_hqc_1, "p256_hqc1"},
    {OQS_KEM_alg_hqc_1, "x25519_hqc1"},
    {OQS_KEM_alg_hqc_3, "p384_hqc3"},
    {OQS_KEM_alg_hqc_3, "x448_hqc3"},
    {OQS_KEM_alg_hqc_5, "p521_hqc5"},
    {NULL, NULL},
}; ///// OQS_TEMPLATE_FRAGMENT_HYBRID_KEM_ALGS_END

void hexdump(const void *ptr, size_t len) {
    const unsigned char *p = ptr;
    size_t i, j;

    for (i = 0; i < len; i += j) {
        for (j = 0; j < 16 && i + j < len; j++)
            fprintf(stderr, "%s%02x", j ? "" : " ", p[i + j]);
    }
    fprintf(stderr, "\n");
}

#define MIN(X, Y) (((X) < (Y)) ? (X) : (Y))
int alg_is_enabled(const char *algname) {
    char *alglist = getenv("OQS_SKIP_TESTS");
    char *comma = NULL;
    char totest[200];

    if (alglist == NULL)
        return 1;

    while ((comma = strchr(alglist, ','))) {
        memcpy(totest, alglist, MIN(200, comma - alglist));
        totest[comma - alglist] = '\0';
        if (strstr(algname, totest))
            return 0;
        alglist = comma + 1;
    }
    return strstr(algname, alglist) == NULL;
}

OSSL_PROVIDER *load_default_provider(OSSL_LIB_CTX *libctx) {
    OSSL_PROVIDER *provider;
    T((provider = OSSL_PROVIDER_load(libctx, "default")));
    return provider;
}

#ifdef OQS_PROVIDER_STATIC
#define OQS_PROVIDER_ENTRYPOINT_NAME oqs_provider_init
#else
#define OQS_PROVIDER_ENTRYPOINT_NAME OSSL_provider_init
#endif // ifdef OQS_PROVIDER_STATIC

#ifndef OQS_PROVIDER_STATIC

/* Loads the oqs-provider from a shared module (.so). */
OSSL_PROVIDER *load_oqs_provider(OSSL_LIB_CTX *libctx, const char *modulename,
                                 const char *configfile) {
    OSSL_PROVIDER *provider = NULL;

    T(OSSL_LIB_CTX_load_config(libctx, configfile));
    T(OSSL_PROVIDER_available(libctx, modulename));
    T((provider = OSSL_PROVIDER_load(libctx, modulename)) != NULL);
    return provider;
}

#else

extern OSSL_provider_init_fn OQS_PROVIDER_ENTRYPOINT_NAME;

/* Loads the statically linked oqs-provider via OSSL_PROVIDER_add_builtin. */
OSSL_PROVIDER *load_oqs_provider(OSSL_LIB_CTX *libctx, const char *modulename,
                                 const char *configfile) {
    OSSL_PROVIDER *provider = NULL;

    (void)configfile;
    T(OSSL_PROVIDER_add_builtin(libctx, modulename,
                                OQS_PROVIDER_ENTRYPOINT_NAME));
    T(OSSL_PROVIDER_load(libctx, "default") != NULL);
    T((provider = OSSL_PROVIDER_load(libctx, modulename)) != NULL);
    return provider;
}

#endif // ifndef OQS_PROVIDER_STATIC

/** \brief Indicates if a string is in a given list of strings.
 *
 * \param list List of strings.
 * \param s String to test.
 *
 * \return 1 if `s` is in `list`, else 0. */
static int is_string_in_list(const char **list, const char *s) {
    for (; *list != NULL && strcmp(*list, s) != 0; ++list)
        ;
    if (*list != NULL) {
        return 1;
    }
    return 0;
}

int is_signature_algorithm_hybrid(const char *_alg_) {
    return is_string_in_list(kHybridSignatureAlgorithms, _alg_);
}

int is_kem_algorithm_hybrid(const char *_alg_) {
    return is_string_in_list(kHybridKEMAlgorithms, _alg_);
}

const char *get_hybrid_pq_oqsname(const char *_alg_) {
    unsigned int i;

    if (is_signature_algorithm_hybrid(_alg_)) {
        for (i = 0; i < SIGS_DICT_LEN; i++) {
            if (strcmp(kOQSNameMapSignatureAlgorithms[i].alg_name, _alg_) == 0)
                return kOQSNameMapSignatureAlgorithms[i].oqsname;
        }
    } else if (is_kem_algorithm_hybrid(_alg_)) {
        for (i = 0; kOQSNameMapHybridKEMAlgorithms[i].alg_name != NULL; i++) {
            if (strcmp(kOQSNameMapHybridKEMAlgorithms[i].alg_name, _alg_) == 0)
                return kOQSNameMapHybridKEMAlgorithms[i].oqsname;
        }
    }
    return NULL;
}

#if defined OQS_VERSION_MINOR &&                                               \
    (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14)
int does_signature_algorithm_support_ctx_str(const char *_alg_) {
    for (unsigned int i = 0; i < SIGS_DICT_LEN; i++) {
        if (strcmp(kOQSNameMapSignatureAlgorithms[i].alg_name, _alg_) == 0)
            return OQS_SIG_supports_ctx_str(
                kOQSNameMapSignatureAlgorithms[i].oqsname);
    }
    return 0;
}
#endif

int get_param_octet_string(const EVP_PKEY *key, const char *param_name,
                           uint8_t **buf, size_t *buf_len) {
    *buf = NULL;
    *buf_len = 0;
    int ret = -1;

    if (EVP_PKEY_get_octet_string_param(key, param_name, NULL, 0, buf_len) !=
        1) {
        fprintf(stderr,
                cRED
                "`EVP_PKEY_get_octet_string_param` failed with param `%s`: ",
                param_name);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
        goto out;
    }
    if (!(*buf = malloc(*buf_len))) {
        fprintf(stderr, "failed to allocate %#zx byte(s)\n", *buf_len);
        goto out;
    }
    if (EVP_PKEY_get_octet_string_param(key, param_name, *buf, *buf_len,
                                        buf_len) != 1) {
        fprintf(stderr,
                cRED
                "`EVP_PKEY_get_octet_string_param` failed with param `%s`: ",
                param_name);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
        free(*buf);
        *buf = NULL;
    } else {
        ret = 0;
    }

out:
    return ret;
}
