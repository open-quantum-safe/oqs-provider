// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * OQS OpenSSL 3 provider
 *
 * Code strongly inspired by OpenSSL legacy provider.
 *
 */

#include <assert.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <string.h>

#include "oqs_prov.h"

/* GCC defines __SANITIZE_ADDRESS__ under ASan, not all clang versions do. */
#if defined(__SANITIZE_ADDRESS__)
#define OQS_PROV_ASAN
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define OQS_PROV_ASAN
#endif
#endif

#ifdef OQS_PROV_ASAN
#include <sanitizer/lsan_interface.h>
#endif

#ifdef NDEBUG
#define OQS_PROV_PRINTF(a)
#define OQS_PROV_PRINTF2(a, b)
#define OQS_PROV_PRINTF3(a, b, c)
#else
#define OQS_PROV_PRINTF(a)                                                     \
    if (getenv("OQSPROV"))                                                     \
    fprintf(stderr, a)
#define OQS_PROV_PRINTF2(a, b)                                                 \
    if (getenv("OQSPROV"))                                                     \
    fprintf(stderr, a, b)
#define OQS_PROV_PRINTF3(a, b, c)                                              \
    if (getenv("OQSPROV"))                                                     \
    fprintf(stderr, a, b, c)
#endif // NDEBUG

static int rt_algo_filter_enabled = 0;

static STACK_OF(OPENSSL_STRING) *rt_disabled_algs = NULL;

/* The tables patched from the environment, the OID/NID registration and the
 * list of algorithms disabled at runtime are global to the process, i.e.,
 * shared by all library contexts loading this provider: guard them against
 * concurrent provider loads.
 */
static CRYPTO_ONCE rt_lock_init = CRYPTO_ONCE_STATIC_INIT;
static CRYPTO_RWLOCK *rt_lock = NULL;
/* provider instances currently loaded in the process */
static int rt_loaded = 0;

static void create_rt_lock(void) {
    /* Run exactly once per module load, via rt_lock_init; a second caller
     * would orphan (and, under the ignore below, hide the leak of) the
     * previous lock.
     */
    assert(rt_lock == NULL);
    rt_lock = CRYPTO_THREAD_lock_new();
#ifdef OQS_PROV_ASAN
    /* rt_lock is shared by all library contexts and intentionally lives for
     * the lifetime of the process (freed by the OS on exit); tell
     * LeakSanitizer this single allocation is not a leak.
     */
    __lsan_ignore_object(rt_lock);
#endif
}

int oqsprov_alg_rt_disabled(const char *algname) {
    int disabled;

    /* sk_find() sorts the stack on first use, hence no read lock here. */
    if (!CRYPTO_THREAD_write_lock(rt_lock))
        return 0;
    disabled = sk_OPENSSL_STRING_find(rt_disabled_algs, (char *)algname) >= 0;
    CRYPTO_THREAD_unlock(rt_lock);
    return disabled;
}

/*
 * Forward declarations to ensure that interface functions are correctly
 * defined.
 */
static OSSL_FUNC_provider_gettable_params_fn oqsprovider_gettable_params;
static OSSL_FUNC_provider_get_params_fn oqsprovider_get_params;
static OSSL_FUNC_provider_query_operation_fn oqsprovider_query;
extern OSSL_FUNC_provider_get_capabilities_fn oqs_provider_get_capabilities;

/*
 * List of all algorithms with given OIDs
 */
///// OQS_TEMPLATE_FRAGMENT_ASSIGN_SIG_OIDS_START

#ifdef OQS_KEM_ENCODERS
#define OQS_OID_CNT 312
#else
#define OQS_OID_CNT 188
#endif
const char *oqs_oid_alg_list[OQS_OID_CNT] = {

#ifdef OQS_KEM_ENCODERS
    NULL,
    "efrodo640aes",
    NULL,
    "p256_efrodo640aes",
    NULL,
    "x25519_efrodo640aes",
    NULL,
    "efrodo640shake",
    NULL,
    "p256_efrodo640shake",
    NULL,
    "x25519_efrodo640shake",
    NULL,
    "efrodo976aes",
    NULL,
    "p384_efrodo976aes",
    NULL,
    "x448_efrodo976aes",
    NULL,
    "efrodo976shake",
    NULL,
    "p384_efrodo976shake",
    NULL,
    "x448_efrodo976shake",
    NULL,
    "efrodo1344aes",
    NULL,
    "p521_efrodo1344aes",
    NULL,
    "efrodo1344shake",
    NULL,
    "p521_efrodo1344shake",
    NULL,
    "frodo640aes",
    NULL,
    "p256_frodo640aes",
    NULL,
    "x25519_frodo640aes",
    NULL,
    "frodo640shake",
    NULL,
    "p256_frodo640shake",
    NULL,
    "x25519_frodo640shake",
    NULL,
    "frodo976aes",
    NULL,
    "p384_frodo976aes",
    NULL,
    "x448_frodo976aes",
    NULL,
    "frodo976shake",
    NULL,
    "p384_frodo976shake",
    NULL,
    "x448_frodo976shake",
    NULL,
    "frodo1344aes",
    NULL,
    "p521_frodo1344aes",
    NULL,
    "frodo1344shake",
    NULL,
    "p521_frodo1344shake",
    "2.16.840.1.101.3.4.4.1",
    "mlkem512",
    NULL,
    "SecP256r1MLKEM512",
    NULL,
    "x25519_mlkem512",
    NULL,
    "bp256_mlkem512",
    "2.16.840.1.101.3.4.4.2",
    "mlkem768",
    NULL,
    "p384_mlkem768",
    NULL,
    "x448_mlkem768",
    NULL,
    "bp384_mlkem768",
    NULL,
    "X25519MLKEM768",
    NULL,
    "SecP256r1MLKEM768",
    "2.16.840.1.101.3.4.4.3",
    "mlkem1024",
    NULL,
    "p521_mlkem1024",
    "1.3.6.1.4.1.42235.6",
    "SecP384r1MLKEM1024",
    NULL,
    "bp512_mlkem1024",
    NULL,
    "bikel1",
    NULL,
    "p256_bikel1",
    NULL,
    "x25519_bikel1",
    NULL,
    "bikel3",
    NULL,
    "p384_bikel3",
    NULL,
    "x448_bikel3",
    NULL,
    "bikel5",
    NULL,
    "p521_bikel5",
    NULL,
    "hqc1",
    NULL,
    "p256_hqc1",
    NULL,
    "x25519_hqc1",
    NULL,
    "hqc3",
    NULL,
    "p384_hqc3",
    NULL,
    "x448_hqc3",
    NULL,
    "hqc5",
    NULL,
    "p521_hqc5",

#endif /* OQS_KEM_ENCODERS */

    "2.16.840.1.101.3.4.3.17",
    "mldsa44",
    "1.3.9999.7.5",
    "p256_mldsa44",
    "1.3.9999.7.6",
    "rsa3072_mldsa44",
    "2.16.840.1.101.3.4.3.18",
    "mldsa65",
    "1.3.9999.7.7",
    "p384_mldsa65",
    "2.16.840.1.101.3.4.3.19",
    "mldsa87",
    "1.3.9999.7.8",
    "p521_mldsa87",
    "1.3.9999.3.11",
    "falcon512",
    "1.3.9999.3.12",
    "p256_falcon512",
    "1.3.9999.3.13",
    "rsa3072_falcon512",
    "1.3.9999.3.16",
    "falconpadded512",
    "1.3.9999.3.17",
    "p256_falconpadded512",
    "1.3.9999.3.18",
    "rsa3072_falconpadded512",
    "1.3.9999.3.14",
    "falcon1024",
    "1.3.9999.3.15",
    "p521_falcon1024",
    "1.3.9999.3.19",
    "falconpadded1024",
    "1.3.9999.3.20",
    "p521_falconpadded1024",
    "1.3.9999.8.1.5",
    "mayo1",
    "1.3.9999.8.1.6",
    "p256_mayo1",
    "1.3.9999.8.2.5",
    "mayo2",
    "1.3.9999.8.2.6",
    "p256_mayo2",
    "1.3.9999.8.3.5",
    "mayo3",
    "1.3.9999.8.3.6",
    "p384_mayo3",
    "1.3.9999.8.5.5",
    "mayo5",
    "1.3.9999.8.5.6",
    "p521_mayo5",
    "1.3.6.1.4.1.62245.2.1.1.2.2",
    "crossrsdp128balanced",
    "1.3.6.1.4.1.22554.2.14.2.3",
    "ov_is_pkc",
    "1.3.9999.9.5.4",
    "p256_ov_is_pkc",
    "1.3.6.1.4.1.22554.2.14.5.3",
    "ov_ip_pkc",
    "1.3.9999.9.6.4",
    "p256_ov_ip_pkc",
    "1.3.6.1.4.1.22554.2.14.3.3",
    "ov_is_pkc_skc",
    "1.3.9999.9.9.4",
    "p256_ov_is_pkc_skc",
    "1.3.6.1.4.1.22554.2.14.6.3",
    "ov_ip_pkc_skc",
    "1.3.9999.9.10.4",
    "p256_ov_ip_pkc_skc",
    "1.3.9999.10.1.3",
    "snova1k",
    "1.3.9999.10.1.4",
    "p256_snova1k",
    "1.3.9999.10.2.3",
    "snova1b",
    "1.3.9999.10.2.4",
    "p256_snova1b",
    "1.3.9999.10.3.3",
    "snova1s",
    "1.3.9999.10.3.4",
    "p256_snova1s",
    "1.3.9999.10.4.3",
    "snova3k",
    "1.3.9999.10.4.4",
    "p384_snova3k",
    "1.3.9999.10.5.3",
    "snova3b",
    "1.3.9999.10.5.4",
    "p384_snova3b",
    "1.3.9999.10.6.3",
    "snova3s",
    "1.3.9999.10.6.4",
    "p384_snova3s",
    "1.3.9999.10.7.3",
    "snova5k",
    "1.3.9999.10.7.4",
    "p521_snova5k",
    "1.3.9999.10.8.3",
    "snova5b",
    "1.3.9999.10.8.4",
    "p521_snova5b",
    "1.3.9999.10.9.3",
    "snova5s",
    "1.3.9999.10.9.4",
    "p521_snova5s",
    "2.16.840.1.101.3.4.3.20",
    "slhdsasha2128s",
    "2.16.840.1.101.3.4.3.21",
    "slhdsasha2128f",
    "2.16.840.1.101.3.4.3.22",
    "slhdsasha2192s",
    "2.16.840.1.101.3.4.3.23",
    "slhdsasha2192f",
    "2.16.840.1.101.3.4.3.24",
    "slhdsasha2256s",
    "2.16.840.1.101.3.4.3.25",
    "slhdsasha2256f",
    "2.16.840.1.101.3.4.3.26",
    "slhdsashake128s",
    "2.16.840.1.101.3.4.3.27",
    "slhdsashake128f",
    "2.16.840.1.101.3.4.3.28",
    "slhdsashake192s",
    "2.16.840.1.101.3.4.3.29",
    "slhdsashake192f",
    "2.16.840.1.101.3.4.3.30",
    "slhdsashake256s",
    "2.16.840.1.101.3.4.3.31",
    "slhdsashake256f",
    "1.3.9999.11.1.9",
    "mqom3cat1gf16fastct",
    "1.3.9999.11.1.10",
    "p256_mqom3cat1gf16fastct",
    "1.3.9999.11.3.9",
    "mqom3cat3gf16fastct",
    "1.3.9999.11.3.10",
    "p384_mqom3cat3gf16fastct",
    "1.3.9999.11.5.9",
    "mqom3cat5gf16fastct",
    "1.3.9999.11.5.10",
    "p521_mqom3cat5gf16fastct",
    "1.3.6.1.4.1.22554.2.12.2.3",
    "faest128f",
    "1.3.9999.12.2.4",
    "p256_faest128f",
    "1.3.6.1.4.1.22554.2.12.4.3",
    "faest192f",
    "1.3.9999.12.4.4",
    "p384_faest192f",
    "1.3.6.1.4.1.22554.2.12.6.3",
    "faest256f",
    "1.3.9999.12.6.4",
    "p521_faest256f",
    "1.3.6.1.4.1.22554.2.16.14.3",
    "sdith3l1gf2fast",
    "1.3.9999.13.14.4",
    "p256_sdith3l1gf2fast",
    "1.3.6.1.4.1.22554.2.16.16.3",
    "sdith3l3gf2fast",
    "1.3.9999.13.16.4",
    "p384_sdith3l3gf2fast",
    "1.3.6.1.4.1.22554.2.16.18.3",
    "sdith3l5gf2fast",
    "1.3.9999.13.18.4",
    "p521_sdith3l5gf2fast",
    "1.3.6.1.4.1.22554.2.19.1.3",
    "sqisignp3243",
    "1.3.9999.14.1.4",
    "p256_sqisignp3243",
    "1.3.6.1.4.1.22554.2.19.2.3",
    "sqisignp50027",
    "1.3.9999.14.2.4",
    "p384_sqisignp50027",
    "1.3.6.1.4.1.22554.2.19.3.3",
    "sqisignp66417",
    "1.3.9999.14.3.4",
    "p521_sqisignp66417",
    "1.3.6.1.4.1.22554.2.17.3.3",
    "qruov1q31l10shake",
    "1.3.9999.15.3.4",
    "p256_qruov1q31l10shake",
    "1.3.6.1.4.1.22554.2.17.7.3",
    "qruov3q31l10shake",
    "1.3.9999.15.7.4",
    "p384_qruov3q31l10shake",
    "1.3.6.1.4.1.22554.2.17.11.3",
    "qruov5q31l10shake",
    "1.3.9999.15.11.4",
    "p521_qruov5q31l10shake",
    ///// OQS_TEMPLATE_FRAGMENT_ASSIGN_SIG_OIDS_END
};

int oqs_patch_oids(void) {
    ///// OQS_TEMPLATE_FRAGMENT_OID_PATCHING_START
    {
        const char *envval = NULL;

#ifdef OQS_KEM_ENCODERS

        if ((envval = getenv("OQS_OID_EFRODO640AES")))
            oqs_oid_alg_list[0] = envval;

        if ((envval = getenv("OQS_OID_P256_EFRODO640AES")))
            oqs_oid_alg_list[2] = envval;
        if ((envval = getenv("OQS_OID_X25519_EFRODO640AES")))
            oqs_oid_alg_list[4] = envval;
        if ((envval = getenv("OQS_OID_EFRODO640SHAKE")))
            oqs_oid_alg_list[6] = envval;

        if ((envval = getenv("OQS_OID_P256_EFRODO640SHAKE")))
            oqs_oid_alg_list[8] = envval;
        if ((envval = getenv("OQS_OID_X25519_EFRODO640SHAKE")))
            oqs_oid_alg_list[10] = envval;
        if ((envval = getenv("OQS_OID_EFRODO976AES")))
            oqs_oid_alg_list[12] = envval;

        if ((envval = getenv("OQS_OID_P384_EFRODO976AES")))
            oqs_oid_alg_list[14] = envval;
        if ((envval = getenv("OQS_OID_X448_EFRODO976AES")))
            oqs_oid_alg_list[16] = envval;
        if ((envval = getenv("OQS_OID_EFRODO976SHAKE")))
            oqs_oid_alg_list[18] = envval;

        if ((envval = getenv("OQS_OID_P384_EFRODO976SHAKE")))
            oqs_oid_alg_list[20] = envval;
        if ((envval = getenv("OQS_OID_X448_EFRODO976SHAKE")))
            oqs_oid_alg_list[22] = envval;
        if ((envval = getenv("OQS_OID_EFRODO1344AES")))
            oqs_oid_alg_list[24] = envval;

        if ((envval = getenv("OQS_OID_P521_EFRODO1344AES")))
            oqs_oid_alg_list[26] = envval;
        if ((envval = getenv("OQS_OID_EFRODO1344SHAKE")))
            oqs_oid_alg_list[28] = envval;

        if ((envval = getenv("OQS_OID_P521_EFRODO1344SHAKE")))
            oqs_oid_alg_list[30] = envval;
        if ((envval = getenv("OQS_OID_FRODO640AES")))
            oqs_oid_alg_list[32] = envval;

        if ((envval = getenv("OQS_OID_P256_FRODO640AES")))
            oqs_oid_alg_list[34] = envval;
        if ((envval = getenv("OQS_OID_X25519_FRODO640AES")))
            oqs_oid_alg_list[36] = envval;
        if ((envval = getenv("OQS_OID_FRODO640SHAKE")))
            oqs_oid_alg_list[38] = envval;

        if ((envval = getenv("OQS_OID_P256_FRODO640SHAKE")))
            oqs_oid_alg_list[40] = envval;
        if ((envval = getenv("OQS_OID_X25519_FRODO640SHAKE")))
            oqs_oid_alg_list[42] = envval;
        if ((envval = getenv("OQS_OID_FRODO976AES")))
            oqs_oid_alg_list[44] = envval;

        if ((envval = getenv("OQS_OID_P384_FRODO976AES")))
            oqs_oid_alg_list[46] = envval;
        if ((envval = getenv("OQS_OID_X448_FRODO976AES")))
            oqs_oid_alg_list[48] = envval;
        if ((envval = getenv("OQS_OID_FRODO976SHAKE")))
            oqs_oid_alg_list[50] = envval;

        if ((envval = getenv("OQS_OID_P384_FRODO976SHAKE")))
            oqs_oid_alg_list[52] = envval;
        if ((envval = getenv("OQS_OID_X448_FRODO976SHAKE")))
            oqs_oid_alg_list[54] = envval;
        if ((envval = getenv("OQS_OID_FRODO1344AES")))
            oqs_oid_alg_list[56] = envval;

        if ((envval = getenv("OQS_OID_P521_FRODO1344AES")))
            oqs_oid_alg_list[58] = envval;
        if ((envval = getenv("OQS_OID_FRODO1344SHAKE")))
            oqs_oid_alg_list[60] = envval;

        if ((envval = getenv("OQS_OID_P521_FRODO1344SHAKE")))
            oqs_oid_alg_list[62] = envval;
        if ((envval = getenv("OQS_OID_MLKEM512")))
            oqs_oid_alg_list[64] = envval;

        if ((envval = getenv("OQS_OID_SECP256R1MLKEM512")))
            oqs_oid_alg_list[66] = envval;
        if ((envval = getenv("OQS_OID_X25519_MLKEM512")))
            oqs_oid_alg_list[68] = envval;
        if ((envval = getenv("OQS_OID_BP256_MLKEM512")))
            oqs_oid_alg_list[70] = envval;
        if ((envval = getenv("OQS_OID_MLKEM768")))
            oqs_oid_alg_list[72] = envval;

        if ((envval = getenv("OQS_OID_P384_MLKEM768")))
            oqs_oid_alg_list[74] = envval;
        if ((envval = getenv("OQS_OID_X448_MLKEM768")))
            oqs_oid_alg_list[76] = envval;
        if ((envval = getenv("OQS_OID_BP384_MLKEM768")))
            oqs_oid_alg_list[78] = envval;
        if ((envval = getenv("OQS_OID_X25519MLKEM768")))
            oqs_oid_alg_list[80] = envval;
        if ((envval = getenv("OQS_OID_SECP256R1MLKEM768")))
            oqs_oid_alg_list[82] = envval;
        if ((envval = getenv("OQS_OID_MLKEM1024")))
            oqs_oid_alg_list[84] = envval;

        if ((envval = getenv("OQS_OID_P521_MLKEM1024")))
            oqs_oid_alg_list[86] = envval;
        if ((envval = getenv("OQS_OID_SECP384R1MLKEM1024")))
            oqs_oid_alg_list[88] = envval;
        if ((envval = getenv("OQS_OID_BP512_MLKEM1024")))
            oqs_oid_alg_list[90] = envval;
        if ((envval = getenv("OQS_OID_BIKEL1")))
            oqs_oid_alg_list[92] = envval;

        if ((envval = getenv("OQS_OID_P256_BIKEL1")))
            oqs_oid_alg_list[94] = envval;
        if ((envval = getenv("OQS_OID_X25519_BIKEL1")))
            oqs_oid_alg_list[96] = envval;
        if ((envval = getenv("OQS_OID_BIKEL3")))
            oqs_oid_alg_list[98] = envval;

        if ((envval = getenv("OQS_OID_P384_BIKEL3")))
            oqs_oid_alg_list[100] = envval;
        if ((envval = getenv("OQS_OID_X448_BIKEL3")))
            oqs_oid_alg_list[102] = envval;
        if ((envval = getenv("OQS_OID_BIKEL5")))
            oqs_oid_alg_list[104] = envval;

        if ((envval = getenv("OQS_OID_P521_BIKEL5")))
            oqs_oid_alg_list[106] = envval;
        if ((envval = getenv("OQS_OID_HQC1")))
            oqs_oid_alg_list[108] = envval;

        if ((envval = getenv("OQS_OID_P256_HQC1")))
            oqs_oid_alg_list[110] = envval;
        if ((envval = getenv("OQS_OID_X25519_HQC1")))
            oqs_oid_alg_list[112] = envval;
        if ((envval = getenv("OQS_OID_HQC3")))
            oqs_oid_alg_list[114] = envval;

        if ((envval = getenv("OQS_OID_P384_HQC3")))
            oqs_oid_alg_list[116] = envval;
        if ((envval = getenv("OQS_OID_X448_HQC3")))
            oqs_oid_alg_list[118] = envval;
        if ((envval = getenv("OQS_OID_HQC5")))
            oqs_oid_alg_list[120] = envval;

        if ((envval = getenv("OQS_OID_P521_HQC5")))
            oqs_oid_alg_list[122] = envval;

#define OQS_KEMOID_CNT 122 + 2
#else
#define OQS_KEMOID_CNT 0
#endif /* OQS_KEM_ENCODERS */
        if ((envval = getenv("OQS_OID_MLDSA44")))
            oqs_oid_alg_list[0 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_MLDSA44")))
            oqs_oid_alg_list[2 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_RSA3072_MLDSA44")))
            oqs_oid_alg_list[4 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MLDSA65")))
            oqs_oid_alg_list[6 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_MLDSA65")))
            oqs_oid_alg_list[8 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MLDSA87")))
            oqs_oid_alg_list[10 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_MLDSA87")))
            oqs_oid_alg_list[12 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FALCON512")))
            oqs_oid_alg_list[14 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_FALCON512")))
            oqs_oid_alg_list[16 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_RSA3072_FALCON512")))
            oqs_oid_alg_list[18 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FALCONPADDED512")))
            oqs_oid_alg_list[20 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_FALCONPADDED512")))
            oqs_oid_alg_list[22 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_RSA3072_FALCONPADDED512")))
            oqs_oid_alg_list[24 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FALCON1024")))
            oqs_oid_alg_list[26 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_FALCON1024")))
            oqs_oid_alg_list[28 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FALCONPADDED1024")))
            oqs_oid_alg_list[30 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_FALCONPADDED1024")))
            oqs_oid_alg_list[32 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MAYO1")))
            oqs_oid_alg_list[34 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_MAYO1")))
            oqs_oid_alg_list[36 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MAYO2")))
            oqs_oid_alg_list[38 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_MAYO2")))
            oqs_oid_alg_list[40 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MAYO3")))
            oqs_oid_alg_list[42 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_MAYO3")))
            oqs_oid_alg_list[44 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MAYO5")))
            oqs_oid_alg_list[46 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_MAYO5")))
            oqs_oid_alg_list[48 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_CROSSRSDP128BALANCED")))
            oqs_oid_alg_list[50 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_OV_IS_PKC")))
            oqs_oid_alg_list[52 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_OV_IS_PKC")))
            oqs_oid_alg_list[54 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_OV_IP_PKC")))
            oqs_oid_alg_list[56 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_OV_IP_PKC")))
            oqs_oid_alg_list[58 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_OV_IS_PKC_SKC")))
            oqs_oid_alg_list[60 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_OV_IS_PKC_SKC")))
            oqs_oid_alg_list[62 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_OV_IP_PKC_SKC")))
            oqs_oid_alg_list[64 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_OV_IP_PKC_SKC")))
            oqs_oid_alg_list[66 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA1K")))
            oqs_oid_alg_list[68 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_SNOVA1K")))
            oqs_oid_alg_list[70 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA1B")))
            oqs_oid_alg_list[72 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_SNOVA1B")))
            oqs_oid_alg_list[74 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA1S")))
            oqs_oid_alg_list[76 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_SNOVA1S")))
            oqs_oid_alg_list[78 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA3K")))
            oqs_oid_alg_list[80 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_SNOVA3K")))
            oqs_oid_alg_list[82 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA3B")))
            oqs_oid_alg_list[84 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_SNOVA3B")))
            oqs_oid_alg_list[86 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA3S")))
            oqs_oid_alg_list[88 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_SNOVA3S")))
            oqs_oid_alg_list[90 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA5K")))
            oqs_oid_alg_list[92 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_SNOVA5K")))
            oqs_oid_alg_list[94 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA5B")))
            oqs_oid_alg_list[96 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_SNOVA5B")))
            oqs_oid_alg_list[98 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SNOVA5S")))
            oqs_oid_alg_list[100 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_SNOVA5S")))
            oqs_oid_alg_list[102 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2128S")))
            oqs_oid_alg_list[104 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2128F")))
            oqs_oid_alg_list[106 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2192S")))
            oqs_oid_alg_list[108 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2192F")))
            oqs_oid_alg_list[110 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2256S")))
            oqs_oid_alg_list[112 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHA2256F")))
            oqs_oid_alg_list[114 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE128S")))
            oqs_oid_alg_list[116 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE128F")))
            oqs_oid_alg_list[118 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE192S")))
            oqs_oid_alg_list[120 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE192F")))
            oqs_oid_alg_list[122 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE256S")))
            oqs_oid_alg_list[124 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SLHDSASHAKE256F")))
            oqs_oid_alg_list[126 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MQOM3CAT1GF16FASTCT")))
            oqs_oid_alg_list[128 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_MQOM3CAT1GF16FASTCT")))
            oqs_oid_alg_list[130 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MQOM3CAT3GF16FASTCT")))
            oqs_oid_alg_list[132 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_MQOM3CAT3GF16FASTCT")))
            oqs_oid_alg_list[134 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_MQOM3CAT5GF16FASTCT")))
            oqs_oid_alg_list[136 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_MQOM3CAT5GF16FASTCT")))
            oqs_oid_alg_list[138 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FAEST128F")))
            oqs_oid_alg_list[140 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_FAEST128F")))
            oqs_oid_alg_list[142 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FAEST192F")))
            oqs_oid_alg_list[144 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_FAEST192F")))
            oqs_oid_alg_list[146 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_FAEST256F")))
            oqs_oid_alg_list[148 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_FAEST256F")))
            oqs_oid_alg_list[150 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SDITH3L1GF2FAST")))
            oqs_oid_alg_list[152 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_SDITH3L1GF2FAST")))
            oqs_oid_alg_list[154 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SDITH3L3GF2FAST")))
            oqs_oid_alg_list[156 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_SDITH3L3GF2FAST")))
            oqs_oid_alg_list[158 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SDITH3L5GF2FAST")))
            oqs_oid_alg_list[160 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_SDITH3L5GF2FAST")))
            oqs_oid_alg_list[162 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SQISIGNP3243")))
            oqs_oid_alg_list[164 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_SQISIGNP3243")))
            oqs_oid_alg_list[166 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SQISIGNP50027")))
            oqs_oid_alg_list[168 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_SQISIGNP50027")))
            oqs_oid_alg_list[170 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_SQISIGNP66417")))
            oqs_oid_alg_list[172 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_SQISIGNP66417")))
            oqs_oid_alg_list[174 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_QRUOV1Q31L10SHAKE")))
            oqs_oid_alg_list[176 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P256_QRUOV1Q31L10SHAKE")))
            oqs_oid_alg_list[178 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_QRUOV3Q31L10SHAKE")))
            oqs_oid_alg_list[180 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P384_QRUOV3Q31L10SHAKE")))
            oqs_oid_alg_list[182 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_QRUOV5Q31L10SHAKE")))
            oqs_oid_alg_list[184 + OQS_KEMOID_CNT] = envval;
        if ((envval = getenv("OQS_OID_P521_QRUOV5Q31L10SHAKE")))
            oqs_oid_alg_list[186 + OQS_KEMOID_CNT] = envval;
    } ///// OQS_TEMPLATE_FRAGMENT_OID_PATCHING_END
    return 1;
}

#define SIGALG(NAMES, SECBITS, FUNC)                                           \
    {NAMES, "provider=oqsprovider,oqsprovider.security_bits=" #SECBITS "", FUNC}
#define KEMBASEALG(NAMES, SECBITS)                                             \
    {"" #NAMES "",                                                             \
     "provider=oqsprovider,oqsprovider.security_bits=" #SECBITS "",            \
     oqs_generic_kem_functions},

#define KEMHYBALG(NAMES, SECBITS)                                              \
    {"" #NAMES "",                                                             \
     "provider=oqsprovider,oqsprovider.security_bits=" #SECBITS "",            \
     oqs_hybrid_kem_functions},

#define KEMKMALG(NAMES, SECBITS)                                               \
    {"" #NAMES "",                                                             \
     "provider=oqsprovider,oqsprovider.security_bits=" #SECBITS "",            \
     oqs_##NAMES##_keymgmt_functions},

#define KEMKMHYBALG(NAMES, SECBITS, HYBTYPE)                                   \
    {"" #NAMES "",                                                             \
     "provider=oqsprovider,oqsprovider.security_bits=" #SECBITS "",            \
     oqs_##HYBTYPE##_##NAMES##_keymgmt_functions},

/* Functions provided by the core */
static OSSL_FUNC_core_gettable_params_fn *c_gettable_params = NULL;
static OSSL_FUNC_core_get_params_fn *c_get_params = NULL;

/* Parameters we provide to the core */
static const OSSL_PARAM oqsprovider_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_END};

static OSSL_ALGORITHM *oqsprovider_signatures_rt = NULL;

static const OSSL_ALGORITHM oqsprovider_signatures[] = {
///// OQS_TEMPLATE_FRAGMENT_SIG_FUNCTIONS_START
#ifdef OQS_ENABLE_SIG_ml_dsa_44
    SIGALG("mldsa44", 128, oqs_signature_functions),
    SIGALG("p256_mldsa44", 128, oqs_signature_functions),
    SIGALG("rsa3072_mldsa44", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_65
    SIGALG("mldsa65", 192, oqs_signature_functions),
    SIGALG("p384_mldsa65", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_87
    SIGALG("mldsa87", 256, oqs_signature_functions),
    SIGALG("p521_mldsa87", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_512
    SIGALG("falcon512", 128, oqs_signature_functions),
    SIGALG("p256_falcon512", 128, oqs_signature_functions),
    SIGALG("rsa3072_falcon512", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_512
    SIGALG("falconpadded512", 128, oqs_signature_functions),
    SIGALG("p256_falconpadded512", 128, oqs_signature_functions),
    SIGALG("rsa3072_falconpadded512", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_1024
    SIGALG("falcon1024", 256, oqs_signature_functions),
    SIGALG("p521_falcon1024", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_1024
    SIGALG("falconpadded1024", 256, oqs_signature_functions),
    SIGALG("p521_falconpadded1024", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_1
    SIGALG("mayo1", 128, oqs_signature_functions),
    SIGALG("p256_mayo1", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_2
    SIGALG("mayo2", 128, oqs_signature_functions),
    SIGALG("p256_mayo2", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_3
    SIGALG("mayo3", 192, oqs_signature_functions),
    SIGALG("p384_mayo3", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_5
    SIGALG("mayo5", 256, oqs_signature_functions),
    SIGALG("p521_mayo5", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_cross_rsdp_128_balanced
    SIGALG("crossrsdp128balanced", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc
    SIGALG("ov_is_pkc", 128, oqs_signature_functions),
    SIGALG("p256_ov_is_pkc", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc
    SIGALG("ov_ip_pkc", 128, oqs_signature_functions),
    SIGALG("p256_ov_ip_pkc", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc_skc
    SIGALG("ov_is_pkc_skc", 128, oqs_signature_functions),
    SIGALG("p256_ov_is_pkc_skc", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc_skc
    SIGALG("ov_ip_pkc_skc", 128, oqs_signature_functions),
    SIGALG("p256_ov_ip_pkc_skc", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_K
    SIGALG("snova1k", 128, oqs_signature_functions),
    SIGALG("p256_snova1k", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_B
    SIGALG("snova1b", 128, oqs_signature_functions),
    SIGALG("p256_snova1b", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_S
    SIGALG("snova1s", 128, oqs_signature_functions),
    SIGALG("p256_snova1s", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_K
    SIGALG("snova3k", 192, oqs_signature_functions),
    SIGALG("p384_snova3k", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_B
    SIGALG("snova3b", 192, oqs_signature_functions),
    SIGALG("p384_snova3b", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_S
    SIGALG("snova3s", 192, oqs_signature_functions),
    SIGALG("p384_snova3s", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_K
    SIGALG("snova5k", 256, oqs_signature_functions),
    SIGALG("p521_snova5k", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_B
    SIGALG("snova5b", 256, oqs_signature_functions),
    SIGALG("p521_snova5b", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_S
    SIGALG("snova5s", 256, oqs_signature_functions),
    SIGALG("p521_snova5s", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s
    SIGALG("slhdsasha2128s", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f
    SIGALG("slhdsasha2128f", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s
    SIGALG("slhdsasha2192s", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f
    SIGALG("slhdsasha2192f", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s
    SIGALG("slhdsasha2256s", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f
    SIGALG("slhdsasha2256f", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128s
    SIGALG("slhdsashake128s", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128f
    SIGALG("slhdsashake128f", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192s
    SIGALG("slhdsashake192s", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192f
    SIGALG("slhdsashake192f", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256s
    SIGALG("slhdsashake256s", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256f
    SIGALG("slhdsashake256f", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_fast_ct
    SIGALG("mqom3cat1gf16fastct", 128, oqs_signature_functions),
    SIGALG("p256_mqom3cat1gf16fastct", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_fast_ct
    SIGALG("mqom3cat3gf16fastct", 192, oqs_signature_functions),
    SIGALG("p384_mqom3cat3gf16fastct", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_fast_ct
    SIGALG("mqom3cat5gf16fastct", 256, oqs_signature_functions),
    SIGALG("p521_mqom3cat5gf16fastct", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_128f
    SIGALG("faest128f", 128, oqs_signature_functions),
    SIGALG("p256_faest128f", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_192f
    SIGALG("faest192f", 192, oqs_signature_functions),
    SIGALG("p384_faest192f", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_256f
    SIGALG("faest256f", 256, oqs_signature_functions),
    SIGALG("p521_faest256f", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l1_gf2_fast
    SIGALG("sdith3l1gf2fast", 128, oqs_signature_functions),
    SIGALG("p256_sdith3l1gf2fast", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l3_gf2_fast
    SIGALG("sdith3l3gf2fast", 192, oqs_signature_functions),
    SIGALG("p384_sdith3l3gf2fast", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l5_gf2_fast
    SIGALG("sdith3l5gf2fast", 256, oqs_signature_functions),
    SIGALG("p521_sdith3l5gf2fast", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p324_3
    SIGALG("sqisignp3243", 128, oqs_signature_functions),
    SIGALG("p256_sqisignp3243", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p500_27
    SIGALG("sqisignp50027", 192, oqs_signature_functions),
    SIGALG("p384_sqisignp50027", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p664_17
    SIGALG("sqisignp66417", 256, oqs_signature_functions),
    SIGALG("p521_sqisignp66417", 256, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31L10shake
    SIGALG("qruov1q31l10shake", 128, oqs_signature_functions),
    SIGALG("p256_qruov1q31l10shake", 128, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31L10shake
    SIGALG("qruov3q31l10shake", 192, oqs_signature_functions),
    SIGALG("p384_qruov3q31l10shake", 192, oqs_signature_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31L10shake
    SIGALG("qruov5q31l10shake", 256, oqs_signature_functions),
    SIGALG("p521_qruov5q31l10shake", 256, oqs_signature_functions),
#endif
    ///// OQS_TEMPLATE_FRAGMENT_SIG_FUNCTIONS_END
    {NULL, NULL, NULL}};

static OSSL_ALGORITHM *oqsprovider_asym_kems_rt = NULL;
static const OSSL_ALGORITHM oqsprovider_asym_kems[] = {
///// OQS_TEMPLATE_FRAGMENT_KEM_FUNCTIONS_START
// clang-format off
#ifdef OQS_ENABLE_KEM_efrodokem_640_aes
    KEMBASEALG(efrodo640aes, 128)
    KEMHYBALG(p256_efrodo640aes, 128)
    KEMHYBALG(x25519_efrodo640aes, 128)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_640_shake
    KEMBASEALG(efrodo640shake, 128)
    KEMHYBALG(p256_efrodo640shake, 128)
    KEMHYBALG(x25519_efrodo640shake, 128)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_aes
    KEMBASEALG(efrodo976aes, 192)
    KEMHYBALG(p384_efrodo976aes, 192)
    KEMHYBALG(x448_efrodo976aes, 192)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_shake
    KEMBASEALG(efrodo976shake, 192)
    KEMHYBALG(p384_efrodo976shake, 192)
    KEMHYBALG(x448_efrodo976shake, 192)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_aes
    KEMBASEALG(efrodo1344aes, 256)
    KEMHYBALG(p521_efrodo1344aes, 256)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_shake
    KEMBASEALG(efrodo1344shake, 256)
    KEMHYBALG(p521_efrodo1344shake, 256)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_aes
    KEMBASEALG(frodo640aes, 128)
    KEMHYBALG(p256_frodo640aes, 128)
    KEMHYBALG(x25519_frodo640aes, 128)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_shake
    KEMBASEALG(frodo640shake, 128)
    KEMHYBALG(p256_frodo640shake, 128)
    KEMHYBALG(x25519_frodo640shake, 128)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_aes
    KEMBASEALG(frodo976aes, 192)
    KEMHYBALG(p384_frodo976aes, 192)
    KEMHYBALG(x448_frodo976aes, 192)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_shake
    KEMBASEALG(frodo976shake, 192)
    KEMHYBALG(p384_frodo976shake, 192)
    KEMHYBALG(x448_frodo976shake, 192)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_aes
    KEMBASEALG(frodo1344aes, 256)
    KEMHYBALG(p521_frodo1344aes, 256)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_shake
    KEMBASEALG(frodo1344shake, 256)
    KEMHYBALG(p521_frodo1344shake, 256)
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_512
    KEMBASEALG(mlkem512, 128)
    KEMHYBALG(SecP256r1MLKEM512, 128)
    KEMHYBALG(x25519_mlkem512, 128)
    KEMHYBALG(bp256_mlkem512, 128)
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_768
    KEMBASEALG(mlkem768, 192)
    KEMHYBALG(p384_mlkem768, 192)
    KEMHYBALG(x448_mlkem768, 192)
    KEMHYBALG(bp384_mlkem768, 192)
    KEMHYBALG(X25519MLKEM768, 128)
    KEMHYBALG(SecP256r1MLKEM768, 128)
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_1024
    KEMBASEALG(mlkem1024, 256)
    KEMHYBALG(p521_mlkem1024, 256)
    KEMHYBALG(SecP384r1MLKEM1024, 192)
    KEMHYBALG(bp512_mlkem1024, 256)
#endif
#ifdef OQS_ENABLE_KEM_bike_l1
    KEMBASEALG(bikel1, 128)
    KEMHYBALG(p256_bikel1, 128)
    KEMHYBALG(x25519_bikel1, 128)
#endif
#ifdef OQS_ENABLE_KEM_bike_l3
    KEMBASEALG(bikel3, 192)
    KEMHYBALG(p384_bikel3, 192)
    KEMHYBALG(x448_bikel3, 192)
#endif
#ifdef OQS_ENABLE_KEM_bike_l5
    KEMBASEALG(bikel5, 256)
    KEMHYBALG(p521_bikel5, 256)
#endif
#ifdef OQS_ENABLE_KEM_hqc_1
    KEMBASEALG(hqc1, 128)
    KEMHYBALG(p256_hqc1, 128)
    KEMHYBALG(x25519_hqc1, 128)
#endif
#ifdef OQS_ENABLE_KEM_hqc_3
    KEMBASEALG(hqc3, 192)
    KEMHYBALG(p384_hqc3, 192)
    KEMHYBALG(x448_hqc3, 192)
#endif
#ifdef OQS_ENABLE_KEM_hqc_5
    KEMBASEALG(hqc5, 256)
    KEMHYBALG(p521_hqc5, 256)
#endif
    // clang-format on
    ///// OQS_TEMPLATE_FRAGMENT_KEM_FUNCTIONS_END
    {NULL, NULL, NULL}};

static OSSL_ALGORITHM *oqsprovider_keymgmt_rt = NULL;
static const OSSL_ALGORITHM
    oqsprovider_keymgmt[] =
        {
///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_FUNCTIONS_START
// clang-format off

#ifdef OQS_ENABLE_SIG_ml_dsa_44
    SIGALG("mldsa44", 128, oqs_mldsa44_keymgmt_functions),
    SIGALG("p256_mldsa44", 128, oqs_p256_mldsa44_keymgmt_functions),
    SIGALG("rsa3072_mldsa44", 128, oqs_rsa3072_mldsa44_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_65
    SIGALG("mldsa65", 192, oqs_mldsa65_keymgmt_functions),
    SIGALG("p384_mldsa65", 192, oqs_p384_mldsa65_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_87
    SIGALG("mldsa87", 256, oqs_mldsa87_keymgmt_functions),
    SIGALG("p521_mldsa87", 256, oqs_p521_mldsa87_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_512
    SIGALG("falcon512", 128, oqs_falcon512_keymgmt_functions),
    SIGALG("p256_falcon512", 128, oqs_p256_falcon512_keymgmt_functions),
    SIGALG("rsa3072_falcon512", 128, oqs_rsa3072_falcon512_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_512
    SIGALG("falconpadded512", 128, oqs_falconpadded512_keymgmt_functions),
    SIGALG("p256_falconpadded512", 128, oqs_p256_falconpadded512_keymgmt_functions),
    SIGALG("rsa3072_falconpadded512", 128, oqs_rsa3072_falconpadded512_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_1024
    SIGALG("falcon1024", 256, oqs_falcon1024_keymgmt_functions),
    SIGALG("p521_falcon1024", 256, oqs_p521_falcon1024_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_1024
    SIGALG("falconpadded1024", 256, oqs_falconpadded1024_keymgmt_functions),
    SIGALG("p521_falconpadded1024", 256, oqs_p521_falconpadded1024_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_1
    SIGALG("mayo1", 128, oqs_mayo1_keymgmt_functions),
    SIGALG("p256_mayo1", 128, oqs_p256_mayo1_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_2
    SIGALG("mayo2", 128, oqs_mayo2_keymgmt_functions),
    SIGALG("p256_mayo2", 128, oqs_p256_mayo2_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_3
    SIGALG("mayo3", 192, oqs_mayo3_keymgmt_functions),
    SIGALG("p384_mayo3", 192, oqs_p384_mayo3_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mayo_5
    SIGALG("mayo5", 256, oqs_mayo5_keymgmt_functions),
    SIGALG("p521_mayo5", 256, oqs_p521_mayo5_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_cross_rsdp_128_balanced
    SIGALG("crossrsdp128balanced", 128, oqs_crossrsdp128balanced_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc
    SIGALG("ov_is_pkc", 128, oqs_ov_is_pkc_keymgmt_functions),
    SIGALG("p256_ov_is_pkc", 128, oqs_p256_ov_is_pkc_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc
    SIGALG("ov_ip_pkc", 128, oqs_ov_ip_pkc_keymgmt_functions),
    SIGALG("p256_ov_ip_pkc", 128, oqs_p256_ov_ip_pkc_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc_skc
    SIGALG("ov_is_pkc_skc", 128, oqs_ov_is_pkc_skc_keymgmt_functions),
    SIGALG("p256_ov_is_pkc_skc", 128, oqs_p256_ov_is_pkc_skc_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc_skc
    SIGALG("ov_ip_pkc_skc", 128, oqs_ov_ip_pkc_skc_keymgmt_functions),
    SIGALG("p256_ov_ip_pkc_skc", 128, oqs_p256_ov_ip_pkc_skc_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_K
    SIGALG("snova1k", 128, oqs_snova1k_keymgmt_functions),
    SIGALG("p256_snova1k", 128, oqs_p256_snova1k_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_B
    SIGALG("snova1b", 128, oqs_snova1b_keymgmt_functions),
    SIGALG("p256_snova1b", 128, oqs_p256_snova1b_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_S
    SIGALG("snova1s", 128, oqs_snova1s_keymgmt_functions),
    SIGALG("p256_snova1s", 128, oqs_p256_snova1s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_K
    SIGALG("snova3k", 192, oqs_snova3k_keymgmt_functions),
    SIGALG("p384_snova3k", 192, oqs_p384_snova3k_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_B
    SIGALG("snova3b", 192, oqs_snova3b_keymgmt_functions),
    SIGALG("p384_snova3b", 192, oqs_p384_snova3b_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_S
    SIGALG("snova3s", 192, oqs_snova3s_keymgmt_functions),
    SIGALG("p384_snova3s", 192, oqs_p384_snova3s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_K
    SIGALG("snova5k", 256, oqs_snova5k_keymgmt_functions),
    SIGALG("p521_snova5k", 256, oqs_p521_snova5k_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_B
    SIGALG("snova5b", 256, oqs_snova5b_keymgmt_functions),
    SIGALG("p521_snova5b", 256, oqs_p521_snova5b_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_S
    SIGALG("snova5s", 256, oqs_snova5s_keymgmt_functions),
    SIGALG("p521_snova5s", 256, oqs_p521_snova5s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s
    SIGALG("slhdsasha2128s", 128, oqs_slhdsasha2128s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f
    SIGALG("slhdsasha2128f", 128, oqs_slhdsasha2128f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s
    SIGALG("slhdsasha2192s", 192, oqs_slhdsasha2192s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f
    SIGALG("slhdsasha2192f", 192, oqs_slhdsasha2192f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s
    SIGALG("slhdsasha2256s", 256, oqs_slhdsasha2256s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f
    SIGALG("slhdsasha2256f", 256, oqs_slhdsasha2256f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128s
    SIGALG("slhdsashake128s", 128, oqs_slhdsashake128s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128f
    SIGALG("slhdsashake128f", 128, oqs_slhdsashake128f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192s
    SIGALG("slhdsashake192s", 192, oqs_slhdsashake192s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192f
    SIGALG("slhdsashake192f", 192, oqs_slhdsashake192f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256s
    SIGALG("slhdsashake256s", 256, oqs_slhdsashake256s_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256f
    SIGALG("slhdsashake256f", 256, oqs_slhdsashake256f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_fast_ct
    SIGALG("mqom3cat1gf16fastct", 128, oqs_mqom3cat1gf16fastct_keymgmt_functions),
    SIGALG("p256_mqom3cat1gf16fastct", 128, oqs_p256_mqom3cat1gf16fastct_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_fast_ct
    SIGALG("mqom3cat3gf16fastct", 192, oqs_mqom3cat3gf16fastct_keymgmt_functions),
    SIGALG("p384_mqom3cat3gf16fastct", 192, oqs_p384_mqom3cat3gf16fastct_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_fast_ct
    SIGALG("mqom3cat5gf16fastct", 256, oqs_mqom3cat5gf16fastct_keymgmt_functions),
    SIGALG("p521_mqom3cat5gf16fastct", 256, oqs_p521_mqom3cat5gf16fastct_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_128f
    SIGALG("faest128f", 128, oqs_faest128f_keymgmt_functions),
    SIGALG("p256_faest128f", 128, oqs_p256_faest128f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_192f
    SIGALG("faest192f", 192, oqs_faest192f_keymgmt_functions),
    SIGALG("p384_faest192f", 192, oqs_p384_faest192f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_faest_256f
    SIGALG("faest256f", 256, oqs_faest256f_keymgmt_functions),
    SIGALG("p521_faest256f", 256, oqs_p521_faest256f_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l1_gf2_fast
    SIGALG("sdith3l1gf2fast", 128, oqs_sdith3l1gf2fast_keymgmt_functions),
    SIGALG("p256_sdith3l1gf2fast", 128, oqs_p256_sdith3l1gf2fast_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l3_gf2_fast
    SIGALG("sdith3l3gf2fast", 192, oqs_sdith3l3gf2fast_keymgmt_functions),
    SIGALG("p384_sdith3l3gf2fast", 192, oqs_p384_sdith3l3gf2fast_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sdith_l5_gf2_fast
    SIGALG("sdith3l5gf2fast", 256, oqs_sdith3l5gf2fast_keymgmt_functions),
    SIGALG("p521_sdith3l5gf2fast", 256, oqs_p521_sdith3l5gf2fast_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p324_3
    SIGALG("sqisignp3243", 128, oqs_sqisignp3243_keymgmt_functions),
    SIGALG("p256_sqisignp3243", 128, oqs_p256_sqisignp3243_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p500_27
    SIGALG("sqisignp50027", 192, oqs_sqisignp50027_keymgmt_functions),
    SIGALG("p384_sqisignp50027", 192, oqs_p384_sqisignp50027_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p664_17
    SIGALG("sqisignp66417", 256, oqs_sqisignp66417_keymgmt_functions),
    SIGALG("p521_sqisignp66417", 256, oqs_p521_sqisignp66417_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31L10shake
    SIGALG("qruov1q31l10shake", 128, oqs_qruov1q31l10shake_keymgmt_functions),
    SIGALG("p256_qruov1q31l10shake", 128, oqs_p256_qruov1q31l10shake_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31L10shake
    SIGALG("qruov3q31l10shake", 192, oqs_qruov3q31l10shake_keymgmt_functions),
    SIGALG("p384_qruov3q31l10shake", 192, oqs_p384_qruov3q31l10shake_keymgmt_functions),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31L10shake
    SIGALG("qruov5q31l10shake", 256, oqs_qruov5q31l10shake_keymgmt_functions),
    SIGALG("p521_qruov5q31l10shake", 256, oqs_p521_qruov5q31l10shake_keymgmt_functions),
#endif

#ifdef OQS_ENABLE_KEM_efrodokem_640_aes
    KEMKMALG(efrodo640aes, 128)

    KEMKMHYBALG(p256_efrodo640aes, 128, ecp)

    KEMKMHYBALG(x25519_efrodo640aes, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_640_shake
    KEMKMALG(efrodo640shake, 128)

    KEMKMHYBALG(p256_efrodo640shake, 128, ecp)

    KEMKMHYBALG(x25519_efrodo640shake, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_aes
    KEMKMALG(efrodo976aes, 192)

    KEMKMHYBALG(p384_efrodo976aes, 192, ecp)

    KEMKMHYBALG(x448_efrodo976aes, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_shake
    KEMKMALG(efrodo976shake, 192)

    KEMKMHYBALG(p384_efrodo976shake, 192, ecp)

    KEMKMHYBALG(x448_efrodo976shake, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_aes
    KEMKMALG(efrodo1344aes, 256)

    KEMKMHYBALG(p521_efrodo1344aes, 256, ecp)

#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_shake
    KEMKMALG(efrodo1344shake, 256)

    KEMKMHYBALG(p521_efrodo1344shake, 256, ecp)

#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_aes
    KEMKMALG(frodo640aes, 128)

    KEMKMHYBALG(p256_frodo640aes, 128, ecp)

    KEMKMHYBALG(x25519_frodo640aes, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_shake
    KEMKMALG(frodo640shake, 128)

    KEMKMHYBALG(p256_frodo640shake, 128, ecp)

    KEMKMHYBALG(x25519_frodo640shake, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_aes
    KEMKMALG(frodo976aes, 192)

    KEMKMHYBALG(p384_frodo976aes, 192, ecp)

    KEMKMHYBALG(x448_frodo976aes, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_shake
    KEMKMALG(frodo976shake, 192)

    KEMKMHYBALG(p384_frodo976shake, 192, ecp)

    KEMKMHYBALG(x448_frodo976shake, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_aes
    KEMKMALG(frodo1344aes, 256)

    KEMKMHYBALG(p521_frodo1344aes, 256, ecp)

#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_shake
    KEMKMALG(frodo1344shake, 256)

    KEMKMHYBALG(p521_frodo1344shake, 256, ecp)

#endif
#ifdef OQS_ENABLE_KEM_ml_kem_512
    KEMKMALG(mlkem512, 128)

    KEMKMHYBALG(SecP256r1MLKEM512, 128, ecp)

    KEMKMHYBALG(x25519_mlkem512, 128, ecx)
    KEMKMHYBALG(bp256_mlkem512, 128, ecbp)

#endif
#ifdef OQS_ENABLE_KEM_ml_kem_768
    KEMKMALG(mlkem768, 192)

    KEMKMHYBALG(p384_mlkem768, 192, ecp)

    KEMKMHYBALG(x448_mlkem768, 192, ecx)
    KEMKMHYBALG(bp384_mlkem768, 192, ecbp)

    KEMKMHYBALG(X25519MLKEM768, 128, ecx)
    KEMKMHYBALG(SecP256r1MLKEM768, 128, ecp)

#endif
#ifdef OQS_ENABLE_KEM_ml_kem_1024
    KEMKMALG(mlkem1024, 256)

    KEMKMHYBALG(p521_mlkem1024, 256, ecp)

    KEMKMHYBALG(SecP384r1MLKEM1024, 192, ecp)

    KEMKMHYBALG(bp512_mlkem1024, 256, ecbp)

#endif
#ifdef OQS_ENABLE_KEM_bike_l1
    KEMKMALG(bikel1, 128)

    KEMKMHYBALG(p256_bikel1, 128, ecp)

    KEMKMHYBALG(x25519_bikel1, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_bike_l3
    KEMKMALG(bikel3, 192)

    KEMKMHYBALG(p384_bikel3, 192, ecp)

    KEMKMHYBALG(x448_bikel3, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_bike_l5
    KEMKMALG(bikel5, 256)

    KEMKMHYBALG(p521_bikel5, 256, ecp)

#endif
#ifdef OQS_ENABLE_KEM_hqc_1
    KEMKMALG(hqc1, 128)

    KEMKMHYBALG(p256_hqc1, 128, ecp)

    KEMKMHYBALG(x25519_hqc1, 128, ecx)
#endif
#ifdef OQS_ENABLE_KEM_hqc_3
    KEMKMALG(hqc3, 192)

    KEMKMHYBALG(p384_hqc3, 192, ecp)

    KEMKMHYBALG(x448_hqc3, 192, ecx)
#endif
#ifdef OQS_ENABLE_KEM_hqc_5
    KEMKMALG(hqc5, 256)

    KEMKMHYBALG(p521_hqc5, 256, ecp)

#endif
            // clang-format on
            ///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_FUNCTIONS_END
            {NULL, NULL, NULL}};

static OSSL_ALGORITHM *oqsprovider_encoder_rt = NULL;
static const OSSL_ALGORITHM oqsprovider_encoder[] = {
#define ENCODER_PROVIDER "oqsprovider"
#include "oqsencoders.inc"
    {NULL, NULL, NULL}
#undef ENCODER_PROVIDER
};

static OSSL_ALGORITHM *oqsprovider_decoder_rt = NULL;
static const OSSL_ALGORITHM oqsprovider_decoder[] = {
#define DECODER_PROVIDER "oqsprovider"
#include "oqsdecoders.inc"
    {NULL, NULL, NULL}
#undef DECODER_PROVIDER
};

static const OSSL_PARAM *oqsprovider_gettable_params(void *provctx) {
    return oqsprovider_param_types;
}

#define OQS_PROVIDER_BASE_BUILD_INFO_STR                                       \
    "OQS Provider v." OQS_PROVIDER_VERSION_STR OQS_PROVIDER_COMMIT             \
    " based on liboqs v." OQS_VERSION_TEXT

#ifdef QSC_ENCODING_VERSION_STRING
#define OQS_PROVIDER_BUILD_INFO_STR                                            \
    OQS_PROVIDER_BASE_BUILD_INFO_STR                                           \
    " using qsc-key-encoder v." QSC_ENCODING_VERSION_STRING
#else
#define OQS_PROVIDER_BUILD_INFO_STR OQS_PROVIDER_BASE_BUILD_INFO_STR
#endif

static int oqsprovider_get_params(void *provctx, OSSL_PARAM params[]) {
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "OpenSSL OQS Provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, OQS_PROVIDER_VERSION_STR))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, OQS_PROVIDER_BUILD_INFO_STR))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1)) // provider is always running
        return 0;
    // not passing in params to respond to is no error; response is empty then
    return 1;
}

int cnt_rt_disabled(const OSSL_ALGORITHM orig[], int len) {
    int dcnt = 0;

    for (int i = 0; i < len - 1; i++)
        if (sk_OPENSSL_STRING_find(rt_disabled_algs,
                                   (char *)orig[i].algorithm_names) >= 0)
            dcnt++;
    return dcnt;
}

#define FILTERED_ALGS(algs)                                                    \
    if (!rt_algo_filter_enabled) {                                             \
        CRYPTO_THREAD_unlock(rt_lock);                                         \
        return algs;                                                           \
    }                                                                          \
    d_algs = cnt_rt_disabled(algs, OSSL_NELEM(algs));                          \
    if (algs##_rt == NULL) {                                                   \
        algs##_rt = OPENSSL_malloc(sizeof(OSSL_ALGORITHM) *                    \
                                   (OSSL_NELEM(algs) - d_algs));               \
        if (algs##_rt == NULL) {                                               \
            CRYPTO_THREAD_unlock(rt_lock);                                     \
            return NULL;                                                       \
        }                                                                      \
        n_cnt = 0;                                                             \
        for (int i = 0; i < OSSL_NELEM(algs); i++) {                           \
            if (sk_OPENSSL_STRING_find(rt_disabled_algs,                       \
                                       (char *)algs[i].algorithm_names) < 0) { \
                *(algs##_rt + n_cnt) = algs[i];                                \
                n_cnt++;                                                       \
            }                                                                  \
        }                                                                      \
    }                                                                          \
    CRYPTO_THREAD_unlock(rt_lock);                                             \
    return algs##_rt

static const OSSL_ALGORITHM *oqsprovider_query(void *provctx, int operation_id,
                                               int *no_cache) {
    int d_algs, n_cnt;

    if (!CRYPTO_THREAD_write_lock(rt_lock))
        return NULL;
    /* No provider-dependent algorithm cede logic is implemented: algorithms
     * are disabled by OpenSSL version only. Thus provider load order is no
     * problem and caching does not have to be turned off. See
     * https://github.com/open-quantum-safe/oqs-provider/issues/871#issuecomment-6833196788
     */
    *no_cache = 0;

    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        FILTERED_ALGS(oqsprovider_signatures);
    case OSSL_OP_KEM:
        FILTERED_ALGS(oqsprovider_asym_kems);
    case OSSL_OP_KEYMGMT:
        FILTERED_ALGS(oqsprovider_keymgmt);
    case OSSL_OP_ENCODER:
        FILTERED_ALGS(oqsprovider_encoder);
    case OSSL_OP_DECODER:
        FILTERED_ALGS(oqsprovider_decoder);
    default:
        if (getenv("OQSPROV"))
            fprintf(stderr,
                    "Unknown operation %d requested from OQS provider\n",
                    operation_id);
    }
    CRYPTO_THREAD_unlock(rt_lock);
    return NULL;
}

/* Other library contexts may still have the provider loaded: the state they
 * share is released by the last instance to go.
 */
static void rt_unload(void) {
    if (!CRYPTO_THREAD_write_lock(rt_lock))
        return;
    if (--rt_loaded == 0) {
        OPENSSL_free(oqsprovider_signatures_rt);
        oqsprovider_signatures_rt = NULL;
        OPENSSL_free(oqsprovider_asym_kems_rt);
        oqsprovider_asym_kems_rt = NULL;
        OPENSSL_free(oqsprovider_keymgmt_rt);
        oqsprovider_keymgmt_rt = NULL;
        OPENSSL_free(oqsprovider_encoder_rt);
        oqsprovider_encoder_rt = NULL;
        OPENSSL_free(oqsprovider_decoder_rt);
        oqsprovider_decoder_rt = NULL;
        sk_OPENSSL_STRING_free(rt_disabled_algs);
        rt_disabled_algs = NULL;
        OQS_destroy();
    }
    CRYPTO_THREAD_unlock(rt_lock);
}

static void oqsprovider_teardown(void *provctx) {
    oqsx_freeprovctx((PROV_OQS_CTX *)provctx);
    rt_unload();
}

/* Functions we provide to the core */
static const OSSL_DISPATCH oqsprovider_dispatch_table[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))oqsprovider_teardown},
    {OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
     (void (*)(void))oqsprovider_gettable_params},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))oqsprovider_get_params},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))oqsprovider_query},
    {OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
     (void (*)(void))oqs_provider_get_capabilities},
    {0, NULL}};

#ifdef OQS_PROVIDER_STATIC
#define OQS_PROVIDER_ENTRYPOINT_NAME oqs_provider_init
#else
#define OQS_PROVIDER_ENTRYPOINT_NAME OSSL_provider_init
#endif // ifdef OQS_PROVIDER_STATIC

static int algname_strcmp(const char *const *a, const char *const *b) {
    return strcmp(*a, *b);
}

static int oqs_osslcore_version_at_least(unsigned int osslversion[3],
                                         unsigned int min_major,
                                         unsigned int min_minor,
                                         unsigned int min_patch) {
    if (osslversion[0] != min_major)
        return osslversion[0] > min_major;
    if (osslversion[1] != min_minor)
        return osslversion[1] > min_minor;
    return osslversion[2] >= min_patch;
}

static int oqs_oid_registered(const char *oid, const char *sn) {
    int nid = OBJ_txt2nid(oid);

    return nid != NID_undef && OBJ_sn2nid(sn) == nid;
}

#if !defined(OQS_PROVIDER_STATIC) && !defined(_WIN32)
/*
 * The provider entrypoint is the only symbol that must to be exported, all
 * others are internal implementation details that need to remain hidden.
 * Windows has hidden symbols by default, exports are defined in oqsprov.def.
 */
__attribute__((visibility("default")))
#endif /* !OQS_PROVIDER_STATIC && !_WIN32 */
int OQS_PROVIDER_ENTRYPOINT_NAME(const OSSL_CORE_HANDLE *handle,
                                 const OSSL_DISPATCH *in,
                                 const OSSL_DISPATCH **out, void **provctx) {
    const OSSL_DISPATCH *orig_in = in;
    OSSL_FUNC_core_obj_create_fn *c_obj_create = NULL;

    OSSL_FUNC_core_obj_add_sigid_fn *c_obj_add_sigid = NULL;
    BIO_METHOD *corebiometh;
    OSSL_LIB_CTX *libctx = NULL;
    int i, rc = 0, patched, counted = 0, nid, nid_ok;
    STACK_OF(OPENSSL_STRING) *disabled = NULL, *failed = NULL;
    char *opensslv;
    unsigned int coreversion[3];
    const char *ossl_versionp = NULL;
    OSSL_PARAM version_request[] = {{"openssl-version", OSSL_PARAM_UTF8_PTR,
                                     &opensslv, sizeof(&opensslv), 0},
                                    {NULL, 0, NULL, 0, 0}};

    OQS_init();

    if (!oqs_prov_bio_from_dispatch(in))
        goto end_init;

    if (!CRYPTO_THREAD_run_once(&rt_lock_init, create_rt_lock) ||
        rt_lock == NULL)
        goto end_init;

    if (!CRYPTO_THREAD_write_lock(rt_lock))
        goto end_init;
    rt_loaded++;
    counted = 1;
    patched = oqs_patch_codepoints() && oqs_patch_oids();
    CRYPTO_THREAD_unlock(rt_lock);
    if (!patched)
        goto end_init;

    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_GETTABLE_PARAMS:
            c_gettable_params = OSSL_FUNC_core_gettable_params(in);
            break;
        case OSSL_FUNC_CORE_GET_PARAMS:
            c_get_params = OSSL_FUNC_core_get_params(in);
            break;
        case OSSL_FUNC_CORE_OBJ_CREATE:
            c_obj_create = OSSL_FUNC_core_obj_create(in);
            break;
        case OSSL_FUNC_CORE_OBJ_ADD_SIGID:
            c_obj_add_sigid = OSSL_FUNC_core_obj_add_sigid(in);
            break;
        /* Just ignore anything we don't understand */
        default:
            break;
        }
    }

    // we need these functions:
    if (c_obj_create == NULL || c_obj_add_sigid == NULL || c_get_params == NULL)
        goto end_init;

    // we need to know the version of the calling core to activate
    // suitable bug workarounds
    if (c_get_params(handle, version_request)) {
        ossl_versionp = *(void **)version_request[0].data;
    }
    // make sure we get a correctly parseable version string
    if (ossl_versionp == NULL ||
        sscanf(ossl_versionp, "%u.%u.%u", &coreversion[0], &coreversion[1],
               &coreversion[2]) != 3)
        goto end_init;

    if (!CRYPTO_THREAD_write_lock(rt_lock))
        goto end_init;

    /* every load builds the same list, so start it afresh */
    if (rt_disabled_algs == NULL)
        rt_disabled_algs = sk_OPENSSL_STRING_new(algname_strcmp);
    else
        sk_OPENSSL_STRING_zero(rt_disabled_algs);
    if (rt_disabled_algs == NULL) {
        CRYPTO_THREAD_unlock(rt_lock);
        goto end_init;
    }

    /* Standardized PQ implementation in OpenSSL 3.5 is _much_ more developed
     * than this code; disable oqsprovider's versions before OID/sigid
     * registration so they don't appear in OpenSSL's algorithm discovery table.
     */

    ///// OQS_TEMPLATE_FRAGMENT_DISABLE_OSSL_ALGS_START

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mldsa44");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mldsa65");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mldsa87");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2128s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2128f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2192s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2192f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2256s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsasha2256f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake128s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake128f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake192s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake192f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake256s");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "slhdsashake256f");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mlkem512");
    }

    if (oqs_osslcore_version_at_least(coreversion, 4, 0, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "SecP256r1MLKEM512");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mlkem768");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "X25519MLKEM768");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "SecP256r1MLKEM768");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "mlkem1024");
    }

    if (oqs_osslcore_version_at_least(coreversion, 3, 5, 0)) {
        rt_algo_filter_enabled = 1;
        sk_OPENSSL_STRING_push(rt_disabled_algs, "SecP384r1MLKEM1024");
    }

    ///// OQS_TEMPLATE_FRAGMENT_DISABLE_OSSL_ALGS_END

    /* User-level hybrid alg withdrawal via env var */
    if (getenv("OQS_CEDE_HYBRIDS") != NULL) {
        static const char *const hybrid_prefixes[] = {
            "p256_",  "p384_",  "p521_",  "x25519_", "x448_",
            "bp256_", "bp384_", "bp512_", "rsa3072_"};
        const OSSL_ALGORITHM *const complete_alg_list[] = {
            oqsprovider_signatures, oqsprovider_asym_kems};
        size_t li, pi;

        for (li = 0; li < OSSL_NELEM(complete_alg_list); li++) {
            const OSSL_ALGORITHM *alg;

            for (alg = complete_alg_list[li]; alg->algorithm_names != NULL;
                 alg++) {
                const char *name = alg->algorithm_names;
                int is_hybrid = 0;

                for (pi = 0; pi < OSSL_NELEM(hybrid_prefixes); pi++)
                    if (strncmp(name, hybrid_prefixes[pi],
                                strlen(hybrid_prefixes[pi])) == 0) {
                        is_hybrid = 1;
                        break;
                    }
                /* standardised MLX-style hybrids: no classical prefix, but the
                 * upper-case "MLKEM" token no standalone algorithm uses. */
                if (!is_hybrid && strstr(name, "MLKEM") != NULL)
                    is_hybrid = 1;

                if (is_hybrid && sk_OPENSSL_STRING_find(rt_disabled_algs,
                                                        (char *)name) < 0) {
                    rt_algo_filter_enabled = 1;
                    sk_OPENSSL_STRING_push(rt_disabled_algs, (char *)name);
                }
            }
        }
    }

    /* Registering an OID can make the core load its configuration, which may
     * load this provider again on the same thread. rt_lock is not recursive,
     * so work from a private copy of the list and never hold the lock across
     * a call into the core.
     */
    disabled = sk_OPENSSL_STRING_dup(rt_disabled_algs);
    CRYPTO_THREAD_unlock(rt_lock);
    failed = sk_OPENSSL_STRING_new_null();
    if (disabled == NULL || failed == NULL)
        goto end_init;

    // insert all OIDs to the global objects list
    for (i = 0; i < OQS_OID_CNT; i += 2) {
        int id_ok = 1;

        if (oqs_oid_alg_list[i] == NULL) {
            OQS_PROV_PRINTF2("OQS PROV: Warning: No OID registered for %s\n",
                             oqs_oid_alg_list[i + 1]);
        } else {
            // Skip OID/sigid registration for version-disabled algorithms
            if (sk_OPENSSL_STRING_find(disabled,
                                       (char *)oqs_oid_alg_list[i + 1]) >= 0)
                goto end_for;
            /* Registration also fails if the OID has been created in the
             * meantime by another thread or library, in which case the NID is
             * usable all the same, see
             * https://github.com/open-quantum-safe/oqs-provider/issues/272
             */
            ERR_set_mark();
            if (!c_obj_create(handle, oqs_oid_alg_list[i],
                              oqs_oid_alg_list[i + 1],
                              oqs_oid_alg_list[i + 1]) &&
                !oqs_oid_registered(oqs_oid_alg_list[i],
                                    oqs_oid_alg_list[i + 1])) {
                ERR_clear_last_mark();
                OQS_PROV_PRINTF2("error registering NID for %s\n",
                                 oqs_oid_alg_list[i + 1]);
                id_ok = 0;
                goto end_for;
            }
            ERR_pop_to_mark();

            /* create object (NID) again to avoid setup corner case problems
             * see https://github.com/openssl/openssl/discussions/21903
             * Not testing for errors is intentional.
             * At least one core version hangs up; so don't do this there:
             */
            if (strcmp("3.1.0", ossl_versionp)) {
                ERR_set_mark();
                OBJ_create(oqs_oid_alg_list[i], oqs_oid_alg_list[i + 1],
                           oqs_oid_alg_list[i + 1]);
                ERR_pop_to_mark();
            }

            nid = OBJ_sn2nid(oqs_oid_alg_list[i + 1]);
            if (!CRYPTO_THREAD_write_lock(rt_lock))
                goto end_init;
            nid_ok = oqs_set_nid((char *)oqs_oid_alg_list[i + 1], nid);
            CRYPTO_THREAD_unlock(rt_lock);
            if (!nid_ok) {
                ERR_raise(ERR_LIB_USER, OQSPROV_R_OBJ_CREATE_ERR);
                goto end_init;
            }

            if (!c_obj_add_sigid(handle, oqs_oid_alg_list[i + 1], "",
                                 oqs_oid_alg_list[i + 1])) {
                OQS_PROV_PRINTF2("error registering %s with no hash\n",
                                 oqs_oid_alg_list[i + 1]);
                id_ok = 0;
                goto end_for;
            }

            if (OBJ_sn2nid(oqs_oid_alg_list[i + 1]) != 0) {
                OQS_PROV_PRINTF3(
                    "OQS PROV: successfully registered %s with NID %d\n",
                    oqs_oid_alg_list[i + 1],
                    OBJ_sn2nid(oqs_oid_alg_list[i + 1]));
            } else {
                fprintf(stderr,
                        "OQS PROV: Impossible error: NID unregistered "
                        "for %s.\n",
                        oqs_oid_alg_list[i + 1]);
                ERR_raise(ERR_LIB_USER, OQSPROV_R_OBJ_CREATE_ERR);
                goto end_init;
            }
        end_for:
            if (!id_ok && !sk_OPENSSL_STRING_push(
                              failed, (char *)(oqs_oid_alg_list[i + 1])))
                goto end_init;
        }
    }

    if (!CRYPTO_THREAD_write_lock(rt_lock))
        goto end_init;
    for (i = 0; i < sk_OPENSSL_STRING_num(failed); i++)
        sk_OPENSSL_STRING_push(rt_disabled_algs,
                               sk_OPENSSL_STRING_value(failed, i));
    // OpenSSL 3.4.0 onwards includes sign/verify message API
    if (oqs_osslcore_version_at_least(coreversion, 3, 4, 0)) {
        oqs_sig_activate_message_api();
    }
    CRYPTO_THREAD_unlock(rt_lock);

    // output disabled algs:
    /*
    fprintf(stderr, "disabled algs: %p (cnt: %d)\n", rt_disabled_algs,
    sk_OPENSSL_STRING_num(rt_disabled_algs));
    for (int i = 0; i < sk_OPENSSL_STRING_num(rt_disabled_algs); ++i) {
      fprintf(stderr, "Disabled alg #%d: %s in OpenSSL version %s\n", i,
    sk_OPENSSL_STRING_value(rt_disabled_algs, i), ossl_versionp);
    }
    */

    // if libctx not yet existing, create a new one
    if (((corebiometh = oqs_bio_prov_init_bio_method()) == NULL) ||
        ((libctx = OSSL_LIB_CTX_new_child(handle, orig_in)) == NULL) ||
        ((*provctx = oqsx_newprovctx(libctx, handle, corebiometh)) == NULL)) {
        OQS_PROV_PRINTF("OQS PROV: error creating new provider context\n");
        ERR_raise(ERR_LIB_USER, OQSPROV_R_LIB_CREATE_ERR);
        goto end_init;
    }

    *out = oqsprovider_dispatch_table;

    // finally, warn if neither default nor fips provider are present:
    if (!OSSL_PROVIDER_available(libctx, "default") &&
        !OSSL_PROVIDER_available(libctx, "fips")) {
        OQS_PROV_PRINTF(
            "OQS PROV: Default and FIPS provider not available. Errors "
            "may result.\n");
    } else {
        OQS_PROV_PRINTF("OQS PROV: Default or FIPS provider available.\n");
    }
    rc = 1;

end_init:
    sk_OPENSSL_STRING_free(disabled);
    sk_OPENSSL_STRING_free(failed);
    if (!rc) {
        if (ossl_versionp) {
            OQS_PROV_PRINTF2(
                "oqsprovider init failed for OpenSSL core version %s\n",
                ossl_versionp);
        } else
            OQS_PROV_PRINTF("oqsprovider init failed for OpenSSL\n");
        if (libctx)
            OSSL_LIB_CTX_free(libctx);
        if (provctx && *provctx) {
            oqsprovider_teardown(*provctx);
            *provctx = NULL;
        } else if (counted) {
            rt_unload();
        }
    }
    return rc;
}
