// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * OQS OpenSSL 3 provider
 *
 * Code strongly inspired by OpenSSL ecx key management.
 *
 * ToDo: More testing in non-KEM cases
 */

#include <assert.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <string.h>

#include "openssl/param_build.h"
#include "oqs_prov.h"

// stolen from openssl/crypto/param_build_set.c as
// ossl_param_build_set_octet_string not public API:

int oqsx_param_build_set_octet_string(OSSL_PARAM_BLD *bld, OSSL_PARAM *p,
                                      const char *key,
                                      const unsigned char *data,
                                      size_t data_len) {
    if (bld != NULL)
        return OSSL_PARAM_BLD_push_octet_string(bld, key, data, data_len);

    p = OSSL_PARAM_locate(p, key);
    if (p != NULL)
        return OSSL_PARAM_set_octet_string(p, data, data_len);
    return 1;
}

#ifdef NDEBUG
#define OQS_KM_PRINTF(a)
#define OQS_KM_PRINTF2(a, b)
#define OQS_KM_PRINTF3(a, b, c)
#else
#define OQS_KM_PRINTF(a)                                                       \
    if (getenv("OQSKM"))                                                       \
    fprintf(stderr, a)
#define OQS_KM_PRINTF2(a, b)                                                   \
    if (getenv("OQSKM"))                                                       \
    fprintf(stderr, a, b)
#define OQS_KM_PRINTF3(a, b, c)                                                \
    if (getenv("OQSKM"))                                                       \
    fprintf(stderr, a, b, c)
#endif // NDEBUG

// our own error codes:
#define OQSPROV_UNEXPECTED_NULL 1

static OSSL_FUNC_keymgmt_gen_cleanup_fn oqsx_gen_cleanup;
static OSSL_FUNC_keymgmt_load_fn oqsx_load;
static OSSL_FUNC_keymgmt_get_params_fn oqsx_get_params;
static OSSL_FUNC_keymgmt_gettable_params_fn oqs_gettable_params;
static OSSL_FUNC_keymgmt_set_params_fn oqsx_set_params;
static OSSL_FUNC_keymgmt_settable_params_fn oqsx_settable_params;
static OSSL_FUNC_keymgmt_has_fn oqsx_has;
static OSSL_FUNC_keymgmt_match_fn oqsx_match;
static OSSL_FUNC_keymgmt_import_fn oqsx_import;
static OSSL_FUNC_keymgmt_import_types_fn oqs_imexport_types;
static OSSL_FUNC_keymgmt_export_fn oqsx_export;
static OSSL_FUNC_keymgmt_export_types_fn oqs_imexport_types;

struct oqsx_gen_ctx {
    OSSL_LIB_CTX *libctx;
    char *propq;
    char *oqs_name;
    char *tls_name;
    int primitive;
    int selection;
    int bit_security;
    int alg_idx;
    int reverse_share;
};

static int oqsx_has(const void *keydata, int selection) {
    const OQSX_KEY *key = keydata;
    int ok = 0;

    OQS_KM_PRINTF("OQSKEYMGMT: has called\n");
    if (key != NULL) {
        /*
         * OQSX keys always have all the parameters they need (i.e. none).
         * Therefore we always return with 1, if asked about parameters.
         */
        ok = 1;

        if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
            ok = ok && key->pubkey != NULL;

        if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
            ok = ok && key->privkey != NULL;
    }
    if (!ok)
        OQS_KM_PRINTF2("OQSKM: has returning FALSE on selection %2x\n",
                       selection);
    return ok;
}

/* Sets the index of the key components in a comp_privkey or comp_pubkey array
 */
static void oqsx_comp_set_idx(const OQSX_KEY *key, int *idx_classic,
                              int *idx_pq) {
    int reverse_share = (key->keytype == KEY_TYPE_ECP_HYB_KEM ||
                         key->keytype == KEY_TYPE_ECBP_HYB_KEM ||
                         key->keytype == KEY_TYPE_ECX_HYB_KEM) &&
                        key->reverse_share;

    if (reverse_share) {
        if (idx_classic)
            *idx_classic = key->numkeys - 1;
        if (idx_pq)
            *idx_pq = 0;
    } else {
        if (idx_classic)
            *idx_classic = 0;
        if (idx_pq)
            *idx_pq = key->numkeys - 1;
    }
}

/*
 * Key matching has a problem in OQS world: OpenSSL assumes all keys to (also)
 * contain public key material
 * (https://www.openssl.org/docs/manmaster/man3/EVP_PKEY_eq.html). This is not
 * the case with decoded private keys: Not all algorithms permit re-creating
 * public key material from private keys
 * (https://github.com/PQClean/PQClean/issues/415#issuecomment-910377682). Thus
 * we implement the following logic: 1) Private keys are matched binary if
 * available in both keys; only one key having private key material will be
 * considered a mismatch 2) Public keys are matched binary if available in both
 * keys; only one key having public key material will NOT be considered a
 * mismatch if both private keys are present and match: The latter logic will
 *    only be triggered if domain parameter matching is requested to
 * distinguish between a pure-play public key match/test and one checking
 * OpenSSL-type "EVP-PKEY-equality". This is possible as domain parameters
 * don't really play a role in OQS, so we consider them as a proxy for private
 * key matching.
 */

static int oqsx_match(const void *keydata1, const void *keydata2,
                      int selection) {
    const OQSX_KEY *key1 = keydata1;
    const OQSX_KEY *key2 = keydata2;
    int ok = 1;

    OQS_KM_PRINTF3("OQSKEYMGMT: match called for %p and %p\n", keydata1,
                   keydata2);
    OQS_KM_PRINTF2("OQSKEYMGMT: match called for selection %d\n", selection);

    if (key1 == NULL || key2 == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }

#ifdef NOPUBKEY_IN_PRIVKEY
    /* Now this is a "leap of faith" logic: If a public-only PKEY and a
     * private-only PKEY are tested for equality we cannot do anything other
     * than saying OK (as per
     * https://github.com/PQClean/PQClean/issues/415#issuecomment-910377682) if
     * at least the key type name matches. Potential actual key mismatches will
     * only be discovered later.
     */
    if (((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) &&
        ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)) {
        if ((key1->privkey == NULL && key2->pubkey == NULL) ||
            (key1->pubkey == NULL && key2->privkey == NULL) ||
            ((key1->tls_name != NULL && key2->tls_name != NULL) &&
             !strcmp(key1->tls_name, key2->tls_name))) {
            OQS_KM_PRINTF("OQSKEYMGMT: leap-of-faith match\n");
            return 1;
        }
    }
#endif

    if (((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) &&
        ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)) {
        if ((key1->privkey == NULL && key2->privkey != NULL) ||
            (key1->privkey != NULL && key2->privkey == NULL) ||
            ((key1->tls_name != NULL && key2->tls_name != NULL) &&
             strcmp(key1->tls_name, key2->tls_name))) {
            ok = 0;
        } else {
            ok = ((key1->privkey == NULL && key2->privkey == NULL) ||
                  ((key1->privkey != NULL) &&
                   CRYPTO_memcmp(key1->privkey, key2->privkey,
                                 key1->privkeylen) == 0));
        }
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if ((key1->pubkey == NULL && key2->pubkey != NULL) ||
            (key1->pubkey != NULL && key2->pubkey == NULL) ||
            ((key1->tls_name != NULL && key2->tls_name != NULL) &&
             strcmp(key1->tls_name, key2->tls_name))) {
            // special case now: If domain parameter matching
            // requested, consider private key match sufficient:
            ok = ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) &&
                 (key1->privkey != NULL && key2->privkey != NULL) &&
                 (CRYPTO_memcmp(key1->privkey, key2->privkey,
                                key1->privkeylen) == 0);
        } else {
            ok = ok && ((key1->pubkey == NULL && key2->pubkey == NULL) ||
                        ((key1->pubkey != NULL) &&
                         CRYPTO_memcmp(key1->pubkey, key2->pubkey,
                                       key1->pubkeylen) == 0));
        }
    }
    if (!ok)
        OQS_KM_PRINTF("OQSKEYMGMT: match failed!\n");
    return ok;
}

static int oqsx_import(void *keydata, int selection,
                       const OSSL_PARAM params[]) {
    OQSX_KEY *key = keydata;
    int ok = 0, include_private;

    OQS_KM_PRINTF("OQSKEYMGMT: import called \n");
    if (key == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_UNEXPECTED_NULL);
        return ok;
    }

    include_private = ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);
    if (((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) &&
        (oqsx_key_fromdata(key, params, include_private)))
        ok = 1;
    return ok;
}

int oqsx_key_to_params(const OQSX_KEY *key, OSSL_PARAM_BLD *tmpl,
                       OSSL_PARAM params[], int include_private) {
    int ret = 0;

    if (key == NULL)
        return 0;

    if (key->pubkey != NULL) {
        OSSL_PARAM *p = NULL;

        if (tmpl == NULL) {
            p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
        }

        if (p != NULL || tmpl != NULL) {
            if (key->pubkeylen == 0 || !oqsx_param_build_set_octet_string(
                                           tmpl, p, OSSL_PKEY_PARAM_PUB_KEY,
                                           key->pubkey, key->pubkeylen))
                goto err;
        }
    }
    if (key->privkey != NULL && include_private) {
        OSSL_PARAM *p = NULL;

        /*
         * Key import/export should never leak the bit length of the secret
         * scalar in the key. Conceptually. OQS is not production strength
         * so does not care. TBD.
         *
         */

        if (tmpl == NULL) {
            p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
        }

        if (p != NULL || tmpl != NULL) {
            if (key->privkeylen == 0 || !oqsx_param_build_set_octet_string(
                                            tmpl, p, OSSL_PKEY_PARAM_PRIV_KEY,
                                            key->privkey, key->privkeylen))
                goto err;
        }
    }
    // not passing in params to respond to is no error; the response is empty
    ret = 1;
err:
    return ret;
}

static int oqsx_export(void *keydata, int selection, OSSL_CALLBACK *param_cb,
                       void *cbarg) {
    OQSX_KEY *key = keydata;
    OSSL_PARAM_BLD *tmpl;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM *p;
    int ok = 1;

    OQS_KM_PRINTF("OQSKEYMGMT: export called\n");

    /*
     * In this implementation, only public and private keys can be exported,
     * nothing else
     */
    if (key == NULL || param_cb == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_UNEXPECTED_NULL);
        return 0;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        int include_private =
            selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY ? 1 : 0;

        ok = ok && oqsx_key_to_params(key, tmpl, NULL, include_private);
    }

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL) {
        ok = 0;
        goto err;
    }

    ok = ok & param_cb(params, cbarg);
    /*
     * OSSL_PARAM_BLD_to_param() puts the private key copy on the secure heap
     * only if the key buffer is there (secure heap initialised), and
     * OSSL_PARAM_free() wipes only such a block. Wipe the copy first.
     */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (p != NULL && p->data != NULL)
        OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    return ok;
}

#define OQS_HYBRID_KEY_TYPES()                                                 \
    OSSL_PARAM_octet_string(OQS_HYBRID_PKEY_PARAM_CLASSICAL_PUB_KEY, NULL, 0), \
        OSSL_PARAM_octet_string(OQS_HYBRID_PKEY_PARAM_CLASSICAL_PRIV_KEY,      \
                                NULL, 0),                                      \
        OSSL_PARAM_octet_string(OQS_HYBRID_PKEY_PARAM_PQ_PUB_KEY, NULL, 0),    \
        OSSL_PARAM_octet_string(OQS_HYBRID_PKEY_PARAM_PQ_PRIV_KEY, NULL, 0)

#define OQS_KEY_TYPES()                                                        \
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),                 \
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),            \
        OQS_HYBRID_KEY_TYPES()

static const OSSL_PARAM oqsx_key_types[] = {OQS_KEY_TYPES(), OSSL_PARAM_END};
static const OSSL_PARAM *oqs_imexport_types(int selection) {
    OQS_KM_PRINTF("OQSKEYMGMT: imexport called\n");
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)
        return oqsx_key_types;
    return NULL;
}

// Tells if a key (SIG, KEM, ECP_HYB_KEM, ECBP_HYB_KEM, ECX_HYB_KEM or HYB_SIG)
// is using hybrid algorithm.
//
// Returns 1 if hybrid, else 0.
static int oqsx_key_is_hybrid(const OQSX_KEY *oqsxk) {
    if ((oqsxk->keytype == KEY_TYPE_ECP_HYB_KEM ||
         oqsxk->keytype == KEY_TYPE_ECBP_HYB_KEM ||
         oqsxk->keytype == KEY_TYPE_ECX_HYB_KEM ||
         oqsxk->keytype == KEY_TYPE_HYB_SIG) &&
        oqsxk->numkeys == 2 && oqsxk->classical_pkey != NULL) {
        OQS_KM_PRINTF("OQSKEYMGMT: key is hybrid\n");
        return 1;
    }
    return 0;
}

// Gets the classical params of an hybrid key.

// Gets hybrid params.
//
// Returns 0 on success.
static int oqsx_get_hybrid_params(OQSX_KEY *key, OSSL_PARAM params[]) {
    OSSL_PARAM *p;
    const void *classical_pubkey = NULL;
    const void *classical_privkey = NULL;
    const void *pq_pubkey = NULL;
    const void *pq_privkey = NULL;
    uint32_t classical_pubkey_len = 0;
    uint32_t classical_privkey_len = 0;
    size_t pq_pubkey_len = 0;
    size_t pq_privkey_len = 0;
    int idx_classic, idx_pq;

    if (oqsx_key_is_hybrid(key) != 1)
        return 0;

    if (key->numkeys != 2) {
        OQS_KM_PRINTF2("OQSKEYMGMT: key is hybrid but key->numkeys = %zu\n",
                       key->numkeys);
        ERR_raise(ERR_LIB_PROV, OQSPROV_R_INTERNAL_ERROR);
        return -1;
    }

    oqsx_comp_set_idx(key, &idx_classic, &idx_pq);

    if (key->comp_pubkey != NULL && key->pubkey != NULL &&
        key->comp_pubkey[idx_classic] != NULL) {
        classical_pubkey = key->comp_pubkey[idx_classic];
        DECODE_UINT32(classical_pubkey_len, key->pubkey);
    }
    if (key->comp_privkey != NULL && key->privkey != NULL &&
        key->comp_privkey[idx_classic] != NULL) {
        classical_privkey = key->comp_privkey[idx_classic];
        DECODE_UINT32(classical_privkey_len, key->privkey);
    }

    /* The PQ key lengths are the fixed lengths of the liboqs algorithm. */
    if (key->comp_pubkey != NULL && key->comp_pubkey[idx_pq] != NULL) {
        pq_pubkey = key->comp_pubkey[idx_pq];
        pq_pubkey_len =
            key->keytype == KEY_TYPE_HYB_SIG
                ? key->oqsx_provider_ctx.oqsx_qs_ctx.sig->length_public_key
                : key->oqsx_provider_ctx.oqsx_qs_ctx.kem->length_public_key;
    }
    if (key->comp_privkey != NULL && key->privkey != NULL) {
        pq_privkey = key->comp_privkey[idx_pq];
        pq_privkey_len =
            key->keytype == KEY_TYPE_HYB_SIG
                ? key->oqsx_provider_ctx.oqsx_qs_ctx.sig->length_secret_key
                : key->oqsx_provider_ctx.oqsx_qs_ctx.kem->length_secret_key;
    }

    if ((p = OSSL_PARAM_locate(
             params, OQS_HYBRID_PKEY_PARAM_CLASSICAL_PUB_KEY)) != NULL &&
        !OSSL_PARAM_set_octet_string(p, classical_pubkey, classical_pubkey_len))
        return -1;
    if ((p = OSSL_PARAM_locate(
             params, OQS_HYBRID_PKEY_PARAM_CLASSICAL_PRIV_KEY)) != NULL &&
        !OSSL_PARAM_set_octet_string(p, classical_privkey,
                                     classical_privkey_len))
        return -1;
    if ((p = OSSL_PARAM_locate(params, OQS_HYBRID_PKEY_PARAM_PQ_PUB_KEY)) !=
            NULL &&
        !OSSL_PARAM_set_octet_string(p, pq_pubkey, pq_pubkey_len))
        return -1;
    if ((p = OSSL_PARAM_locate(params, OQS_HYBRID_PKEY_PARAM_PQ_PRIV_KEY)) !=
            NULL &&
        !OSSL_PARAM_set_octet_string(p, pq_privkey, pq_privkey_len))
        return -1;

    return 0;
}

// must handle param requests for KEM and SIG keys...
static int oqsx_get_params(void *key, OSSL_PARAM params[]) {
    OQSX_KEY *oqsxk = key;
    OSSL_PARAM *p;

    if (oqsxk == NULL || params == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }

    OQS_KM_PRINTF2("OQSKEYMGMT: get_params called for %s\n", params[0].key);
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, oqsx_key_secbits(oqsxk)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) !=
            NULL &&
        !OSSL_PARAM_set_int(p, oqsx_key_secbits(oqsxk)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL &&
        !OSSL_PARAM_set_int(p, oqsx_key_maxsize(oqsxk)))
        return 0;

    /* add as temporary workaround TBC */
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST)) !=
            NULL &&
        !OSSL_PARAM_set_utf8_string(p, SN_undef))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) !=
            NULL &&
        !OSSL_PARAM_set_utf8_string(p, SN_undef))
        return 0;
    /* end workaround */

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) !=
        NULL) {
        // hybrid KEMs are special in that the classic length information
        // shall not be passed out:
        if (oqsxk->keytype == KEY_TYPE_ECP_HYB_KEM ||
            oqsxk->keytype == KEY_TYPE_ECBP_HYB_KEM ||
            oqsxk->keytype == KEY_TYPE_ECX_HYB_KEM) {
            if (!OSSL_PARAM_set_octet_string(
                    p, (char *)oqsxk->pubkey + SIZE_OF_UINT32,
                    oqsxk->pubkeylen - SIZE_OF_UINT32))
                return 0;
        } else {
            if (!OSSL_PARAM_set_octet_string(p, oqsxk->pubkey,
                                             oqsxk->pubkeylen))
                return 0;
        }
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        if (!OSSL_PARAM_set_octet_string(p, oqsxk->pubkey, oqsxk->pubkeylen))
            return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL) {
        if (!OSSL_PARAM_set_octet_string(p, oqsxk->privkey, oqsxk->privkeylen))
            return 0;
    }

    if (oqsx_get_hybrid_params(oqsxk, params))
        return 0;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PROPERTIES)) != NULL) {
        const char *pq = oqsxk->propq != NULL ? oqsxk->propq : "";

        if (!OSSL_PARAM_set_utf8_string(p, pq))
            return 0;
    }

    // not passing in params to respond to is no error
    return 1;
}

static const OSSL_PARAM oqsx_gettable_params[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
    OQS_KEY_TYPES(),
    OSSL_PARAM_END};

static const OSSL_PARAM *oqs_gettable_params(void *provctx) {
    OQS_KM_PRINTF("OQSKEYMGMT: gettable_params called\n");
    return oqsx_gettable_params;
}

static int set_property_query(OQSX_KEY *oqsxkey, const char *propq) {
    OPENSSL_free(oqsxkey->propq);
    oqsxkey->propq = NULL;
    OQS_KM_PRINTF("OQSKEYMGMT: property_query called\n");
    if (propq != NULL) {
        oqsxkey->propq = OPENSSL_strdup(propq);
        if (oqsxkey->propq == NULL) {
            ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
            return 0;
        }
    }
    return 1;
}

static int oqsx_set_params(void *key, const OSSL_PARAM params[]) {
    OQSX_KEY *oqsxkey = key;
    const OSSL_PARAM *p;

    OQS_KM_PRINTF("OQSKEYMGMT: set_params called\n");
    if (oqsxkey == NULL) {
        ERR_raise(ERR_LIB_USER, OQSPROV_R_WRONG_PARAMETERS);
        return 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL) {
        size_t used_len;
        int classic_pubkey_len;
        if (oqsxkey->keytype == KEY_TYPE_ECP_HYB_KEM ||
            oqsxkey->keytype == KEY_TYPE_ECBP_HYB_KEM ||
            oqsxkey->keytype == KEY_TYPE_ECX_HYB_KEM) {
            // classic key len already stored by key setup; only data
            // needs to be filled in
            if (p->data_size != oqsxkey->pubkeylen - SIZE_OF_UINT32 ||
                !OSSL_PARAM_get_octet_string(
                    p, &oqsxkey->comp_pubkey[0],
                    oqsxkey->pubkeylen - SIZE_OF_UINT32, &used_len)) {
                return 0;
            }
        } else {
            if (p->data_size != oqsxkey->pubkeylen ||
                !OSSL_PARAM_get_octet_string(p, &oqsxkey->pubkey,
                                             oqsxkey->pubkeylen, &used_len)) {
                return 0;
            }
        }
        // comp_privkey[] are interior pointers into privkey, not owned
        // allocations: NULL them (never free) once privkey is gone. Free
        // privkey from the secure heap it lives on.
        OPENSSL_secure_clear_free(oqsxkey->privkey, oqsxkey->privkeylen);
        oqsxkey->privkey = NULL;
        if (oqsxkey->comp_privkey != NULL) {
            for (size_t i = 0; i < oqsxkey->numkeys; i++) {
                oqsxkey->comp_privkey[i] = NULL;
            }
        }
    }
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING ||
            !set_property_query(oqsxkey, p->data)) {
            return 0;
        }
    }

    // not passing in params to set is no error, just a no-op
    return 1;
}

static const OSSL_PARAM oqs_settable_params[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM *oqsx_settable_params(void *provctx) {
    OQS_KM_PRINTF("OQSKEYMGMT: settable_params called\n");
    return oqs_settable_params;
}

static void *oqsx_gen_init(void *provctx, int selection, char *oqs_name,
                           char *tls_name, int primitive, int bit_security,
                           int alg_idx, int reverse_share) {
    OSSL_LIB_CTX *libctx = PROV_OQS_LIBCTX_OF(provctx);
    struct oqsx_gen_ctx *gctx = NULL;

    OQS_KM_PRINTF2("OQSKEYMGMT: gen_init called for key %s \n", oqs_name);

    if ((gctx = OPENSSL_zalloc(sizeof(*gctx))) != NULL) {
        gctx->libctx = libctx;
        gctx->oqs_name = OPENSSL_strdup(oqs_name);
        gctx->tls_name = OPENSSL_strdup(tls_name);
        if (gctx->oqs_name == NULL || gctx->tls_name == NULL) {
            oqsx_gen_cleanup(gctx);
            ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
            return NULL;
        }
        gctx->primitive = primitive;
        gctx->selection = selection;
        gctx->bit_security = bit_security;
        gctx->alg_idx = alg_idx;
        gctx->reverse_share = reverse_share;
    }
    return gctx;
}

static void *oqsx_genkey(struct oqsx_gen_ctx *gctx) {
    OQSX_KEY *key;

    if (gctx == NULL)
        return NULL;
    OQS_KM_PRINTF3("OQSKEYMGMT: gen called for %s (%s)\n", gctx->oqs_name,
                   gctx->tls_name);
    if ((key = oqsx_key_new(gctx->libctx, gctx->oqs_name, gctx->tls_name,
                            gctx->primitive, gctx->propq, gctx->bit_security,
                            gctx->alg_idx, gctx->reverse_share)) == NULL) {
        OQS_KM_PRINTF2("OQSKM: Error generating key for %s\n", gctx->tls_name);
        ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    /* A request without key-pair material (EVP_PKEY_paramgen, as the TLS
       server uses before loading the peer's key share) needs only the key
       object with its buffers, not a generated key pair. Plain KEMs only. */
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 &&
        key->keytype == KEY_TYPE_KEM) {
        if (oqsx_key_prepare_empty(key)) {
            ERR_raise(ERR_LIB_USER, OQSPROV_UNEXPECTED_NULL);
            oqsx_key_free(key);
            return NULL;
        }
        return key;
    }
    if (oqsx_key_gen(key)) {
        ERR_raise(ERR_LIB_USER, OQSPROV_UNEXPECTED_NULL);
        return NULL;
    }
    return key;
}

static void *oqsx_gen(void *genctx, OSSL_CALLBACK *osslcb, void *cbarg) {
    struct oqsx_gen_ctx *gctx = genctx;

    OQS_KM_PRINTF("OQSKEYMGMT: gen called\n");

    return oqsx_genkey(gctx);
}

static void oqsx_gen_cleanup(void *genctx) {
    struct oqsx_gen_ctx *gctx = genctx;

    OQS_KM_PRINTF("OQSKEYMGMT: gen_cleanup called\n");
    OPENSSL_free(gctx->oqs_name);
    OPENSSL_free(gctx->tls_name);
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

void *oqsx_load(const void *reference, size_t reference_sz) {
    OQSX_KEY *key = NULL;

    OQS_KM_PRINTF("OQSKEYMGMT: load called\n");
    if (reference_sz == sizeof(key)) {
        /* The contents of the reference is the address to our object */
        key = *(OQSX_KEY **)reference;
        /* We grabbed, so we detach it */
        *(OQSX_KEY **)reference = NULL;
        return key;
    }
    return NULL;
}

static const OSSL_PARAM *oqsx_gen_settable_params(void *provctx) {
    static OSSL_PARAM settable[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END};
    return settable;
}

static int oqsx_gen_set_params(void *genctx, const OSSL_PARAM params[]) {
    struct oqsx_gen_ctx *gctx = genctx;
    const OSSL_PARAM *p;

    OQS_KM_PRINTF("OQSKEYMGMT: gen_set_params called\n");
    if (gctx == NULL)
        return 0;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL) {
        const char *algname = (char *)p->data;

        OPENSSL_free(gctx->tls_name);
        gctx->tls_name = OPENSSL_strdup(algname);
        if (gctx->tls_name == NULL)
            return 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_PROPERTIES);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING)
            return 0;
        OPENSSL_free(gctx->propq);
        gctx->propq = OPENSSL_strdup(p->data);
        if (gctx->propq == NULL)
            return 0;
    }
    // not passing in params is no error; subsequent operations may fail,
    // though
    return 1;
}

///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_CONSTRUCTORS_START
static void *mldsa44_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_44,
                        "mldsa44", KEY_TYPE_SIG, NULL, 128, 0, 0);
}

static void *mldsa44_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_44, "mldsa44",
                         0, 128, 0, 0);
}
static void *p256_mldsa44_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_44,
                        "p256_mldsa44", KEY_TYPE_HYB_SIG, NULL, 128, 1, 0);
}

static void *p256_mldsa44_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_44,
                         "p256_mldsa44", KEY_TYPE_HYB_SIG, 128, 1, 0);
}
static void *rsa3072_mldsa44_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_44,
                        "rsa3072_mldsa44", KEY_TYPE_HYB_SIG, NULL, 128, 2, 0);
}

static void *rsa3072_mldsa44_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_44,
                         "rsa3072_mldsa44", KEY_TYPE_HYB_SIG, 128, 2, 0);
}
static void *mldsa65_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_65,
                        "mldsa65", KEY_TYPE_SIG, NULL, 192, 3, 0);
}

static void *mldsa65_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_65, "mldsa65",
                         0, 192, 3, 0);
}
static void *p384_mldsa65_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_65,
                        "p384_mldsa65", KEY_TYPE_HYB_SIG, NULL, 192, 4, 0);
}

static void *p384_mldsa65_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_65,
                         "p384_mldsa65", KEY_TYPE_HYB_SIG, 192, 4, 0);
}
static void *mldsa87_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_87,
                        "mldsa87", KEY_TYPE_SIG, NULL, 256, 5, 0);
}

static void *mldsa87_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_87, "mldsa87",
                         0, 256, 5, 0);
}
static void *p521_mldsa87_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_ml_dsa_87,
                        "p521_mldsa87", KEY_TYPE_HYB_SIG, NULL, 256, 6, 0);
}

static void *p521_mldsa87_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_ml_dsa_87,
                         "p521_mldsa87", KEY_TYPE_HYB_SIG, 256, 6, 0);
}

static void *falcon512_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_512,
                        "falcon512", KEY_TYPE_SIG, NULL, 128, 7, 0);
}

static void *falcon512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_512,
                         "falcon512", 0, 128, 7, 0);
}
static void *p256_falcon512_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_512,
                        "p256_falcon512", KEY_TYPE_HYB_SIG, NULL, 128, 8, 0);
}

static void *p256_falcon512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_512,
                         "p256_falcon512", KEY_TYPE_HYB_SIG, 128, 8, 0);
}
static void *rsa3072_falcon512_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_512,
                        "rsa3072_falcon512", KEY_TYPE_HYB_SIG, NULL, 128, 9, 0);
}

static void *rsa3072_falcon512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_512,
                         "rsa3072_falcon512", KEY_TYPE_HYB_SIG, 128, 9, 0);
}
static void *falconpadded512_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_falcon_padded_512, "falconpadded512",
                        KEY_TYPE_SIG, NULL, 128, 10, 0);
}

static void *falconpadded512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_padded_512,
                         "falconpadded512", 0, 128, 10, 0);
}
static void *p256_falconpadded512_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_falcon_padded_512, "p256_falconpadded512",
                        KEY_TYPE_HYB_SIG, NULL, 128, 11, 0);
}

static void *p256_falconpadded512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_padded_512,
                         "p256_falconpadded512", KEY_TYPE_HYB_SIG, 128, 11, 0);
}
static void *rsa3072_falconpadded512_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_padded_512,
        "rsa3072_falconpadded512", KEY_TYPE_HYB_SIG, NULL, 128, 12, 0);
}

static void *rsa3072_falconpadded512_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_padded_512,
                         "rsa3072_falconpadded512", KEY_TYPE_HYB_SIG, 128, 12,
                         0);
}
static void *falcon1024_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_1024,
                        "falcon1024", KEY_TYPE_SIG, NULL, 256, 13, 0);
}

static void *falcon1024_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_1024,
                         "falcon1024", 0, 256, 13, 0);
}
static void *p521_falcon1024_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_falcon_1024,
                        "p521_falcon1024", KEY_TYPE_HYB_SIG, NULL, 256, 14, 0);
}

static void *p521_falcon1024_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_1024,
                         "p521_falcon1024", KEY_TYPE_HYB_SIG, 256, 14, 0);
}
static void *falconpadded1024_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_falcon_padded_1024, "falconpadded1024",
                        KEY_TYPE_SIG, NULL, 256, 15, 0);
}

static void *falconpadded1024_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_padded_1024,
                         "falconpadded1024", 0, 256, 15, 0);
}
static void *p521_falconpadded1024_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_falcon_padded_1024, "p521_falconpadded1024",
                        KEY_TYPE_HYB_SIG, NULL, 256, 16, 0);
}

static void *p521_falconpadded1024_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_falcon_padded_1024,
                         "p521_falconpadded1024", KEY_TYPE_HYB_SIG, 256, 16, 0);
}

static void *mayo1_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_1,
                        "mayo1", KEY_TYPE_SIG, NULL, 128, 17, 0);
}

static void *mayo1_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_1, "mayo1", 0,
                         128, 17, 0);
}
static void *p256_mayo1_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_1,
                        "p256_mayo1", KEY_TYPE_HYB_SIG, NULL, 128, 18, 0);
}

static void *p256_mayo1_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_1, "p256_mayo1",
                         KEY_TYPE_HYB_SIG, 128, 18, 0);
}
static void *mayo2_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_2,
                        "mayo2", KEY_TYPE_SIG, NULL, 128, 19, 0);
}

static void *mayo2_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_2, "mayo2", 0,
                         128, 19, 0);
}
static void *p256_mayo2_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_2,
                        "p256_mayo2", KEY_TYPE_HYB_SIG, NULL, 128, 20, 0);
}

static void *p256_mayo2_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_2, "p256_mayo2",
                         KEY_TYPE_HYB_SIG, 128, 20, 0);
}
static void *mayo3_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_3,
                        "mayo3", KEY_TYPE_SIG, NULL, 192, 21, 0);
}

static void *mayo3_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_3, "mayo3", 0,
                         192, 21, 0);
}
static void *p384_mayo3_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_3,
                        "p384_mayo3", KEY_TYPE_HYB_SIG, NULL, 192, 22, 0);
}

static void *p384_mayo3_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_3, "p384_mayo3",
                         KEY_TYPE_HYB_SIG, 192, 22, 0);
}
static void *mayo5_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_5,
                        "mayo5", KEY_TYPE_SIG, NULL, 256, 23, 0);
}

static void *mayo5_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_5, "mayo5", 0,
                         256, 23, 0);
}
static void *p521_mayo5_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mayo_5,
                        "p521_mayo5", KEY_TYPE_HYB_SIG, NULL, 256, 24, 0);
}

static void *p521_mayo5_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_mayo_5, "p521_mayo5",
                         KEY_TYPE_HYB_SIG, 256, 24, 0);
}

static void *crossrsdp128balanced_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_cross_rsdp_128_balanced,
                        "crossrsdp128balanced", KEY_TYPE_SIG, NULL, 128, 25, 0);
}

static void *crossrsdp128balanced_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_cross_rsdp_128_balanced,
                         "crossrsdp128balanced", 0, 128, 25, 0);
}

static void *ov_is_pkc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_uov_ov_Is_pkc,
                        "ov_is_pkc", KEY_TYPE_SIG, NULL, 128, 26, 0);
}

static void *ov_is_pkc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Is_pkc,
                         "ov_is_pkc", 0, 128, 26, 0);
}
static void *p256_ov_is_pkc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_uov_ov_Is_pkc,
                        "p256_ov_is_pkc", KEY_TYPE_HYB_SIG, NULL, 128, 27, 0);
}

static void *p256_ov_is_pkc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Is_pkc,
                         "p256_ov_is_pkc", KEY_TYPE_HYB_SIG, 128, 27, 0);
}
static void *ov_ip_pkc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_uov_ov_Ip_pkc,
                        "ov_ip_pkc", KEY_TYPE_SIG, NULL, 128, 28, 0);
}

static void *ov_ip_pkc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Ip_pkc,
                         "ov_ip_pkc", 0, 128, 28, 0);
}
static void *p256_ov_ip_pkc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_uov_ov_Ip_pkc,
                        "p256_ov_ip_pkc", KEY_TYPE_HYB_SIG, NULL, 128, 29, 0);
}

static void *p256_ov_ip_pkc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Ip_pkc,
                         "p256_ov_ip_pkc", KEY_TYPE_HYB_SIG, 128, 29, 0);
}
static void *ov_is_pkc_skc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_uov_ov_Is_pkc_skc, "ov_is_pkc_skc",
                        KEY_TYPE_SIG, NULL, 128, 30, 0);
}

static void *ov_is_pkc_skc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Is_pkc_skc,
                         "ov_is_pkc_skc", 0, 128, 30, 0);
}
static void *p256_ov_is_pkc_skc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_uov_ov_Is_pkc_skc, "p256_ov_is_pkc_skc",
                        KEY_TYPE_HYB_SIG, NULL, 128, 31, 0);
}

static void *p256_ov_is_pkc_skc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Is_pkc_skc,
                         "p256_ov_is_pkc_skc", KEY_TYPE_HYB_SIG, 128, 31, 0);
}
static void *ov_ip_pkc_skc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_uov_ov_Ip_pkc_skc, "ov_ip_pkc_skc",
                        KEY_TYPE_SIG, NULL, 128, 32, 0);
}

static void *ov_ip_pkc_skc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Ip_pkc_skc,
                         "ov_ip_pkc_skc", 0, 128, 32, 0);
}
static void *p256_ov_ip_pkc_skc_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_uov_ov_Ip_pkc_skc, "p256_ov_ip_pkc_skc",
                        KEY_TYPE_HYB_SIG, NULL, 128, 33, 0);
}

static void *p256_ov_ip_pkc_skc_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_uov_ov_Ip_pkc_skc,
                         "p256_ov_ip_pkc_skc", KEY_TYPE_HYB_SIG, 128, 33, 0);
}

static void *snova1k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_K, "snova1k", KEY_TYPE_SIG,
                        NULL, 128, 34, 0);
}

static void *snova1k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_K,
                         "snova1k", 0, 128, 34, 0);
}
static void *p256_snova1k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_K, "p256_snova1k",
                        KEY_TYPE_HYB_SIG, NULL, 128, 35, 0);
}

static void *p256_snova1k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_K,
                         "p256_snova1k", KEY_TYPE_HYB_SIG, 128, 35, 0);
}
static void *snova1b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_B, "snova1b", KEY_TYPE_SIG,
                        NULL, 128, 36, 0);
}

static void *snova1b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_B,
                         "snova1b", 0, 128, 36, 0);
}
static void *p256_snova1b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_B, "p256_snova1b",
                        KEY_TYPE_HYB_SIG, NULL, 128, 37, 0);
}

static void *p256_snova1b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_B,
                         "p256_snova1b", KEY_TYPE_HYB_SIG, 128, 37, 0);
}
static void *snova1s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_S, "snova1s", KEY_TYPE_SIG,
                        NULL, 128, 38, 0);
}

static void *snova1s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_S,
                         "snova1s", 0, 128, 38, 0);
}
static void *p256_snova1s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_I_S, "p256_snova1s",
                        KEY_TYPE_HYB_SIG, NULL, 128, 39, 0);
}

static void *p256_snova1s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_I_S,
                         "p256_snova1s", KEY_TYPE_HYB_SIG, 128, 39, 0);
}
static void *snova3k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_K, "snova3k", KEY_TYPE_SIG,
                        NULL, 192, 40, 0);
}

static void *snova3k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_K,
                         "snova3k", 0, 192, 40, 0);
}
static void *p384_snova3k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_K, "p384_snova3k",
                        KEY_TYPE_HYB_SIG, NULL, 192, 41, 0);
}

static void *p384_snova3k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_K,
                         "p384_snova3k", KEY_TYPE_HYB_SIG, 192, 41, 0);
}
static void *snova3b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_B, "snova3b", KEY_TYPE_SIG,
                        NULL, 192, 42, 0);
}

static void *snova3b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_B,
                         "snova3b", 0, 192, 42, 0);
}
static void *p384_snova3b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_B, "p384_snova3b",
                        KEY_TYPE_HYB_SIG, NULL, 192, 43, 0);
}

static void *p384_snova3b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_B,
                         "p384_snova3b", KEY_TYPE_HYB_SIG, 192, 43, 0);
}
static void *snova3s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_S, "snova3s", KEY_TYPE_SIG,
                        NULL, 192, 44, 0);
}

static void *snova3s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_S,
                         "snova3s", 0, 192, 44, 0);
}
static void *p384_snova3s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_III_S, "p384_snova3s",
                        KEY_TYPE_HYB_SIG, NULL, 192, 45, 0);
}

static void *p384_snova3s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_III_S,
                         "p384_snova3s", KEY_TYPE_HYB_SIG, 192, 45, 0);
}
static void *snova5k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_K, "snova5k", KEY_TYPE_SIG,
                        NULL, 256, 46, 0);
}

static void *snova5k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_K,
                         "snova5k", 0, 256, 46, 0);
}
static void *p521_snova5k_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_K, "p521_snova5k",
                        KEY_TYPE_HYB_SIG, NULL, 256, 47, 0);
}

static void *p521_snova5k_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_K,
                         "p521_snova5k", KEY_TYPE_HYB_SIG, 256, 47, 0);
}
static void *snova5b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_B, "snova5b", KEY_TYPE_SIG,
                        NULL, 256, 48, 0);
}

static void *snova5b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_B,
                         "snova5b", 0, 256, 48, 0);
}
static void *p521_snova5b_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_B, "p521_snova5b",
                        KEY_TYPE_HYB_SIG, NULL, 256, 49, 0);
}

static void *p521_snova5b_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_B,
                         "p521_snova5b", KEY_TYPE_HYB_SIG, 256, 49, 0);
}
static void *snova5s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_S, "snova5s", KEY_TYPE_SIG,
                        NULL, 256, 50, 0);
}

static void *snova5s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_S,
                         "snova5s", 0, 256, 50, 0);
}
static void *p521_snova5s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_snova_SNOVA_V_S, "p521_snova5s",
                        KEY_TYPE_HYB_SIG, NULL, 256, 51, 0);
}

static void *p521_snova5s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_snova_SNOVA_V_S,
                         "p521_snova5s", KEY_TYPE_HYB_SIG, 256, 51, 0);
}

static void *slhdsasha2128s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_128s, "slhdsasha2128s",
                        KEY_TYPE_SIG, NULL, 128, 52, 0);
}

static void *slhdsasha2128s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_128s,
                         "slhdsasha2128s", 0, 128, 52, 0);
}
static void *slhdsasha2128f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_128f, "slhdsasha2128f",
                        KEY_TYPE_SIG, NULL, 128, 53, 0);
}

static void *slhdsasha2128f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_128f,
                         "slhdsasha2128f", 0, 128, 53, 0);
}
static void *slhdsasha2192s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_192s, "slhdsasha2192s",
                        KEY_TYPE_SIG, NULL, 192, 54, 0);
}

static void *slhdsasha2192s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_192s,
                         "slhdsasha2192s", 0, 192, 54, 0);
}
static void *slhdsasha2192f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_192f, "slhdsasha2192f",
                        KEY_TYPE_SIG, NULL, 192, 55, 0);
}

static void *slhdsasha2192f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_192f,
                         "slhdsasha2192f", 0, 192, 55, 0);
}
static void *slhdsasha2256s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_256s, "slhdsasha2256s",
                        KEY_TYPE_SIG, NULL, 256, 56, 0);
}

static void *slhdsasha2256s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_256s,
                         "slhdsasha2256s", 0, 256, 56, 0);
}
static void *slhdsasha2256f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_sha2_256f, "slhdsasha2256f",
                        KEY_TYPE_SIG, NULL, 256, 57, 0);
}

static void *slhdsasha2256f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_slh_dsa_pure_sha2_256f,
                         "slhdsasha2256f", 0, 256, 57, 0);
}
static void *slhdsashake128s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_128s, "slhdsashake128s",
                        KEY_TYPE_SIG, NULL, 128, 58, 0);
}

static void *slhdsashake128s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_128s, "slhdsashake128s",
                         0, 128, 58, 0);
}
static void *slhdsashake128f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_128f, "slhdsashake128f",
                        KEY_TYPE_SIG, NULL, 128, 59, 0);
}

static void *slhdsashake128f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_128f, "slhdsashake128f",
                         0, 128, 59, 0);
}
static void *slhdsashake192s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_192s, "slhdsashake192s",
                        KEY_TYPE_SIG, NULL, 192, 60, 0);
}

static void *slhdsashake192s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_192s, "slhdsashake192s",
                         0, 192, 60, 0);
}
static void *slhdsashake192f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_192f, "slhdsashake192f",
                        KEY_TYPE_SIG, NULL, 192, 61, 0);
}

static void *slhdsashake192f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_192f, "slhdsashake192f",
                         0, 192, 61, 0);
}
static void *slhdsashake256s_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_256s, "slhdsashake256s",
                        KEY_TYPE_SIG, NULL, 256, 62, 0);
}

static void *slhdsashake256s_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_256s, "slhdsashake256s",
                         0, 256, 62, 0);
}
static void *slhdsashake256f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_slh_dsa_pure_shake_256f, "slhdsashake256f",
                        KEY_TYPE_SIG, NULL, 256, 63, 0);
}

static void *slhdsashake256f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_slh_dsa_pure_shake_256f, "slhdsashake256f",
                         0, 256, 63, 0);
}

static void *mqom3cat1gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct,
                        "mqom3cat1gf16fastct", KEY_TYPE_SIG, NULL, 128, 64, 0);
}

static void *mqom3cat1gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct,
                         "mqom3cat1gf16fastct", 0, 128, 64, 0);
}
static void *p256_mqom3cat1gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct,
        "p256_mqom3cat1gf16fastct", KEY_TYPE_HYB_SIG, NULL, 128, 65, 0);
}

static void *p256_mqom3cat1gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(
        provctx, selection, OQS_SIG_alg_mqom_mqom3_cat1_gf16_fast_ct,
        "p256_mqom3cat1gf16fastct", KEY_TYPE_HYB_SIG, 128, 65, 0);
}
static void *mqom3cat3gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct,
                        "mqom3cat3gf16fastct", KEY_TYPE_SIG, NULL, 192, 66, 0);
}

static void *mqom3cat3gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct,
                         "mqom3cat3gf16fastct", 0, 192, 66, 0);
}
static void *p384_mqom3cat3gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct,
        "p384_mqom3cat3gf16fastct", KEY_TYPE_HYB_SIG, NULL, 192, 67, 0);
}

static void *p384_mqom3cat3gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(
        provctx, selection, OQS_SIG_alg_mqom_mqom3_cat3_gf16_fast_ct,
        "p384_mqom3cat3gf16fastct", KEY_TYPE_HYB_SIG, 192, 67, 0);
}
static void *mqom3cat5gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct,
                        "mqom3cat5gf16fastct", KEY_TYPE_SIG, NULL, 256, 68, 0);
}

static void *mqom3cat5gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection,
                         OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct,
                         "mqom3cat5gf16fastct", 0, 256, 68, 0);
}
static void *p521_mqom3cat5gf16fastct_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct,
        "p521_mqom3cat5gf16fastct", KEY_TYPE_HYB_SIG, NULL, 256, 69, 0);
}

static void *p521_mqom3cat5gf16fastct_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(
        provctx, selection, OQS_SIG_alg_mqom_mqom3_cat5_gf16_fast_ct,
        "p521_mqom3cat5gf16fastct", KEY_TYPE_HYB_SIG, 256, 69, 0);
}

static void *faest128f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_128f,
                        "faest128f", KEY_TYPE_SIG, NULL, 128, 70, 0);
}

static void *faest128f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_128f,
                         "faest128f", 0, 128, 70, 0);
}
static void *p256_faest128f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_128f,
                        "p256_faest128f", KEY_TYPE_HYB_SIG, NULL, 128, 71, 0);
}

static void *p256_faest128f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_128f,
                         "p256_faest128f", KEY_TYPE_HYB_SIG, 128, 71, 0);
}
static void *faest192f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_192f,
                        "faest192f", KEY_TYPE_SIG, NULL, 192, 72, 0);
}

static void *faest192f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_192f,
                         "faest192f", 0, 192, 72, 0);
}
static void *p384_faest192f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_192f,
                        "p384_faest192f", KEY_TYPE_HYB_SIG, NULL, 192, 73, 0);
}

static void *p384_faest192f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_192f,
                         "p384_faest192f", KEY_TYPE_HYB_SIG, 192, 73, 0);
}
static void *faest256f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_256f,
                        "faest256f", KEY_TYPE_SIG, NULL, 256, 74, 0);
}

static void *faest256f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_256f,
                         "faest256f", 0, 256, 74, 0);
}
static void *p521_faest256f_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_faest_256f,
                        "p521_faest256f", KEY_TYPE_HYB_SIG, NULL, 256, 75, 0);
}

static void *p521_faest256f_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_faest_256f,
                         "p521_faest256f", KEY_TYPE_HYB_SIG, 256, 75, 0);
}

static void *sdith3l1gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l1_gf2_fast, "sdith3l1gf2fast",
                        KEY_TYPE_SIG, NULL, 128, 76, 0);
}

static void *sdith3l1gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l1_gf2_fast,
                         "sdith3l1gf2fast", 0, 128, 76, 0);
}
static void *p256_sdith3l1gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l1_gf2_fast, "p256_sdith3l1gf2fast",
                        KEY_TYPE_HYB_SIG, NULL, 128, 77, 0);
}

static void *p256_sdith3l1gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l1_gf2_fast,
                         "p256_sdith3l1gf2fast", KEY_TYPE_HYB_SIG, 128, 77, 0);
}
static void *sdith3l3gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l3_gf2_fast, "sdith3l3gf2fast",
                        KEY_TYPE_SIG, NULL, 192, 78, 0);
}

static void *sdith3l3gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l3_gf2_fast,
                         "sdith3l3gf2fast", 0, 192, 78, 0);
}
static void *p384_sdith3l3gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l3_gf2_fast, "p384_sdith3l3gf2fast",
                        KEY_TYPE_HYB_SIG, NULL, 192, 79, 0);
}

static void *p384_sdith3l3gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l3_gf2_fast,
                         "p384_sdith3l3gf2fast", KEY_TYPE_HYB_SIG, 192, 79, 0);
}
static void *sdith3l5gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l5_gf2_fast, "sdith3l5gf2fast",
                        KEY_TYPE_SIG, NULL, 256, 80, 0);
}

static void *sdith3l5gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l5_gf2_fast,
                         "sdith3l5gf2fast", 0, 256, 80, 0);
}
static void *p521_sdith3l5gf2fast_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sdith_l5_gf2_fast, "p521_sdith3l5gf2fast",
                        KEY_TYPE_HYB_SIG, NULL, 256, 81, 0);
}

static void *p521_sdith3l5gf2fast_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sdith_l5_gf2_fast,
                         "p521_sdith3l5gf2fast", KEY_TYPE_HYB_SIG, 256, 81, 0);
}

static void *sqisignp3243_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_sqisign_p324_3,
                        "sqisignp3243", KEY_TYPE_SIG, NULL, 128, 82, 0);
}

static void *sqisignp3243_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p324_3,
                         "sqisignp3243", 0, 128, 82, 0);
}
static void *p256_sqisignp3243_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_sqisign_p324_3,
                        "p256_sqisignp3243", KEY_TYPE_HYB_SIG, NULL, 128, 83,
                        0);
}

static void *p256_sqisignp3243_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p324_3,
                         "p256_sqisignp3243", KEY_TYPE_HYB_SIG, 128, 83, 0);
}
static void *sqisignp50027_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sqisign_p500_27, "sqisignp50027",
                        KEY_TYPE_SIG, NULL, 192, 84, 0);
}

static void *sqisignp50027_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p500_27,
                         "sqisignp50027", 0, 192, 84, 0);
}
static void *p384_sqisignp50027_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sqisign_p500_27, "p384_sqisignp50027",
                        KEY_TYPE_HYB_SIG, NULL, 192, 85, 0);
}

static void *p384_sqisignp50027_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p500_27,
                         "p384_sqisignp50027", KEY_TYPE_HYB_SIG, 192, 85, 0);
}
static void *sqisignp66417_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sqisign_p664_17, "sqisignp66417",
                        KEY_TYPE_SIG, NULL, 256, 86, 0);
}

static void *sqisignp66417_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p664_17,
                         "sqisignp66417", 0, 256, 86, 0);
}
static void *p521_sqisignp66417_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_sqisign_p664_17, "p521_sqisignp66417",
                        KEY_TYPE_HYB_SIG, NULL, 256, 87, 0);
}

static void *p521_sqisignp66417_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_sqisign_p664_17,
                         "p521_sqisignp66417", KEY_TYPE_HYB_SIG, 256, 87, 0);
}

static void *qruov1q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_qruov_1q31L10shake, "qruov1q31l10shake",
                        KEY_TYPE_SIG, NULL, 128, 88, 0);
}

static void *qruov1q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_1q31L10shake,
                         "qruov1q31l10shake", 0, 128, 88, 0);
}
static void *p256_qruov1q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_qruov_1q31L10shake,
        "p256_qruov1q31l10shake", KEY_TYPE_HYB_SIG, NULL, 128, 89, 0);
}

static void *p256_qruov1q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_1q31L10shake,
                         "p256_qruov1q31l10shake", KEY_TYPE_HYB_SIG, 128, 89,
                         0);
}
static void *qruov3q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_qruov_3q31L10shake, "qruov3q31l10shake",
                        KEY_TYPE_SIG, NULL, 192, 90, 0);
}

static void *qruov3q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_3q31L10shake,
                         "qruov3q31l10shake", 0, 192, 90, 0);
}
static void *p384_qruov3q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_qruov_3q31L10shake,
        "p384_qruov3q31l10shake", KEY_TYPE_HYB_SIG, NULL, 192, 91, 0);
}

static void *p384_qruov3q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_3q31L10shake,
                         "p384_qruov3q31l10shake", KEY_TYPE_HYB_SIG, 192, 91,
                         0);
}
static void *qruov5q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx),
                        OQS_SIG_alg_qruov_5q31L10shake, "qruov5q31l10shake",
                        KEY_TYPE_SIG, NULL, 256, 92, 0);
}

static void *qruov5q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_5q31L10shake,
                         "qruov5q31l10shake", 0, 256, 92, 0);
}
static void *p521_qruov5q31l10shake_new_key(void *provctx) {
    return oqsx_key_new(
        PROV_OQS_LIBCTX_OF(provctx), OQS_SIG_alg_qruov_5q31L10shake,
        "p521_qruov5q31l10shake", KEY_TYPE_HYB_SIG, NULL, 256, 93, 0);
}

static void *p521_qruov5q31l10shake_gen_init(void *provctx, int selection) {
    return oqsx_gen_init(provctx, selection, OQS_SIG_alg_qruov_5q31L10shake,
                         "p521_qruov5q31l10shake", KEY_TYPE_HYB_SIG, 256, 93,
                         0);
}

///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_CONSTRUCTORS_END

#define MAKE_SIG_KEYMGMT_FUNCTIONS(alg)                                        \
                                                                               \
    const OSSL_DISPATCH oqs_##alg##_keymgmt_functions[] = {                    \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))alg##_new_key},                \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))oqsx_key_free},               \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))oqsx_get_params},       \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))oqsx_settable_params},                                \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))oqs_gettable_params},                                 \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))oqsx_set_params},       \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))oqsx_has},                     \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))oqsx_match},                 \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))oqsx_import},               \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))oqsx_export},               \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))alg##_gen_init},          \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))oqsx_gen},                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))oqsx_gen_cleanup},     \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))oqsx_gen_set_params},                                 \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))oqsx_gen_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))oqsx_load},                   \
        {0, NULL}};

#define MAKE_KEM_KEYMGMT_FUNCTIONS(tokalg, tokoqsalg, bit_security)            \
                                                                               \
    static void *tokalg##_new_key(void *provctx) {                             \
        return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), tokoqsalg,            \
                            "" #tokalg "", KEY_TYPE_KEM, NULL, bit_security,   \
                            -1, 0);                                            \
    }                                                                          \
                                                                               \
    static void *tokalg##_gen_init(void *provctx, int selection) {             \
        return oqsx_gen_init(provctx, selection, tokoqsalg, "" #tokalg "",     \
                             KEY_TYPE_KEM, bit_security, -1, 0);               \
    }                                                                          \
                                                                               \
    const OSSL_DISPATCH oqs_##tokalg##_keymgmt_functions[] = {                 \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))tokalg##_new_key},             \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))oqsx_key_free},               \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))oqsx_get_params},       \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))oqsx_settable_params},                                \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))oqs_gettable_params},                                 \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))oqsx_set_params},       \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))oqsx_has},                     \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))oqsx_match},                 \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))oqsx_import},               \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))oqsx_export},               \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))tokalg##_gen_init},       \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))oqsx_gen},                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))oqsx_gen_cleanup},     \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))oqsx_gen_set_params},                                 \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))oqsx_gen_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))oqsx_load},                   \
        {0, NULL}};

#define MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(tokalg, tokoqsalg, bit_security)        \
                                                                               \
    static void *ecp_##tokalg##_new_key(void *provctx) {                       \
        return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), tokoqsalg,            \
                            "" #tokalg "", KEY_TYPE_ECP_HYB_KEM, NULL,         \
                            bit_security, -1, 0);                              \
    }                                                                          \
                                                                               \
    static void *ecp_##tokalg##_gen_init(void *provctx, int selection) {       \
        return oqsx_gen_init(provctx, selection, tokoqsalg, "" #tokalg "",     \
                             KEY_TYPE_ECP_HYB_KEM, bit_security, -1, 0);       \
    }                                                                          \
                                                                               \
    const OSSL_DISPATCH oqs_ecp_##tokalg##_keymgmt_functions[] = {             \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))ecp_##tokalg##_new_key},       \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))oqsx_key_free},               \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))oqsx_get_params},       \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))oqsx_settable_params},                                \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))oqs_gettable_params},                                 \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))oqsx_set_params},       \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))oqsx_has},                     \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))oqsx_match},                 \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))oqsx_import},               \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))oqsx_export},               \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))ecp_##tokalg##_gen_init}, \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))oqsx_gen},                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))oqsx_gen_cleanup},     \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))oqsx_gen_set_params},                                 \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))oqsx_gen_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))oqsx_load},                   \
        {0, NULL}};

#define MAKE_KEM_ECBP_KEYMGMT_FUNCTIONS(tokalg, tokoqsalg, bit_security,       \
                                        pqfips)                                \
    static void *ecbp_##tokalg##_new_key(void *provctx) {                      \
        return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), tokoqsalg,            \
                            "" #tokalg "", KEY_TYPE_ECBP_HYB_KEM, NULL,        \
                            bit_security, -1, pqfips);                         \
    }                                                                          \
                                                                               \
    static void *ecbp_##tokalg##_gen_init(void *provctx, int selection) {      \
        return oqsx_gen_init(provctx, selection, tokoqsalg, "" #tokalg "",     \
                             KEY_TYPE_ECBP_HYB_KEM, bit_security, -1, pqfips); \
    }                                                                          \
                                                                               \
    const OSSL_DISPATCH oqs_ecbp_##tokalg##_keymgmt_functions[] = {            \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))ecbp_##tokalg##_new_key},      \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))oqsx_key_free},               \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))oqsx_get_params},       \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))oqsx_settable_params},                                \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))oqs_gettable_params},                                 \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))oqsx_set_params},       \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))oqsx_has},                     \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))oqsx_match},                 \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))oqsx_import},               \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))oqsx_export},               \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_GEN_INIT,                                           \
         (void (*)(void))ecbp_##tokalg##_gen_init},                            \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))oqsx_gen},                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))oqsx_gen_cleanup},     \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))oqsx_gen_set_params},                                 \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))oqsx_gen_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))oqsx_load},                   \
        {0, NULL}};

#define MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(tokalg, tokoqsalg, bit_security,        \
                                       pqfips)                                 \
    static void *ecx_##tokalg##_new_key(void *provctx) {                       \
        return oqsx_key_new(PROV_OQS_LIBCTX_OF(provctx), tokoqsalg,            \
                            "" #tokalg "", KEY_TYPE_ECX_HYB_KEM, NULL,         \
                            bit_security, -1, pqfips);                         \
    }                                                                          \
                                                                               \
    static void *ecx_##tokalg##_gen_init(void *provctx, int selection) {       \
        return oqsx_gen_init(provctx, selection, tokoqsalg, "" #tokalg "",     \
                             KEY_TYPE_ECX_HYB_KEM, bit_security, -1, pqfips);  \
    }                                                                          \
                                                                               \
    const OSSL_DISPATCH oqs_ecx_##tokalg##_keymgmt_functions[] = {             \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))ecx_##tokalg##_new_key},       \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))oqsx_key_free},               \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))oqsx_get_params},       \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                    \
         (void (*)(void))oqsx_settable_params},                                \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                    \
         (void (*)(void))oqs_gettable_params},                                 \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))oqsx_set_params},       \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))oqsx_has},                     \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))oqsx_match},                 \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))oqsx_import},               \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))oqsx_export},               \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))oqs_imexport_types},  \
        {OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))ecx_##tokalg##_gen_init}, \
        {OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))oqsx_gen},                     \
        {OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))oqsx_gen_cleanup},     \
        {OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
         (void (*)(void))oqsx_gen_set_params},                                 \
        {OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
         (void (*)(void))oqsx_gen_settable_params},                            \
        {OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))oqsx_load},                   \
        {0, NULL}};

///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_FUNCTIONS_START
MAKE_SIG_KEYMGMT_FUNCTIONS(mldsa44)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_mldsa44)
MAKE_SIG_KEYMGMT_FUNCTIONS(rsa3072_mldsa44)
MAKE_SIG_KEYMGMT_FUNCTIONS(mldsa65)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_mldsa65)
MAKE_SIG_KEYMGMT_FUNCTIONS(mldsa87)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_mldsa87)
MAKE_SIG_KEYMGMT_FUNCTIONS(falcon512)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_falcon512)
MAKE_SIG_KEYMGMT_FUNCTIONS(rsa3072_falcon512)
MAKE_SIG_KEYMGMT_FUNCTIONS(falconpadded512)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_falconpadded512)
MAKE_SIG_KEYMGMT_FUNCTIONS(rsa3072_falconpadded512)
MAKE_SIG_KEYMGMT_FUNCTIONS(falcon1024)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_falcon1024)
MAKE_SIG_KEYMGMT_FUNCTIONS(falconpadded1024)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_falconpadded1024)
MAKE_SIG_KEYMGMT_FUNCTIONS(mayo1)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_mayo1)
MAKE_SIG_KEYMGMT_FUNCTIONS(mayo2)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_mayo2)
MAKE_SIG_KEYMGMT_FUNCTIONS(mayo3)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_mayo3)
MAKE_SIG_KEYMGMT_FUNCTIONS(mayo5)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_mayo5)
MAKE_SIG_KEYMGMT_FUNCTIONS(crossrsdp128balanced)
MAKE_SIG_KEYMGMT_FUNCTIONS(ov_is_pkc)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_ov_is_pkc)
MAKE_SIG_KEYMGMT_FUNCTIONS(ov_ip_pkc)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_ov_ip_pkc)
MAKE_SIG_KEYMGMT_FUNCTIONS(ov_is_pkc_skc)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_ov_is_pkc_skc)
MAKE_SIG_KEYMGMT_FUNCTIONS(ov_ip_pkc_skc)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_ov_ip_pkc_skc)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova1k)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_snova1k)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova1b)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_snova1b)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova1s)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_snova1s)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova3k)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_snova3k)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova3b)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_snova3b)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova3s)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_snova3s)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova5k)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_snova5k)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova5b)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_snova5b)
MAKE_SIG_KEYMGMT_FUNCTIONS(snova5s)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_snova5s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2128s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2128f)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2192s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2192f)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2256s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsasha2256f)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake128s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake128f)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake192s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake192f)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake256s)
MAKE_SIG_KEYMGMT_FUNCTIONS(slhdsashake256f)
MAKE_SIG_KEYMGMT_FUNCTIONS(mqom3cat1gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_mqom3cat1gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(mqom3cat3gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_mqom3cat3gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(mqom3cat5gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_mqom3cat5gf16fastct)
MAKE_SIG_KEYMGMT_FUNCTIONS(faest128f)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_faest128f)
MAKE_SIG_KEYMGMT_FUNCTIONS(faest192f)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_faest192f)
MAKE_SIG_KEYMGMT_FUNCTIONS(faest256f)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_faest256f)
MAKE_SIG_KEYMGMT_FUNCTIONS(sdith3l1gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_sdith3l1gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(sdith3l3gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_sdith3l3gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(sdith3l5gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_sdith3l5gf2fast)
MAKE_SIG_KEYMGMT_FUNCTIONS(sqisignp3243)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_sqisignp3243)
MAKE_SIG_KEYMGMT_FUNCTIONS(sqisignp50027)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_sqisignp50027)
MAKE_SIG_KEYMGMT_FUNCTIONS(sqisignp66417)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_sqisignp66417)
MAKE_SIG_KEYMGMT_FUNCTIONS(qruov1q31l10shake)
MAKE_SIG_KEYMGMT_FUNCTIONS(p256_qruov1q31l10shake)
MAKE_SIG_KEYMGMT_FUNCTIONS(qruov3q31l10shake)
MAKE_SIG_KEYMGMT_FUNCTIONS(p384_qruov3q31l10shake)
MAKE_SIG_KEYMGMT_FUNCTIONS(qruov5q31l10shake)
MAKE_SIG_KEYMGMT_FUNCTIONS(p521_qruov5q31l10shake)

MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo640aes, OQS_KEM_alg_efrodokem_640_aes, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_efrodo640aes, OQS_KEM_alg_efrodokem_640_aes,
                               128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_efrodo640aes,
                               OQS_KEM_alg_efrodokem_640_aes, 128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo640shake, OQS_KEM_alg_efrodokem_640_shake, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_efrodo640shake,
                               OQS_KEM_alg_efrodokem_640_shake, 128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_efrodo640shake,
                               OQS_KEM_alg_efrodokem_640_shake, 128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo976aes, OQS_KEM_alg_efrodokem_976_aes, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_efrodo976aes, OQS_KEM_alg_efrodokem_976_aes,
                               192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_efrodo976aes, OQS_KEM_alg_efrodokem_976_aes,
                               192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo976shake, OQS_KEM_alg_efrodokem_976_shake, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_efrodo976shake,
                               OQS_KEM_alg_efrodokem_976_shake, 192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_efrodo976shake,
                               OQS_KEM_alg_efrodokem_976_shake, 192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo1344aes, OQS_KEM_alg_efrodokem_1344_aes, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_efrodo1344aes,
                               OQS_KEM_alg_efrodokem_1344_aes, 256)
MAKE_KEM_KEYMGMT_FUNCTIONS(efrodo1344shake, OQS_KEM_alg_efrodokem_1344_shake,
                           256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_efrodo1344shake,
                               OQS_KEM_alg_efrodokem_1344_shake, 256)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo640aes, OQS_KEM_alg_frodokem_640_aes, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_frodo640aes, OQS_KEM_alg_frodokem_640_aes,
                               128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_frodo640aes, OQS_KEM_alg_frodokem_640_aes,
                               128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo640shake, OQS_KEM_alg_frodokem_640_shake, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_frodo640shake,
                               OQS_KEM_alg_frodokem_640_shake, 128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_frodo640shake,
                               OQS_KEM_alg_frodokem_640_shake, 128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo976aes, OQS_KEM_alg_frodokem_976_aes, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_frodo976aes, OQS_KEM_alg_frodokem_976_aes,
                               192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_frodo976aes, OQS_KEM_alg_frodokem_976_aes,
                               192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo976shake, OQS_KEM_alg_frodokem_976_shake, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_frodo976shake,
                               OQS_KEM_alg_frodokem_976_shake, 192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_frodo976shake,
                               OQS_KEM_alg_frodokem_976_shake, 192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo1344aes, OQS_KEM_alg_frodokem_1344_aes, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_frodo1344aes, OQS_KEM_alg_frodokem_1344_aes,
                               256)
MAKE_KEM_KEYMGMT_FUNCTIONS(frodo1344shake, OQS_KEM_alg_frodokem_1344_shake, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_frodo1344shake,
                               OQS_KEM_alg_frodokem_1344_shake, 256)
MAKE_KEM_KEYMGMT_FUNCTIONS(mlkem512, OQS_KEM_alg_ml_kem_512, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(SecP256r1MLKEM512, OQS_KEM_alg_ml_kem_512, 128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_mlkem512, OQS_KEM_alg_ml_kem_512, 128, 1)

MAKE_KEM_ECBP_KEYMGMT_FUNCTIONS(bp256_mlkem512, OQS_KEM_alg_ml_kem_512, 128, 1)
MAKE_KEM_KEYMGMT_FUNCTIONS(mlkem768, OQS_KEM_alg_ml_kem_768, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_mlkem768, OQS_KEM_alg_ml_kem_768, 192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_mlkem768, OQS_KEM_alg_ml_kem_768, 192, 1)

MAKE_KEM_ECBP_KEYMGMT_FUNCTIONS(bp384_mlkem768, OQS_KEM_alg_ml_kem_768, 192, 1)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(X25519MLKEM768, OQS_KEM_alg_ml_kem_768, 128, 1)
MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(SecP256r1MLKEM768, OQS_KEM_alg_ml_kem_768, 128)
MAKE_KEM_KEYMGMT_FUNCTIONS(mlkem1024, OQS_KEM_alg_ml_kem_1024, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_mlkem1024, OQS_KEM_alg_ml_kem_1024, 256)
MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(SecP384r1MLKEM1024, OQS_KEM_alg_ml_kem_1024, 192)

MAKE_KEM_ECBP_KEYMGMT_FUNCTIONS(bp512_mlkem1024, OQS_KEM_alg_ml_kem_1024, 256,
                                1)
MAKE_KEM_KEYMGMT_FUNCTIONS(bikel1, OQS_KEM_alg_bike_l1, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_bikel1, OQS_KEM_alg_bike_l1, 128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_bikel1, OQS_KEM_alg_bike_l1, 128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(bikel3, OQS_KEM_alg_bike_l3, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_bikel3, OQS_KEM_alg_bike_l3, 192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_bikel3, OQS_KEM_alg_bike_l3, 192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(bikel5, OQS_KEM_alg_bike_l5, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_bikel5, OQS_KEM_alg_bike_l5, 256)
MAKE_KEM_KEYMGMT_FUNCTIONS(hqc1, OQS_KEM_alg_hqc_1, 128)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p256_hqc1, OQS_KEM_alg_hqc_1, 128)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x25519_hqc1, OQS_KEM_alg_hqc_1, 128, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(hqc3, OQS_KEM_alg_hqc_3, 192)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p384_hqc3, OQS_KEM_alg_hqc_3, 192)

MAKE_KEM_ECX_KEYMGMT_FUNCTIONS(x448_hqc3, OQS_KEM_alg_hqc_3, 192, 0)
MAKE_KEM_KEYMGMT_FUNCTIONS(hqc5, OQS_KEM_alg_hqc_5, 256)

MAKE_KEM_ECP_KEYMGMT_FUNCTIONS(p521_hqc5, OQS_KEM_alg_hqc_5, 256)
///// OQS_TEMPLATE_FRAGMENT_KEYMGMT_FUNCTIONS_END
