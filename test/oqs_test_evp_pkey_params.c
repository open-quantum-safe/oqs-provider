// SPDX-License-Identifier: Apache-2.0 AND MIT

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "oqs_prov.h"
#include "test_common.h"

/** \brief A pair of keys. */
struct KeyPair {
    /** \brief The public key. */
    uint8_t *pubkey;

    /** \brief The public key length, in bytes. */
    size_t pubkey_len;

    /** \brief The private key. */
    uint8_t *privkey;

    /** \brief The private key length, in bytes. */
    size_t privkey_len;

    /** \brief Indicates if the pair of keys is from a quantum-resistant
     * algorithm (1) or not (0). */
    int is_pq;
};

/** \brief Frees the memory occupied by a KeyPair.
 *
 * \param kp Keypair to free. */
static void keypair_free(struct KeyPair *kp) {
    free(kp->pubkey);
    free(kp->privkey);
}

/** \brief Initializes an OpenSSL top-level context.
 *
 * \returns The top-level context, or `NULL` if an error occurred. */
static OSSL_LIB_CTX *init_openssl(void) {
    OSSL_LIB_CTX *ctx;

    if (!(ctx = OSSL_LIB_CTX_new())) {
        fputs(cRED "failed to initialize a new `OSSL_LIB_CTX` " cNORM "\n",
              stderr);
    }

    return ctx;
}

/** \brief Initializes a context for the EVP_PKEY API.
 *
 * \param libctx Top-level OpenSSL context.
 * \paran alg The algorithm to use.
 *
 * \returns The EVP_PKEY context, or `NULL` if an error occurred. */
static EVP_PKEY_CTX *init_EVP_PKEY_CTX(OSSL_LIB_CTX *libctx, const char *alg) {
    EVP_PKEY_CTX *ctx;

    if (!(ctx = EVP_PKEY_CTX_new_from_name(libctx, alg, OQSPROV_PROPQ))) {
        fprintf(stderr,
                cRED "`EVP_PKEY_CTX_new_from_name` failed with algorithm %s: ",
                alg);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
    }

    return ctx;
}

/** \brief Initializes the keygen operation on an EVP_PKEY context.
 *
 * \param ctx EVP_PKEY context.
 *
 * \returns 0 on success. */
static int init_keygen(EVP_PKEY_CTX *ctx) {
    int err;

    if ((err = EVP_PKEY_keygen_init(ctx)) == -2) {
        fputs(cRED "`EVP_PKEY_keygen_init` failed, couldn't initialize "
                   "keygen: not "
                   "supported" cNORM "\n",
              stderr);
    } else if (err <= 0) {
        fputs(cRED
              "`EVP_PKEY_keygen_init` failed, couldn't initialize keygen: ",
              stderr);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
    }

    return err;
}

/** \brief Generates the private key.
 *
 * \param ctx EVP_PKEY context.
 *
 * \returns The private key, or `NULL` if an error occurred. */
static EVP_PKEY *generate_private_key(EVP_PKEY_CTX *ctx) {
    EVP_PKEY *private_key = NULL;
    int err;

    if ((err = EVP_PKEY_generate(ctx, &private_key)) == -2) {
        fputs(cRED "`EVP_PKEY_generate` failed, couldn't generate: not "
                   "supported" cNORM "\n",
              stderr);
    } else if (err <= 0) {
        fputs(cRED "`EVP_PKEY_generate` failed, couldn't generate: ", stderr);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
    }

    return private_key;
}

/** \brief Extracts the classical keys from an hybrid key.
 *
 * \param private_key The private key.
 * \param[out] out Key pair where to write the keys.
 *
 * \returns 0 on success. */
static int private_key_params_get_classical_keys(const EVP_PKEY *private_key,
                                                 struct KeyPair *out) {
    int ret = -1;

    if (get_param_octet_string(private_key,
                               OQS_HYBRID_PKEY_PARAM_CLASSICAL_PUB_KEY,
                               &out->pubkey, &out->pubkey_len)) {
        goto out;
    }
    if (get_param_octet_string(private_key,
                               OQS_HYBRID_PKEY_PARAM_CLASSICAL_PRIV_KEY,
                               &out->privkey, &out->privkey_len)) {
        goto free_pubkey;
    }
    ret = 0;
    goto out;

free_pubkey:
    free(out->pubkey);

out:
    return ret;
}

/** \brief Extracts the quantum-resistant keys from an hybrid key.
 *
 * \param private_key The private key.
 * \param[out] out Key pair where to write the keys.
 *
 * \returns 0 on success. */
static int private_key_params_get_pq_keys(const EVP_PKEY *private_key,
                                          struct KeyPair *out) {
    int ret = -1;

    if (get_param_octet_string(private_key, OQS_HYBRID_PKEY_PARAM_PQ_PUB_KEY,
                               &out->pubkey, &out->pubkey_len)) {
        goto out;
    }
    if (get_param_octet_string(private_key, OQS_HYBRID_PKEY_PARAM_PQ_PRIV_KEY,
                               &out->privkey, &out->privkey_len)) {
        goto free_pubkey;
    }
    ret = 0;
    goto out;

free_pubkey:
    free(out->pubkey);

out:
    return ret;
}

/** \brief Extracts the combination of classical+hybrid keys from an hybrid
 * key.
 *
 * \param private_key The private key.
 * \param[out] out Key pair where to write the keys.
 *
 * \returns 0 on success. */
static int private_key_params_get_full_keys(const EVP_PKEY *private_key,
                                            struct KeyPair *out) {
    int ret = -1;

    if (get_param_octet_string(private_key, OSSL_PKEY_PARAM_PUB_KEY,
                               &out->pubkey, &out->pubkey_len)) {
        goto out;
    }
    if (get_param_octet_string(private_key, OSSL_PKEY_PARAM_PRIV_KEY,
                               &out->privkey, &out->privkey_len)) {
        goto free_pubkey;
    }
    ret = 0;
    goto out;

free_pubkey:
    free(out->pubkey);

out:
    return ret;
}

/** \brief Reconstitutes the combination of a classical key and a
 * quantum-resistant key.
 *
 * \param classical Classical key.
 * \param classical_n Length in bytes of `classical`.
 * \param pq Quantum-resistant key.
 * \param pq_n Length in bytes of `pq`.
 * \param reverse Reverses the order of shares
 * \param[out] buf Out buffer.
 * \param[out] buf_n Length in bytes of `buf`.
 *
 * \returns 0 on success. */
static int reconstitute_keys(const uint8_t *classical, const size_t classical_n,
                             const uint8_t *pq, const size_t pq_n, int reverse,
                             uint8_t **buf, size_t *buf_len) {
    uint32_t header;
    int ret = -1;

    *buf_len = sizeof(uint32_t) + classical_n + pq_n;
    if (!(*buf = malloc(*buf_len))) {
        fprintf(stderr, cRED "failed to allocate %#zx byte(s)" cNORM "\n",
                *buf_len);
        goto out;
    }
    header = classical_n;
    (*buf)[0] = header >> 0x18;
    (*buf)[1] = header >> 0x10;
    (*buf)[2] = header >> 0x8;
    (*buf)[3] = header;

    if (!reverse) {
        memcpy(*buf + sizeof(header), classical, classical_n);
        memcpy(*buf + sizeof(header) + classical_n, pq, pq_n);
    } else {
        memcpy(*buf + sizeof(header), pq, pq_n);
        memcpy(*buf + sizeof(header) + pq_n, classical, classical_n);
    }
    ret = 0;

out:
    return ret;
}

/** \brief Verifies the consistency between pairs of keys.
 *
 * \param classical The classical keypair.
 * \param pq The quantum-resistant keypair.
 * \param comb The combination of both classical+quantum-resistant keypairs.
 *
 * \returns 0 on success. */
static int keypairs_verify_consistency(const struct KeyPair *classical,
                                       const struct KeyPair *pq,
                                       const struct KeyPair *comb) {
    uint8_t *reconstitution, *reconstitution_rev;
    size_t n;
    int ret = -1;

    if (reconstitute_keys(classical->pubkey, classical->pubkey_len, pq->pubkey,
                          pq->pubkey_len, 1, &reconstitution, &n)) {
        goto out;
    }
    if (reconstitute_keys(classical->pubkey, classical->pubkey_len, pq->pubkey,
                          pq->pubkey_len, 0, &reconstitution_rev, &n)) {
        goto out;
    }
    if (n != comb->pubkey_len) {
        fprintf(stderr,
                cRED "expected %#zx byte(s) for reconstitution of "
                     "pubkey, got %#zx" cNORM "\n",
                comb->pubkey_len, n);
        goto free_reconstitute;
    }
    if (memcmp(reconstitution, comb->pubkey, n) &&
        memcmp(reconstitution_rev, comb->pubkey, n)) {
        fputs(cRED "pubkey and comb->pubkey differ " cNORM "\n", stderr);
        fputs(cRED "pubkey: ", stderr);
        hexdump(reconstitution, n);
        fputs("\ncomb->pubkey: ", stderr);
        hexdump(comb->pubkey, n);
        fputs(cNORM "\n", stderr);
        goto free_reconstitute;
    }
    free(reconstitution);
    free(reconstitution_rev);

    if (reconstitute_keys(classical->privkey, classical->privkey_len,
                          pq->privkey, pq->privkey_len, 0, &reconstitution,
                          &n)) {
        goto out;
    }
    if (reconstitute_keys(classical->privkey, classical->privkey_len,
                          pq->privkey, pq->privkey_len, 1, &reconstitution_rev,
                          &n)) {
        goto out;
    }
    if (n != comb->privkey_len) {
        fprintf(stderr,
                "expected %#zx byte(s) for reconstitution of privkey, "
                "got %#zx\n",
                comb->privkey_len, n);
        goto free_reconstitute;
    }
    if (memcmp(reconstitution, comb->privkey, n) &&
        memcmp(reconstitution_rev, comb->privkey, n)) {
        fputs(cRED "privkey and comb->privkey differ" cNORM "\n", stderr);
        fputs(cRED "privkey: ", stderr);
        hexdump(reconstitution, n);
        fputs("\ncomb->privkey: ", stderr);
        hexdump(comb->privkey, n);
        fputs(cNORM "\n", stderr);
        goto free_reconstitute;
    }
    ret = 0;

free_reconstitute:
    free(reconstitution);
    free(reconstitution_rev);

out:
    return ret;
}

/** \brief Tests an algorithm.
 *
 * \param libctx Top-level OpenSSL context.
 * \param algname Algorithm name.
 *
 * \returns 0 on success. */
static int test_algorithm(OSSL_LIB_CTX *libctx, const char *algname) {
    EVP_PKEY_CTX *evp_pkey_ctx;
    EVP_PKEY *private_key;
    struct KeyPair classical_keypair;
    struct KeyPair pq_keypair;
    struct KeyPair full_keypair;
    int ret = -1;

    if (!(evp_pkey_ctx = init_EVP_PKEY_CTX(libctx, algname))) {
        goto out;
    }

    if (init_keygen(evp_pkey_ctx) != 1) {
        goto free_evp_pkey_ctx;
    }

    if (!(private_key = generate_private_key(evp_pkey_ctx))) {
        goto free_evp_pkey_ctx;
    }

    if (private_key_params_get_classical_keys(private_key,
                                              &classical_keypair)) {
        goto free_private_key;
    }

    if (private_key_params_get_pq_keys(private_key, &pq_keypair)) {
        goto free_classical_keypair;
    }

    if (private_key_params_get_full_keys(private_key, &full_keypair)) {
        goto free_pq_keypair;
    }

    if (!keypairs_verify_consistency(&classical_keypair, &pq_keypair,
                                     &full_keypair)) {
        ret = 0;
    }

    keypair_free(&full_keypair);

free_pq_keypair:
    keypair_free(&pq_keypair);

free_classical_keypair:
    keypair_free(&classical_keypair);

free_private_key:
    EVP_PKEY_free(private_key);

free_evp_pkey_ctx:
    EVP_PKEY_CTX_free(evp_pkey_ctx);

out:
    return ret;
}

/** \brief Tests that get_params succeeds on a pubkey-only hybrid key.
 *
 * Regression test for GHSA-mqwg-cg22-g8r8: oqsx_get_hybrid_params() had a
 * duplicate NULL check (comp_privkey checked twice instead of also checking
 * privkey), which caused it to dereference a NULL privkey pointer when only
 * a public key was present.
 *
 * \param libctx Top-level OpenSSL context.
 * \param algname Algorithm name.
 *
 * \returns 0 on success. */
static int test_pubkey_only_hybrid_get_params(OSSL_LIB_CTX *libctx,
                                              const char *algname) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL, *pubonly = NULL;
    OSSL_PARAM *todata_params = NULL;
    uint8_t *buf = NULL;
    size_t buf_len = 0;
    int ret = -1;

    /* Generate a full keypair. */
    ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ);
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_generate(ctx, &key) != 1) {
        fprintf(stderr,
                cRED "  pubkey-only test: keygen failed for %s" cNORM "\n",
                algname);
        goto err;
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    /* Export only the public key. */
    if (EVP_PKEY_todata(key, EVP_PKEY_PUBLIC_KEY, &todata_params) != 1) {
        fprintf(stderr,
                cRED "  pubkey-only test: todata failed for %s" cNORM "\n",
                algname);
        goto err;
    }

    /* Re-import as a public-key-only EVP_PKEY. */
    ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ);
    if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &pubonly, EVP_PKEY_PUBLIC_KEY, todata_params) !=
            1) {
        fprintf(stderr,
                cRED "  pubkey-only test: fromdata failed for %s" cNORM "\n",
                algname);
        goto err;
    }

    /* Request the classical public key param -- this calls
     * oqsx_get_hybrid_params(). Before the fix, the duplicate NULL check
     * would let the code dereference key->privkey even though it is NULL. */
    if (EVP_PKEY_get_octet_string_param(pubonly,
                                        OQS_HYBRID_PKEY_PARAM_CLASSICAL_PUB_KEY,
                                        NULL, 0, &buf_len) != 1) {
        fprintf(stderr,
                cRED "  pubkey-only test: get classical pubkey size "
                     "failed for %s" cNORM "\n",
                algname);
        goto err;
    }
    buf = malloc(buf_len);
    if (!buf) {
        fprintf(stderr, cRED "  pubkey-only test: malloc failed" cNORM "\n");
        goto err;
    }
    if (EVP_PKEY_get_octet_string_param(pubonly,
                                        OQS_HYBRID_PKEY_PARAM_CLASSICAL_PUB_KEY,
                                        buf, buf_len, &buf_len) != 1) {
        fprintf(stderr,
                cRED "  pubkey-only test: get classical pubkey "
                     "failed for %s" cNORM "\n",
                algname);
        goto err;
    }
    if (buf_len == 0) {
        fprintf(stderr,
                cRED "  pubkey-only test: classical pubkey is empty "
                     "for %s" cNORM "\n",
                algname);
        goto err;
    }
    ret = 0;

err:
    free(buf);
    EVP_PKEY_free(key);
    EVP_PKEY_free(pubonly);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(todata_params);
    return ret;
}

/** \brief Tests that KEM decapsulation fails cleanly after the private key has
 * been dropped via OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY.
 *
 * Regression test for GHSA-g63q-c378-wphj (canonical reference for this fix):
 * dropping the private key via the encoded-public-key param left comp_privkey[]
 * dangling into the freed buffer, which KEM decaps then read. Post-fix, decaps
 * must fail rather than read freed memory (heap-use-after-free under
 * AddressSanitizer on a vulnerable build).
 *
 * Uses only public OpenSSL API and self-selects KEMs (signatures cannot
 * encapsulate), so it is safe to call for every keymgmt algorithm.
 *
 * \param libctx Top-level OpenSSL context.
 * \param algname Algorithm name.
 *
 * \returns 0 on success (including for non-KEM algorithms, which are skipped).
 */
static int test_decaps_after_set_encoded_public_key(OSSL_LIB_CTX *libctx,
                                                    const char *algname) {
    EVP_PKEY_CTX *ctx = NULL, *encctx = NULL, *decctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *encpub = NULL, *ct = NULL, *secret = NULL;
    size_t encpub_len = 0, ctlen = 0, secretlen = 0;
    int ret = -1;

    /* Generate a full keypair. */
    ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ);
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_generate(ctx, &key) != 1) {
        fprintf(stderr,
                cRED "  decaps-after-set-encoded-pubkey: keygen failed "
                     "for %s" cNORM "\n",
                algname);
        goto err;
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    /* Only KEM algorithms support encapsulation; signatures are skipped. */
    encctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
    if (!encctx) {
        goto err;
    }
    if (EVP_PKEY_encapsulate_init(encctx, NULL) <= 0) {
        ERR_clear_error();
        ret = 0; /* not a KEM: nothing to exercise here */
        goto err;
    }

    /* Produce a valid ciphertext from the public key (needs no private key). */
    if (EVP_PKEY_encapsulate(encctx, NULL, &ctlen, NULL, &secretlen) != 1) {
        goto err;
    }
    ct = malloc(ctlen);
    secret = malloc(secretlen);
    if (!ct || !secret) {
        fprintf(stderr, cRED "  decaps-after-set-encoded-pubkey: malloc "
                             "failed" cNORM "\n");
        goto err;
    }
    if (EVP_PKEY_encapsulate(encctx, ct, &ctlen, secret, &secretlen) != 1) {
        goto err;
    }

    /* Read the encoded public key back to feed it in at the expected size. */
    encpub_len = EVP_PKEY_get1_encoded_public_key(key, &encpub);
    if (encpub_len == 0 || encpub == NULL) {
        fprintf(stderr,
                cRED "  decaps-after-set-encoded-pubkey: get encoded pubkey "
                     "failed for %s" cNORM "\n",
                algname);
        goto err;
    }

    /* Trigger: setting the encoded public key frees the private key. */
    if (EVP_PKEY_set1_encoded_public_key(key, encpub, encpub_len) != 1) {
        fprintf(stderr,
                cRED "  decaps-after-set-encoded-pubkey: set encoded pubkey "
                     "failed for %s" cNORM "\n",
                algname);
        goto err;
    }

    /* Must fail cleanly now; a vulnerable build reads the freed privkey here.
     */
    decctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
    if (!decctx || EVP_PKEY_decapsulate_init(decctx, NULL) != 1) {
        goto err;
    }
    memset(secret, 0, secretlen);
    if (EVP_PKEY_decapsulate(decctx, secret, &secretlen, ct, ctlen) > 0) {
        fprintf(stderr,
                cRED "  decaps-after-set-encoded-pubkey: decapsulation "
                     "unexpectedly succeeded without a private key "
                     "for %s" cNORM "\n",
                algname);
        goto err;
    }
    ERR_clear_error(); /* the expected decapsulation failure raised errors */
    ret = 0;

err:
    free(encpub);
    free(ct);
    free(secret);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_CTX_free(encctx);
    EVP_PKEY_CTX_free(decctx);
    return ret;
}

/** \brief Tests that EVP_PKEY_fromdata rejects private-key-only parameters
 * when only EVP_PKEY_PUBLIC_KEY is selected.
 *
 * Regression test: previously oqsx_key_fromdata checked (pp1 == NULL &&
 * pp2 == NULL), allowing a private-key-only OSSL_PARAM array to pass under
 * public-key selection with both key->privkey and key->pubkey left NULL,
 * triggering a NULL pointer dereference in oqsx_key_recreate_classickey.
 *
 * \returns 0 on success. */
static int test_fromdata_privkey_only_public_selection(OSSL_LIB_CTX *libctx,
                                                       const char *algname) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL, *copy = NULL;
    OSSL_PARAM *todata_params = NULL;
    const OSSL_PARAM *pp_priv = NULL;
    OSSL_PARAM priv_only[2];
    int ret = -1;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ);
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_generate(ctx, &key) != 1) {
        goto err;
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    if (EVP_PKEY_todata(key, EVP_PKEY_PRIVATE_KEY, &todata_params) != 1) {
        goto err;
    }
    pp_priv = OSSL_PARAM_locate_const(todata_params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (pp_priv == NULL) {
        goto err;
    }
    priv_only[0] = *pp_priv;
    priv_only[1] = OSSL_PARAM_construct_end();

    ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ);
    if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1) {
        goto err;
    }
    if (EVP_PKEY_fromdata(ctx, &copy, EVP_PKEY_PUBLIC_KEY, priv_only) > 0 ||
        copy != NULL) {
        fprintf(stderr,
                cRED "  fromdata-privkey-only-public: unexpectedly succeeded "
                     "for %s" cNORM "\n",
                algname);
        goto err;
    }
    ERR_clear_error();
    ret = 0;

err:
    EVP_PKEY_free(copy);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(todata_params);
    return ret;
}

/** \brief Tests the export/import capacity of an algorithm.
 *
 * \param libctx Top-level OpenSSL context.
 * \param algname Algorithm name.
 *
 * \returns 0 on success. */
static int test_export_data(OSSL_LIB_CTX *libctx, const char *algname) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL, *copy = NULL;
    OSSL_PARAM *todata_params = NULL;
    int testresult = 1;

    testresult &= (ctx = EVP_PKEY_CTX_new_from_name(libctx, algname,
                                                    OQSPROV_PROPQ)) != NULL &&
                  EVP_PKEY_keygen_init(ctx) && EVP_PKEY_generate(ctx, &key);

    if (!testresult)
        goto err;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    testresult &=
        EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &todata_params) &&
        (ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, OQSPROV_PROPQ)) !=
            NULL &&
        EVP_PKEY_fromdata_init(ctx) &&
        EVP_PKEY_fromdata(ctx, &copy, EVP_PKEY_KEYPAIR, todata_params) &&
        EVP_PKEY_eq(key, copy);

err:
    EVP_PKEY_free(key);
    EVP_PKEY_free(copy);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(todata_params);
    return !testresult;
}

int main(int argc, char **argv) {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *default_provider;
    OSSL_PROVIDER *oqs_provider;
    const char *modulename;
    const char *configfile;
    const OSSL_ALGORITHM *algs;
    int query_nocache;
    int errcnt;
    int test = 0;

    if (!(libctx = init_openssl())) {
        goto end;
    }

    if (!(default_provider = load_default_provider(libctx))) {
        goto free_libctx;
    }

    T(argc == 3);
    modulename = argv[1];
    configfile = argv[2];

    if (!(oqs_provider = load_oqs_provider(libctx, modulename, configfile))) {
        fputs(cRED "  `oqs_provider` is NULL " cNORM "\n", stderr);
        goto unload_default_provider;
    }

    errcnt = 0;
    algs = OSSL_PROVIDER_query_operation(oqs_provider, OSSL_OP_KEYMGMT,
                                         &query_nocache);
    if (!algs) {
        fprintf(stderr, cRED "  No algorithms found" cNORM "\n");
        ERR_print_errors_fp(stderr);
        ++errcnt;
        goto unload_oqs_provider;
    }

    for (; algs->algorithm_names != NULL; ++algs) {
        test = test_export_data(libctx, algs->algorithm_names);
        test = test || test_fromdata_privkey_only_public_selection(
                           libctx, algs->algorithm_names);
        if (is_signature_algorithm_hybrid(algs->algorithm_names) ||
            is_kem_algorithm_hybrid(algs->algorithm_names)) {
            test = test || test_algorithm(libctx, algs->algorithm_names);
        }
        if (is_signature_algorithm_hybrid(algs->algorithm_names)) {
            test = test || test_pubkey_only_hybrid_get_params(
                               libctx, algs->algorithm_names);
        }
        /* KEMs only (function skips signatures) */
        test = test || test_decaps_after_set_encoded_public_key(
                           libctx, algs->algorithm_names);
        if (test) {
            ERR_print_errors_fp(stderr);
            fprintf(stderr,
                    cRED "EVP_PKEY params test failed for %s " cNORM "\n",
                    algs->algorithm_names);
            ++errcnt;
        } else {
            fprintf(stderr,
                    cGREEN "EVP_PKEY params test %s succeeded" cNORM "\n",
                    algs->algorithm_names);
        }
    }

unload_oqs_provider:
    OSSL_PROVIDER_unload(oqs_provider);

unload_default_provider:
    OSSL_PROVIDER_unload(default_provider);

free_libctx:
    OSSL_LIB_CTX_free(libctx);

end:
    TEST_ASSERT(errcnt == 0)
    return !test;
}
