/* Optional pairwise session key: hybrid X25519 + ML-KEM-768.
 * key = SHA3-256(ss_mlkem | ss_x25519 | ct_x25519 | pk_x25519)  (X-Wing style combiner),
 * so the key stays secret unless BOTH the ML-KEM and the X25519 private keys are compromised. */
#include "sca_pqv2v.h"

#include <string.h>
#include <oqs/oqs.h>
#include <openssl/crypto.h>

#define KEM_PK 1184
#define KEM_CT 1088

static bool x_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t out[32])
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(priv, NULL);
    size_t l = 32;
    bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1
              && EVP_PKEY_derive(c, out, &l) == 1 && l == 32;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static void combine(const uint8_t ssk[32], const uint8_t ssx[32], const uint8_t ctx[32], const uint8_t pkx[32], uint8_t out[32])
{
    uint8_t b[128]; unsigned int l = 32;
    memcpy(b, ssk, 32); memcpy(b + 32, ssx, 32); memcpy(b + 64, ctx, 32); memcpy(b + 96, pkx, 32);
    EVP_Digest(b, sizeof b, out, &l, EVP_sha3_256(), NULL);
    OPENSSL_cleanse(b, sizeof b);
}

bool sca_hkem_keygen(SCA_HKemKeys *k)
{
    memset(k, 0, sizeof *k);
    if (OQS_KEM_ml_kem_768_keypair(k->pk, k->kem_sk) != OQS_SUCCESS) return false;
    k->x25519 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    size_t l = 32;
    return k->x25519 && EVP_PKEY_get_raw_public_key(k->x25519, k->pk + KEM_PK, &l) == 1 && l == 32;
}

void sca_hkem_free(SCA_HKemKeys *k)
{
    OPENSSL_cleanse(k->kem_sk, sizeof k->kem_sk);
    EVP_PKEY_free(k->x25519);
    k->x25519 = NULL;
}

bool sca_hkem_encaps(const uint8_t pk[SCA_HKEM_PK_LEN], uint8_t ct[SCA_HKEM_CT_LEN], uint8_t key[32])
{
    uint8_t ssk[32], ssx[32];
    bool ok = false;
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pk + KEM_PK, 32);
    EVP_PKEY *eph = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    size_t l = 32;
    if (peer && eph && OQS_KEM_ml_kem_768_encaps(ct, ssk, pk) == OQS_SUCCESS && x_derive(eph, peer, ssx)
        && EVP_PKEY_get_raw_public_key(eph, ct + KEM_CT, &l) == 1 && l == 32) {
        combine(ssk, ssx, ct + KEM_CT, pk + KEM_PK, key);
        ok = true;
    }
    OPENSSL_cleanse(ssk, 32); OPENSSL_cleanse(ssx, 32);
    EVP_PKEY_free(peer); EVP_PKEY_free(eph);
    return ok;
}

bool sca_hkem_decaps(const SCA_HKemKeys *k, const uint8_t ct[SCA_HKEM_CT_LEN], uint8_t key[32])
{
    uint8_t ssk[32], ssx[32];
    bool ok = false;
    EVP_PKEY *eph = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, ct + KEM_CT, 32);
    if (eph && OQS_KEM_ml_kem_768_decaps(ssk, ct, k->kem_sk) == OQS_SUCCESS && x_derive(k->x25519, eph, ssx)) {
        combine(ssk, ssx, ct + KEM_CT, k->pk + KEM_PK, key);
        ok = true;
    }
    OPENSSL_cleanse(ssk, 32); OPENSSL_cleanse(ssx, 32);
    EVP_PKEY_free(eph);
    return ok;
}
