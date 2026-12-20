/* SCA-PQV2V: keys, certificates, static hybrid bootstrap, 68-byte follow-ups, fragmentation. */
#include "sca_pqv2v.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>

/* ------------------------------------------------------------------ encoding helpers */
void sca_put_u32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; }
uint32_t sca_get_u32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* ------------------------------------------------------------------ certificates */
void sca_cert_digest(const uint8_t pk[SCA_MLDSA65_PK_LEN], uint8_t out[SCA_DIGEST_LEN])
{
    uint8_t h[32]; unsigned int hl = 0;
    EVP_Digest(pk, SCA_MLDSA65_PK_LEN, h, &hl, EVP_sha256(), NULL);
    memcpy(out, h, SCA_DIGEST_LEN);
}

void sca_sender_id(const uint8_t d[SCA_DIGEST_LEN], char out[SCA_ID_HEX_LEN + 1])
{
    for (int i = 0; i < SCA_DIGEST_LEN; i++) snprintf(out + 2 * i, 3, "%02x", d[i]);
}

void sca_certstore_init(SCA_CertStore *cs) { memset(cs, 0, sizeof *cs); }

bool sca_certstore_add(SCA_CertStore *cs, const SCA_Cert *c)
{
    if (cs->n == cs->cap) {
        size_t cap = cs->cap ? 2 * cs->cap : 16;
        SCA_Cert *p = realloc(cs->certs, cap * sizeof *p);
        if (!p) return false;
        cs->certs = p; cs->cap = cap;
    }
    cs->certs[cs->n] = *c;
    if (c->ecdsa_pk) EVP_PKEY_up_ref(c->ecdsa_pk);
    cs->n++;
    return true;
}

const SCA_Cert *sca_certstore_find(const SCA_CertStore *cs, const uint8_t digest[SCA_DIGEST_LEN])
{
    for (size_t i = 0; i < cs->n; i++)
        if (memcmp(cs->certs[i].digest, digest, SCA_DIGEST_LEN) == 0) return &cs->certs[i];
    return NULL;
}

void sca_certstore_free(SCA_CertStore *cs)
{
    for (size_t i = 0; i < cs->n; i++) EVP_PKEY_free(cs->certs[i].ecdsa_pk);
    free(cs->certs);
    memset(cs, 0, sizeof *cs);
}

/* ------------------------------------------------------------------ keys */
bool sca_keys_generate(SCA_Keys *k)
{
    memset(k, 0, sizeof *k);
    if (OQS_SIG_ml_dsa_65_keypair(k->mldsa_pk, k->mldsa_sk) != OQS_SUCCESS) return false;
    k->ecdsa = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!k->ecdsa) return false;
    sca_cert_digest(k->mldsa_pk, k->digest);
    sca_sender_id(k->digest, k->id);
    return true;
}

void sca_keys_free(SCA_Keys *k)
{
    OPENSSL_cleanse(k->mldsa_sk, sizeof k->mldsa_sk);
    EVP_PKEY_free(k->ecdsa);
    k->ecdsa = NULL;
}

bool sca_keys_certificate(const SCA_Keys *k, SCA_Cert *out)
{
    memset(out, 0, sizeof *out);
    memcpy(out->digest, k->digest, SCA_DIGEST_LEN);
    memcpy(out->mldsa_pk, k->mldsa_pk, SCA_MLDSA65_PK_LEN);
    /* public part of the ECDSA key */
    unsigned char *der = NULL;
    int len = i2d_PUBKEY(k->ecdsa, &der);
    if (len <= 0) return false;
    const unsigned char *p = der;
    out->ecdsa_pk = d2i_PUBKEY(NULL, &p, len);
    OPENSSL_free(der);
    return out->ecdsa_pk != NULL;
}

/* ------------------------------------------------------------------ ECDSA P-256 with raw (r, s) */
bool sca_ecdsa_sign(EVP_PKEY *k, const uint8_t *m, size_t len, uint8_t out[SCA_ECDSA_SIG_LEN])
{
    bool ok = false;
    unsigned char der[80]; size_t dl = sizeof der;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (c && EVP_DigestSignInit(c, NULL, EVP_sha256(), NULL, k) == 1
          && EVP_DigestSign(c, der, &dl, m, len) == 1) {
        const unsigned char *p = der;
        ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)dl);
        if (s) {
            const BIGNUM *r, *sv; ECDSA_SIG_get0(s, &r, &sv);
            ok = BN_bn2binpad(r, out, 32) == 32 && BN_bn2binpad(sv, out + 32, 32) == 32;
            ECDSA_SIG_free(s);
        }
    }
    EVP_MD_CTX_free(c);
    return ok;
}

bool sca_ecdsa_verify(EVP_PKEY *k, const uint8_t *m, size_t len, const uint8_t sig[SCA_ECDSA_SIG_LEN])
{
    bool ok = false;
    ECDSA_SIG *s = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig, 32, NULL), *sv = BN_bin2bn(sig + 32, 32, NULL);
    unsigned char *der = NULL; int dl = 0;
    if (s && r && sv && ECDSA_SIG_set0(s, r, sv) == 1) {
        r = sv = NULL;
        dl = i2d_ECDSA_SIG(s, &der);
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (dl > 0 && c && EVP_DigestVerifyInit(c, NULL, EVP_sha256(), NULL, k) == 1)
        ok = EVP_DigestVerify(c, der, (size_t)dl, m, len) == 1;
    EVP_MD_CTX_free(c);
    OPENSSL_free(der);
    BN_free(r); BN_free(sv);
    ECDSA_SIG_free(s);
    return ok;
}

/* Signed content of the static bootstrap: sender id, K0, T0 and certificate digest. */
size_t sca_boot_challenge(const char *id, const uint8_t k0[TESLA_KEY_LEN], double t0,
                          const uint8_t digest[SCA_DIGEST_LEN], char *out)
{
    char k0h[2 * TESLA_KEY_LEN + 1], cdh[SCA_ID_HEX_LEN + 1];
    for (int i = 0; i < TESLA_KEY_LEN; i++) snprintf(k0h + 2 * i, 3, "%02x", k0[i]);
    sca_sender_id(digest, cdh);
    return (size_t)snprintf(out, SCA_CHALLENGE_MAX, "V2V_BOOTSTRAP:%s|K0:%s|T0:%.6f|CD:%s", id, k0h, t0, cdh);
}

/* ------------------------------------------------------------------ sender */
bool sca_sender_init(SCA_Sender *s, const SCA_Keys *keys, double t0, double delta, uint32_t d, uint32_t n)
{
    memset(s, 0, sizeof *s);
    s->keys = keys; s->t0 = t0; s->delta = delta; s->d = d;
    if (!tesla_sender_init(&s->chain, n, t0, delta, d)) return false;
    /* fragments of every repetition of this chain's bootstrap share one message id */
    uint8_t h[32]; unsigned int hl = 0; uint8_t in[SCA_DIGEST_LEN + TESLA_KEY_LEN];
    memcpy(in, keys->digest, SCA_DIGEST_LEN);
    memcpy(in + SCA_DIGEST_LEN, tesla_sender_key(&s->chain, 0), TESLA_KEY_LEN);
    EVP_Digest(in, sizeof in, h, &hl, EVP_sha256(), NULL);
    s->boot_msg_id = sca_get_u32(h);
    return true;
}

void sca_sender_free(SCA_Sender *s) { tesla_sender_free(&s->chain); }

bool sca_sender_bootstrap(SCA_Sender *s, double now, uint8_t out[SCA_BOOTSTRAP_LEN])
{
    const SCA_Keys *k = s->keys;
    const uint8_t *k0 = tesla_sender_key(&s->chain, 0);
    if (!s->signed_once) {                                   /* sign once per chain */
        char ch[SCA_CHALLENGE_MAX];
        size_t cl = sca_boot_challenge(k->id, k0, s->t0, k->digest, ch);
        size_t sl = 0;
        if (!sca_ecdsa_sign(k->ecdsa, (const uint8_t *)ch, cl, s->sig_cache)) return false;
        if (OQS_SIG_ml_dsa_65_sign(s->sig_cache + SCA_ECDSA_SIG_LEN, &sl, (const uint8_t *)ch, cl, k->mldsa_sk) != OQS_SUCCESS
            || sl != SCA_MLDSA65_SIG_LEN)
            return false;
        s->signed_once = true;
    }
    uint32_t idx = tesla_interval(now, s->t0, s->delta);
    uint32_t didx = idx > s->d ? idx - s->d : 0;
    const uint8_t *dk = tesla_sender_key(&s->chain, didx);
    if (!dk) return false;
    memset(out, 0, SCA_BOOTSTRAP_LEN);
    memcpy(out + SCA_B_CD, k->digest, SCA_DIGEST_LEN);
    memcpy(out + SCA_B_EC, s->sig_cache, SCA_ECDSA_SIG_LEN + SCA_MLDSA65_SIG_LEN);
    memcpy(out + SCA_B_ID, k->id, SCA_ID_HEX_LEN);
    memcpy(out + SCA_B_TS, &now, 8);                         /* unsigned fields change per repetition */
    memcpy(out + SCA_B_K0, k0, TESLA_KEY_LEN);
    memcpy(out + SCA_B_T0, &s->t0, 8);
    sca_put_u32(out + SCA_B_IDX, idx);
    memcpy(out + SCA_B_DK, dk, TESLA_KEY_LEN);
    return true;
}

void sca_followup_tag(const uint8_t key[TESLA_KEY_LEN], uint8_t m[SCA_FOLLOWUP_LEN])
{
    char id[SCA_ID_HEX_LEN + 1];
    double ts;
    uint8_t ab[128], mk[TESLA_KEY_LEN], full[TESLA_MAC_LEN];
    sca_sender_id(m, id);
    memcpy(&ts, m + SCA_FU_TS, 8);
    size_t al = tesla_followup_auth_bytes(id, ts, sca_get_u32(m + SCA_FU_IDX), m + SCA_FU_DK, ab);
    tesla_mac_key(key, mk);
    tesla_mac(mk, ab, al, full);
    memcpy(m + SCA_FU_TAG, full, SCA_FOLLOWUP_TAG_LEN);
    OPENSSL_cleanse(mk, sizeof mk);
}

bool sca_sender_followup(SCA_Sender *s, double now, uint8_t out[SCA_FOLLOWUP_LEN])
{
    uint32_t idx = tesla_interval(now, s->t0, s->delta);
    uint32_t didx = idx > s->d ? idx - s->d : 0;
    const uint8_t *ki = tesla_sender_key(&s->chain, idx), *kd = tesla_sender_key(&s->chain, didx);
    if (!ki || !kd || idx == 0) return false;               /* chain exhausted or not started */
    memcpy(out, s->keys->digest, SCA_DIGEST_LEN);
    memcpy(out + SCA_FU_TS, &now, 8);
    sca_put_u32(out + SCA_FU_IDX, idx);
    memcpy(out + SCA_FU_DK, kd, TESLA_KEY_LEN);
    sca_followup_tag(ki, out);
    return true;
}

/* ------------------------------------------------------------------ fragmentation */
int sca_fragment(const uint8_t *msg, size_t len, uint32_t msg_id, size_t max_frame,
                 uint8_t frames[][SCA_MAX_WSM_DATA], size_t frame_len[])
{
    if (max_frame > SCA_MAX_WSM_DATA || max_frame <= SCA_FRAG_HDR_LEN) return 0;
    size_t per = max_frame - SCA_FRAG_HDR_LEN;
    size_t k = (len + per - 1) / per;
    if (k == 0 || k > SCA_MAX_FRAGS) return 0;
    size_t unit = (len + k - 1) / k;                          /* balanced fragments */
    size_t off = 0;
    for (size_t i = 0; i < k; i++) {
        size_t part = (i == k - 1) ? len - off : unit;
        uint8_t *f = frames[i];
        sca_put_u32(f, msg_id);
        f[4] = (uint8_t)i; f[5] = (uint8_t)k;
        f[6] = (uint8_t)(part >> 8); f[7] = (uint8_t)part;
        memcpy(f + SCA_FRAG_HDR_LEN, msg + off, part);
        frame_len[i] = part + SCA_FRAG_HDR_LEN;
        off += part;
    }
    return (int)k;
}
