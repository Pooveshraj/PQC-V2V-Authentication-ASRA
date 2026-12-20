#include "tesla.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <oqs/rand.h>

static void sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    unsigned int olen = 0;
    EVP_Digest(in, len, out, &olen, EVP_sha256(), NULL);
}

void tesla_hash_step(const uint8_t in[TESLA_KEY_LEN], uint8_t out[TESLA_KEY_LEN]) { sha256(in, TESLA_KEY_LEN, out); }

bool tesla_sender_init(TeslaSender *s, uint32_t n, double t0, double delta, uint32_t d)
{
    memset(s, 0, sizeof(*s));
    s->chain = malloc((size_t)(n + 1) * TESLA_KEY_LEN);
    if (!s->chain) return false;
    s->n = n; s->t0 = t0; s->delta = delta; s->d = d;
    OQS_randombytes(s->chain + (size_t)n * TESLA_KEY_LEN, TESLA_KEY_LEN);   /* K_n */
    for (int64_t j = (int64_t)n; j >= 1; j--)                                /* K_{j-1} = H(K_j) */
        sha256(s->chain + (size_t)j * TESLA_KEY_LEN, TESLA_KEY_LEN,
               s->chain + (size_t)(j - 1) * TESLA_KEY_LEN);
    return true;
}

void tesla_sender_free(TeslaSender *s)
{
    if (s->chain) {
        OPENSSL_cleanse(s->chain, (size_t)(s->n + 1) * TESLA_KEY_LEN);
        free(s->chain);
    }
    s->chain = NULL;
}

const uint8_t *tesla_sender_key(const TeslaSender *s, uint32_t idx)
{
    if (idx > s->n) return NULL;
    return s->chain + (size_t)idx * TESLA_KEY_LEN;
}

uint32_t tesla_interval(double t, double t0, double delta)
{
    if (t < t0) return 0;
    return (uint32_t)floor((t - t0) / delta) + 1;
}

void tesla_mac_key(const uint8_t key[TESLA_KEY_LEN], uint8_t mac_key[TESLA_KEY_LEN])
{
    uint8_t buf[9 + TESLA_KEY_LEN];
    memcpy(buf, "TESLA-MAC", 9);
    memcpy(buf + 9, key, TESLA_KEY_LEN);
    sha256(buf, sizeof(buf), mac_key);
}

void tesla_mac(const uint8_t mac_key[TESLA_KEY_LEN], const uint8_t *msg, size_t len, uint8_t tag[TESLA_MAC_LEN])
{
    unsigned int tlen = 0;
    HMAC(EVP_sha256(), mac_key, TESLA_KEY_LEN, msg, len, tag, &tlen);
}

bool tesla_mac_verify(const uint8_t key[TESLA_KEY_LEN], const uint8_t *msg, size_t len, const uint8_t tag[TESLA_MAC_LEN])
{
    uint8_t mk[TESLA_KEY_LEN], t[TESLA_MAC_LEN];
    tesla_mac_key(key, mk);
    tesla_mac(mk, msg, len, t);
    return CRYPTO_memcmp(t, tag, TESLA_MAC_LEN) == 0;
}

size_t tesla_followup_auth_bytes(const char *sender_id, double ts, uint32_t idx,
                                 const uint8_t disclosed_key[TESLA_KEY_LEN], uint8_t *out)
{
    size_t o = 0;
    memset(out, 0, TESLA_ID_LEN);
    strncpy((char *)out, sender_id, TESLA_ID_LEN);
    o += TESLA_ID_LEN;
    memcpy(out + o, &ts, TESLA_TS_LEN); o += TESLA_TS_LEN;
    out[o++] = (uint8_t)(idx >> 24); out[o++] = (uint8_t)(idx >> 16);
    out[o++] = (uint8_t)(idx >> 8);  out[o++] = (uint8_t)idx;
    if (disclosed_key) memcpy(out + o, disclosed_key, TESLA_KEY_LEN);
    else memset(out + o, 0, TESLA_KEY_LEN);
    o += TESLA_KEY_LEN;
    return o;   /* 76 bytes */
}

void tesla_receiver_anchor(TeslaReceiver *r, const uint8_t k0[TESLA_KEY_LEN], double t0, double delta, uint32_t d)
{
    r->anchored = true;
    memcpy(r->last_key, k0, TESLA_KEY_LEN);
    r->last_idx = 0;
    r->t0 = t0; r->delta = delta; r->d = d;
}

bool tesla_key_derives_to(const uint8_t key[TESLA_KEY_LEN], uint32_t idx,
                          const uint8_t anchor[TESLA_KEY_LEN], uint32_t anchor_idx)
{
    if (idx < anchor_idx) return false;
    uint8_t cur[TESLA_KEY_LEN], nxt[TESLA_KEY_LEN];
    memcpy(cur, key, TESLA_KEY_LEN);
    for (uint32_t j = idx; j > anchor_idx; j--) {
        sha256(cur, TESLA_KEY_LEN, nxt);
        memcpy(cur, nxt, TESLA_KEY_LEN);
    }
    return CRYPTO_memcmp(cur, anchor, TESLA_KEY_LEN) == 0;
}

bool tesla_receiver_check_key(TeslaReceiver *r, const uint8_t key[TESLA_KEY_LEN], uint32_t idx)
{
    if (!r->anchored) return false;
    if (idx == r->last_idx) return CRYPTO_memcmp(key, r->last_key, TESLA_KEY_LEN) == 0;
    if (idx < r->last_idx) return false;
    if (!tesla_key_derives_to(key, idx, r->last_key, r->last_idx)) return false;
    memcpy(r->last_key, key, TESLA_KEY_LEN);
    r->last_idx = idx;
    return true;
}

bool tesla_receiver_safe(const TeslaReceiver *r, uint32_t idx, double t_recv, double max_sync_err)
{
    /* Latest interval the sender can be in at t_recv (allowing clock offset). */
    uint32_t sender_latest = tesla_interval(t_recv + max_sync_err, r->t0, r->delta);
    /* K_idx is disclosed during interval idx + d; the packet is safe only if
     * the sender cannot yet have reached that interval. */
    return sender_latest < idx + r->d;
}
