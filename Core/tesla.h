#ifndef TESLA_H
#define TESLA_H
/*
 * Hash-chain (TESLA-style) amortized broadcast authentication for SCA-PQV2V.
 *
 * A vehicle signs ONE bootstrap message with ML-DSA-65. The bootstrap binds
 * a hash-chain commitment K_0 and the chain start time T_0. Every later
 * message in interval i carries a 32-byte HMAC-SHA-256 tag computed with a
 * key derived from K_i, plus the chain key K_{i-d} of an earlier interval
 * (delayed disclosure). Receivers buffer a message until K_i is disclosed,
 * authenticate K_i against the committed chain, then check the tag.
 *
 * Interval i (i >= 1) covers [T_0 + (i-1)*delta, T_0 + i*delta).
 * Chain: K_n random, K_{j-1} = SHA-256(K_j), K_0 = commitment.
 * MAC key: K'_i = SHA-256("TESLA-MAC" || K_i)  (domain-separated from the chain).
 */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TESLA_KEY_LEN 32
#define TESLA_MAC_LEN 32
#define TESLA_ID_LEN  32

/* Wire sizes in bytes (binary encoding). */
#define TESLA_TS_LEN   8   /* IEEE-754 double timestamp            */
#define TESLA_IDX_LEN  4   /* uint32 interval index                */
#define TESLA_FOLLOWUP_LEN (TESLA_ID_LEN + TESLA_TS_LEN + TESLA_IDX_LEN + TESLA_KEY_LEN + TESLA_MAC_LEN) /* 108 */
#define TESLA_BOOTSTRAP_EXTRA_LEN (TESLA_KEY_LEN + TESLA_TS_LEN) /* K_0 + T_0 = 40 */

typedef struct {
    uint8_t *chain;     /* (n+1) * 32 bytes; chain[j] = K_j            */
    uint32_t n;         /* number of intervals covered by the chain    */
    double t0;          /* chain start time T_0 (s)                    */
    double delta;       /* interval length (s)                         */
    uint32_t d;         /* disclosure delay in intervals               */
} TeslaSender;

typedef struct {
    bool anchored;               /* bootstrap verified                 */
    uint8_t last_key[TESLA_KEY_LEN];
    uint32_t last_idx;           /* index of last authenticated key    */
    double t0;
    double delta;
    uint32_t d;
} TeslaReceiver;

/* Sender */
bool tesla_sender_init(TeslaSender *s, uint32_t n, double t0, double delta, uint32_t d);
void tesla_sender_free(TeslaSender *s);
const uint8_t *tesla_sender_key(const TeslaSender *s, uint32_t idx);   /* K_idx, NULL if out of range */
uint32_t tesla_interval(double t, double t0, double delta);            /* i such that t in interval i */

/* Primitives */
void tesla_hash_step(const uint8_t in[TESLA_KEY_LEN], uint8_t out[TESLA_KEY_LEN]);   /* SHA-256, one chain step */
void tesla_mac_key(const uint8_t key[TESLA_KEY_LEN], uint8_t mac_key[TESLA_KEY_LEN]);
void tesla_mac(const uint8_t mac_key[TESLA_KEY_LEN], const uint8_t *msg, size_t len, uint8_t tag[TESLA_MAC_LEN]);
bool tesla_mac_verify(const uint8_t key[TESLA_KEY_LEN], const uint8_t *msg, size_t len, const uint8_t tag[TESLA_MAC_LEN]);

/* Bytes covered by the MAC of a follow-up message. Returns length written (76). */
size_t tesla_followup_auth_bytes(const char *sender_id, double ts, uint32_t idx,
                                 const uint8_t disclosed_key[TESLA_KEY_LEN], uint8_t *out);

/* Receiver */
void tesla_receiver_anchor(TeslaReceiver *r, const uint8_t k0[TESLA_KEY_LEN], double t0, double delta, uint32_t d);
/* Authenticate a disclosed chain key K_idx against the last authenticated key.
 * Returns true and advances state if SHA-256^(idx-last_idx)(K_idx) == last_key. */
bool tesla_receiver_check_key(TeslaReceiver *r, const uint8_t key[TESLA_KEY_LEN], uint32_t idx);
/* Same check without changing state (used for buffered messages whose key is older). */
bool tesla_key_derives_to(const uint8_t key[TESLA_KEY_LEN], uint32_t idx,
                          const uint8_t anchor[TESLA_KEY_LEN], uint32_t anchor_idx);
/* TESLA security condition: when a message claiming interval idx arrives at
 * receiver time t_recv, the sender must not yet have disclosed K_idx, given a
 * maximum clock offset max_sync_err between sender and receiver. */
bool tesla_receiver_safe(const TeslaReceiver *r, uint32_t idx, double t_recv, double max_sync_err);

#ifdef __cplusplus
}
#endif
#endif
