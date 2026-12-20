/*
 * SCA-PQV2V protocol core (reference implementation).
 *
 *  - Static hybrid bootstrap: ECDSA P-256 + ML-DSA-65 over (sender id, K0, T0, certificate digest),
 *    signed once per hash chain, 3,497 bytes, sent as two balanced fragments.
 *  - 68-byte hash-chain follow-up messages:
 *      sender id 8 | timestamp 8 | interval index 4 | disclosed key 32 | truncated MAC tag 16
 *  - Receiver: verify-once bootstrap cache, freshness window W, hash-chain safety condition,
 *    delayed MAC verification after key disclosure.
 *  - Sender-side ASRA self-test (fixed-versus-random-key timing test on the vehicle's own key).
 *  - Optional hybrid X25519 + ML-KEM-768 pairwise session key.
 *
 * Primitives come from liboqs (ML-DSA-65, ML-KEM-768) and OpenSSL 3 (ECDSA P-256, X25519, SHA-2/3, HMAC).
 */
#ifndef SCA_PQV2V_H
#define SCA_PQV2V_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <openssl/evp.h>
#include "tesla.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ sizes (bytes)
 * Same wire format as the two-board program twopi/v2v_link.c.
 * Timestamps are IEEE-754 doubles in host byte order (little-endian on x86-64 and ARM64),
 * interval indices are big-endian uint32. */
#define SCA_MLDSA65_PK_LEN   1952
#define SCA_MLDSA65_SK_LEN   4032
#define SCA_MLDSA65_SIG_LEN  3309
#define SCA_ECDSA_SIG_LEN      64   /* P-256 (r, s), as carried in IEEE 1609.2 */
#define SCA_DIGEST_LEN          8   /* HashedId8-style certificate digest       */
#define SCA_ID_HEX_LEN         16   /* sender id = hex of the certificate digest */

/* follow-up: digest 8 | timestamp 8 | interval index 4 | disclosed key K_{i-d} 32 | tag 16 */
#define SCA_FOLLOWUP_LEN       68
#define SCA_FOLLOWUP_TAG_LEN   16   /* HMAC-SHA-256 truncated to 128 bits */
#define SCA_FU_TS               8
#define SCA_FU_IDX             16
#define SCA_FU_DK              20
#define SCA_FU_TAG             52

/* bootstrap: digest 8 | ECDSA 64 | ML-DSA-65 3,309 | sender id 32 | timestamp 8 | K0 32 | T0 8 |
 *            interval index 4 | disclosed key K_{idx-d} 32  = 3,497 B */
#define SCA_B_CD                0
#define SCA_B_EC                8
#define SCA_B_PQ               72
#define SCA_B_ID             3381
#define SCA_B_TS             3413
#define SCA_B_K0             3421
#define SCA_B_T0             3453
#define SCA_B_IDX            3461
#define SCA_B_DK             3465
#define SCA_BOOTSTRAP_LEN    3497

#define SCA_FRAG_HDR_LEN        8   /* message id 4 | index 1 | count 1 | length 2 */
#define SCA_MAX_WSM_DATA     2290   /* WSM Data limit used for fragmentation       */
#define SCA_MAX_FRAGS           4

/* ------------------------------------------------------------------ certificates */
typedef struct {
    uint8_t digest[SCA_DIGEST_LEN];
    uint8_t mldsa_pk[SCA_MLDSA65_PK_LEN];
    EVP_PKEY *ecdsa_pk;              /* public part only */
} SCA_Cert;

typedef struct {
    SCA_Cert *certs;
    size_t n, cap;
} SCA_CertStore;                     /* certificates already distributed by the PKI */

void sca_certstore_init(SCA_CertStore *cs);
bool sca_certstore_add(SCA_CertStore *cs, const SCA_Cert *c);
const SCA_Cert *sca_certstore_find(const SCA_CertStore *cs, const uint8_t digest[SCA_DIGEST_LEN]);
void sca_certstore_free(SCA_CertStore *cs);

/* certificate digest = first 8 bytes of SHA-256(ML-DSA-65 public key); sender id = its hex string */
void sca_cert_digest(const uint8_t mldsa_pk[SCA_MLDSA65_PK_LEN], uint8_t out[SCA_DIGEST_LEN]);
void sca_sender_id(const uint8_t digest[SCA_DIGEST_LEN], char out[SCA_ID_HEX_LEN + 1]);

/* ------------------------------------------------------------------ vehicle keys */
typedef struct {
    char id[SCA_ID_HEX_LEN + 1];     /* hex of the certificate digest */
    uint8_t mldsa_pk[SCA_MLDSA65_PK_LEN];
    uint8_t mldsa_sk[SCA_MLDSA65_SK_LEN];
    EVP_PKEY *ecdsa;                 /* key pair */
    uint8_t digest[SCA_DIGEST_LEN];
} SCA_Keys;

bool sca_keys_generate(SCA_Keys *k);
void sca_keys_free(SCA_Keys *k);
/* public certificate of these keys, for the certificate store */
bool sca_keys_certificate(const SCA_Keys *k, SCA_Cert *out);

/* ------------------------------------------------------------------ sender */
typedef struct {
    const SCA_Keys *keys;
    TeslaSender chain;
    double t0, delta;
    uint32_t d;
    uint8_t sig_cache[SCA_MLDSA65_SIG_LEN + SCA_ECDSA_SIG_LEN];
    bool signed_once;
    uint32_t boot_msg_id;
} SCA_Sender;

/* One hash chain of n intervals of length delta, starting at t0, disclosure delay d. */
bool sca_sender_init(SCA_Sender *s, const SCA_Keys *keys, double t0, double delta, uint32_t d, uint32_t n);
void sca_sender_free(SCA_Sender *s);

/* Static hybrid bootstrap (signed on the first call only). Writes SCA_BOOTSTRAP_LEN bytes. */
bool sca_sender_bootstrap(SCA_Sender *s, double now, uint8_t out[SCA_BOOTSTRAP_LEN]);
/* 68-byte follow-up for time now. */
bool sca_sender_followup(SCA_Sender *s, double now, uint8_t out[SCA_FOLLOWUP_LEN]);

/* Truncated tag of a follow-up: HMAC-SHA-256 under SHA-256("TESLA-MAC" | K_idx) over
 * tesla_followup_auth_bytes(sender id, timestamp, index, disclosed key). Writes the tag into msg. */
void sca_followup_tag(const uint8_t key[TESLA_KEY_LEN], uint8_t msg[SCA_FOLLOWUP_LEN]);

/* Balanced fragmentation; returns the number of fragments (0 on error). */
int sca_fragment(const uint8_t *msg, size_t len, uint32_t msg_id, size_t max_frame,
                 uint8_t frames[][SCA_MAX_WSM_DATA], size_t frame_len[]);

/* ------------------------------------------------------------------ receiver */
typedef enum {
    SCA_ACCEPT_BOOTSTRAP,       /* hybrid signatures verified, chain anchored          */
    SCA_ACCEPT_BOOTSTRAP_CACHED,/* byte-identical repetition of a verified bootstrap   */
    SCA_ACCEPT_FOLLOWUP,        /* disclosed key on the chain and MAC tag valid        */
    SCA_REJECT_UNKNOWN_CERT,
    SCA_REJECT_SIGNATURE,       /* ECDSA or ML-DSA-65 signature invalid               */
    SCA_REJECT_STALE,           /* outside the freshness window or chain lifetime     */
    SCA_REJECT_UNSAFE,          /* key of the claimed interval may already be public  */
    SCA_REJECT_MAC,
    SCA_EXPIRED                 /* key not disclosed within the maximum verify delay  */
} SCA_Decision;

const char *sca_decision_name(SCA_Decision d);

typedef void (*SCA_DecisionFn)(void *ctx, const uint8_t sender[SCA_DIGEST_LEN], SCA_Decision d,
                               uint32_t idx, double delay);

typedef struct {
    double freshness_window;   /* W  (s) */
    double max_clock_offset;   /* used in the safety condition (s) */
    double delta;              /* chain interval (s) */
    uint32_t d;                /* disclosure delay (intervals) */
    double chain_span;         /* chain lifetime (s) */
    double max_verify_delay;   /* drop follow-ups not verifiable in time (s) */
} SCA_RxParams;

void sca_rx_default_params(SCA_RxParams *p);

typedef struct SCA_Receiver SCA_Receiver;

SCA_Receiver *sca_rx_new(const SCA_CertStore *cs, const SCA_RxParams *p, SCA_DecisionFn fn, void *ctx);
void sca_rx_free(SCA_Receiver *rx);
/* one fragment of a bootstrap */
void sca_rx_fragment(SCA_Receiver *rx, const uint8_t *frame, size_t len, double now);
/* one 68-byte follow-up */
void sca_rx_followup(SCA_Receiver *rx, const uint8_t msg[SCA_FOLLOWUP_LEN], double now);
/* expire follow-ups that waited too long */
void sca_rx_tick(SCA_Receiver *rx, double now);

/* ------------------------------------------------------------------ ASRA self-test */
typedef struct {
    double welch_t;      /* Welch t of fixed-key vs random-key signing times          */
    double q10_z;        /* two-proportion z of the shares below the pooled 10th pct. */
    bool flagged;        /* |t| > threshold or |z| > threshold                        */
    double mean_fixed_ns, mean_random_ns;
    double wall_s;
} SCA_SelfTest;

/* Statistics only, on timings measured by the caller. */
void sca_selftest_stats(const double *fixed_ns, size_t nf, const double *random_ns, size_t nr,
                        double threshold, SCA_SelfTest *out);
/* Full test on the vehicle's own ML-DSA-65 key: n signings per group, random order,
 * random reference keys generated before timing, an untimed scrub signing before every timed one. */
bool sca_selftest_mldsa65(const uint8_t sk[SCA_MLDSA65_SK_LEN], int n, double threshold, SCA_SelfTest *out);

/* ------------------------------------------------------------------ hybrid KEM (optional) */
#define SCA_HKEM_PK_LEN (1184 + 32)
#define SCA_HKEM_CT_LEN (1088 + 32)
typedef struct {
    uint8_t pk[SCA_HKEM_PK_LEN];     /* ML-KEM-768 pk | X25519 pk */
    uint8_t kem_sk[2400];
    EVP_PKEY *x25519;
} SCA_HKemKeys;

bool sca_hkem_keygen(SCA_HKemKeys *k);
void sca_hkem_free(SCA_HKemKeys *k);
bool sca_hkem_encaps(const uint8_t pk[SCA_HKEM_PK_LEN], uint8_t ct[SCA_HKEM_CT_LEN], uint8_t key[32]);
bool sca_hkem_decaps(const SCA_HKemKeys *k, const uint8_t ct[SCA_HKEM_CT_LEN], uint8_t key[32]);

#ifdef __cplusplus
}
#endif
#endif
