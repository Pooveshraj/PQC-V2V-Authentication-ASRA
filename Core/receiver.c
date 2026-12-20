/* SCA-PQV2V receiver: bootstrap reassembly and verify-once cache, freshness, hash-chain safety
 * condition and delayed MAC verification of 68-byte follow-up messages. */
#include "sca_pqv2v.h"
#include "internal.h"

#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include <openssl/crypto.h>

#define MAX_PENDING 64
#define MAX_REASM   16

typedef struct {
    uint8_t msg[SCA_FOLLOWUP_LEN];
    uint32_t idx;
    double arrival;
} Pending;

typedef struct {
    uint8_t digest[SCA_DIGEST_LEN];
    TeslaReceiver r;            /* r.anchored == false until a bootstrap is accepted */
    uint8_t fingerprint[32];    /* SHA-256 of signed content and signatures of the verified bootstrap */
    bool have_fp;
    Pending pend[MAX_PENDING];
    int np;
} Peer;

typedef struct {
    bool used;
    uint32_t id;
    int count;
    unsigned got;
    double first;
    size_t len[SCA_MAX_FRAGS];
    uint8_t part[SCA_MAX_FRAGS][SCA_MAX_WSM_DATA];
} Reasm;

struct SCA_Receiver {
    const SCA_CertStore *cs;
    SCA_RxParams p;
    SCA_DecisionFn fn;
    void *ctx;
    Peer *peers;
    size_t npeers, cap;
    Reasm reasm[MAX_REASM];
};

const char *sca_decision_name(SCA_Decision d)
{
    static const char *n[] = { "accept bootstrap", "accept bootstrap (cached)", "accept follow-up",
                               "reject: unknown certificate", "reject: signature", "reject: stale",
                               "reject: unsafe (key may be disclosed)", "reject: MAC", "expired" };
    return (unsigned)d < sizeof n / sizeof n[0] ? n[d] : "?";
}

void sca_rx_default_params(SCA_RxParams *p)
{
    p->freshness_window = 1.0;
    p->max_clock_offset = 0.02;
    p->delta = 0.1;
    p->d = 2;
    p->chain_span = 3700.0;
    p->max_verify_delay = 1.0;
}

SCA_Receiver *sca_rx_new(const SCA_CertStore *cs, const SCA_RxParams *p, SCA_DecisionFn fn, void *ctx)
{
    SCA_Receiver *rx = calloc(1, sizeof *rx);
    if (!rx) return NULL;
    rx->cs = cs; rx->fn = fn; rx->ctx = ctx;
    if (p) rx->p = *p; else sca_rx_default_params(&rx->p);
    return rx;
}

void sca_rx_free(SCA_Receiver *rx)
{
    if (!rx) return;
    free(rx->peers);
    free(rx);
}

static void emit(SCA_Receiver *rx, const uint8_t *who, SCA_Decision d, uint32_t idx, double delay)
{
    if (rx->fn) rx->fn(rx->ctx, who, d, idx, delay);
}

static Peer *peer_get(SCA_Receiver *rx, const uint8_t digest[SCA_DIGEST_LEN], bool create)
{
    for (size_t i = 0; i < rx->npeers; i++)
        if (memcmp(rx->peers[i].digest, digest, SCA_DIGEST_LEN) == 0) return &rx->peers[i];
    if (!create) return NULL;
    if (rx->npeers == rx->cap) {
        size_t cap = rx->cap ? 2 * rx->cap : 16;
        Peer *q = realloc(rx->peers, cap * sizeof *q);
        if (!q) return NULL;
        rx->peers = q; rx->cap = cap;
    }
    Peer *pe = &rx->peers[rx->npeers++];
    memset(pe, 0, sizeof *pe);
    memcpy(pe->digest, digest, SCA_DIGEST_LEN);
    return pe;
}

static void pending_add(SCA_Receiver *rx, Peer *pe, const Pending *p)
{
    if (pe->np == MAX_PENDING) {                     /* full: the oldest entry expires */
        emit(rx, pe->digest, SCA_EXPIRED, pe->pend[0].idx, 0);
        memmove(pe->pend, pe->pend + 1, (MAX_PENDING - 1) * sizeof *p);
        pe->np--;
    }
    pe->pend[pe->np++] = *p;
}

/* Verify every buffered follow-up whose key has been disclosed. */
static void process_pending(SCA_Receiver *rx, Peer *pe, double now)
{
    int w = 0;
    for (int i = 0; i < pe->np; i++) {
        Pending *p = &pe->pend[i];
        if (now - p->arrival > rx->p.max_verify_delay) { emit(rx, pe->digest, SCA_EXPIRED, p->idx, now - p->arrival); continue; }
        if (p->idx > pe->r.last_idx) { pe->pend[w++] = *p; continue; }
        uint8_t k[TESLA_KEY_LEN], nx[TESLA_KEY_LEN], m[SCA_FOLLOWUP_LEN];
        memcpy(k, pe->r.last_key, TESLA_KEY_LEN);
        for (uint32_t j = pe->r.last_idx; j > p->idx; j--) { tesla_hash_step(k, nx); memcpy(k, nx, TESLA_KEY_LEN); }
        memcpy(m, p->msg, SCA_FOLLOWUP_LEN);
        sca_followup_tag(k, m);                          /* recompute the tag with the derived K_idx */
        bool ok = CRYPTO_memcmp(m + SCA_FU_TAG, p->msg + SCA_FU_TAG, SCA_FOLLOWUP_TAG_LEN) == 0;
        emit(rx, pe->digest, ok ? SCA_ACCEPT_FOLLOWUP : SCA_REJECT_MAC, p->idx, now - p->arrival);
    }
    pe->np = w;
}

/* A disclosed key K_didx: advance the chain state if it hashes to the last authenticated key. */
static void take_key(Peer *pe, const uint8_t *key, uint32_t didx)
{
    if (didx > pe->r.last_idx) (void)tesla_receiver_check_key(&pe->r, key, didx);
}

static void handle_bootstrap(SCA_Receiver *rx, const uint8_t *b, double now)
{
    const uint8_t *digest = b + SCA_B_CD, *k0 = b + SCA_B_K0, *dk = b + SCA_B_DK;
    const uint8_t *sigs = b + SCA_B_EC;                      /* ECDSA 64 | ML-DSA-65 3,309 */
    double t0;
    memcpy(&t0, b + SCA_B_T0, 8);
    uint32_t bidx = sca_get_u32(b + SCA_B_IDX);

    const SCA_Cert *c = sca_certstore_find(rx->cs, digest);
    if (!c) { emit(rx, digest, SCA_REJECT_UNKNOWN_CERT, 0, 0); return; }
    /* a static bootstrap is valid while its chain is live */
    if (now < t0 - rx->p.max_clock_offset || now > t0 + rx->p.chain_span) { emit(rx, digest, SCA_REJECT_STALE, 0, 0); return; }

    char id[SCA_ID_HEX_LEN + 1], ch[SCA_CHALLENGE_MAX];
    uint8_t fp[32]; unsigned int fl = 0;
    sca_sender_id(digest, id);
    size_t cl = sca_boot_challenge(id, k0, t0, digest, ch);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    EVP_DigestUpdate(m, ch, cl);
    EVP_DigestUpdate(m, sigs, SCA_ECDSA_SIG_LEN + SCA_MLDSA65_SIG_LEN);
    EVP_DigestFinal_ex(m, fp, &fl);
    EVP_MD_CTX_free(m);

    Peer *pe = peer_get(rx, digest, true);
    if (!pe) return;
    bool cached = pe->have_fp && memcmp(pe->fingerprint, fp, 32) == 0;
    if (!cached) {
        /* both signatures must verify */
        bool ok = sca_ecdsa_verify(c->ecdsa_pk, (const uint8_t *)ch, cl, sigs)
               && OQS_SIG_ml_dsa_65_verify((const uint8_t *)ch, cl, sigs + SCA_ECDSA_SIG_LEN, SCA_MLDSA65_SIG_LEN,
                                           c->mldsa_pk) == OQS_SUCCESS;
        if (!ok) { emit(rx, digest, SCA_REJECT_SIGNATURE, 0, 0); return; }
        memcpy(pe->fingerprint, fp, 32); pe->have_fp = true;
    }
    emit(rx, digest, cached ? SCA_ACCEPT_BOOTSTRAP_CACHED : SCA_ACCEPT_BOOTSTRAP, 0, 0);

    if (!pe->r.anchored || pe->r.t0 != t0) {         /* new chain: anchor at K0 */
        Pending early[MAX_PENDING]; int ne = 0;
        if (!pe->r.anchored) { ne = pe->np; memcpy(early, pe->pend, (size_t)ne * sizeof *early); }
        pe->np = 0;
        tesla_receiver_anchor(&pe->r, k0, t0, rx->p.delta, rx->p.d);
        if (bidx > rx->p.d) take_key(pe, dk, bidx - rx->p.d);
        /* follow-ups that arrived before the anchor: safety condition at their arrival time */
        for (int i = 0; i < ne; i++) {
            Pending *e = &early[i];
            if (now - e->arrival > rx->p.max_verify_delay) { emit(rx, digest, SCA_EXPIRED, e->idx, now - e->arrival); continue; }
            if (!tesla_receiver_safe(&pe->r, e->idx, e->arrival, rx->p.max_clock_offset)) { emit(rx, digest, SCA_REJECT_UNSAFE, e->idx, 0); continue; }
            if (e->idx > rx->p.d) take_key(pe, e->msg + SCA_FU_DK, e->idx - rx->p.d);
            pending_add(rx, pe, e);
        }
    } else if (bidx > rx->p.d) {
        take_key(pe, dk, bidx - rx->p.d);
    }
    process_pending(rx, pe, now);
}

void sca_rx_fragment(SCA_Receiver *rx, const uint8_t *f, size_t len, double now)
{
    if (len < SCA_FRAG_HDR_LEN) return;
    uint32_t id = sca_get_u32(f);
    int i = f[4], k = f[5];
    size_t part = (size_t)f[6] << 8 | f[7];
    if (k < 1 || k > SCA_MAX_FRAGS || i >= k || part + SCA_FRAG_HDR_LEN != len) return;
    Reasm *r = NULL, *freeslot = NULL, *oldest = &rx->reasm[0];
    for (int j = 0; j < MAX_REASM; j++) {
        Reasm *q = &rx->reasm[j];
        if (q->used && q->id == id) { r = q; break; }
        if (!q->used && !freeslot) freeslot = q;
        if (q->used && q->first < oldest->first) oldest = q;
    }
    if (!r) {
        r = freeslot ? freeslot : oldest;
        memset(r, 0, sizeof *r);
        r->used = true; r->id = id; r->count = k; r->first = now;
    }
    if (r->count != k) return;
    /* fragments of identical bootstrap repetitions may be combined */
    memcpy(r->part[i], f + SCA_FRAG_HDR_LEN, part);
    r->len[i] = part;
    r->got |= 1u << i;
    if (r->got != (1u << k) - 1) return;
    uint8_t msg[SCA_BOOTSTRAP_LEN + SCA_MAX_WSM_DATA];
    size_t L = 0;
    for (int j = 0; j < k; j++) {
        if (L + r->len[j] > sizeof msg) { r->used = false; return; }
        memcpy(msg + L, r->part[j], r->len[j]); L += r->len[j];
    }
    r->used = false;
    if (L == SCA_BOOTSTRAP_LEN) handle_bootstrap(rx, msg, now);
}

void sca_rx_followup(SCA_Receiver *rx, const uint8_t m[SCA_FOLLOWUP_LEN], double now)
{
    const uint8_t *digest = m, *dk = m + SCA_FU_DK;
    double ts;
    memcpy(&ts, m + SCA_FU_TS, 8);
    uint32_t idx = sca_get_u32(m + SCA_FU_IDX);
    double age = now - ts;
    bool fresh = age >= -rx->p.max_clock_offset && age <= rx->p.freshness_window;

    Pending p;
    memcpy(p.msg, m, SCA_FOLLOWUP_LEN);
    p.idx = idx; p.arrival = now;

    if (!fresh) { emit(rx, digest, SCA_REJECT_STALE, idx, 0); return; }
    Peer *pe = peer_get(rx, digest, sca_certstore_find(rx->cs, digest) != NULL);
    if (!pe) { emit(rx, digest, SCA_REJECT_UNKNOWN_CERT, idx, 0); return; }
    if (!pe->r.anchored) { pending_add(rx, pe, &p); return; }   /* wait for the bootstrap */

    if (!tesla_receiver_safe(&pe->r, idx, now, rx->p.max_clock_offset)) { emit(rx, digest, SCA_REJECT_UNSAFE, idx, 0); return; }
    pending_add(rx, pe, &p);
    if (idx > rx->p.d) take_key(pe, dk, idx - rx->p.d);
    process_pending(rx, pe, now);
}

void sca_rx_tick(SCA_Receiver *rx, double now)
{
    for (size_t i = 0; i < rx->npeers; i++) {
        Peer *pe = &rx->peers[i];
        if (pe->r.anchored) process_pending(rx, pe, now);
        else {
            int w = 0;
            for (int j = 0; j < pe->np; j++) {
                if (now - pe->pend[j].arrival > rx->p.max_verify_delay)
                    emit(rx, pe->digest, SCA_EXPIRED, pe->pend[j].idx, now - pe->pend[j].arrival);
                else pe->pend[w++] = pe->pend[j];
            }
            pe->np = w;
        }
    }
    for (int j = 0; j < MAX_REASM; j++)
        if (rx->reasm[j].used && now - rx->reasm[j].first > 3.0) rx->reasm[j].used = false;
}
