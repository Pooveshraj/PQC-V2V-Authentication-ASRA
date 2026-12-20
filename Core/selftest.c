/* ASRA: sender-side fixed-versus-random-key timing self-test of the vehicle's own ML-DSA-65 key.
 *
 * Group F signs one fixed message n times with the vehicle's key, group R signs it n times with
 * random reference keys. The 2n signings run in random order. Timing noise that does not depend on
 * the key affects both groups alike, a key-dependent leak makes them differ. Two statistics:
 *   - Welch t on the group means,
 *   - two-proportion z on the shares of F and R below the pooled 10th percentile.
 * The key fails when |t| or |z| exceeds the threshold (4.5 in the paper, as in TVLA).
 *
 * Not included here: injected leaks used for evaluation, and the platform-specific normalisation
 * of the 10th-percentile statistic described in the paper. */
#include "sca_pqv2v.h"

#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <oqs/oqs.h>
#include <openssl/crypto.h>

#ifdef __APPLE__
static inline double now_ns(void) { return (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
#else
static inline double now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
#endif

static int cmp_d(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

void sca_selftest_stats(const double *F, size_t nf, const double *R, size_t nr, double thr, SCA_SelfTest *o)
{
    memset(o, 0, sizeof *o);
    if (nf < 2 || nr < 2) return;
    double mf = 0, mr = 0, vf = 0, vr = 0;
    for (size_t i = 0; i < nf; i++) mf += F[i];
    for (size_t i = 0; i < nr; i++) mr += R[i];
    mf /= nf; mr /= nr;
    for (size_t i = 0; i < nf; i++) vf += (F[i] - mf) * (F[i] - mf);
    for (size_t i = 0; i < nr; i++) vr += (R[i] - mr) * (R[i] - mr);
    vf /= nf - 1; vr /= nr - 1;
    double se_t = sqrt(vf / nf + vr / nr);
    o->welch_t = se_t > 0 ? (mf - mr) / se_t : 0;

    double *all = malloc((nf + nr) * sizeof *all);
    if (!all) return;
    memcpy(all, F, nf * sizeof *all);
    memcpy(all + nf, R, nr * sizeof *all);
    qsort(all, nf + nr, sizeof *all, cmp_d);
    double q10 = all[(size_t)(0.10 * (nf + nr - 1))];
    free(all);
    double pf = 0, pr = 0;
    for (size_t i = 0; i < nf; i++) pf += F[i] < q10;
    for (size_t i = 0; i < nr; i++) pr += R[i] < q10;
    double p = (pf + pr) / (nf + nr);
    pf /= nf; pr /= nr;
    double se_z = sqrt(p * (1 - p) * (1.0 / nf + 1.0 / nr));
    o->q10_z = se_z > 0 ? (pf - pr) / se_z : 0;

    o->mean_fixed_ns = mf; o->mean_random_ns = mr;
    o->flagged = fabs(o->welch_t) > thr || fabs(o->q10_z) > thr;
}

bool sca_selftest_mldsa65(const uint8_t sk[SCA_MLDSA65_SK_LEN], int n, double thr, SCA_SelfTest *out)
{
    const size_t SK = SCA_MLDSA65_SK_LEN;
    bool ok = false;
    uint8_t pk[SCA_MLDSA65_PK_LEN], sig[SCA_MLDSA65_SIG_LEN], msg[32], smsg[32], idx[4];
    uint8_t *rk = malloc((size_t)n * SK), *scrub = malloc(4 * SK), *work = malloc(SK);
    char *order = malloc(2 * (size_t)n);
    double *F = malloc(n * sizeof *F), *R = malloc(n * sizeof *R);
    if (!rk || !scrub || !work || !order || !F || !R || n < 2) goto done;

    OQS_randombytes(msg, sizeof msg);
    /* reference keys and scrub keys are made before any timing */
    for (int i = 0; i < n; i++) if (OQS_SIG_ml_dsa_65_keypair(pk, rk + (size_t)i * SK) != OQS_SUCCESS) goto done;
    for (int i = 0; i < 4; i++) if (OQS_SIG_ml_dsa_65_keypair(pk, scrub + (size_t)i * SK) != OQS_SUCCESS) goto done;
    for (int i = 0; i < n; i++) { order[i] = 'F'; order[n + i] = 'R'; }
    for (int i = 2 * n - 1; i > 0; i--) {                 /* Fisher-Yates shuffle */
        OQS_randombytes(idx, 4);
        uint32_t j = ((uint32_t)idx[0] << 24 | (uint32_t)idx[1] << 16 | (uint32_t)idx[2] << 8 | idx[3]) % (uint32_t)(i + 1);
        char c = order[i]; order[i] = order[j]; order[j] = c;
    }
    int fi = 0, ri = 0;
    double w0 = now_ns();
    for (int i = 0; i < 2 * n; i++) {
        size_t sl;
        /* identical untimed preparation for both groups */
        OQS_randombytes(smsg, sizeof smsg);
        OQS_SIG_ml_dsa_65_sign(sig, &sl, smsg, sizeof smsg, scrub + (size_t)(i % 4) * SK);
        memcpy(work, order[i] == 'R' ? rk + (size_t)ri * SK : sk, SK);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        double t0 = now_ns();
        OQS_SIG_ml_dsa_65_sign(sig, &sl, msg, sizeof msg, work);
        double t1 = now_ns();
        if (order[i] == 'F') F[fi++] = t1 - t0; else R[ri++] = t1 - t0;
    }
    double w1 = now_ns();
    sca_selftest_stats(F, (size_t)fi, R, (size_t)ri, thr, out);
    out->wall_s = (w1 - w0) / 1e9;
    ok = true;
done:
    if (rk) OPENSSL_cleanse(rk, (size_t)n * SK);
    if (work) OPENSSL_cleanse(work, SK);
    free(rk); free(scrub); free(work); free(order); free(F); free(R);
    return ok;
}
