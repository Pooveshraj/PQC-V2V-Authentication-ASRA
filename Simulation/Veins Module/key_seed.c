#include "key_seed.h"
#include "authentication.h"
#include "session_key.h"
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- deterministic randomness source used only during ML-DSA key expansion ----
 * liboqs 0.16.0 exposes OQS_KEM_keypair_derand for ML-KEM but no public
 * seed-based key generation for ML-DSA. ML-DSA.KeyGen draws exactly one
 * 32-byte seed (xi) from the RNG and then runs ML-DSA.KeyGen_internal(xi),
 * so supplying the stored seed through the RNG hook reproduces the key pair. */
static const uint8_t *g_seed = NULL;
static size_t g_seed_len = 0, g_seed_used = 0;
static bool g_seed_error = false;

static void seed_rng(uint8_t *out, size_t n)
{
    if (g_seed == NULL || g_seed_used + n > g_seed_len) {   /* must never happen */
        g_seed_error = true;
        memset(out, 0, n);
        return;
    }
    memcpy(out, g_seed + g_seed_used, n);
    g_seed_used += n;
}

bool generate_key_seeds(Vehicle *vehicle)
{
    OQS_randombytes(vehicle->dsa_seed, DSA_SEED_BYTES);
    OQS_randombytes(vehicle->kem_seed, KEM_SEED_BYTES);
    return true;
}

bool expand_dsa_keys_from_seed(Vehicle *vehicle)
{
    OQS_SIG *sig = OQS_SIG_new(DSA_ALGORITHM);
    if (sig == NULL) return false;
    if (!vehicle->dsa_public_key) vehicle->dsa_public_key = malloc(sig->length_public_key);
    if (!vehicle->dsa_secret_key) vehicle->dsa_secret_key = malloc(sig->length_secret_key);
    if (!vehicle->dsa_public_key || !vehicle->dsa_secret_key) { OQS_SIG_free(sig); return false; }

    g_seed = vehicle->dsa_seed; g_seed_len = DSA_SEED_BYTES; g_seed_used = 0; g_seed_error = false;
    OQS_randombytes_custom_algorithm(seed_rng);
    OQS_STATUS rc = OQS_SIG_keypair(sig, vehicle->dsa_public_key, vehicle->dsa_secret_key);
    OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);   /* restore system RNG for signing */
    bool ok = (rc == OQS_SUCCESS) && !g_seed_error && g_seed_used == DSA_SEED_BYTES;
    g_seed = NULL;
    OQS_SIG_free(sig);
    if (!ok) printf("ML-DSA key expansion from seed failed for [%s]\n", vehicle->vehicle_id);
    return ok;
}

bool expand_kem_keys_from_seed(Vehicle *vehicle)
{
    OQS_KEM *kem = OQS_KEM_new(KEM_ALGORITHM);
    if (kem == NULL) return false;
    if (kem->length_keypair_seed != KEM_SEED_BYTES) { OQS_KEM_free(kem); return false; }
    if (!vehicle->kem_public_key) vehicle->kem_public_key = malloc(kem->length_public_key);
    if (!vehicle->kem_secret_key) vehicle->kem_secret_key = malloc(kem->length_secret_key);
    if (!vehicle->kem_public_key || !vehicle->kem_secret_key) { OQS_KEM_free(kem); return false; }
    OQS_STATUS rc = OQS_KEM_keypair_derand(kem, vehicle->kem_public_key,
                                           vehicle->kem_secret_key, vehicle->kem_seed);
    OQS_KEM_free(kem);
    if (rc != OQS_SUCCESS) printf("ML-KEM key expansion from seed failed for [%s]\n", vehicle->vehicle_id);
    return rc == OQS_SUCCESS;
}
