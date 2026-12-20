#ifndef KEY_SEED_H
#define KEY_SEED_H
/*
 * Seed-based key storage for SCA-PQV2V.
 * Each vehicle persistently stores only:
 *   - a 32-byte ML-DSA-65 key-generation seed (xi, FIPS 204 ML-DSA.KeyGen)
 *   - a 64-byte ML-KEM-768 key-generation seed (d || z, FIPS 203 ML-KEM.KeyGen)
 * The expanded key pairs are regenerated deterministically from these seeds
 * once, at vehicle initialization, and held only in working memory.
 */
#include <stdbool.h>
#include "vehicle.h"

#define DSA_SEED_BYTES 32
#define KEM_SEED_BYTES 64
#define STORED_KEY_BYTES (DSA_SEED_BYTES + KEM_SEED_BYTES)   /* 96 B */

#ifdef __cplusplus
extern "C" {
#endif
bool generate_key_seeds(Vehicle *vehicle);             /* fresh random seeds */
bool expand_dsa_keys_from_seed(Vehicle *vehicle);      /* ML-DSA-65 pk/sk from 32-B seed */
bool expand_kem_keys_from_seed(Vehicle *vehicle);      /* ML-KEM-768 pk/sk from 64-B seed */
#ifdef __cplusplus
}
#endif
#endif
