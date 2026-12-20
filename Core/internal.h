/* Internal helpers shared by the SCA-PQV2V core sources. */
#ifndef SCA_INTERNAL_H
#define SCA_INTERNAL_H
#include <math.h>
#include "sca_pqv2v.h"

void sca_put_u32(uint8_t *p, uint32_t v);
uint32_t sca_get_u32(const uint8_t *p);

bool sca_ecdsa_sign(EVP_PKEY *k, const uint8_t *m, size_t len, uint8_t out[SCA_ECDSA_SIG_LEN]);
bool sca_ecdsa_verify(EVP_PKEY *k, const uint8_t *m, size_t len, const uint8_t sig[SCA_ECDSA_SIG_LEN]);
#define SCA_CHALLENGE_MAX 256
size_t sca_boot_challenge(const char *id, const uint8_t k0[TESLA_KEY_LEN], double t0,
                          const uint8_t digest[SCA_DIGEST_LEN], char *out);
#endif
