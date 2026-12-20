#ifndef FNDSA_H
#define FNDSA_H
/* Falcon-padded-512 (FN-DSA draft) helpers used only for hash-chain bootstrap messages. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif
#define FNDSA_PK_LEN 897
#define FNDSA_SK_LEN 1281
#define FNDSA_SIG_LEN 666
#define CERT_DIGEST_LEN 8   /* IEEE 1609.2-style HashedId8 certificate digest */
bool fndsa_keypair(uint8_t *pk, uint8_t *sk);
bool fndsa_sign(const uint8_t *sk, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen);
bool fndsa_verify(const uint8_t *pk, const uint8_t *msg, size_t len, const uint8_t *sig, size_t siglen);
#ifdef __cplusplus
}
#endif
#endif
