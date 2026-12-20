#include "fndsa.h"
#include <oqs/oqs.h>
static OQS_SIG *get(void) { static OQS_SIG *s = NULL; if (!s) s = OQS_SIG_new(OQS_SIG_alg_falcon_padded_512); return s; }
bool fndsa_keypair(uint8_t *pk, uint8_t *sk) { return OQS_SIG_keypair(get(), pk, sk) == OQS_SUCCESS; }
bool fndsa_sign(const uint8_t *sk, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen)
{ return OQS_SIG_sign(get(), sig, siglen, msg, len, sk) == OQS_SUCCESS; }
bool fndsa_verify(const uint8_t *pk, const uint8_t *msg, size_t len, const uint8_t *sig, size_t siglen)
{ return OQS_SIG_verify(get(), msg, len, sig, siglen, pk) == OQS_SUCCESS; }
