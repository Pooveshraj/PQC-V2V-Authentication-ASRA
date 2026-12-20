# Formal models

Symbolic models of the SCA-PQV2V bootstrap, follow-up messages and optional key exchange, for
Tamarin 1.10.0 (with Maude 3.5) and ProVerif 2.05.

| File | What it models | Expected result |
|---|---|---|
| `boot_hybrid.spthy` | Static hybrid bootstrap (ECDSA P-256 + ML-DSA-65 over sender, K0, T0, certificate digest) | An accepted bootstrap was sent by its sender unless **both** of its signing keys are compromised. Secure if only ECDSA or only ML-DSA is broken. Forgery possible when both are broken (non-vacuity check). |
| `hashchain_followup.spthy` with `-D=SAFETY` | Follow-up messages with the hash-chain safety condition | Follow-up authentication and rejection of replays after key disclosure verified. |
| `hashchain_followup.spthy` without the flag | Same, without the safety condition | Both lemmas falsified (Tamarin finds the attack), so the safety condition is necessary. |
| `hybrid_kem.spthy` | X25519 + ML-KEM-768 session key | Key secret unless **both** of the receiver's keys are compromised. |
| `bootstrap_hybrid.pv`, `bootstrap_ecdsa_broken.pv`, `bootstrap_mldsa_broken.pv`, `hybrid_kem.pv` | ProVerif cross-checks of the bootstrap and the key exchange | Same conclusions as Tamarin. |

Run the Tamarin models:

```bash
cd formal
TAMARIN=tamarin-prover ./run_all.sh
```

Run the ProVerif models:

```bash
for f in *.pv; do proverif "$f" | grep -E "^RESULT"; done
```

## Modelling assumptions

- Symbolic (Dolev-Yao) model with ideal primitives. Breaking a primitive is modelled by revealing its key.
- The chain commitment K0 reaches receivers through the bootstrap, so the hash-chain model takes it as an
  authentic anchor, justified by the bootstrap model.
- The safety condition is a restriction. Time and clock offset are not modelled, and one chain key per
  interval is modelled.
- Timestamp freshness is argued analytically in the paper, not in these models.
- Timing side channels and the self-test are outside the symbolic model.
