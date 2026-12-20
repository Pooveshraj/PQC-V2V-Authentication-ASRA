#!/bin/bash
# Reproduce all Tamarin results (Tamarin 1.10.0, Maude 3.5).
set -e
T=${TAMARIN:-tamarin-prover}
$T --prove boot_hybrid.spthy             > boot_hybrid.out
$T --prove -D=SAFETY hashchain_followup.spthy > hashchain_safety.out
$T --prove hashchain_followup.spthy      > hashchain_nosafety.out   # expected: authentication FALSIFIED (attack)
$T --prove hybrid_kem.spthy              > hybrid_kem.out
grep -h -A12 "summary of summaries" *.out
