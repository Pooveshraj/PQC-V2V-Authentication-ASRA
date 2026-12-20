# SCA-PQV2V

**Hybrid Post-Quantum Vehicle-to-Vehicle Authentication Within IEEE 1609.3 Frame Limits Using a Key-Dependent Timing Self-Test**

Reference implementation of the SCA-PQV2V protocol core, the ASRA self-test and the formal models
of the paper above (manuscript under review).

> **Note.** This repository replaces the code of the earlier version of the paper, in which ASRA computed a
> receiver-side Leakage Risk Score from the coefficient of variation of signing times. That design has been
> withdrawn. ASRA is now a sender-side fixed-versus-random-key timing self-test that never rejects a
> received message.

---

## Overview

SCA-PQV2V authenticates V2V broadcast messages with post-quantum security while keeping every frame
within the WAVE Short Message limit of IEEE 1609.3.

- **Static hybrid bootstrap.** Each vehicle signs one bootstrap per hash chain with **ECDSA P-256 and
  ML-DSA-65**, covering its identity, the chain commitment K0, the chain start time T0 and its 8-byte
  certificate digest. The 3,497-byte bootstrap is repeated unchanged every 2 s and sent as two balanced fragments of 1,749 and
  1,748 bytes of data (each with an 8-byte fragment header).
  A receiver accepts it only if **both** signatures verify, and verifies an identical repetition only once.
- **68-byte follow-up messages.** All other messages carry a hash-chain (TESLA-style) authenticator: a MAC under
  the key of the current interval, and the key of an interval d steps earlier. Receivers buffer a follow-up,
  check the disclosed key against the anchored chain and then verify the MAC.
- **Replay protection.** A follow-up is rejected when its timestamp lies outside the freshness window W
  or when the key of its interval may already have been disclosed (hash-chain safety condition).
- **ASRA self-test.** Before a key is used, the vehicle compares the signing times of its own ML-DSA-65 key
  (group F) with those of random reference keys (group R), in random order, using Welch's t and a
  10th-percentile two-proportion z. The key fails when either statistic exceeds 4.5. A key that fails is
  not used: the vehicle reports the failure and requests a new key from the PKI.
- **Optional session key.** Hybrid X25519 + ML-KEM-768 with an X-Wing style combiner.

## Repository structure

```
core/
├── sca_pqv2v.h     Public API and wire-format sizes
├── tesla.c / .h    Hash chain, MAC keys, receiver key check and safety condition
├── sender.c        Keys, certificates, static hybrid bootstrap, 68-B follow-ups, fragmentation
├── receiver.c      Reassembly, verify-once cache, freshness, safety condition, delayed MAC check
├── selftest.c      ASRA fixed-versus-random-key self-test
├── hybrid_kem.c    Hybrid X25519 + ML-KEM-768 session key
└── internal.h

examples/
└── demo.c          Sender, receiver and adversary on a virtual clock

twopi/
├── v2v_link.c          Sender and receiver over UDP, used for the two-board Raspberry Pi 4 exchange
├── 05_twopi_setup.sh   Finds the second board on a direct Ethernet cable, builds and copies the program
└── 06_twopi_run.sh     Two 120-s runs, without and with attackers

simulation/
├── veins_module/       PQCAuthApp for Veins 5.2 (OMNeT++ 6.0.3, SUMO 1.8.0) with its C helpers
└── scenario/           omnetpp.ini, network description and SUMO configuration (LuST peak hour)

formal/             Tamarin and ProVerif models (see formal/README.md)

licenses/           GPL-2.0 text for the Veins-derived files

Makefile
LICENSE             MIT
```

## Wire formats

The core library and `twopi/v2v_link.c` use the same wire format.

| Message | Fields (bytes) | Size |
|---|---|---|
| Follow-up | certificate digest (sender id) 8, timestamp 8, interval index 4, disclosed key K_{i-d} 32, MAC tag truncated to 16 | 68 B |
| Bootstrap | certificate digest 8, ECDSA P-256 signature 64, ML-DSA-65 signature 3,309, sender id 32, timestamp 8, K0 32, T0 8, interval index 4, disclosed key 32 | 3,497 B |
| Fragment | message id 4, index 1, count 1, length 2, payload (bootstrap: 1,749 + 1,748 B of data) | ≤ 2,290 B |

- The certificate digest is the first 8 bytes of SHA-256 over the ML-DSA-65 public key. The sender id is its hex string.
- Both signatures cover `V2V_BOOTSTRAP:<id>|K0:<hex>|T0:<T0>|CD:<digest>`. The timestamp, index and disclosed key of
  the bootstrap are not signed, so every repetition of one chain carries the same signatures.
- The MAC key is SHA-256("TESLA-MAC" ‖ K_i). The tag is HMAC-SHA-256 over the sender id, timestamp, index and
  disclosed key, truncated to 16 bytes.
- Timestamps are IEEE-754 doubles in host byte order (little-endian on x86-64 and ARM64). Indices are big-endian.

## Requirements

- C11 compiler (GCC or Clang)
- [liboqs](https://github.com/open-quantum-safe/liboqs) 0.16.0 with ML-DSA-65 and ML-KEM-768
- OpenSSL 3.0 or later

## Build and run

```bash
# liboqs
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$HOME/oqs
cmake --build liboqs/build --target install

# this repository
make OQS=$HOME/oqs
LD_LIBRARY_PATH=$HOME/oqs/lib ./bin/demo        # macOS: DYLD_LIBRARY_PATH
```

`./bin/demo 2000` runs the self-test with 2,000 signings per group, the setting used in the paper.
The default of 200 keeps the demo fast. Typical output:

```
ASRA self-test of key 1, 200 signings per group ...
  Welch t = 0.83, 10th-percentile z = 0.17, not flagged (0.10 s)
Vehicle certificate digest (sender id): 0b94a0b325e85a91

Protocol run, 6 s at 10 Hz (bootstrap every 2 s):
  bootstrap 3497 B -> 2 fragments of 1749 and 1748 B of data (+8-B fragment header each)
    receiver: accept bootstrap                       (interval 0)
  t=2.51 s adversary replays the follow-up recorded at t=1.01 s
    receiver: reject: stale                          (interval 11)
  t=3.01 s adversary sends a follow-up with a modified MAC tag
    receiver: reject: MAC                            (interval 31)
  t=3.51 s adversary forges a follow-up with the disclosed key of interval 34
    receiver: reject: unsafe (key may be disclosed)  (interval 34)
  ...
Receiver decisions:
  accept bootstrap                       1
  accept bootstrap (cached)              2
  accept follow-up                       55
  ...
Hybrid X25519 + ML-KEM-768 session key: agreed (ciphertext 1120 B)
```

If a key is flagged, the demo prints "key not used: failure reported, new key requested from the PKI" and
tests a new key (a new key pair stands in for the PKI request), up to three keys.
The two follow-ups reported as expired are the last of the run, whose keys are never disclosed.
The digest and the self-test statistics differ from run to run and between machines.

## Two-board exchange (Raspberry Pi 4)

`twopi/v2v_link.c` runs the protocol between two Linux machines over UDP: the sender broadcasts the bootstrap every
2 s and follow-ups at 10 Hz, and the receiver applies the full receiver logic. The `attack` option adds a replaying,
an invalid-MAC, a key-forging and a forged-bootstrap attacker.

```bash
make link OQS=$HOME/oqs                                   # or use twopi/05_twopi_setup.sh on the boards
./bin/v2v_link keygen keys                                # writes keys/vehicle.pub (public certificate)
./bin/v2v_link receiver keys/vehicle.pub <sender-addr> 5000 120 out_rx &     # on the receiver
./bin/v2v_link sender keys <receiver-addr> 5000 120 out_tx [attack]          # on the sender
```

On two boards joined by a direct cable, `twopi/05_twopi_setup.sh` and `twopi/06_twopi_run.sh` (run on the sender
board) find the second board by its IPv6 link-local address and run both modes. Each side writes a log and a summary.

## Network simulation (OMNeT++ / Veins / SUMO)

`simulation/veins_module/` is the application module used for the network results, and `simulation/scenario/omnetpp.ini`
holds its configurations. The final design of the paper is `V13_B2_C68`: a static hybrid bootstrap every 2 s,
two balanced fragments within the frame limit, 68-byte follow-up messages and the sender-side self-test
(`asraMode = "sender"`). Earlier configurations (V6 to V9) are kept because the paper compares against them.

Notes on the module:
- Byte fields are carried as strings inside the simulator. The length on air is always set from the binary
  wire size, and `followupWireBytes = 68` sets the size of the follow-up messages of the final design.
- `asraMode = "receiver"` and `asra.c` implement the **earlier, withdrawn** receiver-side
  Leakage Risk Score. They are kept only for the comparison configurations. The paper uses `asraMode = "sender"`.
- `fndsa.c` (Falcon-padded-512) is used only by the Falcon comparison configuration.
- `omnetpp.ini` sets `teslaChainSpan = 200s`, which covers the 60-s runs. The full chain of the paper
  (37,000 keys at 0.1 s, 3,700 s) is the module default and the default of the core library.

The module and scenario are provided to document the simulation set-up. They are not a ready-to-run package:
`vehicle.c`, `session_key.c`, the Veins build integration, the LuST network and route files, the launch
configuration, and the run and aggregation scripts are not included.

## Scope of this release

This repository contains the protocol core, the self-test, the two-board program, the simulation module and
scenario, and the formal models. It does **not** contain:

- the simulation run and aggregation scripts, the LuST route processing and the remaining module files listed above,
- the leak-injection, timing and KEM benchmarks, the KyberSlash test and the one-bit attacker analysis,
- the platform calibration of the self-test threshold described in the paper,
- the evaluation scripts, figures and raw results (including the analysis of the two-board logs).

The self-test in `core/selftest.c` uses the fixed threshold of 4.5 without platform-specific normalisation.
The code is research software and has not been reviewed for production use.

## Primitives and parameters

| Purpose | Primitive | Library |
|---|---|---|
| Post-quantum signature | ML-DSA-65 (FIPS 204) | liboqs |
| Classical signature | ECDSA P-256 with SHA-256 | OpenSSL |
| Hash chain, MAC | SHA-256, HMAC-SHA-256 | OpenSSL |
| Optional key exchange | ML-KEM-768 (FIPS 203) + X25519, SHA3-256 combiner | liboqs, OpenSSL |

Default receiver parameters (`sca_rx_default_params`): freshness window 1 s, maximum clock offset 20 ms,
chain interval 0.1 s, disclosure delay 2 intervals, chain lifetime 3,700 s, maximum verification delay 1 s.

## License

MIT, see `LICENSE`, except the Veins-derived files listed there, which are GPL-2.0-or-later
(`licenses/LICENSE-GPL-2.0`). liboqs (MIT), OpenSSL (Apache-2.0), Veins (GPL-2.0-or-later), OMNeT++ (Academic
Public License), SUMO (EPL-2.0) and the LuST scenario (MIT) are used but not included.

## Citation

If you use this code, please cite:

> P. Raj K and S. Vairavasundaram, "Hybrid Post-Quantum Vehicle-to-Vehicle Authentication Within
> IEEE 1609.3 Frame Limits Using a Key-Dependent Timing Self-Test," manuscript under review, 2026.
