package org.car2x.veins.modules.application.pqcauth;
import org.car2x.veins.modules.application.ieee80211p.DemoBaseApplLayer;

simple PQCAuthApp extends DemoBaseApplLayer
{
    @class(veins::PQCAuthApp);
    @display("i=block/app2");
    bool isAttacker = default(false);
    double floodInterval @unit(s) = default(1s);
    bool isReplayAttacker = default(false);
    double replayDelay @unit(s) = default(2s);
    bool isInvalidSigAttacker = default(false);
    double invalidSigInterval @unit(s) = default(1.5s);
    bool asraEnabled = default(true);
    bool freshnessEnabled = default(true);

    // ---- periodic authenticated messages and hash-chain (TESLA-style) mode ----
    string authMode = default("signed");          // "signed" | "hashchain"
    bool periodicAuth = default(false);           // false = original one-message-per-vehicle behaviour
    double authInterval @unit(s) = default(0.5s); // period of authenticated messages
    double bootstrapInterval @unit(s) = default(5s); // hash-chain: period of signed bootstraps
    double teslaDelta @unit(s) = default(0.1s);   // hash-chain interval
    int teslaD = default(2);                      // key disclosure delay (intervals)
    double teslaSyncErr @unit(s) = default(0.02s);// max clock offset in the safety check
    double teslaChainSpan @unit(s) = default(3700s);
    double asraRefreshInterval @unit(s) = default(0s); // 0 = ASRA on every decision (asraMode "receiver" only)
    double freshnessWindow @unit(s) = default(1s);
    double teslaMaxVerifyDelay @unit(s) = default(1s); // discard follow-ups not verifiable within this time
    string bootstrapSigAlg = default("mldsa65"); // "mldsa65" | "falcon512" (hash-chain bootstrap only)
    bool isKeyForger = default(false);            // forges follow-ups with already-disclosed keys

    // ---- v6: frame-size limit, hybrid signatures, certificate digest, sender-side ASRA ----
    int maxFrameBytes = default(0);               // 0 = no limit (old behaviour); 2300 = IEEE 1609.3 WSM limit.
                                                  // Larger authentication payloads are split into fragments.
    int fragHeaderBytes = default(8);             // per-fragment header: message id 4, index 1, count 1, length 2
    double reassemblyTimeout @unit(s) = default(0.2s); // incomplete fragmented messages are dropped after this
    bool hybridEcdsa = default(false);            // add an ECDSA P-256 signature; BOTH signatures must verify
    string signerField = default("pk");           // ML-DSA-65 messages carry "pk" (1,952 B public key) or
                                                  // "digest" (8-byte certificate digest; certificates pre-distributed)
    string asraMode = default("receiver");        // "receiver": ASRA gates every receive decision (old behaviour)
                                                  // "sender": receivers decide on cryptography only; each vehicle
                                                  //           runs the fixed-vs-random-key self-test on its own key
                                                  // "off": no ASRA at all
    int selfTestN = default(0);                   // sender mode: signings per group of the start-up self-test
                                                  // (0 = not run inside the simulation; measured separately)
    double selfTestThreshold = default(4.5);      // flag when |Welch t| or |10th-percentile z| exceeds this

    // ---- v7: static bootstrap with fragment accumulation across bootstrap cycles ----
    bool staticBootstrap = default(false);        // hash-chain: the bootstrap signature covers only
                                                  // (sender id, K0, T0, certificate digest), so every repetition
                                                  // of the bootstrap is identical and fragments from different
                                                  // repetitions can be combined; signed once per chain
    double bootstrapReassemblyTimeout @unit(s) = default(3s); // keep partial static bootstraps this long
    // ---- v8: fragment layout ----
    bool fragBalanced = default(false);           // split into equal-size fragments instead of full + remainder
    int fragParity = default(0);                  // 0 or 1: add one XOR parity fragment; any k of the k+1 fragments rebuild the message
    // ---- v9 ----
    bool desyncStart = default(false);            // true: first authenticated message at a random offset in [0, authInterval)
    double oneShotJitter @unit(s) = default(0s); // one-message-per-vehicle mode: delay that message by uniform(0, oneShotJitter)
    bool teslaSafetyEnabled = default(true);
    // ---- v13 ----
    int followupWireBytes = default(0);           // on-air size of a follow-up message; 0 = 108 B (32-B sender id,
                                                  // full 32-B tag); 68 = 8-B certificate digest and 16-B truncated tag      // ablation only: false skips the hash-chain (TESLA) safety condition
                                                  // (vehicles otherwise all transmit at the instants of the 1-s mobility updates)
}
