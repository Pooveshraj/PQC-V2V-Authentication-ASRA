#pragma once

#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
#include <string>
#include <vector>
#include <map>
#include <set>
#include <chrono>
#include <openssl/evp.h>
extern "C" {
#include "veins/modules/application/pqcauth/vehicle.h"
#include "veins/modules/application/pqcauth/authentication.h"
#include "veins/modules/application/pqcauth/session_key.h"
#include "veins/modules/application/pqcauth/asra.h"
#include "veins/modules/application/pqcauth/tesla.h"
#include "veins/modules/application/pqcauth/fndsa.h"
}

namespace veins {

class PQCAuthMessage;

class VEINS_API PQCAuthApp : public DemoBaseApplLayer {
public:
    void initialize(int stage) override;
    void finish() override;
    void handleSelfMsg(cMessage* msg) override;
    ~PQCAuthApp() override;

protected:
    bool sentMessage;
    Vehicle vehicle;
    cOutVector lrsVector;
    cOutVector decisionVector;
    cOutVector signTimeVector;
    cOutVector verifyTimeVector;
    cOutVector asraTimeVector;
    long acceptCount;
    long rejectCount;
    long replayDetectedCount;

    bool isAttacker;
    bool asraEnabled;
    bool freshnessEnabled;
    double floodInterval;
    cMessage* floodEvt;
    void sendSignedMessage();

    bool isReplayAttacker;
    double replayDelay;
    cMessage* replayEvt;
    std::string capturedPublicKeyBytes;
    std::string capturedSignatureBytes;
    double capturedTimestamp;
    bool hasCapturedMessage;

    bool isInvalidSigAttacker;
    long invalidSigSentCount;
    double invalidSigInterval;
    cMessage* invalidSigEvt;

    // ---------------- periodic authenticated beacons / hash-chain mode ----------------
    std::string authMode;          // "signed" or "hashchain"
    bool periodicAuth;             // send authenticated messages periodically
    double authInterval;           // period of authenticated messages (s)
    double bootstrapInterval;      // hash-chain: period of signed bootstrap messages (s)
    double teslaDelta;             // hash-chain interval length (s)
    int teslaD;                    // disclosure delay (intervals)
    double teslaSyncErr;           // max clock offset assumed by the safety check (s)
    double asraRefreshInterval;    // 0 = ASRA on every decision
    double freshnessWindow;        // W (s)
    bool isKeyForger;              // forges follow-ups with already-disclosed keys
    double teslaMaxVerifyDelay;    // pending follow-ups older than this are discarded unverified
    cMessage* authEvt;
    std::string bootstrapSigAlg;
    uint8_t falconPk[FNDSA_PK_LEN];
    uint8_t falconSk[FNDSA_SK_LEN];
    static std::map<std::string, std::vector<uint8_t>> certStore;  // certificates already distributed by the PKI

    TeslaSender tesla;
    bool teslaReady;
    double lastBootstrapTime;
    PQCAuthMessage* capturedFollowup;  // replay attacker in hash-chain mode

    struct Pending {
        std::string auth;          // MAC input (hex of 76 bytes)
        std::string mac;
        unsigned int idx;
        double arrival;
        bool forged;               // ground truth for statistics only
        std::string dkey;          // disclosed key carried by the message (hex)
    };
    struct PeerState {
        TeslaReceiver r;
        std::vector<Pending> pending;
        std::vector<Pending> early;   // follow-ups received before the bootstrap anchor
        PeerState() { r.anchored = false; r.last_idx = 0; r.t0 = 0; r.delta = 0; r.d = 0; }
    };
    std::map<std::string, PeerState> peers;

    // ASRA cache
    double lastAsraTime;
    ASRA_Result lastRisk;
    bool haveRisk;

    // statistics
    long authBytesSent, signedSent, followupsSent;
    long followupAccepted, followupRejectedMac, followupRejectedUnsafe, followupRejectedStale, followupExpired;
    long followupUnanchored, fakeKeyCount, bootstrapAccepted, bootstrapRejected;
    long keyForgerySent, forgedFollowupRejected, forgedFollowupAccepted;
    long signedReceived, followupsReceived, followupRecovered, bootstrapSigValid;
    cOutVector authBytesVector;
    cOutVector teslaDelayVector;
    cOutVector macVerifyTimeVector;

    // ---------------- v6: frame-size limit, hybrid signatures, digest signer, sender-side ASRA ----------------
    int maxFrameBytes;
    int fragHeaderBytes;
    double reassemblyTimeout;
    bool hybridEcdsa;
    std::string signerField;       // "pk" | "digest"
    std::string asraMode;          // "receiver" | "sender" | "off"
    int selfTestN;
    double selfTestThreshold;
    int followupWireBytes;         // v13: on-air follow-up size (0 = 108 B)
    bool selfTestBlocked;          // own key failed the self-test: the vehicle stops signing
    EVP_PKEY* ecKey;               // ECDSA P-256 key (hybrid mode)
    static std::map<std::string, std::vector<uint8_t>> mldsaStore;  // ML-DSA-65 certificates (digest mode)
    static std::map<std::string, EVP_PKEY*> ecdsaStore;             // ECDSA certificates (hybrid mode)
    std::string capturedCertDigest;
    int capturedBytes;
    long fragSeq;
    struct Reasm {
        int count = 0;
        std::set<int> got;
        double first = 0;
        bool stable = false;       // static bootstrap: fragments may come from different repetitions
        std::set<long> sendIds;
        int total = 0;            // k data fragments + parity fragments    // distinct repetitions contributing fragments
        PQCAuthMessage* msg = nullptr;
    };
    std::map<std::string, Reasm> reasm;
    long framesSent, fragmentsSent, fragmentedMsgsSent, fragmentsReceived;
    long fragMessagesComplete, fragMessagesIncomplete, hybridEcdsaFail, selfTestRuns, sendSuppressed;
    double frameBytesSent;
    cOutVector reassemblyDelayVector;
    cOutVector frameBytesVector;

    // v7: static bootstrap
    bool staticBootstrap;
    double bootstrapReassemblyTimeout;
    bool fragBalanced; int fragParity; bool desyncStart; double oneShotJitter; cMessage* oneShotEvt = nullptr;
    std::map<std::string, std::string> verifiedBoot;   // sender -> exact static bootstrap already verified
    long bootVerifyDone = 0, bootVerifySkipped = 0;
    bool teslaSafetyEnabled = true; long sigVerifications = 0;
    long fragRecvIdx[4], fragMissingIdx[4], fragsIgnoredAfterComplete, parityRecoveries;
    std::map<std::string, double> recentDone;   // completed (message, repetition) -> time, to ignore late fragments
    std::string cachedBootSig;     // signature field (PQ [+ ECDSA]) of the current chain's bootstrap
    size_t cachedBootSigLen;       // PQ signature length (bytes)
    double cachedBootT0;
    long bootSignCount, bootFragsCombinedAcrossCycles;

    void sendAuth(PQCAuthMessage* wsm, int bytes, long stableId = -1);
    void dispatch(PQCAuthMessage* wsm);
    void purgeReassembly(double now);
    std::string appendEcdsa(const std::string& pqSigHex, const std::string& challenge);
    bool splitAndCheckEcdsa(const std::string& field, const std::string& senderId, const std::string& challenge,
                            std::string& pqSigHexOut);
    int keyFieldBytes() const;
    void runSelfTest();

    bool decide(bool cryptoValid, double& lrsOut);
    void sendAuthMessage();
    void sendBootstrap();
    void sendFollowup(bool forgeWithDisclosedKey);
    void handleSigned(PQCAuthMessage* wsm);
    void handleFollowup(PQCAuthMessage* wsm);
    void processPending(const std::string& sender, PeerState& ps);
    void record(bool accepted, double lrs);

protected:
    void onWSM(BaseFrame1609_4* wsm) override;
    void handlePositionUpdate(cObject* obj) override;

private:
    std::string bytesToHex(const uint8_t* data, size_t len);
    std::vector<uint8_t> hexToBytes(const std::string& hex);
};

} // namespace veins
