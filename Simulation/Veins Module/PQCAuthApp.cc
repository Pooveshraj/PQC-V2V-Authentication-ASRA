// PQCAuthApp v13 (= v12 + followupWireBytes: on-air size of the follow-up messages)
// PQCAuthApp v12 (= v11 + teslaSafetyEnabled ablation switch, sigVerifications counter)
// PQCAuthApp v11 (= v10 + receivers verify an identical static bootstrap only once)
// PQCAuthApp v10 (= v9 + oneShotJitter for the one-message-per-vehicle mode)
// PQCAuthApp v9 (= v8 + desyncStart: random phase of the periodic authenticated messages)
// PQCAuthApp v8 (= v7 + balanced fragments, optional XOR parity fragment, per-index loss counters)
// PQCAuthApp v7 (= v6 + staticBootstrap: identical bootstrap repetitions, fragments combined across cycles)
// PQCAuthApp v6
// Changes from the hash-chain version (all OFF by default, so old configs reproduce old results):
//  - maxFrameBytes: authentication payloads above the limit are split into fragments of at most
//    maxFrameBytes bytes (fragment header included); each fragment is a separate frame on air with its
//    true length; receivers reassemble and drop messages with missing fragments after reassemblyTimeout.
//  - hybridEcdsa: an ECDSA P-256 signature is added to every PQ signature; both must verify.
//  - signerField = "digest": ML-DSA-65 messages carry an 8-byte certificate digest instead of the public key.
//  - asraMode = "sender": receivers decide on cryptography (and freshness) only; ASRA runs as a
//    fixed-vs-random-key self-test on the sender's own key (optional inside the simulation, selfTestN).
// Simulation encoding notes: the fragment tag is carried in the unused kemCiphertextBytes field and the
// ECDSA signature is appended to signatureBytes after '|'. These string fields are simulation objects only;
// the length on air is always set from the binary wire size with setBitLength.
#include "veins/modules/application/pqcauth/PQCAuthApp.h"
#include "veins/modules/application/pqcauth/PQCAuthMessage_m.h"

#include <sstream>
#include <iomanip>
#include <cstring>
#include <cstdio>
#include <cmath>
#include <atomic>
#include <algorithm>
#include <openssl/evp.h>

using namespace veins;

Define_Module(veins::PQCAuthApp);

std::map<std::string, std::vector<uint8_t>> PQCAuthApp::certStore;
std::map<std::string, std::vector<uint8_t>> PQCAuthApp::mldsaStore;
std::map<std::string, EVP_PKEY*> PQCAuthApp::ecdsaStore;

static std::string digest8(const uint8_t* pk, size_t len)
{
    // HashedId8-style certificate digest: first 8 bytes of SHA-256 over the public key.
    uint8_t h[32]; unsigned int hl = 0;
    EVP_Digest(pk, len, h, &hl, EVP_sha256(), NULL);
    std::ostringstream o; o << std::hex << std::setfill('0');
    for (int i = 0; i < CERT_DIGEST_LEN; i++) o << std::setw(2) << (int)h[i];
    return o.str();
}

// Binary wire sizes (bytes) of the authentication payload.
static const int ID_LEN = TESLA_ID_LEN;   // 32
static const int TS_LEN = TESLA_TS_LEN;   // 8
static const int ECDSA_SIG_WIRE = 64;     // ECDSA P-256 (r,s) as carried in IEEE 1609.2

static std::vector<uint8_t> ecdsaSign(EVP_PKEY* k, const std::string& m)
{
    std::vector<uint8_t> s;
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    size_t L = 0;
    if (c && EVP_DigestSignInit(c, NULL, EVP_sha256(), NULL, k) == 1
        && EVP_DigestSign(c, NULL, &L, (const unsigned char*)m.data(), m.size()) == 1) {
        s.resize(L);
        if (EVP_DigestSign(c, s.data(), &L, (const unsigned char*)m.data(), m.size()) == 1) s.resize(L);
        else s.clear();
    }
    EVP_MD_CTX_free(c);
    return s;
}

static bool ecdsaVerify(EVP_PKEY* k, const std::string& m, const std::vector<uint8_t>& sig)
{
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    bool ok = c && EVP_DigestVerifyInit(c, NULL, EVP_sha256(), NULL, k) == 1
              && EVP_DigestVerify(c, sig.data(), sig.size(), (const unsigned char*)m.data(), m.size()) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

std::string PQCAuthApp::bytesToHex(const uint8_t* data, size_t len)
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; i++) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

std::vector<uint8_t> PQCAuthApp::hexToBytes(const std::string& hex)
{
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        uint8_t byte = (uint8_t)strtol(hex.substr(i, 2).c_str(), nullptr, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

static std::string signedChallenge(double ts, const std::string& k0hex, double t0)
{
    std::ostringstream c;
    c << "V2V_AUTH_CHALLENGE:" << std::fixed << std::setprecision(6) << ts;
    if (!k0hex.empty()) c << "|K0:" << k0hex << "|T0:" << std::fixed << std::setprecision(6) << t0;
    return c.str();
}

// v7: static bootstrap. The signature covers only the sender identity, the chain commitment K0,
// the chain start time T0 and the certificate digest, so it is the same for every repetition of the
// bootstrap of one chain. Freshness comes from T0 and the chain lifetime (TESLA schedule).
static std::string staticChallenge(const std::string& sender, const std::string& k0hex, double t0, const std::string& cd)
{
    std::ostringstream c;
    c << "V2V_BOOTSTRAP:" << sender << "|K0:" << k0hex << "|T0:" << std::fixed << std::setprecision(6) << t0 << "|CD:" << cd;
    return c.str();
}

void PQCAuthApp::initialize(int stage)
{
    DemoBaseApplLayer::initialize(stage);
    if (stage == 0) {
        sentMessage = false;
        acceptCount = 0;
        rejectCount = 0;
        replayDetectedCount = 0;
        lrsVector.setName("LRS");
        decisionVector.setName("decision");
        signTimeVector.setName("signTimeUs");
        verifyTimeVector.setName("verifyTimeUs");
        asraTimeVector.setName("asraTimeUs");
        authBytesVector.setName("authMsgBytes");
        teslaDelayVector.setName("hashchainAuthDelayS");
        macVerifyTimeVector.setName("macVerifyTimeUs");
        reassemblyDelayVector.setName("reassemblyDelayS");
        frameBytesVector.setName("frameBytes");

        isAttacker = par("isAttacker").boolValue();
        asraEnabled = par("asraEnabled").boolValue();
        freshnessEnabled = par("freshnessEnabled").boolValue();
        floodInterval = par("floodInterval").doubleValue();
        floodEvt = nullptr;

        isReplayAttacker = par("isReplayAttacker").boolValue();
        replayDelay = par("replayDelay").doubleValue();
        replayEvt = nullptr;
        hasCapturedMessage = false;
        capturedFollowup = nullptr;
        capturedBytes = 0;

        isInvalidSigAttacker = par("isInvalidSigAttacker").boolValue();
        invalidSigSentCount = 0;
        invalidSigInterval = par("invalidSigInterval").doubleValue();
        invalidSigEvt = nullptr;

        authMode = par("authMode").stdstringValue();
        periodicAuth = par("periodicAuth").boolValue();
        authInterval = par("authInterval").doubleValue();
        bootstrapInterval = par("bootstrapInterval").doubleValue();
        teslaDelta = par("teslaDelta").doubleValue();
        teslaD = par("teslaD").intValue();
        teslaSyncErr = par("teslaSyncErr").doubleValue();
        asraRefreshInterval = par("asraRefreshInterval").doubleValue();
        freshnessWindow = par("freshnessWindow").doubleValue();
        isKeyForger = par("isKeyForger").boolValue();
        bootstrapSigAlg = par("bootstrapSigAlg").stdstringValue();
        teslaMaxVerifyDelay = par("teslaMaxVerifyDelay").doubleValue();

        maxFrameBytes = par("maxFrameBytes").intValue();
        fragHeaderBytes = par("fragHeaderBytes").intValue();
        reassemblyTimeout = par("reassemblyTimeout").doubleValue();
        hybridEcdsa = par("hybridEcdsa").boolValue();
        signerField = par("signerField").stdstringValue();
        asraMode = par("asraMode").stdstringValue();
        selfTestN = par("selfTestN").intValue();
        selfTestThreshold = par("selfTestThreshold").doubleValue();
        followupWireBytes = par("followupWireBytes").intValue();
        if (maxFrameBytes > 0 && maxFrameBytes <= fragHeaderBytes)
            throw cRuntimeError("maxFrameBytes (%d) must exceed fragHeaderBytes (%d)", maxFrameBytes, fragHeaderBytes);
        if (signerField != "pk" && signerField != "digest")
            throw cRuntimeError("signerField must be \"pk\" or \"digest\"");
        if (asraMode != "receiver" && asraMode != "sender" && asraMode != "off")
            throw cRuntimeError("asraMode must be \"receiver\", \"sender\" or \"off\"");
        staticBootstrap = par("staticBootstrap").boolValue();
        bootstrapReassemblyTimeout = par("bootstrapReassemblyTimeout").doubleValue();
        cachedBootSigLen = 0; cachedBootT0 = -1;
        bootSignCount = bootFragsCombinedAcrossCycles = 0;
        fragBalanced = par("fragBalanced").boolValue();
        fragParity = par("fragParity").intValue();
        desyncStart = par("desyncStart").boolValue();
        oneShotJitter = par("oneShotJitter").doubleValue();
        teslaSafetyEnabled = par("teslaSafetyEnabled").boolValue();
        sigVerifications = 0;
        oneShotEvt = nullptr;
        if (fragParity < 0 || fragParity > 1) throw cRuntimeError("fragParity must be 0 or 1 (single XOR parity)");
        for (int q = 0; q < 4; q++) fragRecvIdx[q] = fragMissingIdx[q] = 0;
        fragsIgnoredAfterComplete = parityRecoveries = 0;
        selfTestBlocked = false;
        ecKey = nullptr;
        fragSeq = 0;
        framesSent = fragmentsSent = fragmentedMsgsSent = fragmentsReceived = 0;
        fragMessagesComplete = fragMessagesIncomplete = hybridEcdsaFail = selfTestRuns = sendSuppressed = 0;
        frameBytesSent = 0;

        authEvt = nullptr;
        teslaReady = false;
        tesla.chain = nullptr;
        lastBootstrapTime = -1e9;
        haveRisk = false;
        lastAsraTime = -1e9;

        authBytesSent = signedSent = followupsSent = 0;
        followupAccepted = followupRejectedMac = followupRejectedUnsafe = followupRejectedStale = followupExpired = 0;
        followupUnanchored = fakeKeyCount = bootstrapAccepted = bootstrapRejected = 0;
        keyForgerySent = forgedFollowupRejected = forgedFollowupAccepted = 0;
        signedReceived = followupsReceived = followupRecovered = bootstrapSigValid = 0;

        std::string vehicleId = getParentModule()->getFullName();
        initialize_vehicle(&vehicle, vehicleId.c_str());

        if (!generate_dsa_keys(&vehicle)) {
            EV << "PQCAuthApp: DSA key generation FAILED for [" << vehicleId << "]\n";
        }
        if (!generate_kem_keys(&vehicle)) {
            EV << "PQCAuthApp: KEM key generation FAILED for [" << vehicleId << "]\n";
        }
        // Certificates are assumed to be distributed by the PKI beforehand; a shared store stands in for it.
        mldsaStore[vehicle.vehicle_id] = std::vector<uint8_t>(vehicle.dsa_public_key,
                                                              vehicle.dsa_public_key + OQS_SIG_ml_dsa_65_length_public_key);
        if (bootstrapSigAlg == "falcon512") {
            fndsa_keypair(falconPk, falconSk);
            certStore[vehicle.vehicle_id] = std::vector<uint8_t>(falconPk, falconPk + FNDSA_PK_LEN);
        }
        if (hybridEcdsa) {
            ecKey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
            if (!ecKey) throw cRuntimeError("ECDSA P-256 key generation failed");
            auto old = ecdsaStore.find(vehicle.vehicle_id);
            if (old != ecdsaStore.end() && old->second) EVP_PKEY_free(old->second);
            EVP_PKEY_up_ref(ecKey);
            ecdsaStore[vehicle.vehicle_id] = ecKey;
        }

        if (isAttacker) {
            floodEvt = new cMessage("floodEvt");
            scheduleAt(simTime() + uniform(0, floodInterval), floodEvt);
        }

        // In periodic mode the invalid-signature attacker corrupts every one of its
        // own periodic messages instead of using a separate timer.
        if (isInvalidSigAttacker && !periodicAuth) {
            invalidSigEvt = new cMessage("invalidSigEvt");
            scheduleAt(simTime() + uniform(0, invalidSigInterval), invalidSigEvt);
        }
    }
}

int PQCAuthApp::keyFieldBytes() const
{
    return signerField == "digest" ? CERT_DIGEST_LEN : (int)OQS_SIG_ml_dsa_65_length_public_key;
}

// Appends the ECDSA signature (hybrid mode) to the PQ signature field.
std::string PQCAuthApp::appendEcdsa(const std::string& pqSigHex, const std::string& challenge)
{
    if (!hybridEcdsa) return pqSigHex;
    std::vector<uint8_t> e = ecdsaSign(ecKey, challenge);
    return pqSigHex + "|" + bytesToHex(e.data(), e.size());
}

// Splits "pq|ecdsa"; in hybrid mode the ECDSA part must be present and valid.
bool PQCAuthApp::splitAndCheckEcdsa(const std::string& field, const std::string& senderId,
                                    const std::string& challenge, std::string& pqSigHexOut)
{
    size_t bar = field.find('|');
    pqSigHexOut = field.substr(0, bar);
    if (!hybridEcdsa) return true;
    if (bar == std::string::npos) { hybridEcdsaFail++; return false; }
    auto it = ecdsaStore.find(senderId);
    if (it == ecdsaStore.end() || !it->second) { hybridEcdsaFail++; return false; }
    bool ok = ecdsaVerify(it->second, challenge, hexToBytes(field.substr(bar + 1)));
    if (!ok) hybridEcdsaFail++;
    return ok;
}

// Sends one authentication message, split into fragments when it exceeds maxFrameBytes.
void PQCAuthApp::sendAuth(PQCAuthMessage* wsm, int bytes, long stableId)
{
    authBytesSent += bytes;
    authBytesVector.record(bytes);
    if (maxFrameBytes <= 0 || bytes <= maxFrameBytes) {
        wsm->setBitLength(headerLength + 8 * bytes);
        framesSent++; frameBytesSent += bytes; frameBytesVector.record(bytes);
        sendDown(wsm);
        return;
    }
    const int per = maxFrameBytes - fragHeaderBytes;
    const int k = (bytes + per - 1) / per;
    const int unit = fragBalanced ? (bytes + k - 1) / k : per;   // payload bytes per data fragment
    const int n = k + fragParity;                                   // fragments on air
    const long id = ++fragSeq;
    int left = bytes;
    fragmentedMsgsSent++;
    for (int i = 0; i < n; i++) {
        PQCAuthMessage* f = (i == n - 1) ? wsm : wsm->dup();
        int part;
        if (i < k) { part = (i == k - 1) ? left : std::min(unit, left); left -= part; }
        else part = unit;                                           // XOR parity fragment: size of the largest data fragment
        std::ostringstream t;
        if (stableId >= 0) t << "B:" << stableId << ":" << id << ":" << i << ":" << k << ":" << n;   // static bootstrap
        else t << "F:" << id << ":" << i << ":" << k << ":" << n;
        f->setKemCiphertextBytes(t.str().c_str());
        f->setBitLength(headerLength + 8 * (part + fragHeaderBytes));
        framesSent++; fragmentsSent++;
        frameBytesSent += part + fragHeaderBytes; frameBytesVector.record(part + fragHeaderBytes);
        sendDown(f);
    }
}

void PQCAuthApp::purgeReassembly(double now)
{
    for (auto it = recentDone.begin(); it != recentDone.end();) {
        if (now - it->second > bootstrapReassemblyTimeout + 1.0) it = recentDone.erase(it); else ++it;
    }
    for (auto it = reasm.begin(); it != reasm.end();) {
        double limit = it->second.stable ? bootstrapReassemblyTimeout : reassemblyTimeout;
        if (now - it->second.first > limit) {
            fragMessagesIncomplete++;
            for (int q = 0; q < it->second.total && q < 4; q++) if (!it->second.got.count(q)) fragMissingIdx[q]++;
            delete it->second.msg;
            it = reasm.erase(it);
        }
        else ++it;
    }
}

void PQCAuthApp::handleSelfMsg(cMessage* msg)
{
    if (msg == oneShotEvt) {
        delete oneShotEvt; oneShotEvt = nullptr;
        sendSignedMessage();
        return;
    }
    if (msg == authEvt) {
        sendAuthMessage();
        scheduleAt(simTime() + authInterval, authEvt);
        return;
    }
    if (msg == floodEvt) {
        sendSignedMessage();
        scheduleAt(simTime() + floodInterval, floodEvt);
        return;
    }
    if (msg == invalidSigEvt) {
        sendSignedMessage();
        scheduleAt(simTime() + invalidSigInterval, invalidSigEvt);
        return;
    }
    if (msg == replayEvt) {
        if (authMode == "hashchain" && capturedFollowup) {
            PQCAuthMessage* wsm = capturedFollowup->dup();
            populateWSM(wsm);
            wsm->setKemCiphertextBytes("");
            sendAuth(wsm, wsm->getAuthBytes());
            scheduleAt(simTime() + replayDelay, replayEvt);
        }
        else if (hasCapturedMessage) {
            PQCAuthMessage* wsm = new PQCAuthMessage();
            populateWSM(wsm);
            wsm->setSenderId(vehicle.vehicle_id);
            wsm->setPublicKeyBytes(capturedPublicKeyBytes.c_str());
            wsm->setCertDigest(capturedCertDigest.c_str());
            wsm->setSignatureBytes(capturedSignatureBytes.c_str());
            wsm->setKemCiphertextBytes("");
            wsm->setTimestamp(capturedTimestamp);
            wsm->setAuthBytes(capturedBytes);
            sendAuth(wsm, capturedBytes);
            scheduleAt(simTime() + replayDelay, replayEvt);
        }
        return;
    }
    DemoBaseApplLayer::handleSelfMsg(msg);
}

void PQCAuthApp::finish()
{
    recordScalar("acceptCount", acceptCount);
    recordScalar("rejectCount", rejectCount);
    recordScalar("replayDetectedCount", replayDetectedCount);
    recordScalar("invalidSigSentCount", invalidSigSentCount);
    recordScalar("authBytesSent", authBytesSent);
    recordScalar("signedSent", signedSent);
    recordScalar("followupsSent", followupsSent);
    recordScalar("signedReceived", signedReceived);
    recordScalar("followupsReceived", followupsReceived);
    recordScalar("followupAccepted", followupAccepted);
    recordScalar("followupRejectedMac", followupRejectedMac);
    recordScalar("followupRejectedUnsafe", followupRejectedUnsafe);
    recordScalar("followupRejectedStale", followupRejectedStale);
    recordScalar("followupUnanchored", followupUnanchored);
    recordScalar("fakeKeyCount", fakeKeyCount);
    recordScalar("followupExpired", followupExpired);
    recordScalar("followupRecovered", followupRecovered);
    recordScalar("bootstrapSigValid", bootstrapSigValid);
    recordScalar("bootstrapAccepted", bootstrapAccepted);
    recordScalar("bootstrapRejected", bootstrapRejected);
    recordScalar("keyForgerySent", keyForgerySent);
    recordScalar("forgedFollowupRejected", forgedFollowupRejected);
    recordScalar("forgedFollowupAccepted", forgedFollowupAccepted);
    long pendingLeft = 0;
    for (auto& kv : peers) pendingLeft += kv.second.pending.size() + kv.second.early.size();
    recordScalar("followupPendingAtEnd", pendingLeft);
    // v6
    recordScalar("framesSent", framesSent);
    recordScalar("frameBytesSent", frameBytesSent);
    recordScalar("fragmentsSent", fragmentsSent);
    recordScalar("fragmentedMsgsSent", fragmentedMsgsSent);
    recordScalar("fragmentsReceived", fragmentsReceived);
    recordScalar("fragMessagesComplete", fragMessagesComplete);
    recordScalar("fragMessagesIncomplete", fragMessagesIncomplete);
    recordScalar("fragMessagesPendingAtEnd", (long)reasm.size());
    recordScalar("hybridEcdsaFail", hybridEcdsaFail);
    recordScalar("selfTestRuns", selfTestRuns);
    recordScalar("selfTestBlocked", selfTestBlocked ? 1 : 0);
    recordScalar("sendSuppressed", sendSuppressed);
    recordScalar("bootSignCount", bootSignCount);
    recordScalar("bootFragsCombinedAcrossCycles", bootFragsCombinedAcrossCycles);
    for (int q = 0; q < 4; q++) {
        recordScalar(("fragRecvIdx" + std::to_string(q)).c_str(), fragRecvIdx[q]);
        recordScalar(("fragMissingIdx" + std::to_string(q)).c_str(), fragMissingIdx[q]);
    }
    recordScalar("fragsIgnoredAfterComplete", fragsIgnoredAfterComplete);
    recordScalar("parityRecoveries", parityRecoveries);
    recordScalar("bootVerifyDone", bootVerifyDone);
    recordScalar("bootVerifySkipped", bootVerifySkipped);
    recordScalar("sigVerifications", sigVerifications);
    DemoBaseApplLayer::finish();
}

PQCAuthApp::~PQCAuthApp()
{
    if (floodEvt) cancelAndDelete(floodEvt);
    if (replayEvt) cancelAndDelete(replayEvt);
    if (invalidSigEvt) cancelAndDelete(invalidSigEvt);
    if (authEvt) cancelAndDelete(authEvt);
    if (oneShotEvt) { cancelAndDelete(oneShotEvt); oneShotEvt = nullptr; }
    if (capturedFollowup) delete capturedFollowup;
    for (auto& kv : reasm) delete kv.second.msg;
    reasm.clear();
    if (teslaReady) tesla_sender_free(&tesla);
    if (ecKey) EVP_PKEY_free(ecKey);   // the store keeps its own reference for receivers
    free_vehicle(&vehicle);
}

// ---------------------------------------------------------------- decisions

bool PQCAuthApp::decide(bool cryptoValid, double& lrsOut)
{
    lrsOut = 0.0;
    // v6: with sender-side ASRA (or none) receivers decide on cryptography and freshness only.
    if (!asraEnabled || asraMode != "receiver") return cryptoValid;
    double now = simTime().dbl();
    ASRA_Result risk;
    if (asraRefreshInterval > 0 && haveRisk && now - lastAsraTime < asraRefreshInterval) {
        risk = lastRisk;
    }
    else {
        auto a = std::chrono::high_resolution_clock::now();
        risk = asra_evaluate_signing_robust(&vehicle, 3, 20);
        auto b = std::chrono::high_resolution_clock::now();
        asraTimeVector.record(std::chrono::duration<double, std::micro>(b - a).count());
        lastRisk = risk; haveRisk = true; lastAsraTime = now;
    }
    lrsOut = risk.leakage_risk_score;
    return asra_authentication_decision(cryptoValid, &risk, 0.7);
}

void PQCAuthApp::record(bool accepted, double lrs)
{
    lrsVector.record(lrs);
    decisionVector.record(accepted ? 1 : 0);
    if (accepted) acceptCount++; else rejectCount++;
}

void PQCAuthApp::onWSM(BaseFrame1609_4* frame)
{
    PQCAuthMessage* wsm = check_and_cast<PQCAuthMessage*>(frame);
    std::string tag = wsm->getKemCiphertextBytes();
    bool isF = tag.rfind("F:", 0) == 0, isB = tag.rfind("B:", 0) == 0;
    if (isF || isB) {
        // fragment: "F:<msg id>:<index>:<count>", or for a static bootstrap
        // "B:<chain id>:<repetition id>:<index>:<count>" (fragments of all repetitions of one chain's
        // bootstrap are identical, so they are collected under the chain id)
        long id = 0, repId = 0; int idx = 0, cnt = 0, tot = 0;
        if (isF && (sscanf(tag.c_str(), "F:%ld:%d:%d:%d", &id, &idx, &cnt, &tot) < 3 || cnt <= 0)) return;
        if (isB && (sscanf(tag.c_str(), "B:%ld:%ld:%d:%d:%d", &id, &repId, &idx, &cnt, &tot) < 4 || cnt <= 0)) return;
        if (tot < cnt) tot = cnt;
        double now = simTime().dbl();
        fragmentsReceived++;
        if (idx >= 0 && idx < 4) fragRecvIdx[idx]++;
        purgeReassembly(now);
        std::string key = std::string(wsm->getSenderId()) + (isB ? "#B" : "#") + std::to_string(id);
        // a late fragment of a (message, repetition) already rebuilt carries nothing new
        std::string doneKey = key + ":" + std::to_string(isB ? repId : 0L);
        if (recentDone.count(doneKey)) { fragsIgnoredAfterComplete++; return; }
        Reasm& r = reasm[key];
        if (!r.msg) { r.msg = wsm->dup(); r.first = now; r.count = cnt; r.total = tot; r.stable = isB; }
        r.got.insert(idx);
        if (isB) r.sendIds.insert(repId);
        if ((int)r.got.size() >= r.count) {   // any k of the k+1 fragments (single XOR parity), or all k without parity
            bool usedParity = false;
            for (int q = 0; q < r.count; q++) if (!r.got.count(q)) usedParity = true;
            if (usedParity) parityRecoveries++;
            if (isB) for (long rid : r.sendIds) recentDone[key + ":" + std::to_string(rid)] = now;
            else recentDone[doneKey] = now;
            PQCAuthMessage* full = r.msg;
            reassemblyDelayVector.record(now - r.first);
            fragMessagesComplete++;
            if (r.sendIds.size() > 1) bootFragsCombinedAcrossCycles++;
            reasm.erase(key);
            dispatch(full);
            delete full;
        }
        return;
    }
    dispatch(wsm);
}

void PQCAuthApp::dispatch(PQCAuthMessage* wsm)
{
    if (wsm->getMsgType() == 1) handleFollowup(wsm);
    else handleSigned(wsm);
}

void PQCAuthApp::handleSigned(PQCAuthMessage* wsm)
{
    signedReceived++;
    std::string senderId = wsm->getSenderId();
    double msgTimestamp = wsm->getTimestamp();
    std::string k0hex = wsm->getTeslaCommitment();
    std::string challenge = signedChallenge(msgTimestamp, k0hex, wsm->getTeslaT0());

    double age = simTime().dbl() - msgTimestamp;
    bool fresh = (age >= 0.0 && age <= freshnessWindow);
    if (staticBootstrap && !k0hex.empty()) {
        // static bootstrap: signed (sender, K0, T0, certificate digest); valid while the chain is live
        challenge = staticChallenge(senderId, k0hex, wsm->getTeslaT0(), wsm->getCertDigest());
        double now = simTime().dbl(), t0 = wsm->getTeslaT0();
        fresh = (now >= t0 - teslaSyncErr) && (now <= t0 + par("teslaChainSpan").doubleValue());
    }

    // v11: a repetition of a static bootstrap that is byte-identical (signed content and signatures) to one
    // this receiver has already verified needs no new signature verification.
    std::string fingerprint;
    bool cached = false;
    if (staticBootstrap && !k0hex.empty()) {
        fingerprint = challenge + "#" + wsm->getSignatureBytes() + "#" + wsm->getPublicKeyBytes();
        auto vb = verifiedBoot.find(senderId);
        cached = (vb != verifiedBoot.end() && vb->second == fingerprint);
    }
    auto verifyStart = std::chrono::high_resolution_clock::now();
    std::string pqSigHex;
    bool valid = cached ? true : splitAndCheckEcdsa(wsm->getSignatureBytes(), senderId, challenge, pqSigHex);
    std::vector<uint8_t> sigBytes = hexToBytes(pqSigHex);
    if (cached) bootVerifySkipped++;
    if (valid && !cached) {
        if (wsm->getSigAlg() == 1) {
            // Falcon-padded-512 bootstrap: the public key is taken from the certificate
            // identified by its 8-byte digest (already distributed by the PKI).
            auto c = certStore.find(senderId);
            valid = c != certStore.end() && digest8(c->second.data(), c->second.size()) == std::string(wsm->getCertDigest())
                    && fndsa_verify(c->second.data(), (const uint8_t*)challenge.c_str(), challenge.length(), sigBytes.data(), sigBytes.size());
        }
        else {
            std::vector<uint8_t> pubKeyBytes;
            if (std::string(wsm->getPublicKeyBytes()).empty()) {
                // v6 digest signer: ML-DSA-65 certificate from the store, matched by its 8-byte digest.
                auto c = mldsaStore.find(senderId);
                if (c != mldsaStore.end() && digest8(c->second.data(), c->second.size()) == std::string(wsm->getCertDigest()))
                    pubKeyBytes = c->second;
            }
            else {
                pubKeyBytes = hexToBytes(wsm->getPublicKeyBytes());
            }
            valid = pubKeyBytes.size() == OQS_SIG_ml_dsa_65_length_public_key
                    && verify_signature(pubKeyBytes.data(), (const uint8_t*)challenge.c_str(), challenge.length(),
                                        sigBytes.data(), sigBytes.size());
        }
    }
    auto verifyEnd = std::chrono::high_resolution_clock::now();
    if (!cached) {
        sigVerifications++;
        verifyTimeVector.record(std::chrono::duration<double, std::micro>(verifyEnd - verifyStart).count());
        if (staticBootstrap && !k0hex.empty()) {
            bootVerifyDone++;
            if (valid) verifiedBoot[senderId] = fingerprint;
        }
    }

    if (!fresh) replayDetectedCount++;
    bool cryptoOk = valid;
    if (freshnessEnabled) valid = valid && fresh;

    double lrs;
    bool accepted = decide(valid, lrs);
    record(accepted, lrs);

    if (!k0hex.empty()) {
        if (accepted) bootstrapAccepted++; else bootstrapRejected++;
        if (cryptoOk) bootstrapSigValid++;
        // Anchor the sender's hash chain once its bootstrap is cryptographically
        // valid and fresh (ASRA gates each decision, not the trust anchor).
        if (cryptoOk && fresh) {
            std::vector<uint8_t> k0 = hexToBytes(k0hex);
            auto it = peers.find(senderId);
            bool newChain = (it == peers.end()) || !it->second.r.anchored || it->second.r.t0 != wsm->getTeslaT0();
            if (newChain) {
                PeerState ps;
                if (it != peers.end() && !it->second.r.anchored) ps.early.swap(it->second.early);
                tesla_receiver_anchor(&ps.r, k0.data(), wsm->getTeslaT0(), teslaDelta, (uint32_t)teslaD);
                peers[senderId] = ps;
            }
            // Use the key disclosed in the bootstrap to release buffered follow-ups.
            PeerState& st = peers[senderId];
            unsigned int bidx = wsm->getTeslaIdx();
            if (bidx > (unsigned)teslaD && !std::string(wsm->getTeslaDisclosedKey()).empty()) {
                uint32_t didx = bidx - teslaD;
                if (didx > st.r.last_idx) {
                    std::vector<uint8_t> dkey = hexToBytes(wsm->getTeslaDisclosedKey());
                    if (!tesla_receiver_check_key(&st.r, dkey.data(), didx)) fakeKeyCount++;
                }
            }
            // Follow-ups that arrived before the anchor: apply the TESLA safety check
            // with their recorded arrival time, then verify them like any other.
            if (!st.early.empty()) {
                double nowE = simTime().dbl();
                std::vector<Pending> early; early.swap(st.early);
                for (auto& e : early) {
                    if (nowE - e.arrival > teslaMaxVerifyDelay) { followupExpired++; continue; }
                    double lrsE;
                    if (teslaSafetyEnabled && !tesla_receiver_safe(&st.r, e.idx, e.arrival, teslaSyncErr)) {
                        followupRejectedUnsafe++;
                        bool acc = decide(false, lrsE); record(acc, lrsE);
                        if (e.forged) { if (acc) forgedFollowupAccepted++; else forgedFollowupRejected++; }
                        continue;
                    }
                    if (e.idx > (unsigned)teslaD) {
                        uint32_t didx = e.idx - teslaD;
                        if (didx > st.r.last_idx) {
                            std::vector<uint8_t> dk = hexToBytes(e.dkey);
                            if (!tesla_receiver_check_key(&st.r, dk.data(), didx)) fakeKeyCount++;
                        }
                    }
                    followupRecovered++;
                    st.pending.push_back(e);
                }
            }
            processPending(senderId, st);
        }
    }
}

void PQCAuthApp::handleFollowup(PQCAuthMessage* wsm)
{
    followupsReceived++;
    std::string sender = wsm->getSenderId();
    bool forged = wsm->getForgedGroundTruth();
    double now = simTime().dbl();
    double ts = wsm->getTimestamp();
    unsigned int idx = wsm->getTeslaIdx();
    double lrs;
    auto it = peers.find(sender);
    if (it == peers.end() || !it->second.r.anchored) {
        // No authenticated bootstrap yet: keep the message (with its arrival time)
        // for up to teslaMaxVerifyDelay in case the bootstrap arrives in time.
        followupUnanchored++;
        double ageU = now - ts;
        if (ageU >= -teslaSyncErr && ageU <= freshnessWindow) {
            Pending e;
            uint8_t ebuf[128];
            std::vector<uint8_t> ek = hexToBytes(wsm->getTeslaDisclosedKey());
            size_t EL = tesla_followup_auth_bytes(sender.c_str(), ts, idx, ek.data(), ebuf);
            e.auth = bytesToHex(ebuf, EL); e.mac = wsm->getTeslaMac(); e.idx = idx; e.arrival = now;
            e.forged = forged; e.dkey = wsm->getTeslaDisclosedKey();
            PeerState& ps0 = peers[sender];
            // drop entries that can no longer be verified in time
            std::vector<Pending> keepE;
            for (auto& x : ps0.early) { if (now - x.arrival <= teslaMaxVerifyDelay) keepE.push_back(x); else followupExpired++; }
            keepE.push_back(e);
            ps0.early.swap(keepE);
        }
        return;
    }
    PeerState& ps = it->second;

    double age = now - ts;
    bool fresh = (age >= -teslaSyncErr && age <= freshnessWindow);
    if (!fresh) {
        replayDetectedCount++;
        if (freshnessEnabled) {
            followupRejectedStale++;
            bool acc = decide(false, lrs); record(acc, lrs);
            if (forged) forgedFollowupRejected++;
            return;
        }
    }
    if (teslaSafetyEnabled && !tesla_receiver_safe(&ps.r, idx, now, teslaSyncErr)) {
        followupRejectedUnsafe++;
        bool acc = decide(false, lrs); record(acc, lrs);
        if (forged) forgedFollowupRejected++;
        return;
    }

    // Buffer until K_idx is disclosed.
    std::vector<uint8_t> dkey = hexToBytes(wsm->getTeslaDisclosedKey());
    Pending p;
    uint8_t buf[128];
    size_t L = tesla_followup_auth_bytes(sender.c_str(), ts, idx, dkey.data(), buf);
    p.auth = bytesToHex(buf, L);
    p.mac = wsm->getTeslaMac();
    p.idx = idx;
    p.arrival = now;
    p.forged = forged;
    p.dkey = wsm->getTeslaDisclosedKey();
    ps.pending.push_back(p);

    // Authenticate the disclosed key K_{idx-d} against the committed chain.
    if (idx > (unsigned)teslaD) {
        uint32_t didx = idx - teslaD;
        if (didx > ps.r.last_idx) {
            if (!tesla_receiver_check_key(&ps.r, dkey.data(), didx)) fakeKeyCount++;
        }
    }
    processPending(sender, ps);
}

void PQCAuthApp::processPending(const std::string& sender, PeerState& ps)
{
    double now = simTime().dbl();
    std::vector<Pending> keep;
    for (auto& p : ps.pending) {
        if (now - p.arrival > teslaMaxVerifyDelay) { followupExpired++; continue; }   // too late to be useful
        if (p.idx > ps.r.last_idx) { keep.push_back(p); continue; }
        auto a = std::chrono::high_resolution_clock::now();
        // K_idx = SHA-256^(last_idx - idx)(K_last)
        uint8_t k[TESLA_KEY_LEN];
        memcpy(k, ps.r.last_key, TESLA_KEY_LEN);
        for (uint32_t j = ps.r.last_idx; j > p.idx; j--) {
            uint8_t n2[TESLA_KEY_LEN];
            tesla_hash_step(k, n2);
            memcpy(k, n2, TESLA_KEY_LEN);
        }
        std::vector<uint8_t> auth = hexToBytes(p.auth);
        std::vector<uint8_t> tag = hexToBytes(p.mac);
        bool ok = tag.size() == TESLA_MAC_LEN && tesla_mac_verify(k, auth.data(), auth.size(), tag.data());
        auto b = std::chrono::high_resolution_clock::now();
        macVerifyTimeVector.record(std::chrono::duration<double, std::micro>(b - a).count());
        teslaDelayVector.record(now - p.arrival);
        double lrs;
        bool acc = decide(ok, lrs);
        record(acc, lrs);
        if (ok) followupAccepted += acc ? 1 : 0; else followupRejectedMac++;
        if (p.forged) { if (acc) forgedFollowupAccepted++; else forgedFollowupRejected++; }
    }
    ps.pending.swap(keep);
}

// ---------------------------------------------------------------- sender-side self-test

// Fixed-vs-random-key timing self-test on the vehicle's own ML-DSA-65 key (same design as the
// standalone asra_fvr_bench v5: random keys made before timing, a scrub signing before every
// timed signing, inputs copied through one buffer, memory fence before the clock read).
void PQCAuthApp::runSelfTest()
{
    if (selfTestN <= 0) return;
    selfTestRuns++;
    OQS_SIG* s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!s) return;
    const size_t SK = s->length_secret_key, PK = s->length_public_key, SL = s->length_signature;
    const int N = selfTestN;
    std::vector<uint8_t> rk((size_t)N * SK), pk(PK), scrub(4 * SK), work(SK), sig(SL);
    uint8_t msg[32], smsg[32];
    OQS_randombytes(msg, 32);
    for (int i = 0; i < N; i++) OQS_SIG_keypair(s, pk.data(), rk.data() + (size_t)i * SK);
    for (int i = 0; i < 4; i++) OQS_SIG_keypair(s, pk.data(), scrub.data() + (size_t)i * SK);
    std::vector<char> order(2 * N);
    for (int i = 0; i < N; i++) { order[i] = 'F'; order[N + i] = 'R'; }
    for (int i = 2 * N - 1; i > 0; i--) std::swap(order[i], order[intrand(i + 1)]);
    std::vector<double> F, R;
    int ri = 0;
    auto wall0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 2 * N; i++) {
        size_t sl;
        OQS_randombytes(smsg, 32);
        OQS_SIG_sign(s, sig.data(), &sl, smsg, 32, scrub.data() + (size_t)(i % 4) * SK);
        memcpy(work.data(), order[i] == 'R' ? rk.data() + (size_t)(ri++) * SK : vehicle.dsa_secret_key, SK);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        auto t0 = std::chrono::steady_clock::now();
        OQS_SIG_sign(s, sig.data(), &sl, msg, 32, work.data());
        auto t1 = std::chrono::steady_clock::now();
        double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
        (order[i] == 'F' ? F : R).push_back(ns);
    }
    double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - wall0).count();
    OQS_SIG_free(s);
    auto mean = [](const std::vector<double>& v) { double m = 0; for (double x : v) m += x; return m / v.size(); };
    auto var = [](const std::vector<double>& v, double m) { double q = 0; for (double x : v) q += (x - m) * (x - m); return q / (v.size() - 1); };
    double mF = mean(F), mR = mean(R);
    double t = (mF - mR) / std::sqrt(var(F, mF) / F.size() + var(R, mR) / R.size());
    std::vector<double> all(F); all.insert(all.end(), R.begin(), R.end());
    std::sort(all.begin(), all.end());
    double thr = all[(size_t)(0.10 * (all.size() - 1))];
    double pF = 0, pR = 0;
    for (double x : F) pF += x < thr;
    for (double x : R) pR += x < thr;
    pF /= F.size(); pR /= R.size();
    double p = (pF * F.size() + pR * R.size()) / (F.size() + R.size());
    double se = std::sqrt(p * (1 - p) * (1.0 / F.size() + 1.0 / R.size()));
    double z = se > 0 ? (pF - pR) / se : 0;
    bool flagged = std::fabs(t) > selfTestThreshold || std::fabs(z) > selfTestThreshold;
    recordScalar("selfTestWelchT", t);
    recordScalar("selfTestQ10Z", z);
    recordScalar("selfTestFlagged", flagged ? 1 : 0);
    recordScalar("selfTestWallS", wall);
    if (flagged) selfTestBlocked = true;
}

// ---------------------------------------------------------------- sending

void PQCAuthApp::handlePositionUpdate(cObject* obj)
{
    DemoBaseApplLayer::handlePositionUpdate(obj);
    if (!sentMessage) {
        sentMessage = true;
        if (asraEnabled && asraMode == "sender") runSelfTest();   // before the key signs anything
        if (periodicAuth) {
            authEvt = new cMessage("authEvt");
            if (desyncStart) {
                scheduleAt(simTime() + uniform(0, authInterval), authEvt);   // first message at a random phase
            }
            else {
                sendAuthMessage();
                scheduleAt(simTime() + authInterval, authEvt);
            }
        }
        else if (oneShotJitter > 0) {
            oneShotEvt = new cMessage("oneShotEvt");
            scheduleAt(simTime() + uniform(0, oneShotJitter), oneShotEvt);   // random send time within the step
        }
        else {
            sendSignedMessage();
        }
    }
}

void PQCAuthApp::sendAuthMessage()
{
    if (selfTestBlocked) { sendSuppressed++; return; }
    if (authMode == "hashchain") {
        double now = simTime().dbl();
        if (!teslaReady || now - lastBootstrapTime >= bootstrapInterval - 1e-9) sendBootstrap();
        else sendFollowup(isKeyForger);
    }
    else {
        sendSignedMessage();
    }
}

void PQCAuthApp::sendSignedMessage()
{
    if (selfTestBlocked) { sendSuppressed++; return; }
    double now = simTime().dbl();
    std::string challenge = signedChallenge(now, "", 0);

    uint8_t* signature = nullptr;
    size_t sig_len = 0;
    auto signStart = std::chrono::high_resolution_clock::now();
    bool signed_ok = sign_message(&vehicle, (const uint8_t*)challenge.c_str(), challenge.length(), &signature, &sig_len);
    std::string sigHex = signed_ok ? bytesToHex(signature, sig_len) : "";
    if (signed_ok && isInvalidSigAttacker) {
        for (int i = 0; i < 8 && i < (int)sigHex.length(); i++) {
            size_t pos = (i * 37) % sigHex.length();
            sigHex[pos] = (sigHex[pos] == 'f') ? '0' : 'f';
        }
        invalidSigSentCount++;
    }
    if (signed_ok) sigHex = appendEcdsa(sigHex, challenge);
    auto signEnd = std::chrono::high_resolution_clock::now();
    signTimeVector.record(std::chrono::duration<double, std::micro>(signEnd - signStart).count());
    if (!signed_ok) return;

    PQCAuthMessage* wsm = new PQCAuthMessage();
    populateWSM(wsm);
    wsm->setSenderId(vehicle.vehicle_id);
    bool digest = (signerField == "digest");
    std::string pkHex = digest ? "" : bytesToHex(vehicle.dsa_public_key, OQS_SIG_ml_dsa_65_length_public_key);
    std::string dg = digest ? digest8(vehicle.dsa_public_key, OQS_SIG_ml_dsa_65_length_public_key) : "";
    wsm->setPublicKeyBytes(pkHex.c_str());
    wsm->setCertDigest(dg.c_str());
    wsm->setSignatureBytes(sigHex.c_str());
    wsm->setKemCiphertextBytes("");
    wsm->setTimestamp(now);
    wsm->setMsgType(0);
    int bytes = keyFieldBytes() + (int)sig_len + (hybridEcdsa ? ECDSA_SIG_WIRE : 0) + ID_LEN + TS_LEN;   // pk: 5,301; digest: 3,357; +ECDSA: +64
    wsm->setAuthBytes(bytes);
    signedSent++;

    if (isReplayAttacker && !hasCapturedMessage && authMode != "hashchain") {
        capturedPublicKeyBytes = pkHex;
        capturedCertDigest = dg;
        capturedSignatureBytes = sigHex;
        capturedTimestamp = now;
        capturedBytes = bytes;
        hasCapturedMessage = true;
        replayEvt = new cMessage("replayEvt");
        scheduleAt(simTime() + replayDelay, replayEvt);
    }
    sendAuth(wsm, bytes);
    free(signature);
}

void PQCAuthApp::sendBootstrap()
{
    double now = simTime().dbl();
    if (!teslaReady) {
        double span = par("teslaChainSpan").doubleValue();
        uint32_t n = (uint32_t)(span / teslaDelta) + teslaD + 4;
        tesla_sender_init(&tesla, n, now, teslaDelta, (uint32_t)teslaD);
        teslaReady = true;
    }
    lastBootstrapTime = now;
    std::string k0hex = bytesToHex(tesla_sender_key(&tesla, 0), TESLA_KEY_LEN);
    bool falcon = (bootstrapSigAlg == "falcon512");
    std::string cdHex = falcon ? digest8(falconPk, FNDSA_PK_LEN)
                       : (signerField == "digest" ? digest8(vehicle.dsa_public_key, OQS_SIG_ml_dsa_65_length_public_key) : "");
    std::string challenge = staticBootstrap ? staticChallenge(vehicle.vehicle_id, k0hex, tesla.t0, cdHex)
                                            : signedChallenge(now, k0hex, tesla.t0);

    uint8_t* signature = nullptr;
    size_t sig_len = 0;
    std::string sigHex;
    if (staticBootstrap && cachedBootT0 == tesla.t0 && !cachedBootSig.empty()) {
        sigHex = cachedBootSig; sig_len = cachedBootSigLen;          // same chain: reuse the signature
    }
    else {
        auto signStart = std::chrono::high_resolution_clock::now();
        bool ok;
        if (falcon) {
            signature = (uint8_t*)malloc(FNDSA_SIG_LEN);
            ok = fndsa_sign(falconSk, (const uint8_t*)challenge.c_str(), challenge.length(), signature, &sig_len);
        }
        else {
            ok = sign_message(&vehicle, (const uint8_t*)challenge.c_str(), challenge.length(), &signature, &sig_len);
        }
        sigHex = ok ? appendEcdsa(bytesToHex(signature, sig_len), challenge) : "";
        auto signEnd = std::chrono::high_resolution_clock::now();
        signTimeVector.record(std::chrono::duration<double, std::micro>(signEnd - signStart).count());
        if (!ok) { free(signature); return; }
        bootSignCount++;
        if (staticBootstrap) { cachedBootSig = sigHex; cachedBootSigLen = sig_len; cachedBootT0 = tesla.t0; }
    }
    // In hash-chain mode the invalid-MAC attacker sends a VALID bootstrap and then
    // tampers with the MAC of its follow-ups, so that the receiver-side MAC check is exercised.
    PQCAuthMessage* wsm = new PQCAuthMessage();
    populateWSM(wsm);
    wsm->setSenderId(vehicle.vehicle_id);
    int keyField;
    if (falcon) {
        wsm->setPublicKeyBytes("");
        wsm->setCertDigest(digest8(falconPk, FNDSA_PK_LEN).c_str());
        wsm->setSigAlg(1);
        keyField = CERT_DIGEST_LEN;
    }
    else if (signerField == "digest") {
        wsm->setPublicKeyBytes("");
        wsm->setCertDigest(digest8(vehicle.dsa_public_key, OQS_SIG_ml_dsa_65_length_public_key).c_str());
        keyField = CERT_DIGEST_LEN;
    }
    else {
        wsm->setPublicKeyBytes(bytesToHex(vehicle.dsa_public_key, OQS_SIG_ml_dsa_65_length_public_key).c_str());
        keyField = (int)OQS_SIG_ml_dsa_65_length_public_key;
    }
    wsm->setSignatureBytes(sigHex.c_str());
    wsm->setKemCiphertextBytes("");
    wsm->setTimestamp(now);
    wsm->setMsgType(0);
    wsm->setTeslaCommitment(k0hex.c_str());
    wsm->setTeslaT0(tesla.t0);
    // The bootstrap also discloses the most recent releasable chain key, so that
    // receivers can verify buffered follow-ups without waiting for the next follow-up.
    uint32_t bidx = tesla_interval(now, tesla.t0, tesla.delta);
    uint32_t bdidx = bidx > (uint32_t)teslaD ? bidx - teslaD : 0;
    wsm->setTeslaIdx(bidx);
    wsm->setTeslaDisclosedKey(bytesToHex(tesla_sender_key(&tesla, bdidx), TESLA_KEY_LEN).c_str());
    int bytes = keyField + (int)sig_len + (hybridEcdsa ? ECDSA_SIG_WIRE : 0) + ID_LEN + TS_LEN
                + TESLA_BOOTSTRAP_EXTRA_LEN + TESLA_IDX_LEN + TESLA_KEY_LEN;
    // ML-DSA-65 + pk: 5,377; Falcon + digest: 790; ML-DSA-65 + digest + ECDSA: 3,497; Falcon + digest + ECDSA: 854
    wsm->setAuthBytes(bytes);
    signedSent++;
    sendAuth(wsm, bytes, staticBootstrap ? (long)std::llround(tesla.t0 * 1000.0) : -1);
    free(signature);
}

void PQCAuthApp::sendFollowup(bool forgeWithDisclosedKey)
{
    double now = simTime().dbl();
    PQCAuthMessage* wsm = new PQCAuthMessage();
    populateWSM(wsm);
    std::string sender = vehicle.vehicle_id;
    uint32_t idx = tesla_interval(now, tesla.t0, tesla.delta);
    uint32_t didx = idx > (uint32_t)teslaD ? idx - teslaD : 0;
    const uint8_t* dkey = tesla_sender_key(&tesla, didx);
    const uint8_t* macKeySrc = tesla_sender_key(&tesla, idx);
    if (!dkey || !macKeySrc) { delete wsm; return; }   // chain exhausted

    if (forgeWithDisclosedKey && didx >= 1) {
        // Attacker model: reuse a key that has ALREADY been disclosed (K_didx) to
        // authenticate a NEW, fresh message that claims interval didx.
        idx = didx;
        macKeySrc = dkey;
        wsm->setForgedGroundTruth(true);
        keyForgerySent++;
    }
    uint8_t buf[128], mk[TESLA_KEY_LEN], tag[TESLA_MAC_LEN];
    size_t L = tesla_followup_auth_bytes(sender.c_str(), now, idx, dkey, buf);
    tesla_mac_key(macKeySrc, mk);
    tesla_mac(mk, buf, L, tag);
    if (isInvalidSigAttacker) {
        for (int b = 0; b < 8; b++) tag[(b * 37) % TESLA_MAC_LEN] ^= 0xFF;
        invalidSigSentCount++;
        wsm->setForgedGroundTruth(true);
    }
    wsm->setSenderId(sender.c_str());
    wsm->setTimestamp(now);
    wsm->setMsgType(1);
    wsm->setKemCiphertextBytes("");
    wsm->setTeslaIdx(idx);
    wsm->setTeslaDisclosedKey(bytesToHex(dkey, TESLA_KEY_LEN).c_str());
    wsm->setTeslaMac(bytesToHex(tag, TESLA_MAC_LEN).c_str());
    int bytes = followupWireBytes > 0 ? followupWireBytes : TESLA_FOLLOWUP_LEN;   // 68 (final design) or 108
    wsm->setAuthBytes(bytes);
    followupsSent++;

    if (isReplayAttacker && !capturedFollowup) {
        capturedFollowup = wsm->dup();
        capturedFollowup->setForgedGroundTruth(true);
        replayEvt = new cMessage("replayEvt");
        scheduleAt(simTime() + replayDelay, replayEvt);
    }
    sendAuth(wsm, bytes);
}
