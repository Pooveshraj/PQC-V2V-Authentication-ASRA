//
// PQCAuthMessage: authentication frame for SCA-PQV2V.
// Byte fields are carried as hex strings inside the simulator for convenience;
// the frame's on-air length is set explicitly from the BINARY wire size in
// PQCAuthApp (setBitLength), so channel occupancy reflects the real protocol.
//
import veins.modules.messages.BaseFrame1609_4;

namespace veins;

packet PQCAuthMessage extends BaseFrame1609_4 {
    string senderId;
    string publicKeyBytes;
    string signatureBytes;
    string kemCiphertextBytes;
    double timestamp;

    // 0 = signed message (baseline, or hash-chain bootstrap), 1 = hash-chain follow-up
    int msgType = 0;
    // bootstrap fields (msgType 0 in hash-chain mode)
    string teslaCommitment;     // K_0 (hex), empty in baseline mode
    double teslaT0 = 0;
    // follow-up fields (msgType 1)
    unsigned int teslaIdx = 0;
    string teslaDisclosedKey;   // K_{idx-d} (hex)
    string teslaMac;            // HMAC-SHA-256 tag (hex)
    // bookkeeping only (not counted on air): binary wire size of the auth payload
    string certDigest;          // 8-byte certificate digest (hex) when the public key is not attached
    int sigAlg = 0;             // 0 = ML-DSA-65, 1 = Falcon-padded-512 (bootstrap only)
    int authBytes = 0;
    bool forgedGroundTruth = false;   // simulator ground truth for statistics, not on air
}
