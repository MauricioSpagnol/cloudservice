// Copyright (c) 2024 The CSCoin Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#ifndef CSCOIN_CSAPP_H
#define CSCOIN_CSAPP_H

#include <string>
#include <map>
#include <mutex>
#include "serialize.h"
#include "uint256.h"
#include "primitives/transaction.h"
#include "sync.h"
#include "script/script.h"

class CBlockIndex;
class CCoinsViewCache;
class CValidationState;
namespace Consensus { struct Params; }

// Status stored in cache
static const int8_t CSAPP_STATUS_RUNNING  = 1;
static const int8_t CSAPP_STATUS_STOPPED  = 2;
static const int8_t CSAPP_STATUS_EXPIRED  = 3;

/**
 * In-memory record for a registered CSApp.
 * Populated from CSAPP_TX_VERSION transactions as the chain is scanned.
 */
struct CSAppData {
    std::string deploymentId;    // UUID assigned by the registering wallet
    std::string owner;           // CS address of the app owner
    std::string specJson;        // Full AppSpec serialised as JSON
    std::string ip;              // Reserved — optional hint from registrant
    uint32_t    registeredAt;    // Block height of the register tx
    uint32_t    updatedAt;       // Block height of the last update tx
    int8_t      status;          // RUNNING / STOPPED / EXPIRED
    CAmount     lockedCscoin;    // Amount locked at registration (billing pool)
    uint256     txHash;          // Hash of the register tx
    uint256     lastTxHash;      // Hash of the most recent update/stop tx
    uint32_t    revision = 0;    // +1 on every state change; part of the signed message

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(deploymentId);
        READWRITE(owner);
        READWRITE(specJson);
        READWRITE(ip);
        READWRITE(registeredAt);
        READWRITE(updatedAt);
        READWRITE(status);
        READWRITE(lockedCscoin);
        READWRITE(txHash);
        READWRITE(lastTxHash);
        READWRITE(revision);
    }

    void SetNull() {
        deploymentId.clear();
        owner.clear();
        specJson.clear();
        ip.clear();
        registeredAt = 0;
        updatedAt    = 0;
        status       = CSAPP_STATUS_RUNNING;
        lockedCscoin = 0;
        txHash.SetNull();
        lastTxHash.SetNull();
        revision = 0;
    }

    bool IsNull() const { return deploymentId.empty(); }
};

/** State an app had before one change, kept so a block can be disconnected. */
struct CSAppUndo {
    bool fExisted = false;
    CSAppData prev;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(fExisted);
        READWRITE(prev);
    }
};

typedef std::map<std::string, CSAppData> CSAppMap;

/**
 * Thread-safe cache of all CSApp records, written through to <datadir>/csapps so it
 * survives restarts (and pruning) without replaying the chain.
 */
class CSAppCache {
public:
    mutable CCriticalSection cs;

    // deploymentId → CSAppData
    CSAppMap mapApps;

    CSAppCache() = default;

    void SetNull() {
        LOCK(cs);
        mapApps.clear();
    }

    bool AddApp(const CSAppData& data) {
        LOCK(cs);
        mapApps[data.deploymentId] = data;
        return true;
    }

    bool GetApp(const std::string& deploymentId, CSAppData& dataOut) const {
        LOCK(cs);
        auto it = mapApps.find(deploymentId);
        if (it == mapApps.end()) return false;
        dataOut = it->second;
        return true;
    }

    std::vector<CSAppData> ListApps(int8_t statusFilter = -1) const {
        LOCK(cs);
        std::vector<CSAppData> result;
        for (const auto& kv : mapApps) {
            if (statusFilter < 0 || kv.second.status == statusFilter)
                result.push_back(kv.second);
        }
        return result;
    }

    size_t Size() const {
        LOCK(cs);
        return mapApps.size();
    }
};

// Global instance
extern CSAppCache g_csappCache;

/** Changes made by the transactions of one block, on top of g_csappCache. Nothing is
 * visible globally until CommitCSAppBlock(). */
class CSAppBlockView {
public:
    CSAppMap changed;
    std::vector<std::pair<std::string, CSAppUndo> > undo; // (key, previous state)

    bool Get(const std::string& id, CSAppData& out) const;
    void Apply(const CTransaction& tx, uint32_t blockHeight);
};

/** Output that pays the register fee: unspendable and bound to the app and its owner. */
CScript CSAppFeeScript(const std::string& deploymentId, const std::string& owner);

/** Message the owner signs (v2 rules). */
std::string CSAppSignMessage(int8_t nType, const std::string& deploymentId, const std::string& owner,
                             const std::string& specJson, const std::string& ip, CAmount locked,
                             uint32_t revision);

/** Full v2 validation against the state in `view`. `coins` must see the fee output. */
bool CheckCSAppTransaction(const CTransaction& tx, uint32_t blockHeight, const Consensus::Params& params,
                           const CCoinsViewCache& coins, const CSAppBlockView& view, CValidationState& state);

bool OpenCSAppDB(bool fWipe);
void CloseCSAppDB();
/** Makes the block's changes global and durable. */
void CommitCSAppBlock(const CSAppBlockView& view, const CBlockIndex* pindex);
/** Reverts the CSApp transactions of a disconnected block. */
void DisconnectCSAppBlock(const std::vector<CTransaction>& vtx, const CBlockIndex* pindexPrev);
/** Loads the persisted cache; replays the chain only when it does not match the tip. */
void LoadCSAppCache();
void RebuildCSAppCache();

#endif // CSCOIN_CSAPP_H
