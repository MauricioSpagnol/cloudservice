// Copyright (c) 2024 The CSCoin Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include "csapp.h"

#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "dbwrapper.h"
#include "hash.h"
#include "key_io.h"
#include "main.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/standard.h"
#include "tinyformat.h"
#include "util.h"
#include "utilstrencodings.h"

#include <boost/scoped_ptr.hpp>
#include <boost/variant.hpp>

extern const std::string strMessageMagic;

CSAppCache g_csappCache;

static const char DB_APP = 'a';
static const char DB_UNDO = 'u';
static const char DB_BEST = 'B';

static boost::scoped_ptr<CDBWrapper> pcsappdb;

bool OpenCSAppDB(bool fWipe)
{
    pcsappdb.reset();
    pcsappdb.reset(new CDBWrapper(GetDataDir() / "csapps", 2 << 20, false, fWipe));
    return true;
}

void CloseCSAppDB()
{
    pcsappdb.reset();
}

static std::string UndoKey(const std::string& id, uint32_t revision)
{
    return id + "/" + itostr(revision);
}

static std::string ApplyKind(int8_t nType)
{
    if (nType == CSAPP_REGISTER_TX_TYPE) return "register";
    if (nType == CSAPP_UPDATE_TX_TYPE) return "update";
    return "stop";
}

CScript CSAppFeeScript(const std::string& deploymentId, const std::string& owner)
{
    const std::string tag = "CSAPPFEE|" + deploymentId + "|" + owner;
    const uint160 h = Hash160(tag.begin(), tag.end());
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(h.begin(), h.end())
                     << OP_EQUALVERIFY << OP_CHECKSIG;
}

std::string CSAppSignMessage(int8_t nType, const std::string& deploymentId, const std::string& owner,
                             const std::string& specJson, const std::string& ip, CAmount locked,
                             uint32_t revision)
{
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write((const unsigned char*)specJson.data(), specJson.size()).Finalize(digest);
    return strprintf("CSAPPv2|%s|%s|%s|%s|%u|%s|%s|%d",
                     Params().GetConsensus().hashGenesisBlock.GetHex(), ApplyKind(nType),
                     deploymentId, owner, revision, HexStr(digest, digest + sizeof(digest)), ip, locked);
}

bool CSAppBlockView::Get(const std::string& id, CSAppData& out) const
{
    CSAppMap::const_iterator it = changed.find(id);
    if (it != changed.end()) {
        out = it->second;
        return true;
    }
    return g_csappCache.GetApp(id, out);
}

void CSAppBlockView::Apply(const CTransaction& tx, uint32_t blockHeight)
{
    CSAppData data;
    CSAppUndo u;
    u.fExisted = Get(tx.csappDeploymentId, u.prev);
    data = u.prev;

    if (tx.nType == CSAPP_REGISTER_TX_TYPE) {
        data.SetNull();
        data.deploymentId = tx.csappDeploymentId;
        data.owner        = tx.csappOwner;
        data.specJson     = tx.csappSpecJson;
        data.ip           = tx.csappIp;
        data.registeredAt = blockHeight;
        data.status       = CSAPP_STATUS_RUNNING;
        data.lockedCscoin = tx.csappLockedAmount;
        data.txHash       = tx.GetHash();
        data.revision     = u.fExisted ? u.prev.revision : 0;
    } else if (!u.fExisted) {
        return; // pre-v2 chain may carry update/stop for unknown apps
    } else if (tx.nType == CSAPP_UPDATE_TX_TYPE) {
        data.specJson = tx.csappSpecJson;
        // A released slot is updated with a blank spec and stays STOPPED. The
        // marketplace sets csapp_resume when a new tenant claims it so the same
        // registration goes back to RUNNING without registercsapp.
        if (tx.csappSpecJson.find("\"csapp_resume\":true") != std::string::npos ||
            tx.csappSpecJson.find("\"csapp_resume\": true") != std::string::npos)
            data.status = CSAPP_STATUS_RUNNING;
    } else {
        data.status = CSAPP_STATUS_STOPPED;
    }

    data.updatedAt  = blockHeight;
    data.lastTxHash = tx.GetHash();
    data.revision++;
    changed[data.deploymentId] = data;
    undo.push_back(std::make_pair(UndoKey(data.deploymentId, data.revision), u));
}

static bool VerifyOwnerSig(const std::string& owner, const std::string& message,
                           const std::vector<unsigned char>& sig)
{
    CTxDestination dest = DecodeDestination(owner);
    const CKeyID* keyID = boost::get<CKeyID>(&dest);
    if (!keyID)
        return false;
    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << message;
    CPubKey pubkey;
    return pubkey.RecoverCompact(ss.GetHash(), sig) && pubkey.GetID() == *keyID;
}

static bool ParseFeeRef(const std::string& ip, COutPoint& out)
{
    // "fee=<64 hex>:<n>"
    if (ip.size() < 70 || ip.size() > 80 || ip.compare(0, 4, "fee=") != 0 || ip[68] != ':')
        return false;
    const std::string txid = ip.substr(4, 64);
    int32_t n;
    if (!IsHex(txid) || !ParseInt32(ip.substr(69), &n) || n < 0)
        return false;
    out = COutPoint(uint256S(txid), n);
    return true;
}

static bool ValidDeploymentId(const std::string& id)
{
    if (id.empty() || id.size() > 64)
        return false;
    for (size_t i = 0; i < id.size(); i++) {
        const char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return true;
}

bool CheckCSAppTransaction(const CTransaction& tx, uint32_t blockHeight, const Consensus::Params& params,
                           const CCoinsViewCache& coins, const CSAppBlockView& view, CValidationState& state)
{
    if (blockHeight < (uint32_t)params.nCSAppSigHeight)
        return true;

    const std::string& id = tx.csappDeploymentId;
    const bool isRegister = tx.nType == CSAPP_REGISTER_TX_TYPE;
    if (!ValidDeploymentId(id))
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-csapp-deployment-id");
    if (tx.csappSpecJson.size() > params.nCSAppMaxSpecSize || tx.csappIp.size() > 80)
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-csapp-oversize");
    if (tx.csappLockedAmount < 0 || !MoneyRange(tx.csappLockedAmount))
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-csapp-locked-range");

    CSAppData current;
    const bool exists = view.Get(id, current);
    if (isRegister && exists)
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-csapp-duplicate");
    if (!isRegister && !exists)
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-csapp-unknown-app");
    if (!isRegister && current.owner != tx.csappOwner)
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-csapp-not-owner");
    if (!isRegister && current.updatedAt >= blockHeight)
        return state.DoS(0, false, REJECT_INVALID, "bad-txns-csapp-one-change-per-block");

    const std::string message = CSAppSignMessage(tx.nType, id, tx.csappOwner, tx.csappSpecJson,
                                                 tx.csappIp, tx.csappLockedAmount,
                                                 exists ? current.revision : 0);
    if (!VerifyOwnerSig(tx.csappOwner, message, tx.csappSig))
        return state.DoS(isRegister ? 100 : 10, false, REJECT_INVALID, "bad-txns-csapp-signature");

    if (isRegister) {
        COutPoint fee;
        if (!ParseFeeRef(tx.csappIp, fee))
            return state.DoS(10, false, REJECT_INVALID, "bad-txns-csapp-fee-missing");
        const CCoins* c = coins.AccessCoins(fee.hash);
        if (!c || !c->IsAvailable(fee.n))
            return state.DoS(0, false, REJECT_INVALID, "bad-txns-csapp-fee-unavailable");
        if (c->vout[fee.n].nValue < params.nCSAppRegisterFee ||
            c->vout[fee.n].scriptPubKey != CSAppFeeScript(id, tx.csappOwner))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-csapp-fee-wrong");
    }
    return true;
}

void CommitCSAppBlock(const CSAppBlockView& view, const CBlockIndex* pindex)
{
    LOCK(g_csappCache.cs);
    for (CSAppMap::const_iterator it = view.changed.begin(); it != view.changed.end(); ++it)
        g_csappCache.mapApps[it->first] = it->second;
    if (!pcsappdb)
        return;
    CDBBatch batch(*pcsappdb);
    for (size_t i = 0; i < view.undo.size(); i++)
        batch.Write(std::make_pair(DB_UNDO, view.undo[i].first), view.undo[i].second);
    for (CSAppMap::const_iterator it = view.changed.begin(); it != view.changed.end(); ++it)
        batch.Write(std::make_pair(DB_APP, it->first), it->second);
    batch.Write(DB_BEST, chainActive.GetLocator(pindex));
    pcsappdb->WriteBatch(batch, !view.changed.empty());
}

// Reverts the last change of one app. cs of g_csappCache must be held.
static bool UndoLastChange(const std::string& id)
{
    CSAppData current;
    if (!g_csappCache.GetApp(id, current))
        return false;
    const std::string key = UndoKey(id, current.revision);
    CSAppUndo u;
    if (!pcsappdb->Read(std::make_pair(DB_UNDO, key), u)) {
        LogPrintf("CSApp: missing undo data for %s\n", key);
        return false;
    }
    CDBBatch batch(*pcsappdb);
    if (u.fExisted) {
        g_csappCache.mapApps[id] = u.prev;
        batch.Write(std::make_pair(DB_APP, id), u.prev);
    } else {
        g_csappCache.mapApps.erase(id);
        batch.Erase(std::make_pair(DB_APP, id));
    }
    batch.Erase(std::make_pair(DB_UNDO, key));
    pcsappdb->WriteBatch(batch);
    return true;
}

void DisconnectCSAppBlock(const std::vector<CTransaction>& vtx, const CBlockIndex* pindexPrev)
{
    LOCK(g_csappCache.cs);
    if (!pcsappdb)
        return;
    for (size_t i = vtx.size(); i-- > 0;) {
        const CTransaction& tx = vtx[i];
        CSAppData current;
        // pre-v2 update/stop of an unknown app had no effect and has nothing to undo
        if (tx.IsCSAppTx() && g_csappCache.GetApp(tx.csappDeploymentId, current) && current.lastTxHash == tx.GetHash())
            UndoLastChange(tx.csappDeploymentId);
    }
    pcsappdb->Write(DB_BEST, chainActive.GetLocator(pindexPrev));
}

// Applies the blocks after `from` up to the tip. Returns false if one is not on disk.
static bool RollForwardCSApp(CBlockIndex* from)
{
    bool complete = true;
    for (CBlockIndex* pindex = from ? chainActive.Next(from) : chainActive.Genesis(); pindex;
         pindex = chainActive.Next(pindex)) {
        if (pindex->nHeight == 0)
            continue; // the genesis block holds no CSApp transaction
        CBlock block;
        if (!ReadBlockFromDisk(block, pindex, Params().GetConsensus())) {
            LogPrintf("CSApp: block %d is not on disk (pruned?) — app cache is incomplete\n", pindex->nHeight);
            complete = false;
            continue;
        }
        CSAppBlockView view;
        for (const CTransaction& tx : block.vtx) {
            if (tx.IsCSAppTx())
                view.Apply(tx, (uint32_t)pindex->nHeight);
        }
        if (!view.changed.empty() || pindex == chainActive.Tip())
            CommitCSAppBlock(view, pindex);
    }
    return complete;
}

void RebuildCSAppCache()
{
    LOCK2(cs_main, g_csappCache.cs);
    LogPrintf("CSApp: rebuilding app cache from chain...\n");
    OpenCSAppDB(true);
    g_csappCache.SetNull();
    RollForwardCSApp(NULL);
    LogPrintf("CSApp: cache rebuilt — %zu app(s) found\n", g_csappCache.Size());
}

static void ReadAllCSApps()
{
    g_csappCache.SetNull();
    boost::scoped_ptr<CDBIterator> it(pcsappdb->NewIterator());
    for (it->Seek(std::make_pair(DB_APP, std::string())); it->Valid(); it->Next()) {
        std::pair<char, std::string> key;
        CSAppData data;
        if (!it->GetKey(key) || key.first != DB_APP)
            break;
        if (it->GetValue(data))
            g_csappCache.AddApp(data);
    }
}

void LoadCSAppCache()
{
    LOCK2(cs_main, g_csappCache.cs);
    if (!pcsappdb)
        OpenCSAppDB(false);
    CBlockLocator locator;
    if (!chainActive.Tip() || !pcsappdb->Read(DB_BEST, locator) || locator.IsNull()) {
        RebuildCSAppCache();
        return;
    }
    ReadAllCSApps();
    LogPrintf("CSApp: %zu app(s) loaded from disk\n", g_csappCache.Size());

    // After a crash the cache and the chain state may be a few blocks apart. Only that
    // difference is undone (from the undo records, no block needed) and replayed, so a
    // pruned node never has to replay history it no longer has.
    const CBlockIndex* fork = FindForkInGlobalIndex(chainActive, locator);
    BlockMap::iterator mi = mapBlockIndex.find(locator.vHave.front());
    if (fork == chainActive.Tip() && mi != mapBlockIndex.end() && mi->second == fork)
        return; // already in step

    std::vector<std::string> ahead;
    for (const CSAppData& app : g_csappCache.ListApps()) {
        if (app.updatedAt > (uint32_t)fork->nHeight || app.registeredAt > (uint32_t)fork->nHeight)
            ahead.push_back(app.deploymentId);
    }
    for (const std::string& id : ahead) {
        CSAppData app;
        while (g_csappCache.GetApp(id, app) &&
               (app.updatedAt > (uint32_t)fork->nHeight || app.registeredAt > (uint32_t)fork->nHeight)) {
            if (!UndoLastChange(id)) {
                RebuildCSAppCache();
                return;
            }
        }
    }
    LogPrintf("CSApp: resynced from height %d to %d (%zu app(s) reverted first)\n",
              fork->nHeight, chainActive.Height(), ahead.size());
    if (fork == chainActive.Tip())
        pcsappdb->Write(DB_BEST, chainActive.GetLocator(fork));
    else
        RollForwardCSApp(chainActive[fork->nHeight]);
}
