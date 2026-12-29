// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2018-2022 The Flux Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include "miner.h"
#ifdef ENABLE_MINING
#include "pow/tromp/equi_miner.h"
#endif

#include "amount.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "csnode/csnode.h"

#ifdef ENABLE_MINING
#include "crypto/equihash.h"
#endif
#include "hash.h"
#include "key_io.h"
#include "main.h"
#include "csapp/csapp.h"
#include "metrics.h"
#include "net.h"
#include "pow.h"
#include "primitives/transaction.h"
#include "random.h"
#include "timedata.h"
#include "ui_interface.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validationinterface.h"

#include "opoi/opoi.h"
#include "sodium.h"

#include <boost/thread.hpp>
#include <boost/tuple/tuple.hpp>
#ifdef ENABLE_MINING
#include <functional>
#endif
#include <mutex>

using namespace std;

//////////////////////////////////////////////////////////////////////////////
//
// BitcoinMiner
//

//
// Unconfirmed transactions in the memory pool often depend on other
// transactions in the memory pool. When we select transactions from the
// pool, we select by highest priority or fee rate, so we might consider
// transactions that depend on transactions that aren't yet in the block.
// The COrphan class keeps track of these 'temporary orphans' while
// CreateBlock is figuring out which transactions to include.
//
class COrphan
{
public:
    const CTransaction* ptx;
    set<uint256> setDependsOn;
    CFeeRate feeRate;
    double dPriority;

    COrphan(const CTransaction* ptxIn) : ptx(ptxIn), feeRate(0), dPriority(0)
    {
    }
};

uint64_t nLastBlockTx = 0;
uint64_t nLastBlockSize = 0;

// We want to sort transactions by priority and fee rate, so:
typedef boost::tuple<double, CFeeRate, const CTransaction*> TxPriority;
class TxPriorityCompare
{
    bool byFee;

public:
    TxPriorityCompare(bool _byFee) : byFee(_byFee) { }

    bool operator()(const TxPriority& a, const TxPriority& b)
    {
        if (byFee)
        {
            if (a.get<1>() == b.get<1>())
                return a.get<0>() < b.get<0>();
            return a.get<1>() < b.get<1>();
        }
        else
        {
            if (a.get<0>() == b.get<0>())
                return a.get<1>() < b.get<1>();
            return a.get<0>() < b.get<0>();
        }
    }
};

void UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    pblock->nTime = std::max(pindexPrev->GetMedianTimePast()+1, GetAdjustedTime());

    // Updating time can change work required on testnet:
    if (consensusParams.nPowAllowMinDifficultyBlocksAfterHeight != boost::none) {
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);
    }
}

// A single OPoI transaction that was valid when it entered the mempool can
// become invalid before it's mined (e.g. its signer's stake lapses to
// SUSPENDED between broadcast and the next block — confirmed live via a
// real regtest OPoI shard-pipeline test, 2026-07-23). CreateNewBlock() below
// evicts that transaction once it's identified (see the IsInvalidTx()
// branch), but eviction alone only prevents the failure from recurring on
// the NEXT independent call — the CURRENT call still throws, which exits
// the internal mining thread entirely (see BitcoinMiner()'s catch block)
// and forces an external getblocktemplate/generate caller to notice the
// error and retry itself. This bounds a small number of self-healing
// retries WITHIN one call instead: after evicting the offending tx, rebuild
// the candidate from the now-clean mempool and try again, so the common
// case (one stale tx) is fully transparent to every caller. Bounded (not
// unbounded recursion) in case something systemically different is wrong
// and kept invalidating fresh candidates.
static const int OPOI_BLOCK_RETRY_LIMIT = 5;

CBlockTemplate* CreateNewBlock(const CChainParams& chainparams, const CScript& scriptPubKeyIn, std::map<int, std::pair<CScript, CAmount>>* fluxnodePayouts)
{
    static thread_local int opoiBlockRetryDepth = 0;

    // Create new block
    std::unique_ptr<CBlockTemplate> pblocktemplate(new CBlockTemplate());
    if(!pblocktemplate.get())
        return NULL;
    CBlock *pblock = &pblocktemplate->block; // pointer for convenience

    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand())
        pblock->nVersion = GetArg("-blockversion", pblock->nVersion);

    // Add dummy coinbase tx as first transaction
    pblock->vtx.push_back(CTransaction());
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOps.push_back(-1); // updated at end

    // Largest block you're willing to create:
    unsigned int nBlockMaxSize = GetArg("-blockmaxsize", DEFAULT_BLOCK_MAX_SIZE);
    // Limit to betweeen 1K and MAX_BLOCK_SIZE-1K for sanity:
    nBlockMaxSize = std::max((unsigned int)1000, std::min((unsigned int)(MAX_BLOCK_SIZE-1000), nBlockMaxSize));

    // How much of the block should be dedicated to high-priority transactions,
    // included regardless of the fees they pay
    unsigned int nBlockPrioritySize = GetArg("-blockprioritysize", DEFAULT_BLOCK_PRIORITY_SIZE);
    nBlockPrioritySize = std::min(nBlockMaxSize, nBlockPrioritySize);

    // Minimum block size you want to create; block will be filled with free transactions
    // until there are no more or the block reaches this size:
    unsigned int nBlockMinSize = GetArg("-blockminsize", DEFAULT_BLOCK_MIN_SIZE);
    nBlockMinSize = std::min(nBlockMaxSize, nBlockMinSize);

    // Collect memory pool transactions into the block
    CAmount nFees = 0;

    {
        LOCK2(cs_main, mempool.cs);
        CBlockIndex* pindexPrev = chainActive.Tip();
        const int nHeight = pindexPrev->nHeight + 1;
        uint32_t consensusBranchId = CurrentEpochBranchId(nHeight, chainparams.GetConsensus());
        pblock->nTime = GetAdjustedTime();
        const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();
        CCoinsViewCache view(pcoinsTip);

        SaplingMerkleTree sapling_tree;
        assert(view.GetSaplingAnchorAt(view.GetBestAnchor(SAPLING), sapling_tree));

        // Priority order to process transactions
        list<COrphan> vOrphan; // list memory doesn't move
        map<uint256, vector<COrphan*> > mapDependers;
        bool fPrintPriority = GetBoolArg("-printpriority", false);

        // This vector will be sorted into a priority queue:
        vector<TxPriority> vecPriority;
        vecPriority.reserve(mempool.mapTx.size());
        vector<CTransaction> vecInvalidFluxnodeTransactions;
        vecInvalidFluxnodeTransactions.reserve(mempool.mapTx.size());
        for (CTxMemPool::indexed_transaction_set::iterator mi = mempool.mapTx.begin();
             mi != mempool.mapTx.end(); ++mi)
        {
            const CTransaction& tx = mi->GetTx();

            int64_t nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST)
                                    ? nMedianTimePast
                                    : pblock->GetBlockTime();

            if (tx.IsCoinBase() || !IsFinalTx(tx, nHeight, nLockTimeCutoff) || IsExpiredTx(tx, nHeight))
                continue;

            COrphan* porphan = NULL;
            double dPriority = 0;
            CAmount nTotalIn = 0;
            bool fMissingInputs = false;
            BOOST_FOREACH(const CTxIn& txin, tx.vin)
            {
                // Read prev transaction
                if (!view.HaveCoins(txin.prevout.hash))
                {
                    // This should never happen; all transactions in the memory
                    // pool should connect to either transactions in the chain
                    // or other transactions in the memory pool.
                    if (!mempool.mapTx.count(txin.prevout.hash))
                    {
                        LogPrintf("ERROR: mempool transaction missing input\n");
                        if (fDebug) assert("mempool transaction missing input" == 0);
                        fMissingInputs = true;
                        if (porphan)
                            vOrphan.pop_back();
                        break;
                    }

                    // Has to wait for dependencies
                    if (!porphan)
                    {
                        // Use list for automatic deletion
                        vOrphan.push_back(COrphan(&tx));
                        porphan = &vOrphan.back();
                    }
                    mapDependers[txin.prevout.hash].push_back(porphan);
                    porphan->setDependsOn.insert(txin.prevout.hash);
                    nTotalIn += mempool.mapTx.find(txin.prevout.hash)->GetTx().vout[txin.prevout.n].nValue;
                    continue;
                }
                const CCoins* coins = view.AccessCoins(txin.prevout.hash);
                assert(coins);

                CAmount nValueIn = coins->vout[txin.prevout.n].nValue;
                nTotalIn += nValueIn;

                int nConf = nHeight - coins->nHeight;

                dPriority += (double)nValueIn * nConf;
            }

            if (tx.IsFluxnodeTx()) {
                const CCoins* coins = view.AccessCoins(tx.collateralIn.hash);
                if (!coins) {
                    LogPrintf("Remove fluxnode transaction because its collateral is not found. %s\n", tx.GetHash().GetHex());
                    vecInvalidFluxnodeTransactions.push_back(tx);
                    continue;
                }

                if (tx.nType == FLUXNODE_CONFIRM_TX_TYPE) {
                    int nNeedLocation = 0;
                    auto data = g_fluxnodeCache.GetFluxnodeData(tx.collateralIn, &nNeedLocation);

                    if (data.IsNull()) {
                        LogPrintf("Remove fluxnode transaction because its confirm isn't ready. %s\n", tx.GetHash().GetHex());
                        vecInvalidFluxnodeTransactions.push_back(tx);
                        continue;
                    }

                    if (tx.nUpdateType == FluxnodeUpdateType::INITIAL_CONFIRM) {
                         if (nNeedLocation != FLUXNODE_TX_STARTED) {
                             LogPrintf("Remove fluxnode transaction because its not started %s\n", tx.GetHash().GetHex());
                             vecInvalidFluxnodeTransactions.push_back(tx);
                             continue;
                         }
                    }

                    if (tx.nUpdateType == FluxnodeUpdateType::UPDATE_CONFIRM) {
                        {
                            LOCK(g_fluxnodeCache.cs);
                            if (!g_fluxnodeCache.CheckConfirmationHeights(nHeight, tx.collateralIn, tx.ip)) {
                                LogPrintf("Remove fluxnode transaction if failed CheckConfirmationHeights %s\n", tx.GetHash().GetHex());
                                vecInvalidFluxnodeTransactions.push_back(tx);
                                continue;
                            }
                        }
                    }
                }


                int nConf = nHeight - coins->nHeight;

                dPriority += (double)100 * nConf;
            }

            // OPoI transactions have empty vin (enforced in CheckOPoITransaction),
            // so the BOOST_FOREACH above never runs for them and dPriority stays
            // structurally 0 — same situation Fluxnode txs are in just above,
            // handled the same way here: an age-based priority that grows the
            // longer the tx has waited in the mempool (using mempool entry
            // height as the "confirmations" proxy, since there's no single
            // collateral UTXO to reference for most OPoI tx types). Without
            // this, every OPoI tx is permanently tied at (priority=0, fee=0)
            // with every other one, and CreateNewBlock()'s tie-break for equal
            // (priority, feeRate) pairs is unspecified (implementation-defined
            // std::make_heap/pop_heap order, not stable/predictable from the
            // RPC caller's side — confirmed empirically: identical two-tx-race
            // setups resolved differently run to run). That non-determinism
            // is exactly what let a stale OPoI tx keep dodging inclusion
            // indefinitely (or, just as easily, get selected too early) with
            // no way to reason about or bound its confirmation latency. This
            // mirrors the Fluxnode priority formula (100 * age-in-blocks)
            // immediately above — same shape, same order of magnitude — so an
            // OPoI tx's relative priority still increases over time the same
            // way a normal fee-paying tx's does via coin-confirmations,
            // guaranteeing it eventually outranks freshly-submitted zero-age
            // competitors instead of being stuck in an unresolvable tie
            // forever. This is a node-local mining/selection policy choice
            // only (which mempool tx THIS node prefers to build a candidate
            // from) — it does not change any block-acceptance/consensus rule,
            // so it cannot cause a fork or affect what any other node accepts.
            if (tx.IsOPoITx()) {
                int nOPoIConf = nHeight - (int)mi->GetHeight();
                if (nOPoIConf > 0)
                    dPriority += (double)100 * nOPoIConf;
            }

            if (tx.IsCSAppTx()) {
                CSAppBlockView csappView;
                CValidationState csappState;
                if (!CheckCSAppTransaction(tx, (uint32_t)nHeight, chainparams.GetConsensus(), view, csappView, csappState))
                    continue;
            }

            // CSApp transactions (registercsapp/updatecsapp/stopcsapp) are built by the
            // RPC with empty vin/vout and are signed by the owner key, so the loop above
            // never runs for them either: dPriority stays 0 and nTotalIn - GetValueOut()
            // is exactly 0. Once CreateNewBlock() reaches the fee-sorted phase, the
            // free-transaction check further down skips every tx that is (priority 0,
            // fee 0) as soon as nBlockMinSize (default 0) is reached, so a CSApp tx is
            // only mined by a miner with a custom -blockminsize or by coincidence, and
            // can sit in the mempool for dozens of blocks (an app that was just
            // started/stopped on the marketplace keeps its old state meanwhile).
            // Same age-based priority as OPoI txs just above; a node-local template
            // policy only, never serialized or checked by ConnectBlock.
            if (tx.IsCSAppTx()) {
                int nCSAppConf = nHeight - (int)mi->GetHeight();
                if (nCSAppConf > 0)
                    dPriority += (double)100 * nCSAppConf;
            }
            nTotalIn += tx.GetShieldedValueIn();

            if (fMissingInputs) continue;

            // Priority is sum(valuein * age) / modified_txsize
            unsigned int nTxSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
            dPriority = tx.ComputePriority(dPriority, nTxSize);

            uint256 hash = tx.GetHash();
            mempool.ApplyDeltas(hash, dPriority, nTotalIn);

            CFeeRate feeRate(nTotalIn-tx.GetValueOut(), nTxSize);

            if (tx.IsFluxnodeTx()) {
                feeRate = CFeeRate (1 * CENT, nTxSize);
            }

            // Same reasoning as the dPriority boost above: OPoI txs have no
            // real vin/vout, so nTotalIn-tx.GetValueOut() is always exactly 0,
            // meaning feeRate would otherwise be 0 too — which matters once a
            // block moves past the priority phase into fee-sorted mode
            // (fSortedByFee), where a genuinely 0 feeRate is what makes a
            // low/no-priority tx get skipped outright (miner.cpp's free-tx
            // skip check further down). Giving OPoI txs the same small fixed
            // feeRate floor Fluxnode already uses keeps them from being
            // treated as strictly-free once priority alone isn't enough to
            // win a slot — still a node-local selection-policy value, not a
            // real fee charged to anyone, exactly like Fluxnode's.
            if (tx.IsOPoITx()) {
                feeRate = CFeeRate (1 * CENT, nTxSize);
            }

            // CSApp txs have no real vin/vout either (see the priority boost above): give
            // them the same fixed fee-rate floor so the free-tx skip does not drop them.
            if (tx.IsCSAppTx()) {
                feeRate = CFeeRate (1 * CENT, nTxSize);
            }

            if (porphan)
            {
                porphan->dPriority = dPriority;
                porphan->feeRate = feeRate;
            }
            else
                vecPriority.push_back(TxPriority(dPriority, feeRate, &(mi->GetTx())));
        }

        // Remove invalid fluxnode transactions
        for (const auto& badtx: vecInvalidFluxnodeTransactions) {
            std::list<CTransaction> listRemoved;
            mempool.remove(badtx,listRemoved,false);
        }

        // Collect transactions into block
        uint64_t nBlockSize = 1000;
        uint64_t nBlockTx = 0;
        int nBlockSigOps = 100;
        bool fSortedByFee = (nBlockPrioritySize <= 0);

        // F11-B/C: track REQUEST/RESPONSE count so the template itself never
        // exceeds CheckOPoIBlockCaps — ConnectBlock enforces the cap regardless,
        // this just avoids mining a block that would be rejected by our own peers.
        int nOPoIRequestsIncluded = 0;
        int nOPoIResponsesIncluded = 0;

        TxPriorityCompare comparer(fSortedByFee);
        std::make_heap(vecPriority.begin(), vecPriority.end(), comparer);

        // We want to track the value pool, but if the miner gets
        // invoked on an old block before the hardcoded fallback
        // is active we don't want to trip up any assertions. So,
        // we only adhere to the turnstile (as a miner) if we
        // actually have all of the information necessary to do
        // so.
        CAmount sproutValue = 0;
        CAmount saplingValue = 0;
        bool monitoring_pool_balances = true;
        if (chainparams.ZIP209Enabled()) {
            if (pindexPrev->nChainSproutValue) {
                sproutValue = *pindexPrev->nChainSproutValue;
            } else {
                monitoring_pool_balances = false;
            }
            if (pindexPrev->nChainSaplingValue) {
                saplingValue = *pindexPrev->nChainSaplingValue;
            } else {
                monitoring_pool_balances = false;
            }
        }

        while (!vecPriority.empty())
        {
            // Take highest priority transaction off the priority queue:
            double dPriority = vecPriority.front().get<0>();
            CFeeRate feeRate = vecPriority.front().get<1>();
            const CTransaction& tx = *(vecPriority.front().get<2>());

            std::pop_heap(vecPriority.begin(), vecPriority.end(), comparer);
            vecPriority.pop_back();

            // Size limits
            unsigned int nTxSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
            if (nBlockSize + nTxSize >= nBlockMaxSize)
                continue;

            // F11-B/C: don't let the template itself exceed CheckOPoIBlockCaps
            if (tx.nVersion == OPOI_TX_VERSION) {
                const Consensus::Params& opoiParams = chainparams.GetConsensus();
                if (tx.nType == OPOI_REQUEST_TX_TYPE
                    && opoiParams.nOPoIMaxRequestsPerBlock > 0
                    && nOPoIRequestsIncluded >= opoiParams.nOPoIMaxRequestsPerBlock)
                    continue;
                if (tx.nType == OPOI_RESPONSE_TX_TYPE
                    && opoiParams.nOPoIMaxResponsesPerBlock > 0
                    && nOPoIResponsesIncluded >= opoiParams.nOPoIMaxResponsesPerBlock)
                    continue;
            }

            // Legacy limits on sigOps:
            unsigned int nTxSigOps = GetLegacySigOpCount(tx);
            if (nBlockSigOps + nTxSigOps >= MAX_BLOCK_SIGOPS)
                continue;

            // Skip free transactions if we're past the minimum block size:
            const uint256& hash = tx.GetHash();
            double dPriorityDelta = 0;
            CAmount nFeeDelta = 0;
            mempool.ApplyDeltas(hash, dPriorityDelta, nFeeDelta);
            if (fSortedByFee && (dPriorityDelta <= 0) && (nFeeDelta <= 0) && (feeRate < ::minRelayTxFee) && (nBlockSize + nTxSize >= nBlockMinSize))
                continue;

            // Prioritise by fee once past the priority size or we run out of high-priority
            // transactions:
            if (!fSortedByFee &&
                ((nBlockSize + nTxSize >= nBlockPrioritySize) || !AllowFree(dPriority)))
            {
                fSortedByFee = true;
                comparer = TxPriorityCompare(fSortedByFee);
                std::make_heap(vecPriority.begin(), vecPriority.end(), comparer);
            }

            if (!view.HaveInputs(tx))
                continue;

            if (tx.IsFluxnodeTx()) {
                int nTier;
                CAmount nCollateralAmount;
                std::string errorMessage;
                if (!view.CheckFluxnodeTxInput(tx, pindexPrev->nHeight + 1, nTier, nCollateralAmount, errorMessage))
                    continue;
            }

            CAmount nTxFees = view.GetValueIn(tx)-tx.GetValueOut();

            nTxSigOps += GetP2SHSigOpCount(tx, view);
            if (nBlockSigOps + nTxSigOps >= MAX_BLOCK_SIGOPS)
                continue;

            // Note that flags: we don't want to set mempool/IsStandard()
            // policy here, but we still have to ensure that the block we
            // create only contains transactions that are valid in new blocks.
            CValidationState state;
            PrecomputedTransactionData txdata(tx);
            if (!ContextualCheckInputs(tx, state, view, true, MANDATORY_SCRIPT_VERIFY_FLAGS, true, txdata, chainparams.GetConsensus(), consensusBranchId))
                continue;

            if (chainparams.ZIP209Enabled() && monitoring_pool_balances) {
                // Does this transaction lead to a turnstile violation?

                CAmount sproutValueDummy = sproutValue;
                CAmount saplingValueDummy = saplingValue;

                saplingValueDummy += -tx.valueBalance;

                for (auto js : tx.vJoinSplit) {
                    sproutValueDummy += js.vpub_old;
                    sproutValueDummy -= js.vpub_new;
                }

                if (sproutValueDummy < 0) {
                    LogPrintf("CreateNewBlock(): tx %s appears to violate Sprout turnstile\n", tx.GetHash().ToString());
                    continue;
                }
                if (saplingValueDummy < 0) {
                    LogPrintf("CreateNewBlock(): tx %s appears to violate Sapling turnstile\n", tx.GetHash().ToString());
                    continue;
                }

                sproutValue = sproutValueDummy;
                saplingValue = saplingValueDummy;
            }

            UpdateCoins(tx, view, nHeight);

            BOOST_FOREACH(const OutputDescription &outDescription, tx.vShieldedOutput) {
                sapling_tree.append(outDescription.cm);
            }

            // Added
            pblock->vtx.push_back(tx);
            pblocktemplate->vTxFees.push_back(nTxFees);
            pblocktemplate->vTxSigOps.push_back(nTxSigOps);
            nBlockSize += nTxSize;
            ++nBlockTx;
            nBlockSigOps += nTxSigOps;
            nFees += nTxFees;
            if (tx.nVersion == OPOI_TX_VERSION) {
                if (tx.nType == OPOI_REQUEST_TX_TYPE) ++nOPoIRequestsIncluded;
                else if (tx.nType == OPOI_RESPONSE_TX_TYPE) ++nOPoIResponsesIncluded;
            }

            if (fPrintPriority)
            {
                LogPrintf("priority %.1f fee %s txid %s\n",
                    dPriority, feeRate.ToString(), tx.GetHash().ToString());
            }

            // Add transactions that depend on this one to the priority queue
            if (mapDependers.count(hash))
            {
                BOOST_FOREACH(COrphan* porphan, mapDependers[hash])
                {
                    if (!porphan->setDependsOn.empty())
                    {
                        porphan->setDependsOn.erase(hash);
                        if (porphan->setDependsOn.empty())
                        {
                            vecPriority.push_back(TxPriority(porphan->dPriority, porphan->feeRate, porphan->ptx));
                            std::push_heap(vecPriority.begin(), vecPriority.end(), comparer);
                        }
                    }
                }
            }
        }

        nLastBlockTx = nBlockTx;
        nLastBlockSize = nBlockSize;
        LogPrintf("CreateNewBlock(): total size %u\n", nBlockSize);

        // Create coinbase tx
        CMutableTransaction txNew = CreateNewContextualCMutableTransaction(chainparams.GetConsensus(), nHeight);
        txNew.vin.resize(1);
        txNew.vin[0].prevout.SetNull();
        txNew.vout.resize(1);
        txNew.vout[0].scriptPubKey = scriptPubKeyIn;
        txNew.vout[0].nValue = GetBlockSubsidy(nHeight, chainparams.GetConsensus());

        // Set to 0 so expiry height does not apply to coinbase txs
        txNew.nExpiryHeight = 0;

        //Fluxnode payments
        if (pindexPrev->nHeight + 1 >= chainparams.StartFluxnodePayments()) {
            FillBlockPayeeWithDeterministicPayouts(txNew, nFees, fluxnodePayouts);
        }

        // Exchange Fund
        if (pindexPrev->nHeight + 1 == chainparams.GetExchangeFundingHeight()) {
            CTxDestination exchangeDestination = DecodeDestination(Params().GetExchangeFundingAddress());
            CAmount nAmount = Params().GetExchangeFundingAmount();

            // Change coinbase transaction to include exchange address funding
            int currentSize = txNew.vout.size();
            int newSize = currentSize + 1;
            txNew.vout.resize(newSize);
            txNew.vout[newSize -1].nValue = nAmount;
            txNew.vout[newSize -1].scriptPubKey = GetScriptForDestination(exchangeDestination);
        }

        // Foundation Fund
        if (pindexPrev->nHeight + 1 == chainparams.GetFoundationFundingHeight()) {
            CTxDestination foundationDestination = DecodeDestination(Params().GetFoundationFundingAddress());
            CAmount nAmount = Params().GetFoundationFundingAmount();

            // Change coinbase transaction to include exchange address funding
            int currentSize = txNew.vout.size();
            int newSize = currentSize + 1;
            txNew.vout.resize(newSize);
            txNew.vout[newSize -1].nValue = nAmount;
            txNew.vout[newSize -1].scriptPubKey = GetScriptForDestination(foundationDestination);
        }

        // Swap Pool Fund
        if (IsSwapPoolInterval(pindexPrev->nHeight + 1)) {
            CTxDestination swapPoolDestination = DecodeDestination(Params().GetSwapPoolAddress());
            CAmount nAmount = Params().GetSwapPoolAmount();

            int currentSize = txNew.vout.size();
            int newSize = currentSize + 1;
            txNew.vout.resize(newSize);
            txNew.vout[newSize -1].nValue = nAmount;
            txNew.vout[newSize -1].scriptPubKey = GetScriptForDestination(swapPoolDestination);
        }

        // Dev Fund
        if (IsDevFundInterval(pindexPrev->nHeight + 1)) {
            CTxDestination devFundDestination = DecodeDestination(Params().GetDevFundAddress());
            CAmount nAmount = Params().GetDevFundAmount();

            int currentSize = txNew.vout.size();
            int newSize = currentSize + 1;
            txNew.vout.resize(newSize);
            txNew.vout[newSize -1].nValue = nAmount;
            txNew.vout[newSize -1].scriptPubKey = GetScriptForDestination(devFundDestination);
        }

        // Marketing Fund
        if (IsMarketingFundInterval(pindexPrev->nHeight + 1)) {
            CTxDestination marketingFundDestination = DecodeDestination(Params().GetMarketingFundAddress());
            CAmount nAmount = Params().GetMarketingFundAmount();

            int currentSize = txNew.vout.size();
            int newSize = currentSize + 1;
            txNew.vout.resize(newSize);
            txNew.vout[newSize -1].nValue = nAmount;
            txNew.vout[newSize -1].scriptPubKey = GetScriptForDestination(marketingFundDestination);
        }

        // OPoI: add coinbase outputs for RESPONSE txs and challenger rewards.
        // Budget: up to nOPoISubsidyPct (10%) of blockValue — carved from the
        // remaining PoW share (vout[0]). Unused budget stays with the PoW miner.
        if (NetworkUpgradeActive(nHeight, chainparams.GetConsensus(), Consensus::UPGRADE_OPOI)) {
            const CAmount blockSubsidy = GetBlockSubsidy(nHeight, chainparams.GetConsensus());
            const CAmount opoiBudget   = static_cast<CAmount>(blockSubsidy * chainparams.GetConsensus().nOPoISubsidyPct);
            CAmount totalOPoIPayment   = 0;

            for (size_t i = 1; i < pblock->vtx.size(); ++i) {
                const CTransaction& vtx = pblock->vtx[i];
                if (vtx.nVersion != OPOI_TX_VERSION || vtx.nType != OPOI_RESPONSE_TX_TYPE)
                    continue;
                // Bug fix (2026-07-09): COMMIT and REVEAL are two separate
                // on-chain txs of this same nType (F10-B commit-reveal) — this
                // loop must only pay on REVEAL (phase 1), when the content is
                // actually verifiable. Without this check, every RESPONSE was
                // paid twice: once when its COMMIT confirmed, again when its
                // REVEAL confirmed. Mirrors CheckOPoIPayments, which must
                // match this exactly.
                if (vtx.opoiResponsePhase != 1)
                    continue;
                OPoIRequest req;
                if (!g_opoiCache.GetRequest(vtx.opoiRequestId, req) || req.payment <= 0)
                    continue;
                // F14-C: a VERIFIABLE request's RESPONSE can never be paid in this
                // same block (an Auditor can only vote after it's already
                // confirmed on-chain) — handled entirely by the deferred pass
                // below (GetVerifiablePaymentsForBlock), mirroring CheckOPoIPayments.
                if (req.IsVerifiable())
                    continue;
                // F14-F: an OPEN response the post-commit audit sortition
                // selected is deferred exactly like a VERIFIABLE response —
                // see GetAuditSampledOpenPaymentsForBlock below, mirrors
                // CheckOPoIPayments exactly.
                {
                    bool selected = false; uint32_t deadline = 0;
                    EvaluateOPoIAuditSample(vtx.opoiRequestId, vtx.opoiMinerAddress,
                                            (uint32_t)nHeight, chainparams.GetConsensus(),
                                            selected, deadline);
                    if (selected) continue;
                }
                CTxDestination minerDest = DecodeDestination(vtx.opoiMinerAddress);
                if (!IsValidDestination(minerDest))
                    continue;
                // Bug fix (2026-07): this only ever paid req.payment (the base fee),
                // never the per-token component — CheckOPoIPayments (the consensus
                // check this must match) always required
                // req.payment + tokenCount*feePerToken, so any RESPONSE to a
                // feePerToken>0 REQUEST made every block mining it invalid. Never
                // surfaced before because nothing forced feePerToken>0 in practice;
                // F9-D's model-minimum-fee floor now does, so this had to be fixed
                // for F9-D to be usable at all.
                CAmount totalPayment = req.payment;
                if (req.feePerToken > 0 && vtx.opoiTokenCount > 0)
                    totalPayment += (CAmount)vtx.opoiTokenCount * req.feePerToken;
                // Enforce 10% OPoI budget cap (halving-aware)
                if (totalOPoIPayment + totalPayment > opoiBudget)
                    continue;
                // Safety: never exceed remaining coinbase vout[0]
                if (totalOPoIPayment + totalPayment > txNew.vout[0].nValue)
                    continue;
                txNew.vout.push_back(CTxOut(totalPayment, GetScriptForDestination(minerDest)));
                totalOPoIPayment += totalPayment;
            }

            // F16: shard-routed payments (SHARD_RESULT) — same opoiBudget as
            // RESPONSE above. Aggregated per miner address since a miner can
            // be in the resolved majority of more than one shard in this
            // block (mirrors CheckOPoIPayments, which must match this exactly).
            {
                auto shardPayments = GetShardPaymentsForBlock(pblock->vtx, chainparams.GetConsensus());
                std::map<std::string, CAmount> aggregated;
                for (const auto& p : shardPayments) aggregated[p.minerAddress] += p.amount;

                for (const auto& kv : aggregated) {
                    CTxDestination minerDest = DecodeDestination(kv.first);
                    if (!IsValidDestination(minerDest))
                        continue;
                    if (totalOPoIPayment + kv.second > opoiBudget)
                        continue;
                    if (totalOPoIPayment + kv.second > txNew.vout[0].nValue)
                        continue;
                    txNew.vout.push_back(CTxOut(kv.second, GetScriptForDestination(minerDest)));
                    totalOPoIPayment += kv.second;
                }
            }

            // F14-C: VERIFIABLE-request RESPONSE payments that just resolved an
            // Auditor PASS majority (deferred — see the `continue` above and
            // GetVerifiablePaymentsForBlock; mirrors CheckOPoIPayments exactly).
            {
                for (const auto& p : GetVerifiablePaymentsForBlock(pblock->vtx, chainparams.GetConsensus())) {
                    CTxDestination minerDest = DecodeDestination(p.minerAddress);
                    if (!IsValidDestination(minerDest))
                        continue;
                    if (totalOPoIPayment + p.amount > opoiBudget)
                        continue;
                    if (totalOPoIPayment + p.amount > txNew.vout[0].nValue)
                        continue;
                    txNew.vout.push_back(CTxOut(p.amount, GetScriptForDestination(minerDest)));
                    totalOPoIPayment += p.amount;
                }
            }

            // F14-F: audit-sampled OPEN-task RESPONSE payments that just
            // resolved PASS, or whose timeout window passed unresolved
            // (deferred — see the `continue` above and
            // GetAuditSampledOpenPaymentsForBlock; mirrors CheckOPoIPayments exactly).
            {
                for (const auto& p : GetAuditSampledOpenPaymentsForBlock(pblock->vtx, (uint32_t)nHeight,
                                                                          chainparams.GetConsensus())) {
                    CTxDestination minerDest = DecodeDestination(p.minerAddress);
                    if (!IsValidDestination(minerDest))
                        continue;
                    if (totalOPoIPayment + p.amount > opoiBudget)
                        continue;
                    if (totalOPoIPayment + p.amount > txNew.vout[0].nValue)
                        continue;
                    txNew.vout.push_back(CTxOut(p.amount, GetScriptForDestination(minerDest)));
                    totalOPoIPayment += p.amount;
                }
            }
            txNew.vout[0].nValue -= totalOPoIPayment;

            // OPoI: add coinbase outputs for challenger rewards (challenges proven at nHeight)
            auto challengerRewards = GetChallengerRewardsAtHeight(pblock->vtx, nHeight, chainparams.GetConsensus());
            CAmount totalChallengerRewards = 0;
            for (const auto& reward : challengerRewards) {
                if (totalChallengerRewards + reward.rewardAmount > txNew.vout[0].nValue)
                    continue;
                CTxDestination dest = DecodeDestination(reward.challengerAddress);
                if (!IsValidDestination(dest))
                    continue;
                txNew.vout.push_back(CTxOut(reward.rewardAmount, GetScriptForDestination(dest)));
                totalChallengerRewards += reward.rewardAmount;
                LogPrintf("OPoI: challenger reward %s → %s at height %d\n",
                          FormatMoney(reward.rewardAmount), reward.challengerAddress, nHeight);
            }
            txNew.vout[0].nValue -= totalChallengerRewards;

            // F12-A: treasury gets the other half of each slashed miner's stake —
            // one aggregated output, not one per requestId (mirrors
            // CheckOPoIChallengerRewards, which must agree on the same total).
            CAmount totalTreasuryReward = 0;
            for (const auto& reward : challengerRewards) totalTreasuryReward += reward.treasuryAmount;
            if (totalTreasuryReward > 0 && totalTreasuryReward <= txNew.vout[0].nValue) {
                CTxDestination treasuryDest = DecodeDestination(chainparams.GetOPoITreasuryAddress());
                if (IsValidDestination(treasuryDest)) {
                    txNew.vout.push_back(CTxOut(totalTreasuryReward, GetScriptForDestination(treasuryDest)));
                    txNew.vout[0].nValue -= totalTreasuryReward;
                    LogPrintf("OPoI: treasury reward %s at height %d\n",
                              FormatMoney(totalTreasuryReward), nHeight);
                }
            }
        }

        // Add fees
        txNew.vout[0].nValue += nFees;
        txNew.vin[0].scriptSig = CScript() << nHeight << OP_0;

        pblock->vtx[0] = txNew;
        pblocktemplate->vTxFees[0] = -nFees;

        // Randomise nonce
        arith_uint256 nonce = UintToArith256(GetRandHash());
        // Clear the top and bottom 16 bits (for local use as thread flags and counters)
        nonce <<= 32;
        nonce >>= 16;
        pblock->nNonce = ArithToUint256(nonce);

        // Fill in header
        pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
        pblock->hashFinalSaplingRoot   = sapling_tree.root();
        UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
        pblock->nBits          = GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus());
        pblock->nSolution.clear();
        pblocktemplate->vTxSigOps[0] = GetLegacySigOpCount(pblock->vtx[0]);

        CValidationState state;
        if (!TestBlockValidity(state, chainparams, *pblock, pindexPrev, false, false)) {
            if (state.IsInvalidTx()) {
                LogPrintf("Removing transaction from mempool that is causing block to fail validity check. %s\n", state.GetInvalidTx().GetHash().GetHex());
                std::list<CTransaction> removed;
                mempool.remove(state.GetInvalidTx(), removed, false);

                // Self-heal: the mempool no longer has the tx that broke this
                // candidate, so a fresh attempt (rebuilding from the now-clean
                // mempool) should succeed — see OPOI_BLOCK_RETRY_LIMIT's doc
                // comment above. RAII-style depth restore via try/catch so the
                // counter is correctly decremented whether the retry succeeds
                // or itself throws (exhausting the bound).
                if (opoiBlockRetryDepth < OPOI_BLOCK_RETRY_LIMIT) {
                    opoiBlockRetryDepth++;
                    try {
                        CBlockTemplate* retried = CreateNewBlock(chainparams, scriptPubKeyIn, fluxnodePayouts);
                        opoiBlockRetryDepth--;
                        return retried;
                    } catch (...) {
                        opoiBlockRetryDepth--;
                        throw;
                    }
                }
            }
            throw std::runtime_error(strprintf("CreateNewBlock(): TestBlockValidity failed: %s", state.GetRejectReason()));
        }
    }

    return pblocktemplate.release();
}

//////////////////////////////////////////////////////////////////////////////
//
// Internal miner
//

#ifdef ENABLE_MINING

class MinerAddressScript : public CReserveScript
{
    // CReserveScript requires implementing this function, so that if an
    // internal (not-visible) wallet address is used, the wallet can mark it as
    // important when a block is mined (so it then appears to the user).
    // If -mineraddress is set, the user already knows about and is managing the
    // address, so we don't need to do anything here.
    void KeepScript() {}
};

void GetScriptForMinerAddress(boost::shared_ptr<CReserveScript> &script)
{
    CTxDestination addr = DecodeDestination(GetArg("-mineraddress", ""));
    if (!IsValidDestination(addr)) {
        return;
    }

    boost::shared_ptr<MinerAddressScript> mAddr(new MinerAddressScript());
    CKeyID keyID = boost::get<CKeyID>(addr);

    script = mAddr;
    script->reserveScript = CScript() << OP_DUP << OP_HASH160 << ToByteVector(keyID) << OP_EQUALVERIFY << OP_CHECKSIG;
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock)
    {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce)) + COINBASE_FLAGS;
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = txCoinbase;
    pblock->hashMerkleRoot = pblock->BuildMerkleTree();
}

static bool ProcessBlockFound(const CBlock* pblock, const CChainParams& chainparams)
{
    LogPrintf("%s\n", pblock->ToString());
    LogPrintf("generated %s\n", FormatMoney(pblock->vtx[0].vout[0].nValue));

    // Found a solution
    {
        LOCK(cs_main);
        if (pblock->hashPrevBlock != chainActive.Tip()->GetBlockHash())
            return error("FluxMiner: generated block is stale");
    }

    // Inform about the new block
    GetMainSignals().BlockFound(pblock->GetHash());

    // Process this block the same as if we had received it from another node
    CValidationState state;
    if (!ProcessNewBlock(state, chainparams, NULL, pblock, true, NULL))
        return error("FluxMiner: ProcessNewBlock, block not accepted");

    TrackMinedBlock(pblock->GetHash());

    return true;
}

void static BitcoinMiner(const CChainParams& chainparams)
{
    LogPrintf("FluxMiner started\n");
    SetThreadPriority(THREAD_PRIORITY_LOWEST);
    RenameThread("flux-miner");

    // Each thread has its own counter
    unsigned int nExtraNonce = 0;

    boost::shared_ptr<CReserveScript> coinbaseScript;
    GetMainSignals().ScriptForMining(coinbaseScript);

    std::string solver = GetArg("-equihashsolver", "default");
    assert(solver == "tromp" || solver == "default");

    std::mutex m_cs;
    bool cancelSolver = false;
    boost::signals2::connection c = uiInterface.NotifyBlockTip.connect(
        [&m_cs, &cancelSolver](const uint256& hashNewTip) mutable {
            std::lock_guard<std::mutex> lock{m_cs};
            cancelSolver = true;
        }
    );
    miningTimer.start();

    try {
        //throw an error if no script was provided
        if (!coinbaseScript->reserveScript.size())
            throw std::runtime_error("No coinbase script available (mining requires a wallet or -mineraddress)");

        while (true) {
            if (chainparams.MiningRequiresPeers()) {
                // Busy-wait for the network to come online so we don't waste time mining
                // on an obsolete chain. In regtest mode we expect to fly solo.
                miningTimer.stop();
                do {
                    bool fvNodesEmpty;
                    {
                        LOCK(cs_vNodes);
                        fvNodesEmpty = vNodes.empty();
                    }
                    if (!fvNodesEmpty && !IsInitialBlockDownload(chainparams))
                        break;
                    MilliSleep(1000);
                } while (true);
                miningTimer.start();
            }

            //
            // Create new block
            //
            unsigned int nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
            
            // Get the height of current tip
            int nHeight = chainActive.Height();
            if (nHeight == -1) {
                LogPrintf("Error in FluxMiner: chainActive.Height() returned -1\n");
                return;
            }
            CBlockIndex* pindexPrev = chainActive[nHeight];

            // Get equihash parameters for the next block to be mined.
            EHparameters ehparams[MAX_EH_PARAM_LIST_LEN]; //allocate on-stack space for parameters list
            validEHparameterList(ehparams,nHeight+1,chainparams);

            unsigned int n = ehparams[0].n;
            unsigned int k = ehparams[0].k;
            LogPrint("pow", "Using Equihash solver \"%s\" with n = %u, k = %u\n", solver, n, k);

            unique_ptr<CBlockTemplate> pblocktemplate(CreateNewBlock(chainparams, coinbaseScript->reserveScript));
            if (!pblocktemplate.get())
            {
                if (GetArg("-mineraddress", "").empty()) {
                    LogPrintf("Error in FluxMiner: Keypool ran out, please call keypoolrefill before restarting the mining thread\n");
                } else {
                    // Should never reach here, because -mineraddress validity is checked in init.cpp
                    LogPrintf("Error in FluxMiner: Invalid -mineraddress\n");
                }
                return;
            }
            CBlock *pblock = &pblocktemplate->block;
            IncrementExtraNonce(pblock, pindexPrev, nExtraNonce);

            LogPrintf("Running FluxMiner with %u transactions in block (%u bytes)\n", pblock->vtx.size(),
                ::GetSerializeSize(*pblock, SER_NETWORK, PROTOCOL_VERSION));

            //
            // Search
            //
            int64_t nStart = GetTime();
            arith_uint256 hashTarget = arith_uint256().SetCompact(pblock->nBits);

            while (true) {
                boost::this_thread::interruption_point();
                // Hash state
                crypto_generichash_blake2b_state state;
                EhInitialiseState(n, k, state);

                // I = the block header minus nonce and solution.
                CEquihashInput I{*pblock};
                CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                ss << I;

                // H(I||...
                crypto_generichash_blake2b_update(&state, (unsigned char*)&ss[0], ss.size());

                // H(I||V||...
                crypto_generichash_blake2b_state curr_state;
                curr_state = state;
                crypto_generichash_blake2b_update(&curr_state,
                                                  pblock->nNonce.begin(),
                                                  pblock->nNonce.size());

                // (x_1, x_2, ...) = A(I, V, n, k)
                LogPrint("pow", "Running Equihash solver \"%s\" with nNonce = %s\n",
                         solver, pblock->nNonce.ToString());

                std::function<bool(std::vector<unsigned char>)> validBlock =
                        [&pblock, &hashTarget, &chainparams, &m_cs, &cancelSolver, &coinbaseScript]
                        (std::vector<unsigned char> soln) {
                    boost::this_thread::interruption_point();
                    // Write the solution to the hash and compute the result.
                    LogPrint("pow", "- Checking solution against target\n");
                    pblock->nSolution = soln;
                    solutionTargetChecks.increment();

                    if (UintToArith256(pblock->GetHash()) > hashTarget) {
                        return false;
                    }

                    // Found a solution
                    SetThreadPriority(THREAD_PRIORITY_NORMAL);
                    LogPrintf("FluxMiner:\n");
                    LogPrintf("proof-of-work found  \n  hash: %s  \ntarget: %s\n", pblock->GetHash().GetHex(), hashTarget.GetHex());
                    if (ProcessBlockFound(pblock, chainparams)) {
                        // Ignore chain updates caused by us
                        std::lock_guard<std::mutex> lock{m_cs};
                        cancelSolver = false;
                    }
                    SetThreadPriority(THREAD_PRIORITY_LOWEST);
                    coinbaseScript->KeepScript();

                    // Keep this thread alive. The outer loop builds the next
                    // block, and the other threads see the new tip and do the
                    // same. Regtest used to kill the winning thread here, so
                    // every block permanently removed one miner.
                    return true;
                };
                std::function<bool(EhSolverCancelCheck)> cancelled = [&m_cs, &cancelSolver](EhSolverCancelCheck pos) {
                    std::lock_guard<std::mutex> lock{m_cs};
                    return cancelSolver;
                };

                // TODO: factor this out into a function with the same API for each solver.
                if (solver == "tromp") {
                    // Create solver and initialize it.
                    equi eq(1);
                    eq.setstate(&curr_state);

                    // Initialization done, start algo driver.
                    eq.digit0(0);
                    eq.xfull = eq.bfull = eq.hfull = 0;
                    eq.showbsizes(0);
                    for (u32 r = 1; r < WK; r++) {
                        (r&1) ? eq.digitodd(r, 0) : eq.digiteven(r, 0);
                        eq.xfull = eq.bfull = eq.hfull = 0;
                        eq.showbsizes(r);
                    }
                    eq.digitK(0);
                    ehSolverRuns.increment();

                    // Convert solution indices to byte array (decompress) and pass it to validBlock method.
                    for (size_t s = 0; s < eq.nsols; s++) {
                        boost::this_thread::interruption_point();
                        LogPrint("pow", "Checking solution %d\n", s+1);
                        std::vector<eh_index> index_vector(PROOFSIZE);
                        for (size_t i = 0; i < PROOFSIZE; i++) {
                            index_vector[i] = eq.sols[s][i];
                        }
                        std::vector<unsigned char> sol_char = GetMinimalFromIndices(index_vector, DIGITBITS);

                        if (validBlock(sol_char)) {
                            // If we find a POW solution, do not try other solutions
                            // because they become invalid as we created a new block in blockchain.
                            break;
                        }
                    }
                } else {
                    try {
                        // If we find a valid block, we rebuild
                        bool found = EhOptimisedSolve(n, k, curr_state, validBlock, cancelled);
                        ehSolverRuns.increment();
                        if (found) {
                            break;
                        }
                    } catch (EhSolverCancelledException&) {
                        LogPrint("pow", "Equihash solver cancelled\n");
                        std::lock_guard<std::mutex> lock{m_cs};
                        cancelSolver = false;
                    }
                }

                // Check for stop or if block needs to be rebuilt
                boost::this_thread::interruption_point();
                // Regtest mode doesn't require peers
                if (vNodes.empty() && chainparams.MiningRequiresPeers())
                    break;
                if ((UintToArith256(pblock->nNonce) & 0xffff) == 0xffff)
                    break;
                if (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 60)
                    break;
                if (pindexPrev != chainActive.Tip())
                    break;

                // Update nNonce and nTime
                pblock->nNonce = ArithToUint256(UintToArith256(pblock->nNonce) + 1);
                UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
                if (chainparams.GetConsensus().nPowAllowMinDifficultyBlocksAfterHeight != boost::none)
                {
                    // Changing pblock->nTime can change work required on testnet:
                    hashTarget.SetCompact(pblock->nBits);
                }
            }
        }
    }
    catch (const boost::thread_interrupted&)
    {
        miningTimer.stop();
        c.disconnect();
        LogPrintf("FluxMiner terminated\n");
        throw;
    }
    catch (const std::runtime_error &e)
    {
        miningTimer.stop();
        c.disconnect();
        LogPrintf("FluxMiner runtime error: %s\n", e.what());
        return;
    }
    miningTimer.stop();
    c.disconnect();
}

void GenerateBitcoins(bool fGenerate, int nThreads, const CChainParams& chainparams)
{
    static boost::thread_group* minerThreads = NULL;

    if (nThreads < 0)
        nThreads = GetNumCores();

    if (minerThreads != NULL)
    {
        minerThreads->interrupt_all();
        minerThreads->join_all();
        delete minerThreads;
        minerThreads = NULL;
    }

    if (nThreads == 0 || !fGenerate)
        return;

    minerThreads = new boost::thread_group();
    for (int i = 0; i < nThreads; i++) {
        minerThreads->create_thread(boost::bind(&BitcoinMiner, boost::cref(chainparams)));
    }
}

#endif // ENABLE_MINING
