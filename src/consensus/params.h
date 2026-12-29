// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2018-2022 The Flux Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include "uint256.h"

#include <limits>
#include <boost/optional.hpp>

namespace Consensus {

/**
 * Index into Params.vUpgrades and NetworkUpgradeInfo
 *
 * Being array indices, these MUST be numbered consecutively.
 *
 * The order of these indices MUST match the order of the upgrades on-chain, as
 * several functions depend on the enum being sorted.
 */
enum UpgradeIndex {
    // BASE_SPROUT must be first
    BASE_SPROUT,
    UPGRADE_TESTDUMMY,
    // LWMA algo starts at this block 
    UPGRADE_LWMA,
    UPGRADE_EQUI144_5,	
    UPGRADE_ACADIA,
    UPGRADE_KAMIOOKA,
    UPGRADE_KAMATA,
    UPGRADE_FLUX,
    UPGRADE_HALVING,
    UPGRADE_P2SHNODES,
    UPGRADE_OPOI,          // Optimistic Proof of Inference (tx version 8)
    // NOTE: Also add new upgrades to NetworkUpgradeInfo in upgrades.cpp
    MAX_NETWORK_UPGRADES
};

struct NetworkUpgrade {
    /**
     * The first protocol version which will understand the new consensus rules
     */
    int nProtocolVersion;

    /**
     * Height of the first block for which the new consensus rules will be active
     */
    int nActivationHeight;

    /**
     * Special value for nActivationHeight indicating that the upgrade is always active.
     * This is useful for testing, as it means tests don't need to deal with the activation
     * process (namely, faking a chain of somewhat-arbitrary length).
     *
     * New blockchains that want to enable upgrade rules from the beginning can also use
     * this value. However, additional care must be taken to ensure the genesis block
     * satisfies the enabled rules.
     */
    static constexpr int ALWAYS_ACTIVE = 0;

    /**
     * Special value for nActivationHeight indicating that the upgrade will never activate.
     * This is useful when adding upgrade code that has a testnet activation height, but
     * should remain disabled on mainnet.
     */
    static constexpr int NO_ACTIVATION_HEIGHT = -1;

    /**
     * The hash of the block at height nActivationHeight, if known. This is set manually
     * after a network upgrade activates.
     *
     * We use this in IsInitialBlockDownload to detect whether we are potentially being
     * fed a fake alternate chain. We use NU activation blocks for this purpose instead of
     * the checkpoint blocks, because network upgrades (should) have significantly more
     * scrutiny than regular releases. nMinimumChainWork MUST be set to at least the chain
     * work of this block, otherwise this detection will have false positives.
     */
    boost::optional<uint256> hashActivationBlock;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;

    bool fCoinbaseMustBeProtected;

    /** Needs to evenly divide MAX_SUBSIDY to avoid rounding errors. */
    /** CSApp v2 rules (soft fork): owner signature, fee and limits are enforced from
     * this height on. A plain height instead of a NetworkUpgrade so the consensus
     * branch ID (and every wallet signature) stays unchanged. */
    int nCSAppSigHeight = std::numeric_limits<int>::max();
    /** Burned once per REGISTER, to an output bound to the deployment id and owner. */
    int64_t nCSAppRegisterFee = 100000000;
    unsigned int nCSAppMaxSpecSize = 16384;

    int nSubsidySlowStartInterval;
    /**
     * Shift based on a linear ramp for slow start:
     *
     * MAX_SUBSIDY*(t_s/2 + t_r) = MAX_SUBSIDY*t_h  Coin balance
     *              t_s   + t_r  = t_h + t_c        Block balance
     *
     * t_s = nSubsidySlowStartInterval
     * t_r = number of blocks between end of slow start and first halving
     * t_h = nSubsidyHalvingInterval
     * t_c = SubsidySlowStartShift()
     */
    int SubsidySlowStartShift() const { return nSubsidySlowStartInterval / 2; }
    int nSubsidyHalvingInterval;
    int GetLastFoundersRewardBlockHeight() const {
        return -1;
    }


    /** Used to check majorities for block version upgrade */
    int nMajorityEnforceBlockUpgrade;
    int nMajorityRejectBlockOutdated;
    int nMajorityWindow;
    NetworkUpgrade vUpgrades[MAX_NETWORK_UPGRADES];
    /** Proof of work parameters */
    uint256 powLimit;

    boost::optional<uint32_t> nPowAllowMinDifficultyBlocksAfterHeight;	
    int64_t nDigishieldAveragingWindow;
    int64_t nDigishieldMaxAdjustDown;
    int64_t nDigishieldMaxAdjustUp;
    int64_t nPowTargetSpacing;
    int64_t DigishieldAveragingWindowTimespan() const { return nDigishieldAveragingWindow * nPowTargetSpacing; }
    int64_t DigishieldMinActualTimespan() const { return (DigishieldAveragingWindowTimespan() * (100 - nDigishieldMaxAdjustUp  )) / 100; }
    int64_t DigishieldMaxActualTimespan() const { return (DigishieldAveragingWindowTimespan() * (100 + nDigishieldMaxAdjustDown)) / 100; }

    uint256 nMinimumChainWork;	
	
    /** Parameters for LWMA difficulty adjustment **/
    int64_t nZawyLWMAAveragingWindow;  // N

    /** Parameters for Equihash epoche fade **/
    unsigned long eh_epoch_fade_length = 0;

    /** OPoI Phase 3 — escrow parameters **/
    int64_t nOPoIMinStake              = 0;   // minimum collateral (zatoshis); set in chainparams
    int     nOPoIChallengeWindowBlocks = 144; // blocks after RESPONSE during which CHALLENGE is valid
    int     nOPoIUnstakeCooldownBlocks = 1440;// blocks after UNSTAKE before collateral is released

    /** OPoI Phase 5 — challenger reward **/
    // F12-A (2026-07): bumped 10 -> 50 — treasury now takes the other half of a
    // slashed miner's stake (see nOPoITreasuryRewardPct) instead of the whole
    // remainder being burned. Never overridden per-network (same as before).
    int     nOPoIChallengerRewardPct   = 50;  // % of staked amount paid to challenger on successful slash

    /** F12-A — treasury share of a slashed miner's stake on a proven CHALLENGE.
     *  Paired with nOPoIChallengerRewardPct above: together they sum to 100 (the
     *  two shares are carved out of the slashed miner's stakedAmount). **/
    int     nOPoITreasuryRewardPct     = 50;  // % of staked amount paid to treasury on successful slash

    /** OPoI v3 — challenger collateral + commit-reveal (F10-A / F8-C) **/
    // Challenger's collateral must be >= (challenged miner's stake * nOPoIChallengerStakePct / 100).
    int     nOPoIChallengerStakePct           = 10;
    // Blocks after COMMIT within which REVEAL must arrive, or the challenge is
    // dismissed (challenger's own collateral is slashed instead of the miner's).
    int     nOPoIChallengeCommitRevealBlocks  = 144;

    /** F10-B — RESPONSE commit-reveal window (anti-copy): blocks after a
     *  REQUEST confirms during which staked miners may COMMIT a response
     *  (hash of their answer + a secret nonce). No REVEAL is accepted before
     *  this window closes for the REQUEST, and no COMMIT is accepted after —
     *  closing the commit phase for every miner at the same height is what
     *  actually blocks copying: since no REVEAL can ever become public while
     *  commits are still open, there is no answer yet to copy while an
     *  honest miner is still deciding what to commit to. **/
    int     nOPoIResponseCommitWindowBlocks   = 144;

    /** OPoI Phase 6 — request expiry **/
    int     nOPoIRequestExpiryBlocks   = 2016;// blocks a PENDING request stays valid (mainnet ~2 weeks)

    /** OPoI subsidy allocation — dedicated inference budget **/
    double  nOPoISubsidyPct            = 0.10;// 10% of block subsidy reserved for OPoI miners (cap per block)

    /** OPoI v3 — fee per token (F11-A) **/
    // Default baseFee = payment in REQUEST; totalPayment = baseFee + tokenCount * feePerToken
    // feePerToken is specified per-request; this is the network default cap (0 = no default)
    int64_t nOPoIDefaultFeePerToken    = 0;   // zatoshis per token (regtest/testnet may set > 0)

    /** OPoI v3 — Auditors (F14-C): verify VERIFIABLE-task responses against a test suite **/
    // Minimum number of Auditors for VERIFIABLE tasks — must be odd ≥ 3
    int     nOPoIMinAuditors           = 3;
    // Minimum collateral an Auditor must lock to submit a verification (zatoshis); set in chainparams
    int64_t nOPoIAuditorMinCollateral  = 0;

    /** OPoI v3 — ECVRF threshold (F10-D) **/
    // Fixed VRF threshold: eligible = VRF_output < threshold
    // Value = 2^256 * 3 / 1000 ≈ selects ~3 miners per request (assumes ~1000 active miners)
    // Stored as hex string for arith_uint256 comparison in CheckOPoITransaction
    std::string nOPoIVrfThreshold      = "004C4B40000000000000000000000000000000000000000000000000000000000";
    /** Height at or above which the VRF threshold is derived from the number of
     *  ACTIVE stakers recorded on the request's own block, instead of the fixed
     *  constant above. 0 = never (keep the constant).
     *
     *  Why: the constant is calibrated for one specific network size — the
     *  comment above says so ("assumes ~1000 active miners"). On a smaller
     *  network almost every request goes unanswered: with the value actually in
     *  force each address is eligible ~1.86% of the time, so 10 miners cover
     *  17% of requests and a single staker covers 1.9%. Measured on testnet
     *  2026-08-28 before this: 41 requests, 36 expired, 0 fulfilled. The
     *  requester pays either way, so an under-sized network silently charges
     *  for answers it can never deliver.
     *
     *  Deriving it from the live staker count keeps ~3 miners eligible per
     *  request at ANY network size, which holds coverage near 95% from ten
     *  miners to a thousand without anyone retuning a constant.
     *
     *  Gated by height because it changes RESPONSE validation: blocks accepted
     *  under the old rule must keep validating on reindex. Mainnet can enable
     *  it from OPoI's own activation height — OPoI has no mainnet history yet
     *  (activates at 100000; chain was at ~70900 when this was written). */
    int         nOPoIAdaptiveVrfHeight = 0;
    /** Target number of eligible miners per request when the adaptive threshold
     *  is in force. Same "~3 miners per request" the fixed constant aimed at. */
    int         nOPoIVrfTargetEligible = 3;

    /** F15-A2 — Model Manifest governance (register new dense/MoE/hybrid models via stake vote) **/
    int     nOPoIModelVoteWindowBlocks      = 200;  // how long a proposed model stays open to voting
    int     nOPoIModelApprovalPct           = 66;   // % of total ACTIVE stake needed to approve
    int     nOPoIModelActivationDelayBlocks = 100;  // grace period after approval before minable

    /** F15-C — Shard coordinator VRF self-claim (same mechanism as nOPoIVrfThreshold,
     *  different domain-separated seed: SHA256(prevBlockHash || requestId || "COORD")).
     *  Calibrated so ~3 coordinators self-select per request on average. **/
    std::string nOPoICoordinatorThreshold   = "004C4B40000000000000000000000000000000000000000000000000000000000";

    /** F15-D — shard boundary result: how many independent submissions before a
     *  shard's majority output is considered resolved. Same VRF-eligibility
     *  mechanism (domain-separated "SHARD"+shardIndex) governs who may submit. **/
    std::string nOPoIShardThreshold         = "004C4B40000000000000000000000000000000000000000000000000000000000";
    int         nOPoIShardMinSubmissions    = 3;    // R in the design doc — miners per shard

    /** F15-G — latency budget: max sequential DenseShards a task_class=INTERACTIVE
     *  request's model may have. Deeper models must be requested as BATCH. **/
    int         nOPoIMaxPipelineDepth       = 6;

    /** F9-G/F15-M — titan MoE-offload single-node routing preference: a DENSE
     *  model manifest declaring total_size_bytes over this many GB, with at
     *  least one ACTIVE titan-tier staker, prefers collapsing its Model
     *  Execution Graph to one whole-model shard on that titan host instead of
     *  the normal multi-shard dense pipeline split (see
     *  ShouldCollapseToTitanSingleNode, opoi.h). 0 = feature disabled. **/
    int         nOPoITitanOffloadThresholdGB = 200;

    /** F11-B/C — per-block caps on REQUEST/RESPONSE tx count, to bound how much
     *  of a block the OPoI subsystem can occupy regardless of fee/priority. **/
    int         nOPoIMaxRequestsPerBlock    = 50;
    int         nOPoIMaxResponsesPerBlock   = 100;

    /** F9-E — periodic stake renewal: a stake is not eternal. Once more than
     *  this many blocks have passed since its last RENEW tx (or original
     *  STAKE, if never renewed), ProcessStakeRenewals suspends it
     *  (stakeStatus -> OPOI_STAKE_SUSPENDED, same status F9-F's canary
     *  strikes use) — IsActiveStaker() then correctly rejects it for
     *  RESPONSE/etc, exactly like an unstaked address, with no separate
     *  eligibility check needed anywhere. Recoverable at any time via a
     *  RENEW tx, never slashed (0 = disabled). **/
    int         nOPoIStakeRenewalBlocks     = 0;

    /** F9-F — canary audit obligation: the periodic, protocol-driven half of
     *  canary auditing. Canary-marked REQUEST/RESPONSE validation and the
     *  strike-on-FAIL mechanism (canaryStrikes on OPoIStake) already exist
     *  and work today, but only when SOMEONE manually submits a canary
     *  REQUEST via submitopoirequest is_canary=true — nothing forced one to
     *  ever exist. This closes that gap: every nOPoICanaryAuditFrequency
     *  blocks, ProcessCanaryAudits (opoi.cpp) deterministically selects one
     *  currently-ACTIVE staker to be "on the hook" — they must get a real
     *  canary REQUEST+RESPONSE(PASS) resolved within the next
     *  nOPoICanaryResponseWindow blocks (canaryObligationDeadline on
     *  OPoIStake) or take a strike, same OPOI_MAX_CANARY_STRIKES suspend
     *  threshold the manual path already uses. 0 = disabled (manual canary
     *  audits still work independently either way). **/
    int         nOPoICanaryAuditFrequency  = 0;
    int         nOPoICanaryResponseWindow  = 0;

    /** F14-F — post-commit audit sortition for OPEN-task responses. Extends
     *  F14-C (N-of-M Auditor verification), which today only ever runs for
     *  VERIFIABLE-task responses (see req.IsVerifiable() gates in
     *  CheckOPoIPayments/GetVerifiablePaymentsForBlock, opoi.cpp) — OPEN
     *  (free-text) responses had zero systematic audit sampling, only
     *  reactive challenge/reputation detection. VERIFIABLE responses are
     *  deliberately EXEMPT from this lottery: F14-C already audits 100% of
     *  them unconditionally, so also running this sortition on them would be
     *  redundant double-coverage, not additional security.
     *
     *  Reuses GetOPoIRequestSeedHash's future-block-anchoring PATTERN
     *  (opoi.cpp) but NOT its exact anchor: that function anchors to the
     *  REQUEST's own confirmation height, which is already fully known by
     *  the time a miner picks their RESPONSE's COMMIT (F10-B) — reusing it
     *  verbatim here would let a miner grind their commit nonce (free,
     *  since commitment_hash = SHA256(responseText||nonce) is entirely
     *  self-chosen) until the sortition happens to miss them. Instead the
     *  seed anchors to the block ONE past the RESPONSE's own COMMIT height
     *  (see GetOPoIAuditSampleSeedHash) — a block that cannot exist until
     *  after that miner's COMMIT is already immutable on-chain, closing the
     *  grinding gap while still being safely in the past by the time REVEAL
     *  is even allowed (commitWindowClosed already requires
     *  nOPoIResponseCommitWindowBlocks to have passed since the REQUEST).
     *
     *  sorteio = SHA256(commitment_hash || seedHash); selected iff sorteio,
     *  read as a big number, falls below a threshold derived from the bp
     *  rate — same technique nOPoIVrfThreshold/CheckVrfSortition already use.
     *
     *  nOPoIAuditSampleNewMinerResponseCount reuses OPoIStake::responsesTotal
     *  (F10-C's existing reputation counter) rather than adding a parallel
     *  one — "new miner" means fewer than this many completed responses so
     *  far. No exact N is pinned in the design doc; 5 is chosen here as a
     *  small, easy-to-observe-in-testing grace period (big enough to not be
     *  a single lucky/unlucky sample, small enough to cross in a short
     *  regtest run) — same spirit as F9-F's tier-based obligation, applied
     *  here to a miner's own response history instead.
     *
     *  A selected OPEN response is unpayable (same "deferred" gate F14-C's
     *  VERIFIABLE responses already use — see setPaidResponses/IsResponsePaid,
     *  shared/reused as-is since a request has at most one RESPONSE) until
     *  either an Auditor PASS majority resolves it (submitauditorverification
     *  / ProcessAuditorVerifications — F14-C's exact same machinery, just no
     *  longer gated to req.IsVerifiable() alone) or nOPoIAuditWindowBlocks
     *  pass with no quorum reached, at which point it pays anyway. F14-C's
     *  own VERIFIABLE path has NO such timeout today (a documented v1 gap:
     *  "never resolves = never pays", see ProcessAuditorVerifications) — a
     *  deliberate deviation here, since it would be unreasonable to leave an
     *  honest OPEN-task miner's payment blocked forever just because nobody
     *  bothered to audit the sample they were drawn into. **/
    int         nOPoIAuditSampleRateBp                = 1500;  // 15%, basis points
    int         nOPoIAuditSampleRateNewMinerBp        = 10000; // 100% for a new miner's first N responses
    uint32_t    nOPoIAuditSampleNewMinerResponseCount = 5;     // N — see rationale above
    int         nOPoIAuditWindowBlocks                = 200;   // blocks after REVEAL before an
                                                                 // unresolved selected response pays anyway

    /** F11-A — minimum REQUEST budget (opoiPayment), scaled by the
     *  requester's own declared prompt size (opoiPromptTokenCount):
     *  min(payment) = nOPoIFeeBase + promptTokenCount * nOPoIFeePerToken.
     *  Anti-spam / fair-cost floor for large prompts — independent of
     *  feePerToken (that's a RESPONSE-time payment for ACTUALLY generated
     *  tokens, F9-D/F16; this is a REQUEST-time floor on the upfront
     *  budget). Both 0 = no floor enforced. **/
    int64_t     nOPoIFeeBase                = 0;
    int64_t     nOPoIFeePerToken            = 0;

};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
