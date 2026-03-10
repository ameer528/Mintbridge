// ═══════════════════════════════════════════════════════════
// AnalysisPipeline — Orchestrates all 40 signal evaluators
//
// Runs signal evaluators in parallel (grouped by category),
// collects results, feeds into the scorer, stores to DB.
// ═══════════════════════════════════════════════════════════

const pLimit = require('p-limit');
const { createLogger } = require('../utils/logger');
const { computeCategoryScore, computeTrustScore, generateFlags, SIGNAL_WEIGHTS } = require('./scorer');
const { getFromCache, setToCache } = require('../cache/redisClient');
const { saveAnalysisResult, getAnalysisResult } = require('../db/queries');
const { emitVerdictChanged } = require('../webhooks/emitter');

// Signal Evaluators — On-Chain
const evalContractVerified    = require('./signals/onchain/contractVerified');
const evalOwnershipStatus     = require('./signals/onchain/ownershipStatus');
const evalProxyPattern        = require('./signals/onchain/proxyPattern');
const evalHoneypotDetect      = require('./signals/onchain/honeypotDetect');
const evalBlacklistFunction   = require('./signals/onchain/blacklistFunction');
const evalDevPremint          = require('./signals/onchain/devPremint');

// Signal Evaluators — Developer
const evalDeployerWalletAge   = require('./signals/developer/deployerWalletAge');
const evalPriorRugs           = require('./signals/developer/priorRugs');
const evalMixerFunding        = require('./signals/developer/mixerFunding');
const evalDevSellVelocity     = require('./signals/developer/devSellVelocity');
const evalPriorLegitProjects  = require('./signals/developer/priorLegitProjects');

// Signal Evaluators — Social
const evalTwitterAge          = require('./signals/social/twitterAge');
const evalTwitterQuality      = require('./signals/social/twitterFollowerQuality');
const evalContractInBio       = require('./signals/social/contractInBio');
const evalDiscordQuality      = require('./signals/social/discordQuality');
const evalTeamDoxxed          = require('./signals/social/teamDoxxed');
const evalWebsiteAge          = require('./signals/social/websiteAge');
const evalMediaCoverage       = require('./signals/social/mediaCoverage');

// Signal Evaluators — Marketplace
const evalOpenSeaVerified     = require('./signals/marketplace/openSeaVerified');
const evalMultiMarketplace    = require('./signals/marketplace/multiMarketplace');
const evalWashTrading         = require('./signals/marketplace/washTrading');
const evalFloorTrend          = require('./signals/marketplace/floorTrend');
const evalVolumeAuthenticity  = require('./signals/marketplace/volumeAuthenticity');

// Signal Evaluators — Holder Distribution
const evalTop3Concentration   = require('./signals/holders/top3Concentration');
const evalTop10Concentration  = require('./signals/holders/top10Concentration');
const evalUniqueHolderRatio   = require('./signals/holders/uniqueHolderRatio');
const evalHolderGrowth        = require('./signals/holders/holderGrowthOrganic');

// Signal Evaluators — Behavioral
const evalImpersonation       = require('./signals/behavioral/impersonation');
const evalDrainerPattern      = require('./signals/behavioral/drainerPattern');
const evalPhishingUrl         = require('./signals/behavioral/phishingUrl');
const evalMetadataIntegrity   = require('./signals/behavioral/metadataIntegrity');

// Signal Evaluators — Liquidity
const evalFloorDepth          = require('./signals/liquidity/floorDepth');
const evalBidSideDepth        = require('./signals/liquidity/bidSideDepth');
const evalFloorStability      = require('./signals/liquidity/floorStability');

// Signal Evaluators — Pattern Match
const evalBytecodeSignature   = require('./signals/patterns/bytecodeSignature');
const evalChainabuse          = require('./signals/patterns/chainabuse');
const evalScamSniffer         = require('./signals/patterns/scamSniffer');

const logger = createLogger('pipeline');

// Map of signal ID → evaluator function
const SIGNAL_EVALUATORS = new Map([
  // on_chain
  ['contract_verified',       evalContractVerified],
  ['ownership_renounced',     evalOwnershipStatus],
  ['no_proxy_pattern',        evalProxyPattern],
  ['no_honeypot',             evalHoneypotDetect],
  ['no_blacklist_fn',         evalBlacklistFunction],
  ['dev_premint_pct',         evalDevPremint],
  // developer
  ['deployer_wallet_age',     evalDeployerWalletAge],
  ['no_prior_rugs',           evalPriorRugs],
  ['no_mixer_funding',        evalMixerFunding],
  ['dev_sell_velocity',       evalDevSellVelocity],
  ['prior_legit_projects',    evalPriorLegitProjects],
  // social
  ['twitter_age',             evalTwitterAge],
  ['twitter_follower_quality',evalTwitterQuality],
  ['contract_in_bio',         evalContractInBio],
  ['discord_quality',         evalDiscordQuality],
  ['team_doxxed',             evalTeamDoxxed],
  ['website_age',             evalWebsiteAge],
  ['media_coverage',          evalMediaCoverage],
  // marketplace
  ['opensea_verified',        evalOpenSeaVerified],
  ['multi_marketplace',       evalMultiMarketplace],
  ['no_wash_trading',         evalWashTrading],
  ['floor_trend',             evalFloorTrend],
  ['volume_authenticity',     evalVolumeAuthenticity],
  // holder_dist
  ['top3_concentration',      evalTop3Concentration],
  ['top10_concentration',     evalTop10Concentration],
  ['unique_holder_ratio',     evalUniqueHolderRatio],
  ['holder_growth_organic',   evalHolderGrowth],
  // behavioral
  ['no_impersonation',        evalImpersonation],
  ['no_drainer_pattern',      evalDrainerPattern],
  ['no_phishing_url',         evalPhishingUrl],
  ['metadata_integrity',      evalMetadataIntegrity],
  // liquidity
  ['floor_depth_eth',         evalFloorDepth],
  ['bid_side_depth',          evalBidSideDepth],
  ['floor_stability',         evalFloorStability],
  // pattern_match
  ['bytecode_no_known_rug',   evalBytecodeSignature],
  ['chainabuse_clean',        evalChainabuse],
  ['scamsniffer_clean',       evalScamSniffer],
]);

// ── Analysis options/defaults ───────────────────────────────
const DEFAULT_OPTIONS = {
  depth: 'full',         // 'quick' | 'full' | 'deep'
  forceRefresh: false,   // bypass cache
  ttl: 3600,             // cache TTL seconds (1hr default)
};

const DEPTH_CATEGORIES = {
  quick: ['on_chain', 'behavioral', 'pattern_match'],
  full:  Object.keys(SIGNAL_WEIGHTS),
  deep:  Object.keys(SIGNAL_WEIGHTS),  // deep = full + extra retries
};

// ═══════════════════════════════════════════════════════════
// runAnalysis(contract, chain, options)
// Main entry point — called by API route
// ═══════════════════════════════════════════════════════════
async function runAnalysis(contract, chain, options = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  const cacheKey = `trust:${chain}:${contract.toLowerCase()}`;

  // 1. Check cache
  if (!opts.forceRefresh) {
    const cached = await getFromCache(cacheKey);
    if (cached) {
      logger.info('Cache hit', { contract, chain });
      return { ...cached, cached: true };
    }
  }

  // 2. Check DB for recent result within TTL
  if (!opts.forceRefresh) {
    const existing = await getAnalysisResult(contract, chain);
    if (existing && isWithinTTL(existing.scanned_at, opts.ttl)) {
      await setToCache(cacheKey, existing, opts.ttl);
      return { ...existing, cached: true };
    }
  }

  logger.info('Running analysis', { contract, chain, depth: opts.depth });

  // 3. Run signal evaluators
  const signalResults = await runSignalEvaluators(contract, chain, opts);

  // 4. Compute category scores
  const categoryScores = {};
  const categoriesToRun = DEPTH_CATEGORIES[opts.depth] || DEPTH_CATEGORIES.full;

  for (const category of categoriesToRun) {
    const catSignals = filterSignalsForCategory(category, signalResults);
    categoryScores[category] = computeCategoryScore(category, catSignals);
  }

  // 5. Compute final trust score + verdict
  const trustResult = computeTrustScore(categoryScores);

  // 6. Generate risk flags
  const flags = generateFlags(signalResults, signalResults);

  // 7. Build full result object
  const result = {
    contract: contract.toLowerCase(),
    chain,
    trust_score: trustResult.score,
    verdict: trustResult.verdict,
    deal_allowed: trustResult.dealAllowed,
    max_deal_size_eth: trustResult.dealCap,
    categories: categoryScores,
    weighted_categories: trustResult.weighted,
    flags,
    signals: serializeSignals(signalResults),
    depth: opts.depth,
    scanned_at: new Date().toISOString(),
    ttl_seconds: opts.ttl,
    cached: false,
  };

  // 8. Detect verdict change & emit webhook
  const previous = await getAnalysisResult(contract, chain);
  if (previous && previous.verdict !== result.verdict) {
    await emitVerdictChanged({
      contract,
      chain,
      previousVerdict: previous.verdict,
      newVerdict: result.verdict,
      previousScore: previous.trust_score,
      newScore: result.trust_score,
      trigger: detectChangeTrigger(previous, result),
    });
  }

  // 9. Persist to DB + cache
  await saveAnalysisResult(result);
  await setToCache(cacheKey, result, opts.ttl);

  logger.info('Analysis complete', {
    contract,
    score: result.trust_score,
    verdict: result.verdict,
    flags: result.flags.length,
  });

  return result;
}

// ═══════════════════════════════════════════════════════════
// runSignalEvaluators — parallel execution with concurrency limit
// ═══════════════════════════════════════════════════════════
async function runSignalEvaluators(contract, chain, opts) {
  const limit = pLimit(8); // max 8 parallel evaluators
  const results = new Map();
  const categoriesToRun = DEPTH_CATEGORIES[opts.depth] || DEPTH_CATEGORIES.full;

  // Collect all signal IDs to run
  const signalIds = [];
  for (const category of categoriesToRun) {
    for (const def of (SIGNAL_WEIGHTS[category] || [])) {
      signalIds.push(def.id);
    }
  }

  const tasks = signalIds.map(signalId => {
    return limit(async () => {
      const evaluator = SIGNAL_EVALUATORS.get(signalId);
      if (!evaluator) {
        logger.warn(`No evaluator registered for signal: ${signalId}`);
        results.set(signalId, { score: 50, raw: null, error: 'no_evaluator' });
        return;
      }

      try {
        const result = await evaluator.evaluate({ contract, chain });
        results.set(signalId, result);
      } catch (err) {
        logger.error(`Signal evaluator failed: ${signalId}`, { error: err.message });
        // On error: use neutral score (don't punish for API failures, but log)
        results.set(signalId, { score: 50, raw: null, error: err.message });
      }
    });
  });

  await Promise.all(tasks);
  return results;
}

// ═══════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════
function filterSignalsForCategory(category, allResults) {
  const categoryMap = new Map();
  for (const def of (SIGNAL_WEIGHTS[category] || [])) {
    const result = allResults.get(def.id);
    if (result) categoryMap.set(def.id, result);
  }
  return categoryMap;
}

function serializeSignals(signalMap) {
  const out = [];
  for (const [id, data] of signalMap.entries()) {
    out.push({ id, score: data.score, raw: data.raw, error: data.error || null });
  }
  return out;
}

function isWithinTTL(scannedAt, ttlSeconds) {
  const age = (Date.now() - new Date(scannedAt).getTime()) / 1000;
  return age < ttlSeconds;
}

function detectChangeTrigger(previous, current) {
  // Find which category changed most
  let maxDrop = 0;
  let trigger = 'score_change';
  for (const cat of Object.keys(current.categories)) {
    const drop = (previous.categories[cat] ?? 50) - (current.categories[cat] ?? 50);
    if (drop > maxDrop) {
      maxDrop = drop;
      trigger = `${cat}_degraded`;
    }
  }
  // Check flag-specific triggers
  const currentFlagIds = new Set(current.flags.map(f => f.signal_id));
  if (currentFlagIds.has('no_honeypot'))    trigger = 'honeypot_detected';
  if (currentFlagIds.has('no_prior_rugs'))  trigger = 'dev_wallet_linked_to_rug';
  if (currentFlagIds.has('dev_sell_velocity')) trigger = 'dev_wallet_dumped';

  return trigger;
}

module.exports = { runAnalysis };
