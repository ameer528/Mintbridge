// ═══════════════════════════════════════════════════════════
// TrustScorer — Core Weighted Scoring Engine
//
// Signal categories and their weights toward final score:
//   on_chain          25%  (contract integrity, ownership, bytecode)
//   developer         20%  (wallet history, prior rugs, mixer funding)
//   social            15%  (twitter, discord, website, team identity)
//   marketplace       15%  (opensea, blur, volume, wash trades)
//   holder_dist       10%  (concentration, unique wallets)
//   behavioral         8%  (honeypot, impersonation, phishing)
//   liquidity          4%  (floor depth, buy-side support)
//   pattern_match      3%  (bytecode sigs, known rug templates)
// ═══════════════════════════════════════════════════════════

const { createLogger } = require('../utils/logger');
const logger = createLogger('trust-scorer');

// ── Category Weights (must sum to 1.0) ─────────────────────
const CATEGORY_WEIGHTS = {
  on_chain:      0.25,
  developer:     0.20,
  social:        0.15,
  marketplace:   0.15,
  holder_dist:   0.10,
  behavioral:    0.08,
  liquidity:     0.04,
  pattern_match: 0.03,
};

// ── Signal Weights Within Each Category ────────────────────
// Each array entry: { id, weight, isKiller }
// isKiller = true means if this signal scores 0, final score is capped at 15
const SIGNAL_WEIGHTS = {
  on_chain: [
    { id: 'contract_verified',       weight: 0.25, isKiller: false },
    { id: 'ownership_renounced',     weight: 0.18, isKiller: false },
    { id: 'no_proxy_pattern',        weight: 0.15, isKiller: false },
    { id: 'no_honeypot',             weight: 0.22, isKiller: true  },  // honeypot = hard block
    { id: 'no_blacklist_fn',         weight: 0.10, isKiller: false },
    { id: 'dev_premint_pct',         weight: 0.10, isKiller: false },
  ],
  developer: [
    { id: 'deployer_wallet_age',     weight: 0.20, isKiller: false },
    { id: 'no_prior_rugs',           weight: 0.35, isKiller: true  },  // confirmed rug actor = hard block
    { id: 'no_mixer_funding',        weight: 0.25, isKiller: false },
    { id: 'dev_sell_velocity',       weight: 0.12, isKiller: false },
    { id: 'prior_legit_projects',    weight: 0.08, isKiller: false },
  ],
  social: [
    { id: 'twitter_age',             weight: 0.20, isKiller: false },
    { id: 'twitter_follower_quality',weight: 0.15, isKiller: false },
    { id: 'contract_in_bio',         weight: 0.10, isKiller: false },
    { id: 'discord_quality',         weight: 0.15, isKiller: false },
    { id: 'team_doxxed',             weight: 0.20, isKiller: false },
    { id: 'website_age',             weight: 0.10, isKiller: false },
    { id: 'media_coverage',          weight: 0.10, isKiller: false },
  ],
  marketplace: [
    { id: 'opensea_verified',        weight: 0.25, isKiller: false },
    { id: 'multi_marketplace',       weight: 0.10, isKiller: false },
    { id: 'no_wash_trading',         weight: 0.25, isKiller: false },
    { id: 'floor_trend',             weight: 0.20, isKiller: false },
    { id: 'volume_authenticity',     weight: 0.20, isKiller: false },
  ],
  holder_dist: [
    { id: 'top3_concentration',      weight: 0.40, isKiller: false },
    { id: 'top10_concentration',     weight: 0.25, isKiller: false },
    { id: 'unique_holder_ratio',     weight: 0.20, isKiller: false },
    { id: 'holder_growth_organic',   weight: 0.15, isKiller: false },
  ],
  behavioral: [
    { id: 'no_impersonation',        weight: 0.30, isKiller: true  },  // impersonation = hard block
    { id: 'no_drainer_pattern',      weight: 0.35, isKiller: true  },  // drainer = hard block
    { id: 'no_phishing_url',         weight: 0.20, isKiller: true  },  // phishing = hard block
    { id: 'metadata_integrity',      weight: 0.15, isKiller: false },
  ],
  liquidity: [
    { id: 'floor_depth_eth',         weight: 0.50, isKiller: false },
    { id: 'bid_side_depth',          weight: 0.30, isKiller: false },
    { id: 'floor_stability',         weight: 0.20, isKiller: false },
  ],
  pattern_match: [
    { id: 'bytecode_no_known_rug',   weight: 0.55, isKiller: true  },
    { id: 'chainabuse_clean',        weight: 0.30, isKiller: false },
    { id: 'scamsniffer_clean',       weight: 0.15, isKiller: false },
  ],
};

// ── Verdict Thresholds ──────────────────────────────────────
const VERDICT_THRESHOLDS = {
  VERIFIED:    { min: 75, dealCap: null,    color: 'green'  },
  CAUTION:     { min: 55, dealCap: 2.0,     color: 'amber'  },
  SUSPICIOUS:  { min: 30, dealCap: 0.5,     color: 'amber'  },
  HIGH_RISK:   { min: 15, dealCap: 0,       color: 'red'    },  // dealCap 0 = blocked
  SCAM:        { min: 0,  dealCap: 0,       color: 'red'    },
};

// ═══════════════════════════════════════════════════════════
// computeCategoryScore(category, signals)
//
// signals = Map<signalId, { score: 0-100, raw: any }>
// Returns 0-100
// ═══════════════════════════════════════════════════════════
function computeCategoryScore(category, signals) {
  const definitions = SIGNAL_WEIGHTS[category];
  if (!definitions) throw new Error(`Unknown category: ${category}`);

  let weightedSum = 0;
  let totalWeight = 0;
  let killerTriggered = false;

  for (const def of definitions) {
    const signal = signals.get(def.id);
    if (!signal) {
      // Missing signal = penalize as 0 (signal evaluator failed or data unavailable)
      logger.warn(`Missing signal: ${def.id} in category ${category}`);
      weightedSum += 0;
      totalWeight += def.weight;
      continue;
    }

    const score = Math.max(0, Math.min(100, signal.score)); // clamp 0-100

    if (def.isKiller && score === 0) {
      killerTriggered = true;
      logger.warn(`Killer signal triggered: ${def.id} — score capped`);
    }

    weightedSum += score * def.weight;
    totalWeight += def.weight;
  }

  if (totalWeight === 0) return 0;

  let categoryScore = Math.round(weightedSum / totalWeight);

  // If a killer signal fired, cap category score at 5
  if (killerTriggered) {
    categoryScore = Math.min(categoryScore, 5);
  }

  return categoryScore;
}

// ═══════════════════════════════════════════════════════════
// computeTrustScore(categoryScores)
//
// categoryScores = { on_chain: 96, developer: 90, ... }
// Returns { score: 0-100, weighted: { ... }, verdict, dealCap }
// ═══════════════════════════════════════════════════════════
function computeTrustScore(categoryScores) {
  let totalScore = 0;
  const weighted = {};

  for (const [cat, weight] of Object.entries(CATEGORY_WEIGHTS)) {
    const catScore = categoryScores[cat] ?? 50; // default 50 if category not run
    const contribution = catScore * weight;
    weighted[cat] = { score: catScore, weight, contribution: Math.round(contribution * 100) / 100 };
    totalScore += contribution;
  }

  const finalScore = Math.round(totalScore);
  const verdict = determineVerdict(finalScore, categoryScores);

  return {
    score: finalScore,
    weighted,
    verdict: verdict.name,
    dealCap: verdict.dealCap,
    dealAllowed: verdict.dealCap !== 0,
  };
}

// ═══════════════════════════════════════════════════════════
// determineVerdict(score, categoryScores)
// ═══════════════════════════════════════════════════════════
function determineVerdict(score, categoryScores) {
  // Hard block overrides — regardless of overall score
  // If behavioral or pattern_match is critically low, override to SCAM
  const behavioral = categoryScores.behavioral ?? 100;
  const patternMatch = categoryScores.pattern_match ?? 100;
  const developer = categoryScores.developer ?? 100;

  if (behavioral <= 5 || patternMatch <= 5) {
    return { name: 'SCAM', dealCap: 0 };
  }
  if (developer <= 5) {
    return { name: 'HIGH_RISK', dealCap: 0 };
  }

  // Threshold walk
  for (const [name, config] of Object.entries(VERDICT_THRESHOLDS)) {
    if (score >= config.min) {
      return { name, dealCap: config.dealCap };
    }
  }

  return { name: 'SCAM', dealCap: 0 };
}

// ═══════════════════════════════════════════════════════════
// generateFlags(categoryScores, allSignals)
// Returns structured array of risk flags for the report
// ═══════════════════════════════════════════════════════════
function generateFlags(categoryScores, allSignals) {
  const flags = [];

  const checks = [
    {
      signal: 'no_honeypot', score: 0, severity: 'CRITICAL',
      title: 'Honeypot / Drainer Function Detected',
      desc: 'Contract contains a hidden function that allows the deployer to drain user wallets. Do not interact with this contract.',
    },
    {
      signal: 'no_prior_rugs', score: 0, severity: 'CRITICAL',
      title: 'Deployer Linked to Prior Rug Pulls',
      desc: 'Wallet history analysis found this deployer address linked to 1 or more confirmed rug events.',
    },
    {
      signal: 'no_impersonation', score: 0, severity: 'CRITICAL',
      title: 'Collection Impersonation Detected',
      desc: 'This contract mimics a well-known collection name, symbol, or metadata to deceive buyers.',
    },
    {
      signal: 'no_drainer_pattern', score: 0, severity: 'CRITICAL',
      title: 'Known Drainer Bytecode Signature',
      desc: 'Internal signature database matched this contract against known wallet-drainer templates.',
    },
    {
      signal: 'no_phishing_url', score: 0, severity: 'CRITICAL',
      title: 'Phishing URL in Contract / Metadata',
      desc: 'A URL linked to a Google Safe Browsing flagged phishing site was found in the token metadata or contract.',
    },
    {
      signal: 'chainabuse_clean', score: 0, severity: 'CRITICAL',
      title: 'Listed on Chainabuse Blacklist',
      desc: 'This contract appears in Chainabuse with victim reports. Community evidence of fraud.',
    },
    {
      signal: 'no_mixer_funding', score: 20, severity: 'HIGH',
      title: 'Dev Wallet Funded via Mixer',
      desc: 'Deployer received ETH from a transaction mixer (e.g. Tornado Cash) before deploying this contract.',
    },
    {
      signal: 'top3_concentration', score: 20, severity: 'HIGH',
      title: 'Extreme Holder Concentration',
      desc: 'Top 3 wallets hold more than 50% of total supply. A coordinated sell-off would collapse floor price.',
    },
    {
      signal: 'contract_verified', score: 0, severity: 'HIGH',
      title: 'Contract Source Code Unverified',
      desc: 'Source code has not been published on the chain explorer. Hidden functions cannot be ruled out.',
    },
    {
      signal: 'no_wash_trading', score: 30, severity: 'MEDIUM',
      title: 'Wash Trading Detected',
      desc: 'Secondary market volume contains self-trade loops from the deployer or team wallets.',
    },
    {
      signal: 'twitter_age', score: 30, severity: 'MEDIUM',
      title: 'Social Accounts Created Near Mint Date',
      desc: 'Twitter or Discord accounts were created fewer than 30 days before the announced mint. Common in short-lived projects.',
    },
    {
      signal: 'dev_sell_velocity', score: 30, severity: 'MEDIUM',
      title: 'Dev Wallet Actively Selling',
      desc: 'Team-linked wallets have been listing and selling NFTs on secondary markets post-mint.',
    },
    {
      signal: 'metadata_integrity', score: 40, severity: 'MEDIUM',
      title: 'Metadata Hosted on Centralized Server',
      desc: 'Token images/metadata are hosted on a centralized URL rather than IPFS. Team can delete assets.',
    },
  ];

  for (const check of checks) {
    const signal = allSignals.get(check.signal);
    if (!signal) continue;

    if (signal.score <= check.score) {
      flags.push({
        severity: check.severity,
        signal_id: check.signal,
        title: check.title,
        desc: check.desc,
        signal_score: signal.score,
        raw: signal.raw,
      });
    }
  }

  // Sort: CRITICAL first, then HIGH, then MEDIUM
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  flags.sort((a, b) => (order[a.severity] ?? 99) - (order[b.severity] ?? 99));

  return flags;
}

module.exports = {
  computeCategoryScore,
  computeTrustScore,
  generateFlags,
  CATEGORY_WEIGHTS,
  SIGNAL_WEIGHTS,
  VERDICT_THRESHOLDS,
};
