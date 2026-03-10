// ═══════════════════════════════════════════════════════════
// Signal: no_prior_rugs
// Category: developer
// Weight: 0.35 (killer signal)
//
// Traces the deployer wallet to detect prior rug history:
//  1. Check our internal rug database (all confirmed rugs)
//  2. Walk the deployer's transaction history
//  3. Trace funding chain up to 4 hops (to catch laundered wallets)
//  4. Cross-reference all found addresses against rug DB
//  5. Check if deployer deployed and abandoned prior contracts
// ═══════════════════════════════════════════════════════════

const { ethers } = require('ethers');
const { getProvider } = require('../../../integrations/adapters/ethersAdapter');
const { getEtherscanClient } = require('../../../integrations/adapters/etherscanAdapter');
const { createLogger } = require('../../../utils/logger');
const { getFromCache, setToCache } = require('../../../cache/redisClient');

const logger = createLogger('signal:prior-rugs');

const MAX_FUNDING_HOPS = 4;
const CACHE_TTL = 86400; // 24 hours — wallet history doesn't change fast

// ═══════════════════════════════════════════════════════════
async function evaluate({ contract, chain }) {
  const provider = getProvider(chain);
  const etherscan = getEtherscanClient(chain);

  const raw = {
    deployer: null,
    funding_chain: [],
    rug_matches: [],
    abandoned_contracts: [],
    risk_reasons: [],
  };

  try {
    // ── Step 1: Get deployer address ─────────────────────
    const deployTx = await getDeployTransaction(contract, etherscan);
    if (!deployTx) {
      return { score: 40, raw: { error: 'Could not find deploy transaction' } };
    }

    raw.deployer = deployTx.from;
    logger.info('Deployer found', { contract, deployer: raw.deployer });

    // ── Step 2: Check deployer directly against rug DB ───
    const deployerRug = await checkRugDatabase(raw.deployer);
    if (deployerRug) {
      raw.rug_matches.push({ address: raw.deployer, hop: 0, event: deployerRug });
      raw.risk_reasons.push(`Deployer wallet is a CONFIRMED rug actor: ${deployerRug.collection} (${deployerRug.date})`);
      return { score: 0, raw }; // Immediate kill — no need to continue
    }

    // ── Step 3: Trace funding chain ──────────────────────
    const fundingChain = await traceFundingChain(raw.deployer, provider, etherscan);
    raw.funding_chain = fundingChain;

    for (const hop of fundingChain) {
      const rugMatch = await checkRugDatabase(hop.address);
      if (rugMatch) {
        raw.rug_matches.push({ address: hop.address, hop: hop.depth, event: rugMatch });
        raw.risk_reasons.push(
          `Funding chain at depth ${hop.depth} linked to confirmed rug: ${rugMatch.collection}`
        );
      }

      if (hop.isMixer) {
        raw.risk_reasons.push(`Funding chain passes through mixer at depth ${hop.depth}: ${hop.address}`);
      }
    }

    // ── Step 4: Check deployer's prior contract history ──
    const priorContracts = await getDeployerPriorContracts(raw.deployer, etherscan);
    for (const addr of priorContracts) {
      const code = await provider.getCode(addr);
      if (!code || code === '0x') {
        raw.abandoned_contracts.push(addr);
        raw.risk_reasons.push(`Prior contract self-destructed or abandoned: ${addr}`);
      }
    }

    // ── Compute Score ────────────────────────────────────
    let riskPoints = 0;

    riskPoints += raw.rug_matches.length * 100;          // each confirmed rug match
    riskPoints += raw.abandoned_contracts.length * 25;   // abandoned contracts
    riskPoints += raw.funding_chain.filter(h => h.isMixer).length * 30;

    // Reduce risk for distant hops (hop 3-4 less certain)
    for (const match of raw.rug_matches) {
      if (match.hop >= 3) riskPoints -= 40; // far hop = reduced certainty
    }

    const score = riskPoints > 0
      ? Math.max(0, Math.round(100 - Math.min(riskPoints, 100)))
      : 100;

    return { score, raw };

  } catch (err) {
    logger.error('Prior rug check failed', { contract, error: err.message });
    return { score: 50, raw: { ...raw, error: err.message } };
  }
}

// ─── Helpers ──────────────────────────────────────────────

async function getDeployTransaction(contract, etherscan) {
  const cacheKey = `deploy:${contract}`;
  const cached = await getFromCache(cacheKey);
  if (cached) return cached;

  const txList = await etherscan.getContractCreation(contract);
  if (!txList || txList.length === 0) return null;

  const deployTx = txList[0];
  await setToCache(cacheKey, deployTx, CACHE_TTL);
  return deployTx;
}

async function traceFundingChain(address, provider, etherscan, depth = 0) {
  if (depth >= MAX_FUNDING_HOPS) return [];

  const cacheKey = `funding:${address}:${depth}`;
  const cached = await getFromCache(cacheKey);
  if (cached) return cached;

  const chain = [];

  try {
    // Get the first inbound transaction (how was this wallet funded?)
    const txHistory = await etherscan.getTransactionHistory(address, { page: 1, offset: 5 });
    if (!txHistory || txHistory.length === 0) return chain;

    const firstInbound = txHistory.find(tx => tx.to?.toLowerCase() === address.toLowerCase());
    if (!firstInbound) return chain;

    const fundingAddress = firstInbound.from;
    const isMixer = isKnownMixer(fundingAddress);

    chain.push({
      address: fundingAddress,
      depth: depth + 1,
      isMixer,
      txHash: firstInbound.hash,
    });

    // Recurse up the chain
    if (!isMixer) {
      const deeper = await traceFundingChain(fundingAddress, provider, etherscan, depth + 1);
      chain.push(...deeper);
    }

    await setToCache(cacheKey, chain, CACHE_TTL);
  } catch (err) {
    logger.warn('Funding chain trace failed at depth', { address, depth, error: err.message });
  }

  return chain;
}

async function getDeployerPriorContracts(deployer, etherscan) {
  const cacheKey = `contracts:${deployer}`;
  const cached = await getFromCache(cacheKey);
  if (cached) return cached;

  try {
    const internalTxs = await etherscan.getInternalTransactions(deployer);
    const contractCreations = internalTxs
      .filter(tx => tx.type === 'create' && tx.from.toLowerCase() === deployer.toLowerCase())
      .map(tx => tx.contractAddress)
      .filter(Boolean);

    await setToCache(cacheKey, contractCreations, CACHE_TTL);
    return contractCreations;
  } catch {
    return [];
  }
}

async function checkRugDatabase(address) {
  // In production: query PostgreSQL rug_events table
  // Returns the rug event record if found, null otherwise
  const { queryRugDatabase } = require('../../../db/queries');
  return queryRugDatabase(address.toLowerCase());
}

function isKnownMixer(address) {
  // Known mixer contract addresses
  const MIXERS = new Set([
    '0x722122df12d4e14e13ac3b6895a86e84145b6967', // Tornado Cash Router
    '0xdd4c48c0b24039969fc16d1cdf626eab821d3384', // Tornado Cash 0.1 ETH
    '0xd90e2f925da726b50c4ed8d0fb90ad053324f31b', // Tornado Cash 1 ETH
    '0x910cbd523d972eb0a6f4cae4618ad62622b39dbf', // Tornado Cash 10 ETH
    '0xa160cdab225685da1d56aa342ad8841c3b53f291', // Tornado Cash 100 ETH
    '0xd4b88df4d29f5cedd6857912842cff3b20c8cfa3', // ChipMixer
    '0x8589427373d6d84e98730d7795d8f6f8731fda16', // Blender.io
  ]);
  return MIXERS.has(address.toLowerCase());
}

module.exports = { evaluate };
