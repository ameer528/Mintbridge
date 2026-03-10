// ═══════════════════════════════════════════════════════════
// Signal: top3_concentration
// Category: holder_dist
// Weight: 0.40
//
// Measures what % of total supply the top 3 wallets hold.
// >60% = extreme rug risk (one coordinated dump kills floor)
// Uses on-chain token ownership data via RPC + Etherscan.
// ═══════════════════════════════════════════════════════════

const { ethers } = require('ethers');
const { getProvider } = require('../../../integrations/adapters/ethersAdapter');
const { getEtherscanClient } = require('../../../integrations/adapters/etherscanAdapter');
const { getFromCache, setToCache } = require('../../../cache/redisClient');
const { createLogger } = require('../../../utils/logger');

const logger = createLogger('signal:top3-concentration');
const CACHE_TTL = 3600;

// Minimal ERC-721 ABI we need
const ERC721_ABI = [
  'function totalSupply() view returns (uint256)',
  'function balanceOf(address owner) view returns (uint256)',
  'function ownerOf(uint256 tokenId) view returns (address)',
  'event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)',
];

async function evaluate({ contract, chain }) {
  const provider = getProvider(chain);
  const etherscan = getEtherscanClient(chain);
  const cacheKey = `holders:${chain}:${contract}`;

  const cached = await getFromCache(cacheKey);
  if (cached) return cached;

  const raw = {
    total_supply: 0,
    total_holders: 0,
    top3_pct: 0,
    top10_pct: 0,
    top_holders: [],
    dev_wallets_identified: [],
    risk_reasons: [],
  };

  try {
    const nftContract = new ethers.Contract(contract, ERC721_ABI, provider);

    // ── Get total supply ─────────────────────────────────
    let totalSupply;
    try {
      totalSupply = Number(await nftContract.totalSupply());
    } catch {
      // Some contracts don't implement totalSupply — estimate from transfers
      const transfers = await etherscan.getTokenTransfers(contract);
      const tokenIds = new Set(transfers.map(t => t.tokenID));
      totalSupply = tokenIds.size;
    }

    if (totalSupply === 0) {
      return { score: 50, raw: { ...raw, note: 'Cannot determine supply' } };
    }

    raw.total_supply = totalSupply;
    logger.info('Supply fetched', { contract, totalSupply });

    // ── Build holder map from Transfer events ────────────
    // This is cheaper than calling ownerOf() for each token
    const holderMap = await buildHolderMapFromTransfers(contract, etherscan, totalSupply);
    raw.total_holders = holderMap.size;

    // ── Sort holders by balance ──────────────────────────
    const sorted = [...holderMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .filter(([addr]) => addr !== '0x0000000000000000000000000000000000000000');

    // Top 10 with percentages
    raw.top_holders = sorted.slice(0, 10).map(([addr, bal]) => ({
      address: addr,
      balance: bal,
      pct: Math.round((bal / totalSupply) * 1000) / 10,
    }));

    // ── Compute concentration metrics ────────────────────
    const top3Tokens = sorted.slice(0, 3).reduce((sum, [, bal]) => sum + bal, 0);
    const top10Tokens = sorted.slice(0, 10).reduce((sum, [, bal]) => sum + bal, 0);

    raw.top3_pct = Math.round((top3Tokens / totalSupply) * 100);
    raw.top10_pct = Math.round((top10Tokens / totalSupply) * 100);

    // ── Flag high concentration ──────────────────────────
    if (raw.top3_pct > 60) {
      raw.risk_reasons.push(`Top 3 wallets hold ${raw.top3_pct}% of supply — extreme rug risk`);
    } else if (raw.top3_pct > 40) {
      raw.risk_reasons.push(`Top 3 wallets hold ${raw.top3_pct}% — elevated concentration`);
    }

    if (raw.top10_pct > 70) {
      raw.risk_reasons.push(`Top 10 wallets hold ${raw.top10_pct}% — very low distribution`);
    }

    // ── Score ────────────────────────────────────────────
    // top3_pct scoring:
    //   <5%   → 100 (excellent distribution)
    //   5-15% → 80-100
    //   15-30% → 55-80
    //   30-50% → 30-55
    //   50-70% → 10-30
    //   >70%  → 0-10
    let score;
    const p = raw.top3_pct;
    if      (p < 5)   score = 100;
    else if (p < 15)  score = Math.round(100 - p * 2);
    else if (p < 30)  score = Math.round(80 - (p - 15) * 1.7);
    else if (p < 50)  score = Math.round(55 - (p - 30) * 1.25);
    else if (p < 70)  score = Math.round(30 - (p - 50));
    else              score = Math.max(0, Math.round(10 - (p - 70) * 0.5));

    const result = { score, raw };
    await setToCache(cacheKey, result, CACHE_TTL);
    return result;

  } catch (err) {
    logger.error('Holder concentration check failed', { contract, error: err.message });
    return { score: 50, raw: { ...raw, error: err.message } };
  }
}

// ─── Build holder map from Transfer event history ─────────
async function buildHolderMapFromTransfers(contract, etherscan, totalSupply) {
  const holderMap = new Map(); // address → token count

  // Fetch all transfer events in pages
  let page = 1;
  const PAGE_SIZE = 200;
  const MAX_PAGES = Math.ceil(totalSupply / PAGE_SIZE) + 2;

  while (page <= MAX_PAGES) {
    const transfers = await etherscan.getTokenTransfers(contract, { page, offset: PAGE_SIZE });
    if (!transfers || transfers.length === 0) break;

    for (const tx of transfers) {
      const from = tx.from.toLowerCase();
      const to = tx.to.toLowerCase();
      const ZERO = '0x0000000000000000000000000000000000000000';

      // Decrease sender balance (unless mint = from zero address)
      if (from !== ZERO) {
        holderMap.set(from, (holderMap.get(from) || 0) - 1);
        if (holderMap.get(from) <= 0) holderMap.delete(from);
      }

      // Increase receiver balance (unless burn)
      if (to !== ZERO) {
        holderMap.set(to, (holderMap.get(to) || 0) + 1);
      }
    }

    if (transfers.length < PAGE_SIZE) break;
    page++;
  }

  return holderMap;
}

module.exports = { evaluate };
