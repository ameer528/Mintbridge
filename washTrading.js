// ═══════════════════════════════════════════════════════════
// Signal: no_wash_trading
// Category: marketplace
// Weight: 0.25
//
// Detects artificial volume inflation through self-trading:
//  1. Build a graph of all buyers and sellers
//  2. Detect cycles: A→B→A or A→B→C→A
//  3. Check if same wallet appears as both buyer & seller
//  4. Measure % of volume attributed to circular trades
//  5. Check time between trades (fast cycles = suspicious)
// ═══════════════════════════════════════════════════════════

const { getOpenSeaClient } = require('../../../integrations/adapters/openSeaAdapter');
const { createLogger } = require('../../../utils/logger');
const { getFromCache, setToCache } = require('../../../cache/redisClient');

const logger = createLogger('signal:wash-trading');

const CACHE_TTL = 1800; // 30 min — volume data changes

// ═══════════════════════════════════════════════════════════
async function evaluate({ contract, chain }) {
  const openSea = getOpenSeaClient();
  const cacheKey = `wash:${chain}:${contract}`;

  const cached = await getFromCache(cacheKey);
  if (cached) return cached;

  const raw = {
    total_trades_analyzed: 0,
    circular_trades: 0,
    wash_volume_eth: 0,
    total_volume_eth: 0,
    wash_pct: 0,
    self_trades: 0,
    fast_cycle_trades: 0,
    suspicious_wallets: [],
    risk_reasons: [],
  };

  try {
    // ── Fetch recent trade history ───────────────────────
    const trades = await openSea.getCollectionSales(contract, { limit: 200 });
    raw.total_trades_analyzed = trades.length;

    if (trades.length === 0) {
      return { score: 60, raw: { ...raw, note: 'No trades to analyze' } };
    }

    // ── Build wallet interaction graph ───────────────────
    const walletGraph = buildWalletGraph(trades);
    raw.total_volume_eth = trades.reduce((sum, t) => sum + (parseFloat(t.price_eth) || 0), 0);

    // ── Detect self-trades (buyer == seller) ─────────────
    for (const trade of trades) {
      if (trade.buyer?.toLowerCase() === trade.seller?.toLowerCase()) {
        raw.self_trades++;
        raw.wash_volume_eth += parseFloat(trade.price_eth) || 0;
        if (!raw.suspicious_wallets.includes(trade.buyer)) {
          raw.suspicious_wallets.push(trade.buyer);
        }
      }
    }

    if (raw.self_trades > 0) {
      raw.risk_reasons.push(`${raw.self_trades} self-trade transactions detected`);
    }

    // ── Detect circular trades (A→B→A cycles) ────────────
    const cycles = detectCycles(walletGraph);
    for (const cycle of cycles) {
      const cycleVolume = getCycleVolume(cycle, trades);
      raw.circular_trades += cycle.tradeCount;
      raw.wash_volume_eth += cycleVolume;

      for (const wallet of cycle.wallets) {
        if (!raw.suspicious_wallets.includes(wallet)) {
          raw.suspicious_wallets.push(wallet);
        }
      }
    }

    if (cycles.length > 0) {
      raw.risk_reasons.push(`${cycles.length} circular trading cycles detected across ${raw.circular_trades} trades`);
    }

    // ── Detect fast-cycle trades (flip < 10 minutes) ─────
    const fastCycles = detectFastCycles(trades);
    raw.fast_cycle_trades = fastCycles.length;
    if (fastCycles.length > 3) {
      raw.risk_reasons.push(`${fastCycles.length} trades flipped within 10 minutes — possible wash pattern`);
    }

    // ── Compute wash % ───────────────────────────────────
    raw.wash_pct = raw.total_volume_eth > 0
      ? Math.round((raw.wash_volume_eth / raw.total_volume_eth) * 100)
      : 0;

    // ── Score ────────────────────────────────────────────
    // <5% wash  → 100 (clean)
    // 5–15%     → 70–85
    // 15–30%    → 40–70
    // 30–60%    → 10–40
    // >60%      → 0–10 (near-entirely fake volume)
    let score;
    if (raw.wash_pct < 5)       score = 100;
    else if (raw.wash_pct < 15) score = Math.round(100 - raw.wash_pct * 2);
    else if (raw.wash_pct < 30) score = Math.round(85 - raw.wash_pct * 1.5);
    else if (raw.wash_pct < 60) score = Math.round(55 - raw.wash_pct);
    else                         score = Math.max(0, Math.round(10 - raw.wash_pct * 0.1));

    const result = { score, raw };
    await setToCache(cacheKey, result, CACHE_TTL);
    return result;

  } catch (err) {
    logger.error('Wash trading detection failed', { contract, error: err.message });
    return { score: 50, raw: { ...raw, error: err.message } };
  }
}

// ─── Helpers ──────────────────────────────────────────────

function buildWalletGraph(trades) {
  // adjacency list: wallet → Set of wallets it sold to
  const graph = new Map();

  for (const trade of trades) {
    const from = trade.seller?.toLowerCase();
    const to = trade.buyer?.toLowerCase();
    if (!from || !to || from === to) continue;

    if (!graph.has(from)) graph.set(from, new Set());
    graph.get(from).add(to);
  }

  return graph;
}

function detectCycles(graph) {
  // DFS-based cycle detection (up to length 4)
  const cycles = [];
  const MAX_CYCLE_LENGTH = 4;

  for (const startNode of graph.keys()) {
    findCycles(graph, startNode, startNode, [startNode], cycles, MAX_CYCLE_LENGTH);
  }

  // Deduplicate cycles
  const seen = new Set();
  return cycles.filter(cycle => {
    const key = [...cycle.wallets].sort().join(':');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function findCycles(graph, current, start, path, cycles, maxLen) {
  if (path.length > maxLen) return;

  const neighbors = graph.get(current) || new Set();
  for (const neighbor of neighbors) {
    if (neighbor === start && path.length >= 2) {
      cycles.push({ wallets: [...path], tradeCount: path.length });
      return;
    }
    if (!path.includes(neighbor)) {
      findCycles(graph, neighbor, start, [...path, neighbor], cycles, maxLen);
    }
  }
}

function getCycleVolume(cycle, trades) {
  const cycleWallets = new Set(cycle.wallets);
  return trades
    .filter(t =>
      cycleWallets.has(t.buyer?.toLowerCase()) &&
      cycleWallets.has(t.seller?.toLowerCase())
    )
    .reduce((sum, t) => sum + (parseFloat(t.price_eth) || 0), 0);
}

function detectFastCycles(trades) {
  // Token sold again within 10 minutes of purchase
  const FAST_CYCLE_SECONDS = 600;
  const tokenLastBuy = new Map();
  const fastCycles = [];

  const sorted = [...trades].sort((a, b) =>
    new Date(a.event_timestamp) - new Date(b.event_timestamp)
  );

  for (const trade of sorted) {
    const tokenId = trade.token_id;
    const buyer = trade.buyer?.toLowerCase();
    const ts = new Date(trade.event_timestamp).getTime();

    if (tokenLastBuy.has(tokenId)) {
      const prev = tokenLastBuy.get(tokenId);
      if (
        prev.buyer === trade.seller?.toLowerCase() && // same person flipping
        (ts - prev.ts) < FAST_CYCLE_SECONDS * 1000
      ) {
        fastCycles.push(trade);
      }
    }

    tokenLastBuy.set(tokenId, { buyer, ts });
  }

  return fastCycles;
}

module.exports = { evaluate };
