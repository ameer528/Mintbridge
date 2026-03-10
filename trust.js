// ═══════════════════════════════════════════════════════════
// Trust API Routes
// ═══════════════════════════════════════════════════════════

const express = require('express');
const { z } = require('zod');
const router = express.Router();
const { runAnalysis } = require('../../engine/pipeline');
const { getAnalysisResult, getAllVerdicts, getContractHistory } = require('../../db/queries');
const { invalidateCache } = require('../../cache/redisClient');
const { createLogger } = require('../../utils/logger');
const { requireApiKey } = require('../middleware/auth');

const logger = createLogger('api:trust');

// ── Validation Schemas ────────────────────────────────────
const analyzeSchema = z.object({
  contract:      z.string().regex(/^0x[a-fA-F0-9]{40}$|^[1-9A-HJ-NP-Za-km-z]{32,44}$/, 'Invalid contract address'),
  chain:         z.enum(['ethereum', 'solana', 'base', 'polygon', 'arbitrum', 'optimism']),
  depth:         z.enum(['quick', 'full', 'deep']).optional().default('full'),
  force_refresh: z.boolean().optional().default(false),
});

const batchSchema = z.object({
  contracts: z.array(z.object({
    contract: z.string(),
    chain: z.string(),
  })).min(1).max(10), // max 10 per batch request
  depth: z.enum(['quick', 'full']).optional().default('quick'),
});

// ══════════════════════════════════════════════════
// POST /api/v1/trust/analyze
// Full analysis of a single contract
// ══════════════════════════════════════════════════
router.post('/analyze', requireApiKey, async (req, res, next) => {
  try {
    const body = analyzeSchema.parse(req.body);

    logger.info('Analyze request', {
      contract: body.contract,
      chain: body.chain,
      depth: body.depth,
      api_key: req.apiKey?.id,
    });

    const result = await runAnalysis(body.contract, body.chain, {
      depth: body.depth,
      forceRefresh: body.force_refresh,
    });

    res.json({
      success: true,
      data: result,
    });

  } catch (err) {
    if (err instanceof z.ZodError) {
      return res.status(400).json({
        success: false,
        error: 'Validation failed',
        details: err.errors,
      });
    }
    next(err);
  }
});

// ══════════════════════════════════════════════════
// GET /api/v1/trust/score/:chain/:contract
// Quick score lookup (cached)
// ══════════════════════════════════════════════════
router.get('/score/:chain/:contract', requireApiKey, async (req, res, next) => {
  try {
    const { chain, contract } = req.params;

    // Validate
    if (!contract.match(/^0x[a-fA-F0-9]{40}$/)) {
      return res.status(400).json({ success: false, error: 'Invalid contract address' });
    }

    const existing = await getAnalysisResult(contract, chain);
    if (!existing) {
      // Trigger async scan and return 202
      runAnalysis(contract, chain, { depth: 'quick' }).catch(err =>
        logger.error('Background scan failed', { contract, error: err.message })
      );
      return res.status(202).json({
        success: true,
        status: 'scanning',
        message: 'Analysis queued. Retry in 30 seconds.',
        contract,
        chain,
      });
    }

    res.json({
      success: true,
      data: {
        contract: existing.contract,
        chain: existing.chain,
        trust_score: existing.trust_score,
        verdict: existing.verdict,
        deal_allowed: existing.deal_allowed,
        max_deal_size_eth: existing.max_deal_size_eth,
        flags_count: existing.flags?.length ?? 0,
        scanned_at: existing.scanned_at,
        cached: true,
      },
    });

  } catch (err) {
    next(err);
  }
});

// ══════════════════════════════════════════════════
// POST /api/v1/trust/batch
// Analyze up to 10 contracts in one request
// ══════════════════════════════════════════════════
router.post('/batch', requireApiKey, async (req, res, next) => {
  try {
    const body = batchSchema.parse(req.body);

    // Run all in parallel, but cap concurrency at 5
    const pLimit = require('p-limit');
    const limit = pLimit(5);

    const tasks = body.contracts.map(({ contract, chain }) =>
      limit(async () => {
        try {
          const result = await runAnalysis(contract, chain, { depth: body.depth });
          return { contract, chain, success: true, data: result };
        } catch (err) {
          return { contract, chain, success: false, error: err.message };
        }
      })
    );

    const results = await Promise.all(tasks);

    res.json({
      success: true,
      count: results.length,
      results,
    });

  } catch (err) {
    if (err instanceof z.ZodError) {
      return res.status(400).json({ success: false, error: 'Validation failed', details: err.errors });
    }
    next(err);
  }
});

// ══════════════════════════════════════════════════
// GET /api/v1/trust/history/:chain/:contract
// Historical verdicts for a contract
// ══════════════════════════════════════════════════
router.get('/history/:chain/:contract', requireApiKey, async (req, res, next) => {
  try {
    const { chain, contract } = req.params;
    const history = await getContractHistory(contract, chain);

    res.json({
      success: true,
      contract,
      chain,
      history,
    });

  } catch (err) {
    next(err);
  }
});

// ══════════════════════════════════════════════════
// GET /api/v1/trust/verdicts
// List recent verdicts — filtered by verdict type
// ══════════════════════════════════════════════════
router.get('/verdicts', requireApiKey, async (req, res, next) => {
  try {
    const {
      verdict,         // filter by verdict type
      chain,           // filter by chain
      min_score,       // minimum trust score
      max_score,       // maximum trust score
      page = 1,
      limit = 50,
    } = req.query;

    const results = await getAllVerdicts({
      verdict,
      chain,
      minScore: min_score ? parseInt(min_score) : undefined,
      maxScore: max_score ? parseInt(max_score) : undefined,
      page: parseInt(page),
      limit: Math.min(parseInt(limit), 100),
    });

    res.json({
      success: true,
      ...results,
    });

  } catch (err) {
    next(err);
  }
});

// ══════════════════════════════════════════════════
// DELETE /api/v1/trust/cache/:chain/:contract
// Force invalidate cache (admin)
// ══════════════════════════════════════════════════
router.delete('/cache/:chain/:contract', requireApiKey, async (req, res, next) => {
  try {
    if (req.apiKey?.role !== 'admin') {
      return res.status(403).json({ success: false, error: 'Admin access required' });
    }

    const { chain, contract } = req.params;
    await invalidateCache(`trust:${chain}:${contract.toLowerCase()}`);

    res.json({ success: true, message: 'Cache invalidated', contract, chain });

  } catch (err) {
    next(err);
  }
});

module.exports = router;
