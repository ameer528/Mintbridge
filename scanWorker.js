// ═══════════════════════════════════════════════════════════
// Scan Queue Worker (Bull)
//
// Processes analysis jobs from the queue:
//  - 'analyze'        : full analysis for a contract
//  - 'rescan_all'     : scheduled rescan of all tracked contracts
//  - 'watch_contract' : add a contract to the active watch list
//
// Priority levels:
//  1 (highest) — live deal submitted (must scan ASAP)
//  2            — user-triggered scan from UI
//  3            — scheduled background rescan
// ═══════════════════════════════════════════════════════════

const Queue = require('bull');
const { createLogger } = require('../utils/logger');
const { runAnalysis } = require('../engine/pipeline');
const { getAllTrackedContracts } = require('../db/queries');

const logger = createLogger('scan-worker');

// ── Queue Setup ───────────────────────────────────────────
const scanQueue = new Queue('nft-trust-scans', {
  redis: {
    host: process.env.REDIS_HOST || '127.0.0.1',
    port: parseInt(process.env.REDIS_PORT) || 6379,
    password: process.env.REDIS_PASSWORD,
  },
  defaultJobOptions: {
    attempts: 3,
    backoff: { type: 'exponential', delay: 5000 },
    removeOnComplete: 100,
    removeOnFail: 500,
  },
});

// ── Job Processors ────────────────────────────────────────
// Run up to 5 jobs concurrently
scanQueue.process('analyze', 5, async (job) => {
  const { contract, chain, depth, triggeredBy } = job.data;
  logger.info('Processing scan job', { jobId: job.id, contract, depth, triggeredBy });

  try {
    const result = await runAnalysis(contract, chain, {
      depth: depth || 'full',
      forceRefresh: true,
    });

    job.progress(100);
    return { success: true, score: result.trust_score, verdict: result.verdict };
  } catch (err) {
    logger.error('Scan job failed', { jobId: job.id, contract, error: err.message });
    throw err; // Rethrow so Bull retries
  }
});

scanQueue.process('watch_contract', 2, async (job) => {
  const { contract, chain, dealId } = job.data;

  // Add to tracked contracts table so it gets rescanned regularly
  const { addTrackedContract } = require('../db/queries');
  await addTrackedContract({ contract, chain, dealId });

  // Immediate scan
  await scanQueue.add('analyze', { contract, chain, depth: 'full', triggeredBy: 'deal_created' }, { priority: 1 });

  return { tracked: true };
});

// ── Event Handlers ────────────────────────────────────────
scanQueue.on('completed', (job, result) => {
  logger.info('Job completed', { jobId: job.id, name: job.name, result });
});

scanQueue.on('failed', (job, err) => {
  logger.error('Job failed', {
    jobId: job.id,
    name: job.name,
    attempts: job.attemptsMade,
    error: err.message,
  });
});

scanQueue.on('stalled', (job) => {
  logger.warn('Job stalled — will be reprocessed', { jobId: job.id });
});

// ═══════════════════════════════════════════════════════════
// Public API for adding jobs
// ═══════════════════════════════════════════════════════════
async function queueScan({ contract, chain, depth = 'full', priority = 2, triggeredBy = 'api' }) {
  const job = await scanQueue.add(
    'analyze',
    { contract, chain, depth, triggeredBy },
    { priority }
  );
  logger.info('Scan queued', { jobId: job.id, contract, priority });
  return job.id;
}

async function queueWatchContract({ contract, chain, dealId }) {
  const job = await scanQueue.add(
    'watch_contract',
    { contract, chain, dealId },
    { priority: 1, jobId: `watch:${chain}:${contract}`, removeOnComplete: false }
  );
  return job.id;
}

async function getQueueStats() {
  const [waiting, active, completed, failed] = await Promise.all([
    scanQueue.getWaitingCount(),
    scanQueue.getActiveCount(),
    scanQueue.getCompletedCount(),
    scanQueue.getFailedCount(),
  ]);
  return { waiting, active, completed, failed };
}

module.exports = { scanQueue, queueScan, queueWatchContract, getQueueStats };
