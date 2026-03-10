// ═══════════════════════════════════════════════════════════
// Cron Jobs — Scheduled Trust Monitoring
//
// Schedule:
//  Every 1hr   — rescan all SUSPICIOUS contracts
//  Every 4hrs  — rescan all CAUTION contracts
//  Every 24hrs — rescan all VERIFIED contracts
//  Every 15min — rescan contracts with active live deals
//  Every 6hrs  — ingest new Chainabuse / ScamSniffer reports
//  Daily 02:00 — prune old analysis records
// ═══════════════════════════════════════════════════════════

const cron = require('node-cron');
const { createLogger } = require('../utils/logger');
const { queueScan } = require('./scanWorker');
const { getContractsByVerdict, getContractsWithActiveDeals, pruneOldAnalyses } = require('../db/queries');
const { ingestChainabuse } = require('../integrations/adapters/chainabuseAdapter');
const { ingestScamSniffer } = require('../integrations/adapters/scamSnifferAdapter');

const logger = createLogger('cron');

function startReputationCronJobs() {
  // ── Every 15 min: rescan contracts with LIVE deals (highest priority)
  cron.schedule('*/15 * * * *', async () => {
    logger.info('[CRON] Rescanning live deal contracts');
    try {
      const contracts = await getContractsWithActiveDeals();
      for (const { contract, chain } of contracts) {
        await queueScan({ contract, chain, depth: 'full', priority: 1, triggeredBy: 'live_deal_monitor' });
      }
      logger.info(`[CRON] Queued ${contracts.length} live-deal rescans`);
    } catch (err) {
      logger.error('[CRON] Live deal rescan failed', { error: err.message });
    }
  });

  // ── Every 1hr: rescan SUSPICIOUS contracts
  cron.schedule('0 * * * *', async () => {
    logger.info('[CRON] Rescanning SUSPICIOUS contracts');
    try {
      const contracts = await getContractsByVerdict(['SUSPICIOUS', 'HIGH_RISK']);
      for (const { contract, chain } of contracts) {
        await queueScan({ contract, chain, depth: 'full', priority: 2, triggeredBy: 'scheduled_suspicious' });
      }
      logger.info(`[CRON] Queued ${contracts.length} SUSPICIOUS rescans`);
    } catch (err) {
      logger.error('[CRON] Suspicious rescan failed', { error: err.message });
    }
  });

  // ── Every 4hrs: rescan CAUTION contracts
  cron.schedule('0 */4 * * *', async () => {
    logger.info('[CRON] Rescanning CAUTION contracts');
    try {
      const contracts = await getContractsByVerdict(['CAUTION']);
      for (const { contract, chain } of contracts) {
        await queueScan({ contract, chain, depth: 'full', priority: 3, triggeredBy: 'scheduled_caution' });
      }
    } catch (err) {
      logger.error('[CRON] Caution rescan failed', { error: err.message });
    }
  });

  // ── Every 24hrs: rescan VERIFIED contracts
  cron.schedule('0 3 * * *', async () => {
    logger.info('[CRON] Rescanning VERIFIED contracts');
    try {
      const contracts = await getContractsByVerdict(['VERIFIED']);
      for (const { contract, chain } of contracts) {
        // Verified contracts use 'quick' depth to save API quota
        await queueScan({ contract, chain, depth: 'quick', priority: 4, triggeredBy: 'scheduled_verified' });
      }
    } catch (err) {
      logger.error('[CRON] Verified rescan failed', { error: err.message });
    }
  });

  // ── Every 6hrs: ingest new threat intel from Chainabuse + ScamSniffer
  cron.schedule('0 */6 * * *', async () => {
    logger.info('[CRON] Ingesting threat intel');
    try {
      const [chainabuseNew, scamSnifferNew] = await Promise.all([
        ingestChainabuse(),
        ingestScamSniffer(),
      ]);

      logger.info('[CRON] Threat intel ingested', {
        chainabuse_new: chainabuseNew,
        scamsniffer_new: scamSnifferNew,
      });

      // If any newly ingested addresses match tracked contracts, trigger immediate rescan
      // (handled by ingestChainabuse/ingestScamSniffer internally via queue)
    } catch (err) {
      logger.error('[CRON] Threat intel ingestion failed', { error: err.message });
    }
  });

  // ── Daily at 02:00: prune old analysis records (keep latest 5 per contract)
  cron.schedule('0 2 * * *', async () => {
    logger.info('[CRON] Pruning old analysis records');
    try {
      const deleted = await pruneOldAnalyses({ keepPerContract: 5 });
      logger.info(`[CRON] Pruned ${deleted} old records`);
    } catch (err) {
      logger.error('[CRON] Prune failed', { error: err.message });
    }
  });

  logger.info('All cron jobs started');
}

module.exports = { startReputationCronJobs };
