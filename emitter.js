// ═══════════════════════════════════════════════════════════
// Webhook Emitter
//
// Fires signed HTTP POSTs to subscriber URLs when trust
// events occur — most critically when a verdict degrades
// (e.g. SUSPICIOUS → SCAM) so live deals can be frozen.
// ═══════════════════════════════════════════════════════════

const crypto = require('crypto');
const axios = require('axios');
const { createLogger } = require('../utils/logger');
const { getWebhookSubscriptions, recordDelivery } = require('../db/queries');

const logger = createLogger('webhooks');

const TIMEOUT_MS = 5000;
const MAX_RETRIES = 3;
const RETRY_DELAYS = [1000, 5000, 15000]; // ms

// ── Event Types ───────────────────────────────────────────
const EVENTS = {
  VERDICT_UPDATED:     'trust.verdict.updated',
  SCAM_DETECTED:       'trust.scam.detected',
  RUG_CONFIRMED:       'trust.rug.confirmed',
  DEAL_BLOCKED:        'deal.auto_blocked',
  SIGNAL_DEGRADED:     'trust.signal.degraded',
};

// ═══════════════════════════════════════════════════════════
// emitVerdictChanged({ contract, chain, previousVerdict, newVerdict, ... })
// ═══════════════════════════════════════════════════════════
async function emitVerdictChanged(data) {
  const eventType = EVENTS.VERDICT_UPDATED;

  const payload = {
    event: eventType,
    contract: data.contract,
    chain: data.chain,
    previous_verdict: data.previousVerdict,
    new_verdict: data.newVerdict,
    previous_score: data.previousScore,
    new_score: data.newScore,
    trigger: data.trigger,
    affected_deals: data.affectedDeals || [],
    action_taken: determineAutoAction(data.newVerdict),
    timestamp: new Date().toISOString(),
  };

  logger.warn('Verdict changed — firing webhooks', {
    contract: data.contract,
    from: data.previousVerdict,
    to: data.newVerdict,
  });

  await fireEvent(eventType, payload);

  // Also fire specific event if it's a scam/rug
  if (data.newVerdict === 'SCAM') {
    await fireEvent(EVENTS.SCAM_DETECTED, { ...payload, event: EVENTS.SCAM_DETECTED });
  }
  if (data.newVerdict === 'RUG_CONFIRMED') {
    await fireEvent(EVENTS.RUG_CONFIRMED, { ...payload, event: EVENTS.RUG_CONFIRMED });
  }
}

// ═══════════════════════════════════════════════════════════
// emitDealBlocked({ dealId, contract, reason })
// ═══════════════════════════════════════════════════════════
async function emitDealBlocked(data) {
  const payload = {
    event: EVENTS.DEAL_BLOCKED,
    deal_id: data.dealId,
    contract: data.contract,
    chain: data.chain,
    reason: data.reason,
    verdict: data.verdict,
    escrow_status: 'frozen',
    timestamp: new Date().toISOString(),
  };

  await fireEvent(EVENTS.DEAL_BLOCKED, payload);
}

// ═══════════════════════════════════════════════════════════
// fireEvent(eventType, payload)
// Fans out to all subscribed URLs for this event
// ═══════════════════════════════════════════════════════════
async function fireEvent(eventType, payload) {
  let subscriptions;
  try {
    subscriptions = await getWebhookSubscriptions(eventType);
  } catch (err) {
    logger.error('Failed to fetch webhook subscriptions', { error: err.message });
    return;
  }

  const tasks = subscriptions.map(sub =>
    deliverWithRetry(sub, payload).catch(err =>
      logger.error('Webhook delivery ultimately failed', {
        subscription_id: sub.id,
        url: sub.url,
        error: err.message,
      })
    )
  );

  await Promise.allSettled(tasks);
}

// ═══════════════════════════════════════════════════════════
// deliverWithRetry(subscription, payload)
// ═══════════════════════════════════════════════════════════
async function deliverWithRetry(subscription, payload, attempt = 0) {
  const signature = signPayload(payload, subscription.secret);
  const body = JSON.stringify(payload);

  try {
    const response = await axios.post(subscription.url, body, {
      timeout: TIMEOUT_MS,
      headers: {
        'Content-Type': 'application/json',
        'X-MintBridge-Signature': signature,
        'X-MintBridge-Event': payload.event,
        'X-MintBridge-Delivery': crypto.randomUUID(),
        'User-Agent': 'MintBridge-TrustEngine/2.4.1',
      },
    });

    await recordDelivery({
      subscriptionId: subscription.id,
      eventType: payload.event,
      payload,
      responseStatus: response.status,
      responseBody: JSON.stringify(response.data).slice(0, 500),
      success: true,
      attemptCount: attempt + 1,
    });

    logger.info('Webhook delivered', {
      url: subscription.url,
      event: payload.event,
      status: response.status,
    });

  } catch (err) {
    const statusCode = err.response?.status;

    await recordDelivery({
      subscriptionId: subscription.id,
      eventType: payload.event,
      payload,
      responseStatus: statusCode || 0,
      responseBody: err.message,
      success: false,
      attemptCount: attempt + 1,
    });

    // Retry with backoff
    if (attempt < MAX_RETRIES - 1) {
      const delay = RETRY_DELAYS[attempt];
      logger.warn(`Webhook delivery failed, retrying in ${delay}ms`, {
        url: subscription.url,
        attempt: attempt + 1,
        status: statusCode,
      });
      await sleep(delay);
      return deliverWithRetry(subscription, payload, attempt + 1);
    }

    throw err;
  }
}

// ─── Helpers ──────────────────────────────────────────────

// HMAC-SHA256 signature so receivers can verify authenticity
function signPayload(payload, secret) {
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(JSON.stringify(payload));
  return 'sha256=' + hmac.digest('hex');
}

function determineAutoAction(verdict) {
  const actions = {
    'SCAM':         'escrow_frozen_and_deal_cancelled',
    'RUG_CONFIRMED':'escrow_frozen_and_deal_cancelled',
    'HIGH_RISK':    'escrow_frozen_pending_review',
    'SUSPICIOUS':   'deal_flagged_for_manual_review',
    'CAUTION':      'deal_warning_sent_to_parties',
  };
  return actions[verdict] || 'no_action';
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

module.exports = { emitVerdictChanged, emitDealBlocked, EVENTS };
