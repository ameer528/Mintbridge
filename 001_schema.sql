-- ═══════════════════════════════════════════════════════════
-- MintBridge Trust Engine — PostgreSQL Schema
-- ═══════════════════════════════════════════════════════════

-- Enable UUID generation
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- for fuzzy text search

-- ─── Enum Types ───────────────────────────────────────────

CREATE TYPE verdict_type AS ENUM (
  'VERIFIED',
  'CAUTION',
  'SUSPICIOUS',
  'HIGH_RISK',
  'SCAM',
  'RUG_CONFIRMED'
);

CREATE TYPE chain_type AS ENUM (
  'ethereum',
  'solana',
  'base',
  'polygon',
  'arbitrum',
  'optimism'
);

CREATE TYPE severity_type AS ENUM (
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO'
);

-- ─── trust_analyses ───────────────────────────────────────
-- Main table: one row per analysis run
CREATE TABLE trust_analyses (
  id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  contract            VARCHAR(66) NOT NULL,         -- 0x... or Solana pubkey
  chain               chain_type NOT NULL,
  trust_score         SMALLINT NOT NULL CHECK (trust_score BETWEEN 0 AND 100),
  verdict             verdict_type NOT NULL,
  deal_allowed        BOOLEAN NOT NULL DEFAULT false,
  max_deal_size_eth   NUMERIC(18, 6),               -- NULL = unlimited
  depth               VARCHAR(10) NOT NULL DEFAULT 'full',

  -- Category scores (0-100 each)
  score_on_chain      SMALLINT,
  score_developer     SMALLINT,
  score_social        SMALLINT,
  score_marketplace   SMALLINT,
  score_holder_dist   SMALLINT,
  score_behavioral    SMALLINT,
  score_liquidity     SMALLINT,
  score_pattern_match SMALLINT,

  -- Full JSON payloads for drill-down
  signals             JSONB NOT NULL DEFAULT '[]',
  flags               JSONB NOT NULL DEFAULT '[]',
  weighted_categories JSONB NOT NULL DEFAULT '{}',
  raw_metadata        JSONB DEFAULT '{}',

  scanned_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for frequent queries
CREATE INDEX idx_analyses_contract_chain ON trust_analyses (contract, chain);
CREATE INDEX idx_analyses_verdict        ON trust_analyses (verdict);
CREATE INDEX idx_analyses_score          ON trust_analyses (trust_score);
CREATE INDEX idx_analyses_scanned_at     ON trust_analyses (scanned_at DESC);
CREATE INDEX idx_analyses_flags_gin      ON trust_analyses USING GIN (flags);

-- ─── trust_flags ──────────────────────────────────────────
-- Denormalized flags for fast querying without JSONB
CREATE TABLE trust_flags (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  analysis_id     UUID NOT NULL REFERENCES trust_analyses(id) ON DELETE CASCADE,
  contract        VARCHAR(66) NOT NULL,
  chain           chain_type NOT NULL,
  signal_id       VARCHAR(64) NOT NULL,
  severity        severity_type NOT NULL,
  title           TEXT NOT NULL,
  description     TEXT,
  signal_score    SMALLINT,
  flagged_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_flags_contract      ON trust_flags (contract, chain);
CREATE INDEX idx_flags_severity      ON trust_flags (severity);
CREATE INDEX idx_flags_signal        ON trust_flags (signal_id);

-- ─── rug_events ───────────────────────────────────────────
-- Confirmed rug pulls, scams, and phishing events
-- This is the core blacklist the 'prior_rugs' signal queries
CREATE TABLE rug_events (
  id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  contract_address    VARCHAR(66),                  -- the NFT contract
  deployer_address    VARCHAR(66) NOT NULL,          -- the rug actor wallet
  chain               chain_type NOT NULL,
  event_type          VARCHAR(32) NOT NULL,          -- 'rug_pull' | 'phishing' | 'scam' | 'honeypot'
  collection_name     VARCHAR(255),
  estimated_loss_eth  NUMERIC(18, 6),
  victim_count        INTEGER,

  -- Evidence chain
  evidence_tx_hashes  TEXT[],                       -- txs that prove the rug
  related_wallets     TEXT[],                       -- co-conspirator wallets
  source              VARCHAR(64),                  -- 'internal' | 'chainabuse' | 'scamsniffer'

  event_date          DATE NOT NULL,
  confirmed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  notes               TEXT,

  -- Fuzzy match for linked wallets
  confirmed           BOOLEAN NOT NULL DEFAULT true
);

CREATE INDEX idx_rug_deployer     ON rug_events (deployer_address);
CREATE INDEX idx_rug_contract     ON rug_events (contract_address);
CREATE INDEX idx_rug_wallets_gin  ON rug_events USING GIN (related_wallets);
CREATE INDEX idx_rug_confirmed    ON rug_events (confirmed);

-- ─── wallet_reputation ────────────────────────────────────
-- Cached wallet analysis results (used by developer signals)
CREATE TABLE wallet_reputation (
  address             VARCHAR(66) PRIMARY KEY,
  chain               chain_type NOT NULL,
  is_mixer_funded     BOOLEAN NOT NULL DEFAULT false,
  mixer_hop_depth     SMALLINT,
  prior_rug_count     SMALLINT NOT NULL DEFAULT 0,
  prior_legit_count   SMALLINT NOT NULL DEFAULT 0,
  wallet_age_days     INTEGER,
  first_tx_date       DATE,
  total_contracts_deployed INTEGER NOT NULL DEFAULT 0,
  abandoned_contracts INTEGER NOT NULL DEFAULT 0,
  risk_score          SMALLINT,
  computed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_wallet_risk ON wallet_reputation (risk_score);

-- ─── collection_snapshots ─────────────────────────────────
-- Time-series floor price / holder snapshots for trend analysis
CREATE TABLE collection_snapshots (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  contract        VARCHAR(66) NOT NULL,
  chain           chain_type NOT NULL,
  snapshot_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  -- Floor / Volume
  floor_price_eth NUMERIC(18, 6),
  floor_depth_eth NUMERIC(18, 6),      -- total ETH in bids within 10% of floor
  volume_24h_eth  NUMERIC(18, 6),
  volume_7d_eth   NUMERIC(18, 6),
  wash_trade_pct  SMALLINT,

  -- Holders
  total_holders   INTEGER,
  unique_holders  INTEGER,
  top3_pct        SMALLINT,            -- % held by top 3 wallets
  top10_pct       SMALLINT,

  -- Social
  twitter_followers INTEGER,
  discord_members   INTEGER
);

CREATE INDEX idx_snapshots_contract ON collection_snapshots (contract, chain, snapshot_at DESC);

-- ─── bytecode_signatures ──────────────────────────────────
-- Admin-managed database of known malicious bytecode patterns
CREATE TABLE bytecode_signatures (
  id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name                VARCHAR(128) NOT NULL,
  category            VARCHAR(32) NOT NULL,         -- 'DRAINER' | 'RUG_PREP' | 'PHISHING'
  selectors           TEXT[] NOT NULL,
  struct_hashes       TEXT[] NOT NULL,
  confidence_threshold NUMERIC(3,2) NOT NULL DEFAULT 0.85,
  detection_count     INTEGER NOT NULL DEFAULT 0,   -- how many contracts matched
  added_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  added_by            VARCHAR(128),
  notes               TEXT
);

-- ─── api_keys ─────────────────────────────────────────────
CREATE TABLE api_keys (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  key_hash    VARCHAR(128) UNIQUE NOT NULL,          -- bcrypt hash
  label       VARCHAR(128),
  role        VARCHAR(32) NOT NULL DEFAULT 'read',   -- 'read' | 'write' | 'admin'
  owner_id    UUID,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used   TIMESTAMPTZ,
  revoked     BOOLEAN NOT NULL DEFAULT false,
  rate_limit  INTEGER NOT NULL DEFAULT 100           -- requests per hour
);

-- ─── webhook_subscriptions ────────────────────────────────
CREATE TABLE webhook_subscriptions (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  url         TEXT NOT NULL,
  events      TEXT[] NOT NULL,                       -- ['trust.verdict.updated', ...]
  secret      VARCHAR(128) NOT NULL,
  owner_id    UUID,
  active      BOOLEAN NOT NULL DEFAULT true,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_fired  TIMESTAMPTZ,
  failure_count INTEGER NOT NULL DEFAULT 0
);

-- ─── webhook_deliveries ───────────────────────────────────
CREATE TABLE webhook_deliveries (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  subscription_id UUID NOT NULL REFERENCES webhook_subscriptions(id),
  event_type      VARCHAR(64) NOT NULL,
  payload         JSONB NOT NULL,
  response_status INTEGER,
  response_body   TEXT,
  delivered_at    TIMESTAMPTZ,
  attempt_count   SMALLINT NOT NULL DEFAULT 1,
  success         BOOLEAN NOT NULL DEFAULT false
);

-- ─── deal_blocks ──────────────────────────────────────────
-- Tracks which deals were auto-blocked due to verdict changes
CREATE TABLE deal_blocks (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  deal_id         VARCHAR(32) NOT NULL,
  contract        VARCHAR(66) NOT NULL,
  chain           chain_type NOT NULL,
  block_reason    TEXT NOT NULL,
  previous_verdict verdict_type,
  new_verdict     verdict_type NOT NULL,
  trigger         VARCHAR(64),
  escrow_frozen   BOOLEAN NOT NULL DEFAULT false,
  blocked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at     TIMESTAMPTZ,
  resolution_note TEXT
);

CREATE INDEX idx_deal_blocks_deal ON deal_blocks (deal_id);
CREATE INDEX idx_deal_blocks_contract ON deal_blocks (contract, chain);

-- ─── Views ────────────────────────────────────────────────

-- Latest analysis per contract
CREATE VIEW latest_trust_scores AS
SELECT DISTINCT ON (contract, chain)
  contract,
  chain,
  trust_score,
  verdict,
  deal_allowed,
  max_deal_size_eth,
  flags,
  scanned_at
FROM trust_analyses
ORDER BY contract, chain, scanned_at DESC;

-- High-risk contracts (score < 30)
CREATE VIEW high_risk_contracts AS
SELECT contract, chain, trust_score, verdict, scanned_at
FROM latest_trust_scores
WHERE trust_score < 30
ORDER BY trust_score ASC;

-- ─── Functions ────────────────────────────────────────────

-- Auto-update deal_blocks when verdict degrades
CREATE OR REPLACE FUNCTION check_verdict_degradation()
RETURNS TRIGGER AS $$
DECLARE
  prev_verdict verdict_type;
BEGIN
  SELECT verdict INTO prev_verdict
  FROM trust_analyses
  WHERE contract = NEW.contract AND chain = NEW.chain
  ORDER BY scanned_at DESC
  LIMIT 1 OFFSET 1; -- second most recent = previous

  -- If verdict degraded to SCAM or HIGH_RISK, insert a deal block record
  IF prev_verdict IS NOT NULL
    AND NEW.verdict IN ('SCAM', 'HIGH_RISK', 'RUG_CONFIRMED')
    AND prev_verdict NOT IN ('SCAM', 'HIGH_RISK', 'RUG_CONFIRMED')
  THEN
    INSERT INTO deal_blocks (deal_id, contract, chain, block_reason, previous_verdict, new_verdict, escrow_frozen)
    VALUES ('AUTO', NEW.contract, NEW.chain,
            'Verdict degraded to ' || NEW.verdict::text,
            prev_verdict, NEW.verdict, true);
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_verdict_degradation
AFTER INSERT ON trust_analyses
FOR EACH ROW
EXECUTE FUNCTION check_verdict_degradation();
