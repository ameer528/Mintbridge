# MintBridge Trust Engine

**Version:** 2.4.1  
**Purpose:** 40-signal NFT trust scoring system — detects rugs, scams, honeypots, and phishing before deals are funded.

---

## Architecture

```
                         ┌─────────────────────────────┐
                         │         API Layer            │
                         │  POST /v1/trust/analyze      │
                         │  GET  /v1/trust/score/:addr  │
                         │  POST /v1/trust/batch        │
                         └──────────────┬──────────────┘
                                        │
                         ┌──────────────▼──────────────┐
                         │      Analysis Pipeline       │
                         │    pipeline.js               │
                         │  - Check cache (Redis)       │
                         │  - Run 40 signal evaluators  │
                         │  - Compute category scores   │
                         │  - Generate verdict + flags  │
                         │  - Persist to PostgreSQL     │
                         │  - Emit webhooks if changed  │
                         └──────────────┬──────────────┘
                                        │
           ┌────────────────────────────┼────────────────────────────┐
           │                            │                            │
 ┌─────────▼──────────┐    ┌────────────▼──────────┐   ┌────────────▼──────────┐
 │   On-Chain (25%)   │    │   Developer (20%)      │   │    Social (15%)       │
 │ - contract_verified│    │ - deployer_wallet_age  │   │ - twitter_age         │
 │ - no_honeypot ⚠    │    │ - no_prior_rugs ⚠      │   │ - follower_quality    │
 │ - no_proxy_pattern │    │ - no_mixer_funding     │   │ - team_doxxed         │
 │ - dev_premint_pct  │    │ - dev_sell_velocity    │   │ - discord_quality     │
 │ - no_blacklist_fn  │    │ - prior_legit_projects │   │ - website_age         │
 └────────────────────┘    └───────────────────────┘   └───────────────────────┘
           │                            │                            │
 ┌─────────▼──────────┐    ┌────────────▼──────────┐   ┌────────────▼──────────┐
 │  Marketplace (15%) │    │  Holder Dist (10%)     │   │  Behavioral (8%)      │
 │ - opensea_verified │    │ - top3_concentration   │   │ - no_impersonation ⚠  │
 │ - no_wash_trading  │    │ - top10_concentration  │   │ - no_drainer_pattern⚠ │
 │ - floor_trend      │    │ - unique_holder_ratio  │   │ - no_phishing_url ⚠   │
 │ - volume_authen.   │    │ - holder_growth_organic│   │ - metadata_integrity  │
 └────────────────────┘    └───────────────────────┘   └───────────────────────┘
           │                            │                            │
 ┌─────────▼──────────┐    ┌────────────▼──────────┐
 │  Liquidity (4%)    │    │  Pattern Match (3%)    │
 │ - floor_depth_eth  │    │ - bytecode_no_known_rug│
 │ - bid_side_depth   │    │ - chainabuse_clean     │
 │ - floor_stability  │    │ - scamsniffer_clean    │
 └────────────────────┘    └───────────────────────┘

⚠ = Killer signal: if score = 0, final score capped at 15
```

---

## Verdict System

| Score | Verdict      | Deal Status         | Rescan Interval |
|-------|-------------|---------------------|-----------------|
| 75–100 | VERIFIED   | ✅ Unlimited cap    | Every 24hrs     |
| 55–74  | CAUTION    | ⚠ 2.0 ETH cap       | Every 4hrs      |
| 30–54  | SUSPICIOUS | ⚠ 0.5 ETH cap       | Every 1hr       |
| 15–29  | HIGH_RISK  | ❌ Blocked           | Every 15min     |
| 0–14   | SCAM       | ❌ Blocked + frozen  | Real-time watch |

---

## Killer Signals

These signals **override the scoring model** if they fire at zero.  
A single confirmed killer caps the final trust score at **max 15**.

| Signal ID            | Trigger                                      | Category    |
|----------------------|----------------------------------------------|-------------|
| `no_honeypot`        | Bytecode contains drain/honeypot functions   | on_chain    |
| `no_prior_rugs`      | Deployer linked to confirmed rug wallet      | developer   |
| `no_impersonation`   | Collection name/symbol clones known project  | behavioral  |
| `no_drainer_pattern` | Bytecode matches Wallet Wiper v1/v2/v3       | behavioral  |
| `no_phishing_url`    | Metadata links to Google Safe Browsing hit   | behavioral  |
| `bytecode_no_known_rug` | 90%+ signature match to rug template      | pattern_match|

---

## API Reference

### POST /api/v1/trust/analyze
```json
{
  "contract": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
  "chain": "ethereum",
  "depth": "full",
  "force_refresh": false
}
```

**Depth modes:**
- `quick` — on_chain + behavioral + pattern_match only (~3s)
- `full` — all 8 categories (~15s)
- `deep` — full + extended retries (~30s)

### GET /api/v1/trust/score/:chain/:contract
Fast cached lookup. Returns 202 + triggers background scan if not cached.

### POST /api/v1/trust/batch
Analyze up to 10 contracts in one request. Uses `quick` depth by default.

---

## Webhook Events

Subscribe via `POST /api/v1/webhooks/subscribe`.

| Event                     | Fires when                                      |
|---------------------------|--------------------------------------------------|
| `trust.verdict.updated`   | Any verdict change (up or down)                  |
| `trust.scam.detected`     | New SCAM verdict                                 |
| `trust.rug.confirmed`     | New RUG_CONFIRMED verdict                        |
| `deal.auto_blocked`       | A live deal was automatically frozen             |

Payloads are signed with `X-MintBridge-Signature: sha256=<hmac>`.

---

## Environment Variables

```
# Database
DATABASE_URL=postgresql://user:pass@localhost:5432/mintbridge_trust

# Redis
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=

# Chain RPC Endpoints
ETH_RPC_URL=https://eth.llamarpc.com
BASE_RPC_URL=https://mainnet.base.org
POLYGON_RPC_URL=https://polygon-rpc.com

# Explorer API Keys
ETHERSCAN_KEY=
BASESCAN_KEY=
POLYGONSCAN_KEY=
ARBISCAN_KEY=
OPTIMISM_KEY=

# External Trust APIs
OPENSEA_API_KEY=
CHAINABUSE_API_KEY=
SCAMSNIFFER_API_KEY=

# App
PORT=3001
API_MASTER_KEY=
```

---

## Database Tables

| Table                  | Purpose                                          |
|------------------------|--------------------------------------------------|
| `trust_analyses`       | Every analysis run with full signal data         |
| `trust_flags`          | Denormalized flags for fast querying             |
| `rug_events`           | Confirmed rug/scam blacklist (the core DB)       |
| `wallet_reputation`    | Cached developer wallet analysis                 |
| `collection_snapshots` | Time-series floor/holder data for trend signals  |
| `bytecode_signatures`  | Known malicious bytecode fingerprints            |
| `webhook_subscriptions`| Registered webhook endpoints                     |
| `deal_blocks`          | Auto-blocked deals with reason trail             |

---

## Monitoring Schedule

```
Every 15 min  →  Rescan all contracts with LIVE DEALS
Every  1 hr   →  Rescan SUSPICIOUS / HIGH_RISK contracts
Every  4 hrs  →  Rescan CAUTION contracts  
Every 24 hrs  →  Rescan VERIFIED contracts (quick depth)
Every  6 hrs  →  Ingest Chainabuse + ScamSniffer threat feed
Daily  02:00  →  Prune old analysis records (keep 5 per contract)
```
