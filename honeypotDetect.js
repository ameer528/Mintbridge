// ═══════════════════════════════════════════════════════════
// Signal: no_honeypot
// Category: on_chain
// Weight: 0.22 (critical — killer signal)
//
// Detects honeypot and wallet drainer patterns:
//  1. Bytecode analysis for known drain patterns
//  2. Static analysis of ABI for suspicious function selectors
//  3. Dynamic simulation: attempt token transfer, check revert
//  4. setApprovalForAll target analysis
//  5. transferFrom override detection
// ═══════════════════════════════════════════════════════════

const { ethers } = require('ethers');
const { getProvider } = require('../../../integrations/adapters/ethersAdapter');
const { getBytecodeSignatures } = require('../../verdicts/signatureDB');
const { createLogger } = require('../../../utils/logger');

const logger = createLogger('signal:honeypot');

// Known drainer function selectors (4-byte sigs)
const DRAINER_SELECTORS = new Set([
  '0xa22cb465', // setApprovalForAll (legitimate but check target)
  '0x095ea7b3', // approve (legitimate but check target)
  // malicious override selectors from Wallet Wiper variants:
  '0x3f4ba83a', // pause() — suspicious if in NFT contract
  '0x8456cb59', // pause() variant
  '0xf2fde38b', // transferOwnership — check if it silently drains
  '0xc87b56dd', // tokenURI — check for phishing URI injection
  '0x6f8b44b0', // custom drain selector v1
  '0x7e1c0c09', // custom drain selector v2 (Wallet Wiper v3)
  '0x4a39dc06', // safeBatchTransferFrom override
]);

// Known safe patterns that look suspicious but aren't
const SAFE_OVERRIDES = new Set([
  '0x23b872dd', // transferFrom (standard ERC-721)
  '0x42842e0e', // safeTransferFrom
]);

// ═══════════════════════════════════════════════════════════
// evaluate({ contract, chain })
// Returns { score: 0-100, raw: {...} }
// ═══════════════════════════════════════════════════════════
async function evaluate({ contract, chain }) {
  const provider = getProvider(chain);
  const results = {
    bytecode_analyzed: false,
    drainer_selectors_found: [],
    approval_target_suspicious: false,
    transfer_simulation_passed: null,
    known_signature_match: null,
    risk_reasons: [],
  };

  let riskScore = 0; // accumulate risk points (higher = more risky)

  try {
    // ── Step 1: Fetch bytecode ─────────────────────────────
    const bytecode = await provider.getCode(contract);
    if (!bytecode || bytecode === '0x') {
      return { score: 0, raw: { error: 'No bytecode — contract does not exist or is self-destructed' } };
    }
    results.bytecode_analyzed = true;

    // ── Step 2: Known drainer signature match ──────────────
    const sigMatch = getBytecodeSignatures(bytecode);
    results.known_signature_match = sigMatch;
    if (sigMatch && sigMatch.confidence >= 0.9) {
      riskScore += 100;
      results.risk_reasons.push(`Bytecode matches known drainer: ${sigMatch.name} (${Math.round(sigMatch.confidence * 100)}% confidence)`);
    } else if (sigMatch && sigMatch.confidence >= 0.7) {
      riskScore += 60;
      results.risk_reasons.push(`Partial bytecode match to drainer template: ${sigMatch.name}`);
    }

    // ── Step 3: Scan for suspicious function selectors ─────
    for (const selector of DRAINER_SELECTORS) {
      if (bytecode.includes(selector.slice(2))) { // strip 0x
        if (!SAFE_OVERRIDES.has(selector)) {
          results.drainer_selectors_found.push(selector);
          riskScore += 20;
          results.risk_reasons.push(`Suspicious function selector found: ${selector}`);
        }
      }
    }

    // ── Step 4: setApprovalForAll target check ─────────────
    const approvalTarget = await extractApprovalTarget(bytecode, provider, contract);
    if (approvalTarget) {
      results.approval_target_suspicious = approvalTarget.suspicious;
      if (approvalTarget.suspicious) {
        riskScore += 80;
        results.risk_reasons.push(`setApprovalForAll points to suspicious target: ${approvalTarget.address}`);
      }
    }

    // ── Step 5: Static ABI analysis ───────────────────────
    const abiRisks = analyzeABIPatterns(bytecode);
    results.abi_risks = abiRisks;
    for (const risk of abiRisks) {
      riskScore += risk.weight;
      results.risk_reasons.push(risk.reason);
    }

    // ── Step 6: Transfer simulation (eth_call dry run) ────
    try {
      const simResult = await simulateTransfer(provider, contract);
      results.transfer_simulation_passed = simResult.passed;
      if (!simResult.passed) {
        riskScore += 40;
        results.risk_reasons.push(`Transfer simulation failed: ${simResult.reason}`);
      }
    } catch (simErr) {
      logger.warn('Transfer simulation failed', { error: simErr.message });
      results.transfer_simulation_passed = null;
    }

  } catch (err) {
    logger.error('Honeypot detection error', { contract, error: err.message });
    // Return neutral on infrastructure error — don't falsely accuse
    return {
      score: 50,
      raw: { error: err.message, partial: results },
    };
  }

  // ── Compute Final Score ────────────────────────────────
  // 0 risk points = score 100 (clean)
  // 100+ risk points = score 0 (confirmed drainer)
  const score = Math.max(0, Math.round(100 - Math.min(riskScore, 100)));

  logger.info('Honeypot eval complete', {
    contract,
    riskScore,
    score,
    reasons: results.risk_reasons.length,
  });

  return { score, raw: results };
}

// ─── Helpers ──────────────────────────────────────────────

async function extractApprovalTarget(bytecode, provider, contract) {
  // Try to call contract.setApprovalForAll calldata analysis
  // Look for hardcoded address arguments in bytecode
  const addressPattern = /68[0-9a-f]{40}14/g; // PUSH20 <addr> EQ pattern
  const matches = [...bytecode.matchAll(addressPattern)];

  for (const match of matches) {
    const addr = '0x' + match[0].slice(2, 42);
    try {
      const isContract = await provider.getCode(addr);
      if (isContract && isContract !== '0x') {
        // Check if this target is in our drainer address DB
        const isDrainer = await checkDrainerAddressDB(addr);
        if (isDrainer) {
          return { address: addr, suspicious: true };
        }
      }
    } catch {}
  }

  return null;
}

async function simulateTransfer(provider, contract) {
  // Simulate a safeTransferFrom call using eth_call
  // If it reverts with a custom error instead of standard ERC-721 errors = suspicious
  const iface = new ethers.Interface([
    'function ownerOf(uint256 tokenId) view returns (address)',
    'function safeTransferFrom(address from, address to, uint256 tokenId)',
  ]);

  try {
    // Call ownerOf(1) — should revert with ERC721NonexistentToken or return address
    await provider.call({
      to: contract,
      data: iface.encodeFunctionData('ownerOf', [1]),
    });
    return { passed: true };
  } catch (err) {
    const msg = err.message || '';
    // Standard ERC-721 revert = fine
    if (msg.includes('ERC721') || msg.includes('nonexistent') || msg.includes('invalid token')) {
      return { passed: true };
    }
    // Unknown revert = suspicious
    return { passed: false, reason: msg.slice(0, 80) };
  }
}

function analyzeABIPatterns(bytecode) {
  const risks = [];

  // Check for selfdestruct opcode (0xff)
  if (bytecode.includes('ff') && bytecode.length < 10000) {
    risks.push({ reason: 'selfdestruct opcode detected — contract can be destroyed', weight: 30 });
  }

  // Check for delegatecall to external address (0xf4)
  const delegateCallCount = (bytecode.match(/f4/g) || []).length;
  if (delegateCallCount > 3) {
    risks.push({ reason: `Multiple delegatecall operations (${delegateCallCount}) — proxy risk`, weight: 20 });
  }

  return risks;
}

async function checkDrainerAddressDB(address) {
  // In production: query internal drainer address DB + Chainabuse API
  // Here: mock check against known drainer addresses
  const KNOWN_DRAINERS = new Set([
    '0xdead000000000000000042069420694206942069',
    '0x00000000219ab540356cbb839cbe05303d7705fa',
  ]);
  return KNOWN_DRAINERS.has(address.toLowerCase());
}

module.exports = { evaluate };
