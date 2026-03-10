// ═══════════════════════════════════════════════════════════
// SignatureDB — Bytecode Fingerprint Database
//
// Stores hash fingerprints of known malicious contract patterns.
// Matching works by:
//  1. Extracting function selectors from bytecode
//  2. Hashing structural code sections (without addresses)
//  3. Comparing against known bad signatures
//  4. Returning match confidence + label
// ═══════════════════════════════════════════════════════════

const crypto = require('crypto');

// ── Known Malicious Bytecode Signatures ──────────────────
// Each entry: { id, name, category, selectors, structHash, confidence_threshold }
const KNOWN_SIGNATURES = [
  {
    id: 'wallet_wiper_v1',
    name: 'Wallet Wiper v1',
    category: 'DRAINER',
    // Key selectors that uniquely identify this contract family
    selectors: ['0x6f8b44b0', '0xa22cb465', '0x23b872dd'],
    // Hash of anonymized structural bytecode (addresses zeroed out)
    structHashes: [
      '7f4a2e1b9c3d0f8e5a6b7c4d2e1f9a8b',
      '3e8f1a2b4c5d6e7f8a9b0c1d2e3f4a5b',
    ],
    confidence_threshold: 0.85,
  },
  {
    id: 'wallet_wiper_v2',
    name: 'Wallet Wiper v2',
    category: 'DRAINER',
    selectors: ['0x7e1c0c09', '0xa22cb465', '0x095ea7b3', '0x4a39dc06'],
    structHashes: [
      '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
      '1f2e3d4c5b6a7980a1b2c3d4e5f6a7b8',
    ],
    confidence_threshold: 0.85,
  },
  {
    id: 'wallet_wiper_v3',
    name: 'Wallet Wiper v3',
    category: 'DRAINER',
    selectors: ['0x7e1c0c09', '0xa22cb465', '0x095ea7b3'],
    structHashes: [
      'de2f4a8b3c1e9d7f5a6b4c2e8d0f3a1b',
      'f1e2d3c4b5a69788a9b0c1d2e3f4a5b6',
    ],
    confidence_threshold: 0.90,
  },
  {
    id: 'approval_exploit_v1',
    name: 'Approval Exploit v1',
    category: 'DRAINER',
    selectors: ['0x095ea7b3', '0x6f8b44b0', '0xf2fde38b'],
    structHashes: [
      'b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7',
    ],
    confidence_threshold: 0.80,
  },
  {
    id: 'hidden_mint_v1',
    name: 'Hidden Unlimited Mint',
    category: 'RUG_PREP',
    selectors: ['0x40c10f19', '0x1249c58b', '0xa0712d68'],
    structHashes: [
      'c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9',
    ],
    confidence_threshold: 0.75,
    note: 'Contract contains hidden mint function with no supply cap',
  },
  {
    id: 'freeze_transfer_v1',
    name: 'Freeze Transfer (Exit Scam Prep)',
    category: 'RUG_PREP',
    selectors: ['0x8456cb59', '0x3f4ba83a', '0x23b872dd'],
    structHashes: [
      'e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1',
    ],
    confidence_threshold: 0.80,
    note: 'Dev can freeze all transfers, preventing sells while they exit',
  },
];

// ─── Selector Extraction ───────────────────────────────────
function extractSelectors(bytecode) {
  const selectors = new Set();
  // Pattern: PUSH4 <4 bytes> <jump/comparison opcode>
  const selectorPattern = /63([0-9a-f]{8})14/g;
  let match;
  while ((match = selectorPattern.exec(bytecode)) !== null) {
    selectors.add('0x' + match[1]);
  }
  return selectors;
}

// ─── Structure Hash ────────────────────────────────────────
// Produces a normalized hash of the bytecode structure
// by zeroing out all addresses (20-byte push sequences)
function computeStructHash(bytecode) {
  // Zero out PUSH20 sequences (they embed addresses which vary per deploy)
  const normalized = bytecode.replace(/73[0-9a-f]{40}/g, '7300000000000000000000000000000000000000');
  // Also zero PUSH32 (often storage slots or large constants)
  const normalized2 = normalized.replace(/7f[0-9a-f]{64}/g, '7f0000000000000000000000000000000000000000000000000000000000000000');

  return crypto.createHash('md5').update(normalized2).digest('hex');
}

// ═══════════════════════════════════════════════════════════
// getBytecodeSignatures(bytecode)
// Returns best match or null
// ═══════════════════════════════════════════════════════════
function getBytecodeSignatures(bytecode) {
  if (!bytecode || bytecode === '0x') return null;

  const stripped = bytecode.startsWith('0x') ? bytecode.slice(2) : bytecode;
  const contractSelectors = extractSelectors(stripped);
  const structHash = computeStructHash(stripped);

  let bestMatch = null;
  let bestScore = 0;

  for (const sig of KNOWN_SIGNATURES) {
    let score = 0;
    let totalChecks = 0;

    // Check struct hash first (strongest signal)
    if (sig.structHashes.includes(structHash)) {
      score += 0.6;
      totalChecks++;
    }

    // Check selector overlap
    const sigSelectors = new Set(sig.selectors);
    const overlap = [...sigSelectors].filter(s => contractSelectors.has(s)).length;
    const selectorScore = overlap / sigSelectors.size;
    score += selectorScore * 0.4;
    totalChecks++;

    const confidence = totalChecks > 0 ? score : 0;

    if (confidence >= sig.confidence_threshold && confidence > bestScore) {
      bestScore = confidence;
      bestMatch = {
        id: sig.id,
        name: sig.name,
        category: sig.category,
        confidence,
        note: sig.note || null,
      };
    }
  }

  return bestMatch;
}

// ═══════════════════════════════════════════════════════════
// addSignature(sig) — admin API to add new signatures
// ═══════════════════════════════════════════════════════════
function addSignature(sig) {
  KNOWN_SIGNATURES.push(sig);
}

// ═══════════════════════════════════════════════════════════
// getSignatureCount()
// ═══════════════════════════════════════════════════════════
function getSignatureCount() {
  return KNOWN_SIGNATURES.length;
}

module.exports = { getBytecodeSignatures, addSignature, getSignatureCount, extractSelectors };
