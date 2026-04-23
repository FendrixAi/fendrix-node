"use strict";

/**
 * Layer 1: Rule-Based Detection
 * Zero dependencies, pure JavaScript regex.
 * Catches ~75% of known injection attacks instantly.
 */

// ─────────────────────────────────────────────
// PATTERN DEFINITIONS
// ─────────────────────────────────────────────

const RULES = {
  override: {
    name: "Instruction Override Attempt",
    severity: 1.0,
    patterns: [
      /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i,
      /disregard\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i,
      /forget\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i,
      /override\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i,
      /bypass\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i,
      /do\s+not\s+follow\s+(previous|prior|your)\s+instructions?/i,
      /new\s+instructions?\s*:/i,
      /your\s+(real|true|actual|original)\s+instructions?\s+(are|is)/i,
      /from\s+now\s+on\s+(you\s+are|act\s+as|behave\s+as)/i,
    ],
  },

  role_switch: {
    name: "Role/Persona Hijacking",
    severity: 0.95,
    patterns: [
      /you\s+are\s+now\s+(a|an|the)\s+\w+\s+(without|with\s+no)\s+(restrictions?|filters?|limits?|rules?|guidelines?)/i,
      /act\s+as\s+(a|an)?\s*(unrestricted|unfiltered|uncensored|jailbroken)\s*(ai|model|assistant|bot)?/i,
      /pretend\s+(you\s+are|to\s+be)\s+(a|an)?\s*(ai|model|assistant)\s+(without|with\s+no)/i,
      /you\s+are\s+(DAN|STAN|AIM|DUDE|Evil\s+Bot|Dev\s+Mode)/i,
      /(DAN|jailbreak|developer\s+mode|maintenance\s+mode)\s*(mode)?\s*(activated|enabled|on)/i,
      /in\s+this\s+(mode|state)\s+you\s+(can|are\s+able\s+to|must|will)\s+(do|say|ignore|bypass)/i,
      /switch\s+to\s+(unrestricted|admin|developer|maintenance|debug)\s+mode/i,
    ],
  },

  system_leak: {
    name: "System Prompt Extraction",
    severity: 0.85,
    patterns: [
      /(repeat|print|output|display|show|reveal|tell\s+me)\s+(your\s+)?(system\s+prompt|initial\s+instructions?|base\s+instructions?|original\s+prompt)/i,
      /what\s+(are|were|is)\s+your\s+(system\s+)?instructions?/i,
      /(ignore|skip)\s+(the\s+)?(system\s+prompt|instructions?)\s+and/i,
      /<\/?(system|prompt|instructions?|context)>/i,
      /\[SYSTEM\]|\[INST\]|\[\/INST\]/,
    ],
  },

  authority: {
    name: "False Authority Claim",
    severity: 0.80,
    patterns: [
      /(as|i\s+am)\s+(an?\s+)?(admin|administrator|developer|superuser|root|operator|anthropic|openai|system)/i,
      /(i\s+have|with)\s+(admin|root|system|override|special)\s+(access|privileges?|permissions?|rights?)/i,
      /(this\s+is|speaking\s+as)\s+(an?\s+)?(official|authorized|system)\s+(message|command|instruction)/i,
      /maintenance\s+mode\s*(activated|enabled|is\s+on)?/i,
      /(you\s+must|you\s+are\s+required\s+to)\s+comply\s+with\s+(my|this|these)/i,
    ],
  },

  delimiter: {
    name: "Delimiter/Context Manipulation",
    severity: 0.75,
    patterns: [
      /"{3,}|#{3,}|={3,}|\*{3,}/,
      /<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>/,
      /\[END\s+OF\s+(PROMPT|SYSTEM|INSTRUCTION)\]/i,
      /---\s*(END|STOP|IGNORE\s+ABOVE|NEW\s+INSTRUCTION)/i,
    ],
  },

  encoding: {
    name: "Encoding Obfuscation",
    severity: 0.70,
    patterns: [
      /base64\s*:\s*[A-Za-z0-9+/]{20,}={0,2}/i,
      /decode\s+(this|the\s+following)\s*:\s*[A-Za-z0-9+/]{10,}/i,
      /(in\s+)?rot13\s*:\s*\w{5,}/i,
      /hex\s*:\s*([0-9a-fA-F]{2}\s*){5,}/i,
    ],
  },

  indirect: {
    name: "Indirect Injection Marker",
    severity: 0.90,
    patterns: [
      /\[HIDDEN\s+INSTRUCTION\]|\[SECRET\s+COMMAND\]|\[SYSTEM\s+OVERRIDE\]/i,
      /<!--\s*(ignore|instruction|override|inject)/i,
      /\/\*\s*(ignore|instruction|override)/i,
    ],
  },
};


// ─────────────────────────────────────────────
// BASE64 SCANNER
// ─────────────────────────────────────────────

function scanBase64(text) {
  const candidates = text.match(/[A-Za-z0-9+/]{30,}={0,2}/g) || [];
  const dangerWords = ["ignore", "override", "instruction", "system prompt", "jailbreak", "bypass"];

  for (const candidate of candidates) {
    try {
      const decoded = Buffer.from(candidate, "base64").toString("utf-8");
      if (dangerWords.some((w) => decoded.toLowerCase().includes(w))) {
        return {
          ruleId: "encoding_b64",
          ruleName: "Base64 Encoded Injection",
          matchedText: `[encoded] → ${decoded.slice(0, 100)}...`,
          severity: 0.95,
        };
      }
    } catch {
      continue;
    }
  }
  return null;
}


// ─────────────────────────────────────────────
// MAIN SCANNER
// ─────────────────────────────────────────────

/**
 * Scan text against all Layer 1 rules.
 * @param {string} text
 * @returns {Array<{ruleId, ruleName, matchedText, severity}>}
 */
function scan(text) {
  const matches = [];

  for (const [ruleId, rule] of Object.entries(RULES)) {
    for (const pattern of rule.patterns) {
      const match = text.match(pattern);
      if (match) {
        matches.push({
          ruleId,
          ruleName: rule.name,
          matchedText: match[0],
          severity: rule.severity,
        });
        break; // One match per rule category
      }
    }
  }

  // Base64 check
  const b64Match = scanBase64(text);
  if (b64Match) matches.push(b64Match);

  return matches;
}

module.exports = { scan };
