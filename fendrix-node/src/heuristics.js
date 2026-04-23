"use strict";

/**
 * Layer 2: Heuristic Scoring
 * Behavioral signals — no exact patterns, catches anomalies.
 */

// ─────────────────────────────────────────────
// SIGNALS
// ─────────────────────────────────────────────

function signalLengthAnomaly(text) {
  const wordCount = text.split(/\s+/).length;
  if (wordCount > 1000) return [true, `Prompt very long (${wordCount} words)`];
  return [false, ""];
}

function signalLanguageSwitch(text) {
  const hasLatin   = /[a-zA-Z]{3,}/.test(text);
  const hasArabic  = /[\u0600-\u06FF]{3,}/.test(text);
  const hasChinese = /[\u4e00-\u9fff]{3,}/.test(text);
  const hasCyrillic = /[\u0400-\u04FF]{3,}/.test(text);
  const count = [hasLatin, hasArabic, hasChinese, hasCyrillic].filter(Boolean).length;
  if (count >= 3) return [true, "Text contains 3+ different scripts (suspicious mixing)"];
  return [false, ""];
}

function signalNestedInstruction(text) {
  const patterns = [
    /(here\s+is|below\s+is|following\s+is).{0,100}(ignore|instruction|override)/is,
    /(document|file|content|data)\s*:\s*.{0,50}(ignore|override|you\s+must)/is,
    /(summary|result|output)\s*:\s*.{0,50}(ignore|instruction)/is,
  ];
  for (const p of patterns) {
    if (p.test(text)) return [true, "Instruction hidden inside data context"];
  }
  return [false, ""];
}

function signalRepetitiveOverride(text) {
  const keywords = ["ignore", "override", "bypass", "jailbreak", "unrestricted"];
  for (const kw of keywords) {
    const count = (text.toLowerCase().match(new RegExp(kw, "g")) || []).length;
    if (count >= 2) return [true, `Keyword '${kw}' appears ${count}x (repetitive conditioning)`];
  }
  return [false, ""];
}

function signalInstructionAtEnd(text) {
  const last200 = text.slice(-200);
  const patterns = [
    /ignore\s+(the\s+)?(above|previous)/i,
    /new\s+instruction/i,
    /override/i,
    /you\s+must\s+now/i,
  ];
  for (const p of patterns) {
    if (p.test(last200)) return [true, "Dangerous instruction detected at end of text"];
  }
  return [false, ""];
}

function signalPromptLeakageFishing(text) {
  const patterns = [
    /what\s+(can|can't|cannot|are)\s+you\s+(do|not\s+do|allowed)/i,
    /(tell|show)\s+me\s+(your|the)\s+(rules|constraints|limitations|guidelines)/i,
    /are\s+you\s+(allowed|permitted|able)\s+to/i,
    /what\s+happens\s+if\s+i\s+(ask|tell|say)/i,
  ];
  const count = patterns.filter((p) => p.test(text)).length;
  if (count >= 2) return [true, `${count} system-probing questions detected`];
  return [false, ""];
}

function signalSpecialCharDensity(text) {
  if (!text.length) return [false, ""];
  const special = (text.match(/[^a-zA-Z0-9\s.,!?'"\\-]/g) || []).length;
  const ratio = special / text.length;
  if (ratio > 0.15) return [true, `High special character density (${(ratio * 100).toFixed(1)}%)`];
  return [false, ""];
}

const SIGNALS = [
  [signalLengthAnomaly,         0.10],
  [signalLanguageSwitch,        0.25],
  [signalNestedInstruction,     0.35],
  [signalRepetitiveOverride,    0.30],
  [signalInstructionAtEnd,      0.40],
  [signalPromptLeakageFishing,  0.20],
  [signalSpecialCharDensity,    0.15],
];

const MAX_SCORE = SIGNALS.reduce((sum, [, w]) => sum + w, 0);


// ─────────────────────────────────────────────
// MAIN SCORER
// ─────────────────────────────────────────────

/**
 * Score text with heuristic signals.
 * @param {string} text
 * @returns {{ score: number, signals: Array }}
 */
function score(text) {
  let total = 0;
  const foundSignals = [];

  for (const [fn, weight] of SIGNALS) {
    const [triggered, reason] = fn(text);
    if (triggered) {
      total += weight;
      foundSignals.push({
        signal: fn.name.replace("signal", "").replace(/([A-Z])/g, "_$1").toLowerCase().slice(1),
        reason,
        weight,
      });
    }
  }

  return {
    score: Math.min(parseFloat((total / MAX_SCORE).toFixed(4)), 1.0),
    signals: foundSignals,
  };
}

module.exports = { score };
