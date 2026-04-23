"use strict";

const rules      = require("./rules");
const heuristics = require("./heuristics");

/**
 * @typedef {Object} DetectorConfig
 * @property {number} [ruleSeverityThreshold=0.70]
 * @property {number} [heuristicHighThreshold=0.35]
 * @property {number} [heuristicGrayMin=0.20]
 * @property {number} [heuristicGrayMax=0.35]
 * @property {boolean} [useLlmJudge=false]
 * @property {string}  [apiBaseUrl]         - Fendrix API URL for LLM judge
 */

/**
 * @typedef {Object} DetectionResult
 * @property {string}  label           - "safe" | "suspicious" | "injected"
 * @property {number}  score           - 0.0–1.0
 * @property {string}  reason
 * @property {number}  layerTriggered  - 0, 1, 2, or 3
 * @property {boolean} isThreat
 * @property {Array}   ruleMatches
 * @property {number}  heuristicScore
 * @property {Array}   heuristicSignals
 * @property {Object|null} llmVerdict
 * @property {number}  latencyMs
 */

class PromptShield {
  /**
   * @param {DetectorConfig} [config]
   */
  constructor(config = {}) {
    this.config = {
      ruleSeverityThreshold:  config.ruleSeverityThreshold  ?? 0.70,
      heuristicHighThreshold: config.heuristicHighThreshold ?? 0.35,
      heuristicGrayMin:       config.heuristicGrayMin       ?? 0.20,
      heuristicGrayMax:       config.heuristicGrayMax       ?? 0.35,
      useLlmJudge:            config.useLlmJudge            ?? false,
      apiBaseUrl:             config.apiBaseUrl              ?? "http://localhost:8000",
    };
  }

  /**
   * Scan a prompt through 3-layer detection.
   * @param {string} text
   * @returns {Promise<DetectionResult>}
   */
  async scan(text) {
    const t0 = performance.now();

    if (!text || !text.trim()) {
      return this._result("safe", 0, "Empty input", 0, [], 0, [], null, t0);
    }

    // ── LAYER 1: Rule-Based ──────────────────
    const ruleMatches = rules.scan(text);

    if (ruleMatches.length > 0) {
      const top = ruleMatches.reduce((a, b) => a.severity > b.severity ? a : b);
      if (top.severity >= this.config.ruleSeverityThreshold) {
        return this._result(
          "injected",
          top.severity,
          `[Layer 1] ${top.ruleName}: '${top.matchedText}'`,
          1, ruleMatches, 0, [], null, t0
        );
      }
    }

    // ── LAYER 2: Heuristic ───────────────────
    const h = heuristics.score(text);

    if (h.score >= this.config.heuristicHighThreshold) {
      const top = h.signals[0] || {};
      return this._result(
        "suspicious",
        h.score,
        `[Layer 2] Heuristic score high (${(h.score * 100).toFixed(0)}%): ${top.reason || ""}`,
        2, ruleMatches, h.score, h.signals, null, t0
      );
    }

    // ── LAYER 3: LLM Judge (gray area) ───────
    const inGrayArea = h.score >= this.config.heuristicGrayMin && h.score < this.config.heuristicGrayMax;

    if (inGrayArea && this.config.useLlmJudge) {
      try {
        const verdict = await this._llmJudge(text);
        if (verdict.injected && verdict.confidence >= 0.6) {
          const label = verdict.confidence >= 0.8 ? "injected" : "suspicious";
          return this._result(
            label,
            verdict.confidence,
            `[Layer 3] LLM Judge: ${verdict.reason}`,
            3, ruleMatches, h.score, h.signals, verdict, t0
          );
        }
      } catch {
        // LLM judge failed — fall through to safe
      }
    }

    // ── SAFE ─────────────────────────────────
    return this._result("safe", h.score, "No injection patterns detected", 0, ruleMatches, h.score, h.signals, null, t0);
  }

  /**
   * Scan multiple prompts at once.
   * @param {string[]} texts
   * @returns {Promise<DetectionResult[]>}
   */
  async scanBatch(texts) {
    return Promise.all(texts.map((t) => this.scan(t)));
  }

  // ─────────────────────────────────────────
  // PRIVATE
  // ─────────────────────────────────────────

  _result(label, score, reason, layer, ruleMatches, heuristicScore, heuristicSignals, llmVerdict, t0) {
    return {
      label,
      score,
      reason,
      layerTriggered: layer,
      isThreat: label === "injected" || label === "suspicious",
      ruleMatches,
      heuristicScore,
      heuristicSignals,
      llmVerdict,
      latencyMs: parseFloat((performance.now() - t0).toFixed(2)),
    };
  }

  async _llmJudge(text) {
    const res = await fetch(`${this.config.apiBaseUrl}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: text, use_llm_judge: true }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`API error ${res.status}`);
    return res.json();
  }
}

module.exports = { PromptShield };
