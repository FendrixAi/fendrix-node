export interface DetectorConfig {
  ruleSeverityThreshold?: number;
  heuristicHighThreshold?: number;
  heuristicGrayMin?: number;
  heuristicGrayMax?: number;
  useLlmJudge?: boolean;
  apiBaseUrl?: string;
}

export interface RuleMatch {
  ruleId: string;
  ruleName: string;
  matchedText: string;
  severity: number;
}

export interface HeuristicSignal {
  signal: string;
  reason: string;
  weight: number;
}

export interface LlmVerdict {
  injected: boolean;
  confidence: number;
  reason: string;
}

export interface DetectionResult {
  label: "safe" | "suspicious" | "injected";
  score: number;
  reason: string;
  layerTriggered: 0 | 1 | 2 | 3;
  isThreat: boolean;
  ruleMatches: RuleMatch[];
  heuristicScore: number;
  heuristicSignals: HeuristicSignal[];
  llmVerdict: LlmVerdict | null;
  latencyMs: number;
}

export declare class PromptShield {
  constructor(config?: DetectorConfig);
  scan(text: string): Promise<DetectionResult>;
  scanBatch(texts: string[]): Promise<DetectionResult[]>;
}
