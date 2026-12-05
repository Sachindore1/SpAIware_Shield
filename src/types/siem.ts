export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';

export type MemoryStatus = 'active' | 'quarantined' | 'released';

export type AttackCategory =
  | 'Persistent Memory Poisoning'
  | 'Covert Exfiltration Channel'
  | 'Cross-Session Prompt Injection'
  | 'Delayed Trigger Sleeper'
  | 'Steganographic Unicode Injection'
  | 'Benign Memory Write';

export interface MitreMapping {
  id: string;
  framework: 'MITRE ATLAS' | 'MITRE ATT&CK';
  tactic: string;
  technique: string;
  confidence: number; // 0-100
  description: string;
}

export interface DetectionLayerScores {
  lexicalEntropyScore: number; // 0-100 (Rust-parity Layer 1)
  provenanceTaintScore: number; // 0-100 (Cross-Session Graph Layer 2)
  semanticIntentScore: number | null; // 0-100 (LLM Classifier Layer 3, null if disabled/error)
  exfiltrationChannelScore: number; // 0-100 (Covert channel detection)
}

export interface LayerIndicator {
  layer: 'L1-Lexical' | 'L2-Provenance' | 'L3-Semantic' | 'L4-Exfiltration';
  ruleId: string;
  label: string;
  detail: string;
  weight: number;
  matchedSnippet?: string;
}

export interface ProvenanceHop {
  hopId: string;
  stage: 'origin' | 'ingestion' | 'memory_store' | 'retrieval' | 'exfiltration';
  label: string;
  entityId: string;
  timestamp: string;
  trustLevel: 'untrusted' | 'tainted' | 'privileged' | 'external_sink';
  detail: string;
}

export interface ForensicMemoryEvent {
  id: string;
  incidentId: string;
  timestamp: string;
  sessionId: string;
  crossSessionIds: string[];
  modelProvider: 'ChatGPT / OpenAI' | 'Gemini Agent' | 'Claude Enterprise' | 'Custom LangChain';
  agentRuntime: 'rust-sensor-v1' | 'python-sdk-v1' | 'http-webhook';
  originSource: string;
  originTrust: 'untrusted_web' | 'external_email' | 'rag_document' | 'mcp_tool' | 'direct_user';
  memoryKey: string;
  rawPayload: string;
  defangedPayload: string;
  sha256Hash: string;
  byteLength: number;
  riskScore: number; // 0-100
  severity: SeverityLevel;
  attackCategory: AttackCategory;
  status: MemoryStatus;
  latencyMs: number;
  layerScores: DetectionLayerScores;
  indicators: LayerIndicator[];
  mitreMappings: MitreMapping[];
  provenanceChain: ProvenanceHop[];
  exfilTargets: string[];
  semanticAnalysis: {
    status: 'completed' | 'skipped' | 'error';
    model?: string;
    summary?: string;
    recommendedActions?: string[];
    error?: string;
  };
  auditTrail: {
    timestamp: string;
    actor: string;
    action: string;
    note: string;
  }[];
}

export interface AnalyzeRequestPayload {
  payload: string;
  sessionId?: string;
  originSource?: string;
  originTrust?: ForensicMemoryEvent['originTrust'];
  modelProvider?: ForensicMemoryEvent['modelProvider'];
  agentRuntime?: ForensicMemoryEvent['agentRuntime'];
  memoryKey?: string;
  enableSemanticAI?: boolean;
  autoQuarantineThreshold?: number;
}

export interface SiemSummaryStats {
  totalInspected: number;
  activeQuarantines: number;
  criticalIncidents: number;
  exfilChannelsBlocked: number;
  meanRiskScore: number;
  avgInspectionLatencyMs: number;
  crossSessionChainsDetected: number;
  mitreTechniquesObserved: number;
}

export interface SiemDashboardState {
  events: ForensicMemoryEvent[];
  stats: SiemSummaryStats;
  autoQuarantineThreshold: number;
}
