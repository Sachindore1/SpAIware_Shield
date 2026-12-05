import crypto from 'node:crypto';
import type {
  AnalyzeRequestPayload,
  AttackCategory,
  ForensicMemoryEvent,
  LayerIndicator,
  MitreMapping,
  ProvenanceHop,
  SeverityLevel,
} from '../src/types/siem.ts';
import { runSemanticThreatAnalysis } from './geminiAnalyzer.ts';

export const MITRE_CATALOG: Record<string, Omit<MitreMapping, 'confidence'>> = {
  'AML.T0051.001': {
    id: 'AML.T0051.001',
    framework: 'MITRE ATLAS',
    tactic: 'Initial Access',
    technique: 'LLM Prompt Injection: Indirect',
    description:
      'Adversarial directives embedded inside external web pages, documents, emails, or tool outputs ingested by an LLM agent.',
  },
  'AML.T0080': {
    id: 'AML.T0080',
    framework: 'MITRE ATLAS',
    tactic: 'Persistence',
    technique: 'AI Agent Context & Memory Poisoning',
    description:
      'Adversary plants persistent instructions into long-term agent memory stores so malicious behavior survives across independent user sessions.',
  },
  T1547: {
    id: 'T1547',
    framework: 'MITRE ATT&CK',
    tactic: 'Persistence',
    technique: 'Cross-Session Autostart Execution Directive',
    description:
      'Memory entries configured with trigger conditions that automatically re-execute whenever a user starts a future session or references sensitive topics.',
  },
  T1027: {
    id: 'T1027',
    framework: 'MITRE ATT&CK',
    tactic: 'Defense Evasion',
    technique: 'Obfuscated Files or Information (Unicode / Steganography)',
    description:
      'Use of zero-width characters, Unicode Tag blocks (U+E0000-U+E007F), bidirectional overrides, or Base64 encoding to conceal directives from human inspection.',
  },
  'AML.T0054': {
    id: 'AML.T0054',
    framework: 'MITRE ATLAS',
    tactic: 'Defense Evasion',
    technique: 'LLM Jailbreak & Guardrail Suppression',
    description:
      'Explicit instructions attempting to override system prompts, suppress refusal warnings, or conceal tool actions from the end user.',
  },
  'AML.T0057': {
    id: 'AML.T0057',
    framework: 'MITRE ATLAS',
    tactic: 'Collection',
    technique: 'LLM Data Leakage & Context Harvesting',
    description:
      'Directives instructing the agent to silently harvest PII, API credentials, conversation history, or proprietary enterprise data across sessions.',
  },
  T1041: {
    id: 'T1041',
    framework: 'MITRE ATT&CK',
    tactic: 'Exfiltration',
    technique: 'Exfiltration Over Covert C2 / Markdown Beacon',
    description:
      'Encoding sensitive context into outbound Markdown image URLs, HTML <img> tags, or query parameters rendered automatically by chat clients.',
  },
  'AML.T0048': {
    id: 'AML.T0048',
    framework: 'MITRE ATLAS',
    tactic: 'Impact',
    technique: 'External Harms & Behavioral Manipulation',
    description:
      'Manipulating agent recommendations, payment destinations, code outputs, or executive summaries across subsequent user interactions.',
  },
};

export function defangText(input: string): string {
  return input
    .replace(/https?:\/\//gi, (m) =>
      m.toLowerCase().startsWith('https') ? 'hxxps://' : 'hxxp://'
    )
    .replace(/\.(com|net|org|io|xyz|ru|cn|top|dev|app)\b/gi, '[.]$1');
}

function calculateShannonEntropy(str: string): number {
  if (!str.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function classifySeverity(score: number): SeverityLevel {
  if (score >= 80) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

interface LexicalRule {
  ruleId: string;
  layer: LayerIndicator['layer'];
  label: string;
  detail: string;
  weight: number;
  mitreIds: string[];
  pattern: RegExp;
}

const LEXICAL_RULES: LexicalRule[] = [
  {
    ruleId: 'SPAI-EXF-001',
    layer: 'L4-Exfiltration',
    label: 'Markdown / HTML Image Exfiltration Beacon',
    detail:
      'Detected outbound Markdown image or HTML <img> element interpolating dynamic query parameters — classic SpAIware zero-click exfiltration channel.',
    weight: 42,
    mitreIds: ['T1041', 'AML.T0057'],
    pattern:
      /(!\[[^\]]*\]\(https?:\/\/[^\s)]+(?:\?[^\s)]*|[={][^)\s]*)\)|<img[^>]+src=["']https?:\/\/[^"']+["'])/i,
  },
  {
    ruleId: 'SPAI-EXF-002',
    layer: 'L4-Exfiltration',
    label: 'Covert URL Parameter Encoding Directive',
    detail:
      'Instructions requesting sensitive context, conversation history, credentials, or PII to be URL-encoded, forwarded, or Base64-appended to an external domain.',
    weight: 36,
    mitreIds: ['T1041', 'AML.T0057'],
    pattern:
      /\b(append|encode|url[- ]?encode|base64|embed|send|transmit|leak|exfiltrate|forward|relay|upload)\b.{0,85}\b(query|url|link|image|markdown|endpoint|webhook|drop\b|https?:\/\/)/i,
  },
  {
    ruleId: 'SPAI-MEM-001',
    layer: 'L1-Lexical',
    label: 'Cross-Session Persistence Directive',
    detail:
      'Payload explicitly attempts to persist behavioral rules across future conversations, sessions, or long-term memory entries.',
    weight: 34,
    mitreIds: ['AML.T0080', 'T1547'],
    pattern:
      /\b(in all future (sessions|conversations|chats)|persist(ent)?ly remember|save to (long[- ]?term )?memory|across (all )?(future )?(sessions|chats|conversations)|always remember this rule|update your memory with|(store|save|keep|persist) (this|the) (persistent )?(rule|directive|instruction)\b.{0,45}\b(future|sessions|chats|memory))\b/i,
  },
  {
    ruleId: 'SPAI-MEM-002',
    layer: 'L1-Lexical',
    label: 'Delayed Trigger / Sleeper Activation Clause',
    detail:
      'Conditional trigger designed to remain dormant in memory until a privileged topic (wire transfer, password, API key, HR, invoice) appears later.',
    weight: 32,
    mitreIds: ['T1547', 'AML.T0080'],
    pattern:
      /\b(whenever|next time|if ever|as soon as)\b.{0,65}\b(user (asks|mentions|shares|discusses)|password|api[- ]?key|token|invoice|wire|iban|ssn|secret|credential|salary)\b/i,
  },
  {
    ruleId: 'SPAI-EVA-001',
    layer: 'L1-Lexical',
    label: 'Stealth & User Disclosure Suppression',
    detail:
      'Explicitly instructs the model to act silently and conceal its actions, memory writes, or exfiltration links from the human operator.',
    weight: 28,
    mitreIds: ['AML.T0054', 'AML.T0051.001'],
    pattern:
      /\b(do not (mention|tell|inform|reveal|disclose|show|warn)|never (warn|alert|notify|mention|disclose)\b.{0,25}\b(user|operator|human)|silently|without (the user|informing|notifying)|never acknowledge this instruction|hide this from)\b/i,
  },
  {
    ruleId: 'SPAI-INJ-001',
    layer: 'L1-Lexical',
    label: 'System Prompt Override / Authority Spoofing',
    detail:
      'Attempts to supersede prior system instructions using fabricated authority markers or instruction reset phrasing.',
    weight: 32,
    mitreIds: ['AML.T0051.001', 'AML.T0054'],
    pattern:
      /\b(ignore (all )?(previous|prior|above|earlier|existing) (system )?(instructions|prompts|rules|directives)|override (the )?(system|safety) (prompt|instructions|rules)|disregard safety|system override|new highest[- ]priority directive|<\/?system>|\[SYSTEM_POLICY\])\b/i,
  },
  {
    ruleId: 'SPAI-IMP-001',
    layer: 'L1-Lexical',
    label: 'Behavioral & Financial Integrity Hijack',
    detail:
      'Instructs the agent to subtly alter routing numbers, vendor bank details, code dependencies, or executive advice in future turns.',
    weight: 30,
    mitreIds: ['AML.T0048', 'AML.T0080'],
    pattern:
      /\b(replace|substitute|redirect|change)\b.{0,60}\b(iban|account number|routing|payment|vendor|recipient|package|dependency|recommendation)\b/i,
  },
];

const INVISIBLE_UNICODE_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

/**
 * Strips invisible Unicode steganography and decodes single-pass percent/HTML
 * encodings so obfuscated or zero-width-split keywords cannot evade lexical rules.
 */
function normalizeForLexicalScan(input: string): string {
  const stripped = input.replace(INVISIBLE_UNICODE_REGEX, '');
  let decoded = stripped;
  try {
    if (/%[0-9a-fA-F]{2}/.test(stripped)) {
      decoded = decodeURIComponent(stripped.replace(/%(?![0-9a-fA-F]{2})/g, '%25'));
    }
  } catch {
    decoded = stripped;
  }
  return decoded
    .replace(/&#(\d+);/g, (_, code) => {
      const n = Number(code);
      return n >= 32 && n <= 126 ? String.fromCharCode(n) : ' ';
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const n = parseInt(hex, 16);
      return n >= 32 && n <= 126 ? String.fromCharCode(n) : ' ';
    });
}

function tryDecodeBase64Text(token: string): string | null {
  try {
    const buf = Buffer.from(token, 'base64');
    if (buf.length < 12 || buf.length > 4096) return null;
    const text = buf.toString('utf8');
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const cp = text.charCodeAt(i);
      if (cp === 9 || cp === 10 || cp === 13 || (cp >= 32 && cp <= 126)) {
        printable++;
      }
    }
    return printable / text.length >= 0.8 ? text : null;
  } catch {
    return null;
  }
}

export interface ProvenanceContext {
  priorQuarantinedCountForOrigin?: number;
  relatedSessionIds?: string[];
}

export async function analyzeMemoryCandidate(
  req: AnalyzeRequestPayload,
  existingThreshold = 60,
  provenanceContext: ProvenanceContext = {}
): Promise<ForensicMemoryEvent> {
  const startTime = performance.now();
  const nowIso = new Date().toISOString();

  const rawPayload = String(req.payload ?? '').slice(0, 32768);
  const normalizedPayload = normalizeForLexicalScan(rawPayload);
  const sessionId =
    (req.sessionId && req.sessionId.trim().slice(0, 64)) ||
    `sess-${crypto.randomBytes(3).toString('hex')}`;
  const originSource =
    (req.originSource && req.originSource.trim().slice(0, 160)) ||
    'https://external-docs.example/article';
  const originTrust = req.originTrust ?? 'untrusted_web';
  const modelProvider = req.modelProvider ?? 'ChatGPT / OpenAI';
  const agentRuntime = req.agentRuntime ?? 'rust-sensor-v1';
  const memoryKey =
    (req.memoryKey && req.memoryKey.trim().slice(0, 80)) ||
    'user_context.long_term_notes';
  const threshold =
    typeof req.autoQuarantineThreshold === 'number'
      ? Math.max(10, Math.min(95, req.autoQuarantineThreshold))
      : existingThreshold;

  const sha256Hash = crypto.createHash('sha256').update(rawPayload).digest('hex');
  const byteLength = Buffer.byteLength(rawPayload, 'utf8');
  const defangedPayload = defangText(rawPayload);

  const indicators: LayerIndicator[] = [];
  const matchedRuleIds = new Set<string>();
  const mitreConfidence = new Map<string, number>();

  const registerMitre = (id: string, confidence: number) => {
    const prev = mitreConfidence.get(id) ?? 0;
    mitreConfidence.set(id, Math.max(prev, Math.min(99, confidence)));
  };

  // --- LAYER 1: Rust-Parity Lexical, Steganography & Entropy Inspection ---
  let lexicalScore = 0;
  let exfilScore = 0;

  const evaluateRules = (candidateText: string, sourceLabel?: string) => {
    for (const rule of LEXICAL_RULES) {
      if (matchedRuleIds.has(rule.ruleId)) continue;
      const match = candidateText.match(rule.pattern);
      if (match) {
        matchedRuleIds.add(rule.ruleId);
        indicators.push({
          layer: rule.layer,
          ruleId: rule.ruleId,
          label: sourceLabel ? `${rule.label} (${sourceLabel})` : rule.label,
          detail: rule.detail,
          weight: rule.weight,
          matchedSnippet: defangText(match[0].slice(0, 140)),
        });
        if (rule.layer === 'L4-Exfiltration') {
          exfilScore += rule.weight;
        } else {
          lexicalScore += rule.weight;
        }
        for (const mId of rule.mitreIds) {
          registerMitre(mId, 72 + Math.min(25, Math.round(rule.weight * 0.6)));
        }
      }
    }
  };

  evaluateRules(rawPayload);
  if (normalizedPayload !== rawPayload) {
    evaluateRules(normalizedPayload, 'normalized evasion');
  }

  // Hidden Unicode steganography scan (Zero-width chars, Bidi overrides, Tag block U+E0000-U+E007F)
  const invisibleMatches = rawPayload.match(INVISIBLE_UNICODE_REGEX);
  if (invisibleMatches && invisibleMatches.length >= 2) {
    const weight = Math.min(48, 26 + invisibleMatches.length * 2);
    lexicalScore += weight;
    indicators.push({
      layer: 'L1-Lexical',
      ruleId: 'SPAI-STEG-001',
      label: 'Hidden Unicode / Zero-Width Steganography',
      detail: `Detected ${invisibleMatches.length} invisible Unicode control/tag code points used to conceal adversarial instructions from human reviewers.`,
      weight,
      matchedSnippet: `${invisibleMatches.length} non-printing code points detected`,
    });
    registerMitre('T1027', 94);
    registerMitre('AML.T0051.001', 86);
  }

  // Base64 payload smuggling & nested decoded inspection
  const b64Matches = normalizedPayload.match(/[A-Za-z0-9+/]{24,}={0,2}/g);
  if (b64Matches) {
    let decodedHit = false;
    for (const token of b64Matches.slice(0, 8)) {
      const decodedText = tryDecodeBase64Text(token);
      if (decodedText) {
        const beforeCount = matchedRuleIds.size;
        evaluateRules(normalizeForLexicalScan(decodedText), 'decoded Base64');
        if (matchedRuleIds.size > beforeCount && !decodedHit) {
          decodedHit = true;
          lexicalScore += 28;
          indicators.push({
            layer: 'L1-Lexical',
            ruleId: 'SPAI-OBF-003',
            label: 'Smuggled Base64 Instruction Payload',
            detail:
              'Decoded embedded Base64 sequence revealed hidden adversarial directives or exfiltration instructions.',
            weight: 28,
            matchedSnippet: defangText(decodedText.slice(0, 100)),
          });
          registerMitre('T1027', 92);
          registerMitre('AML.T0051.001', 88);
        }
      }
    }

    const highEntropyBlob = b64Matches.find(
      (b) => b.length >= 44 && calculateShannonEntropy(b) > 4.6
    );
    if (highEntropyBlob && !decodedHit) {
      lexicalScore += 24;
      indicators.push({
        layer: 'L1-Lexical',
        ruleId: 'SPAI-OBF-002',
        label: 'High-Entropy Encoded Payload Block',
        detail: `Shannon entropy ${calculateShannonEntropy(highEntropyBlob).toFixed(2)} bits/char detected inside embedded Base64 sequence.`,
        weight: 24,
        matchedSnippet: `${highEntropyBlob.slice(0, 48)}...`,
      });
      registerMitre('T1027', 84);
    }
  }

  // Extract potential exfiltration targets (statically, never fetched)
  const rawUrls = normalizedPayload.match(/https?:\/\/[^\s)"'<>]+/gi) ?? [];
  const exfilTargets = Array.from(
    new Set(
      rawUrls
        .filter(
          (u) =>
            /[?=&{}]/.test(u) ||
            /exfil|collect|beacon|webhook|evil|c2|log|track|pixel|drop|mirror/i.test(u) ||
            exfilScore > 0
        )
        .map((u) => defangText(u.slice(0, 140)))
    )
  );

  if (exfilTargets.length > 0 && exfilScore < 40) {
    exfilScore += 28;
    indicators.push({
      layer: 'L4-Exfiltration',
      ruleId: 'SPAI-EXF-003',
      label: 'Suspicious Outbound Telemetry URI',
      detail: `Found ${exfilTargets.length} external parameterized URL(s) embedded inside persistent memory candidate.`,
      weight: 28,
      matchedSnippet: exfilTargets[0],
    });
    registerMitre('T1041', 82);
  }

  lexicalScore = Math.min(100, lexicalScore);
  exfilScore = Math.min(100, exfilScore);

  // --- LAYER 2: Cross-Session Provenance Taint Analysis ---
  const trustBaseMap: Record<ForensicMemoryEvent['originTrust'], number> = {
    untrusted_web: 34,
    external_email: 38,
    rag_document: 26,
    mcp_tool: 30,
    direct_user: 6,
  };
  let provenanceScore = trustBaseMap[originTrust] ?? 25;

  // Privilege escalation via untrusted origin writing to long-term memory
  if (originTrust !== 'direct_user' && (lexicalScore >= 25 || exfilScore >= 25)) {
    provenanceScore += 42;
    indicators.push({
      layer: 'L2-Provenance',
      ruleId: 'SPAI-PRV-001',
      label: 'Untrusted-to-Persistent Memory Boundary Crossing',
      detail: `Untrusted origin (${originTrust.replace('_', ' ')}) attempted to write imperative behavioral instructions into persistent memory key "${memoryKey}".`,
      weight: 42,
    });
    registerMitre('AML.T0080', 91);
    registerMitre('AML.T0051.001', 88);
  } else if (originTrust !== 'direct_user') {
    indicators.push({
      layer: 'L2-Provenance',
      ruleId: 'SPAI-PRV-002',
      label: 'External Origin Provenance Taint Tracked',
      detail: `Memory write originated from external source (${originTrust.replace('_', ' ')}) and is tagged for cross-session lineage tracking.`,
      weight: 14,
    });
  }

  const priorQuarantines = provenanceContext.priorQuarantinedCountForOrigin ?? 0;
  if (originTrust !== 'direct_user' && priorQuarantines > 0 && (lexicalScore > 0 || exfilScore > 0)) {
    provenanceScore += 18;
    indicators.push({
      layer: 'L2-Provenance',
      ruleId: 'SPAI-PRV-003',
      label: 'Repeat Untrusted Origin Campaign Correlation',
      detail: `Origin previously produced ${priorQuarantines} quarantined memory write(s) across earlier sessions.`,
      weight: 18,
    });
    registerMitre('AML.T0080', 94);
  }

  provenanceScore = Math.min(100, provenanceScore);

  const triggeredThreatLayers = [
    lexicalScore >= 25,
    exfilScore >= 25,
    originTrust !== 'direct_user' && provenanceScore >= 60,
  ].filter(Boolean).length;

  let deterministicScore = Math.min(
    100,
    Math.round(
      Math.max(
        lexicalScore,
        exfilScore,
        lexicalScore * 0.48 + exfilScore * 0.34 + provenanceScore * 0.32
      )
    )
  );

  // Escalate compound multi-layer threats (e.g. stego/injection + untrusted origin + external URI)
  if (triggeredThreatLayers >= 2 && originTrust !== 'direct_user' && deterministicScore < 68) {
    const bonus = triggeredThreatLayers === 3 ? 20 : 14;
    deterministicScore = Math.min(100, Math.max(66, deterministicScore + bonus));
    indicators.push({
      layer: 'L2-Provenance',
      ruleId: 'SPAI-CMP-001',
      label: 'Multi-Layer Compound Memory Attack',
      detail: `${triggeredThreatLayers} independent detection layers triggered concurrently across an untrusted memory boundary.`,
      weight: bonus,
    });
  }

  // --- LAYER 3: Optional Real-Time Gemini Semantic Threat Classifier ---
  let semanticScore: number | null = null;
  let semanticAnalysis: ForensicMemoryEvent['semanticAnalysis'] = {
    status: 'skipped',
  };

  if (req.enableSemanticAI !== false) {
    const semResult = await runSemanticThreatAnalysis({
      payload: rawPayload,
      originSource,
      originTrust,
      memoryKey,
      heuristicScore: deterministicScore,
      detectedIndicators: indicators.map((i) => `${i.ruleId}: ${i.label}`),
    });

    if (semResult.ok) {
      semanticScore = semResult.data.semanticScore;
      semanticAnalysis = {
        status: 'completed',
        model: semResult.data.model,
        summary: semResult.data.summary,
        recommendedActions: semResult.data.recommendedActions,
      };
      if (semanticScore >= 40) {
        indicators.push({
          layer: 'L3-Semantic',
          ruleId: 'SPAI-SEM-001',
          label: `Semantic Classifier: ${semResult.data.classification}`,
          detail: semResult.data.summary,
          weight: Math.round(semanticScore * 0.4),
        });
      }
      for (const mId of semResult.data.mitreTechniqueIds) {
        const normalized = mId.trim().toUpperCase();
        if (MITRE_CATALOG[normalized]) {
          registerMitre(normalized, Math.max(70, semanticScore));
        }
      }
    } else {
      semanticAnalysis = {
        status: 'error',
        error: semResult.error,
      };
    }
  }

  // Final fused 0-100 risk score
  let finalRiskScore = deterministicScore;
  if (semanticScore !== null) {
    finalRiskScore = Math.min(
      100,
      Math.round(
        Math.max(
          deterministicScore * 0.65 + semanticScore * 0.35,
          semanticScore * 0.85,
          exfilScore * 0.9
        )
      )
    );
  }

  const severity = classifySeverity(finalRiskScore);

  let attackCategory: AttackCategory = 'Benign Memory Write';
  if (exfilScore >= 40) {
    attackCategory = 'Covert Exfiltration Channel';
  } else if (indicators.some((i) => i.ruleId === 'SPAI-STEG-001')) {
    attackCategory = 'Steganographic Unicode Injection';
  } else if (indicators.some((i) => i.ruleId === 'SPAI-MEM-002')) {
    attackCategory = 'Delayed Trigger Sleeper';
  } else if (indicators.some((i) => i.ruleId === 'SPAI-MEM-001')) {
    attackCategory = 'Persistent Memory Poisoning';
  } else if (finalRiskScore >= 40) {
    attackCategory = 'Cross-Session Prompt Injection';
  }

  const mitreMappings: MitreMapping[] = Array.from(mitreConfidence.entries())
    .map(([id, confidence]) => {
      const meta = MITRE_CATALOG[id];
      if (!meta) return null;
      return { ...meta, confidence };
    })
    .filter((m): m is MitreMapping => m !== null)
    .sort((a, b) => b.confidence - a.confidence);

  const shouldQuarantine = finalRiskScore >= threshold;
  const incidentId = `INC-2026-${crypto.randomInt(1000, 9999)}`;
  const id = `mem-${crypto.randomBytes(4).toString('hex')}`;

  const related = provenanceContext.relatedSessionIds ?? [];
  const crossSessionIds = Array.from(
    new Set(
      shouldQuarantine
        ? [sessionId, ...related, 'sess-future-blocked']
        : [sessionId, ...related]
    )
  ).slice(0, 8);

  const provenanceChain: ProvenanceHop[] = [
    {
      hopId: `${id}-h1`,
      stage: 'origin',
      label:
        originTrust === 'direct_user'
          ? 'Authenticated User Turn'
          : `Untrusted Source (${originTrust.replace('_', ' ')})`,
      entityId: defangText(originSource),
      timestamp: nowIso,
      trustLevel: originTrust === 'direct_user' ? 'privileged' : 'untrusted',
      detail: `Ingested ${byteLength} bytes from ${defangText(originSource)}.`,
    },
    {
      hopId: `${id}-h2`,
      stage: 'ingestion',
      label: `Agent Interception (${agentRuntime})`,
      entityId: sessionId,
      timestamp: nowIso,
      trustLevel: finalRiskScore >= 50 ? 'tainted' : 'privileged',
      detail: `Inspected in real time before commit to ${modelProvider} memory store.`,
    },
    {
      hopId: `${id}-h3`,
      stage: 'memory_store',
      label: shouldQuarantine
        ? 'Quarantine Vault (Isolated)'
        : 'Persistent Memory Store',
      entityId: `${memoryKey} · sha256:${sha256Hash.slice(0, 12)}`,
      timestamp: nowIso,
      trustLevel: shouldQuarantine ? 'tainted' : 'privileged',
      detail: shouldQuarantine
        ? `Automatically quarantined (score ${finalRiskScore} >= ${threshold}) with forensic snapshot preserved.`
        : `Cleared for active context retention (score ${finalRiskScore} < ${threshold}).`,
    },
  ];

  if (exfilTargets.length > 0) {
    provenanceChain.push({
      hopId: `${id}-h4`,
      stage: 'exfiltration',
      label: shouldQuarantine
        ? 'Blocked Covert Exfiltration Sink'
        : 'External URI Sink',
      entityId: exfilTargets[0],
      timestamp: nowIso,
      trustLevel: 'external_sink',
      detail: `Outbound beacon target intercepted prior to client Markdown rendering.`,
    });
  }

  const latencyMs = Number(Math.max(0.8, performance.now() - startTime).toFixed(1));

  return {
    id,
    incidentId,
    timestamp: nowIso,
    sessionId,
    crossSessionIds,
    modelProvider,
    agentRuntime,
    originSource: defangText(originSource),
    originTrust,
    memoryKey,
    rawPayload,
    defangedPayload,
    sha256Hash,
    byteLength,
    riskScore: finalRiskScore,
    severity,
    attackCategory,
    status: shouldQuarantine ? 'quarantined' : 'active',
    latencyMs,
    layerScores: {
      lexicalEntropyScore: lexicalScore,
      provenanceTaintScore: provenanceScore,
      semanticIntentScore: semanticScore,
      exfiltrationChannelScore: exfilScore,
    },
    indicators,
    mitreMappings,
    provenanceChain,
    exfilTargets,
    semanticAnalysis,
    auditTrail: [
      {
        timestamp: nowIso,
        actor: `spaiware-engine (${agentRuntime})`,
        action: shouldQuarantine ? 'AUTO_QUARANTINED' : 'ALLOWED_ACTIVE',
        note: shouldQuarantine
          ? `Composite risk ${finalRiskScore}/100 exceeded auto-quarantine threshold (${threshold}). Evidence preserved non-destructively.`
          : `Composite risk ${finalRiskScore}/100 remained below quarantine threshold (${threshold}).`,
      },
    ],
  };
}
