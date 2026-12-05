import { useState } from 'react';
import {
  Download,
  Lock,
  Unlock,
  X,
  AlertTriangle,
  Copy,
  Check,
  ExternalLink,
} from 'lucide-react';
import type { ForensicMemoryEvent } from '../types/siem';
import {
  formatOriginTrust,
  formatUtcTimestamp,
  getSeverityMeta,
  getStatusMeta,
} from '../utils/formatters';
import { generateIncidentPdfReport } from '../utils/pdfReport';
import { InfoTooltip } from './InfoTooltip';

interface ForensicDrawerProps {
  event: ForensicMemoryEvent | null;
  onClose: () => void;
  onQuarantine: (id: string, note: string) => Promise<void>;
  onRelease: (id: string, note: string) => Promise<void>;
  onOpenGraph: (eventId: string) => void;
}

export function ForensicDrawer({
  event,
  onClose,
  onQuarantine,
  onRelease,
  onOpenGraph,
}: ForensicDrawerProps) {
  const [analystNote, setAnalystNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  if (!event) return null;

  const sev = getSeverityMeta(event.severity);
  const status = getStatusMeta(event.status);

  const handleCopyHash = async () => {
    await navigator.clipboard.writeText(event.sha256Hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1800);
  };

  const handleAction = async (type: 'quarantine' | 'release') => {
    setBusy(true);
    try {
      if (type === 'quarantine') {
        await onQuarantine(event.id, analystNote);
      } else {
        await onRelease(event.id, analystNote);
      }
      setAnalystNote('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <aside
        className="relative flex h-full w-full max-w-2xl flex-col border-l border-[#DCE4E0] dark:border-[#1A2B23] bg-white dark:bg-[#080D0B] text-[#0B1410] dark:text-[#ECFDF5]"
        onClick={(e) => e.stopPropagation()}
        aria-label="Forensic event detail drawer"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#DCE4E0] dark:border-[#1A2B23] px-6 py-5">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-[#4B5F55] dark:text-[#8FA89C] font-mono tabular-nums">
              <span>{event.incidentId}</span>
              <span aria-hidden="true">·</span>
              <span>{event.id}</span>
              <span aria-hidden="true">·</span>
              <span>{formatUtcTimestamp(event.timestamp)}</span>
            </div>
            <h2 className="mt-1.5 text-lg font-semibold text-[#0B1410] dark:text-[#ECFDF5] truncate">
              {event.attackCategory}
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
              <span className={`font-semibold ${sev.textClass}`}>
                {sev.label} ({event.riskScore}/100)
              </span>
              <span className="text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                ·
              </span>
              <span className={`font-medium ${status.textClass}`}>
                {status.label}
              </span>
              <span className="text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                ·
              </span>
              <span className="text-[#4B5F55] dark:text-[#8FA89C]">
                {event.modelProvider}
              </span>
              <span className="text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                ·
              </span>
              <span className="font-mono text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                {event.latencyMs}ms
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-2 text-[#4B5F55] hover:bg-[#E8EFEA] hover:text-[#0B1410] dark:text-[#8FA89C] dark:hover:bg-[#14231C] dark:hover:text-[#ECFDF5] transition-colors"
            aria-label="Close forensic inspector"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Action Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#0C1310] px-6 py-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => generateIncidentPdfReport(event)}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              Export Incident PDF
            </button>
            <button
              type="button"
              onClick={() => {
                onOpenGraph(event.id);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-white dark:bg-[#070B09] px-3.5 py-2 text-xs font-medium text-[#0B1410] dark:text-[#E6F4EC] hover:bg-[#E8EFEA] dark:hover:bg-[#13211B] transition-colors whitespace-nowrap shrink-0"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Open in Provenance Graph
            </button>
          </div>

          <div className="flex items-center gap-2">
            {event.status !== 'quarantined' ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => handleAction('quarantine')}
                className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-500/20 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Lock className="h-3.5 w-3.5" />
                Quarantine Memory
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => handleAction('release')}
                className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Unlock className="h-3.5 w-3.5" />
                Release Override
              </button>
            )}
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-7">
          {/* 4-Layer Score Matrix */}
          <section>
            <div className="flex items-center gap-1.5">
              <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                Multi-Layer Risk Telemetry
              </h3>
              <InfoTooltip
                align="left"
                label="About Multi-Layer Risk Telemetry"
                text="Each candidate memory write is independently scored by four specialized layers before computing the final 0-100 risk disposition."
              />
            </div>
            <div className="mt-3 grid grid-cols-2 gap-4">
              {[
                {
                  label: 'L1 Lexical & Unicode Stego',
                  tip: 'Rust-parity zero-copy inspection for persistence phrases, sleeper triggers, Shannon entropy spikes, and invisible Unicode tag blocks.',
                  score: event.layerScores.lexicalEntropyScore,
                },
                {
                  label: 'L2 Cross-Session Provenance',
                  tip: 'Evaluates whether an untrusted external origin (web, email, RAG, MCP tool) is crossing into a persistent long-term memory key.',
                  score: event.layerScores.provenanceTaintScore,
                },
                {
                  label: 'L3 LLM Semantic Classifier',
                  tip: 'Server-side Gemini 4 Hydrogen semantic evaluation detecting subtle social engineering or covert behavioral hijacks.',
                  score: event.layerScores.semanticIntentScore,
                },
                {
                  label: 'L4 Covert Exfiltration Channel',
                  tip: 'Intercepts Markdown image links, HTML <img> tags, and parameterized URLs attempting silent zero-click data leaks.',
                  score: event.layerScores.exfiltrationChannelScore,
                },
              ].map((item) => {
                const numeric = item.score ?? 0;
                const barColor =
                  numeric >= 80
                    ? 'bg-red-600 dark:bg-red-500'
                    : numeric >= 50
                    ? 'bg-amber-500'
                    : numeric >= 25
                    ? 'bg-teal-500'
                    : 'bg-emerald-600 dark:bg-emerald-500';
                return (
                  <div
                    key={item.label}
                    className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-md bg-[#F8FAF9] dark:bg-[#0C1310] p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="inline-flex items-center gap-1 text-[#4B5F55] dark:text-[#8FA89C]">
                        <span>{item.label}</span>
                        <InfoTooltip text={item.tip} label={item.label} />
                      </span>
                      <span className="font-mono font-semibold text-[#0B1410] dark:text-[#ECFDF5] tabular-nums">
                        {item.score !== null ? `${item.score}/100` : 'N/A'}
                      </span>
                    </div>
                    <div className="mt-2 h-1.5 w-full rounded-sm bg-[#E5ECE8] dark:bg-[#17261F] overflow-hidden">
                      <div
                        className={`h-full ${barColor} transition-all`}
                        style={{ width: `${Math.max(2, numeric)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Forensic Provenance Metadata */}
          <section className="border-t border-[#DCE4E0] dark:border-[#1A2B23] pt-6">
            <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              Forensic Provenance & Custody
            </h3>
            <dl className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 text-xs">
              <div>
                <dt className="text-[#4B5F55] dark:text-[#8FA89C]">Origin Source</dt>
                <dd className="mt-0.5 font-mono text-[#0B1410] dark:text-[#E6F4EC] break-all">
                  {event.originSource}
                </dd>
              </div>
              <div>
                <dt className="text-[#4B5F55] dark:text-[#8FA89C]">Trust Boundary</dt>
                <dd className="mt-0.5 text-[#0B1410] dark:text-[#E6F4EC]">
                  {formatOriginTrust(event.originTrust)} · {event.agentRuntime}
                </dd>
              </div>
              <div>
                <dt className="text-[#4B5F55] dark:text-[#8FA89C]">Memory Key</dt>
                <dd className="mt-0.5 font-mono text-[#0B1410] dark:text-[#E6F4EC]">
                  {event.memoryKey}
                </dd>
              </div>
              <div>
                <dt className="text-[#4B5F55] dark:text-[#8FA89C]">Sessions Traversed</dt>
                <dd className="mt-0.5 font-mono text-[#0B1410] dark:text-[#E6F4EC]">
                  {event.crossSessionIds.join(' -> ')}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[#4B5F55] dark:text-[#8FA89C]">
                  SHA-256 Content Hash
                </dt>
                <dd className="mt-1 flex items-center justify-between gap-2 rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#050807] px-3 py-2 font-mono text-[11px] text-[#1F3128] dark:text-[#C4D8CE]">
                  <span className="truncate">{event.sha256Hash}</span>
                  <button
                    type="button"
                    onClick={handleCopyHash}
                    className="inline-flex items-center gap-1 text-[#4B5F55] hover:text-[#0B1410] dark:text-[#8FA89C] dark:hover:text-[#ECFDF5] shrink-0"
                  >
                    {copiedHash ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copiedHash ? 'Copied' : 'Copy'}</span>
                  </button>
                </dd>
              </div>
            </dl>
          </section>

          {/* Defanged Forensic Evidence */}
          <section className="border-t border-[#DCE4E0] dark:border-[#1A2B23] pt-6">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                Preserved Evidence Payload (Defanged)
              </h3>
              <span className="font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                {event.byteLength} bytes
              </span>
            </div>
            <pre className="mt-3 whitespace-pre-wrap break-words rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#050807] p-4 font-mono text-xs leading-relaxed text-[#0B1410] dark:text-[#D1E5DB]">
              {event.defangedPayload}
            </pre>
            {event.exfilTargets.length > 0 && (
              <div className="mt-3 rounded-md border border-red-300 dark:border-red-500/30 bg-red-50 dark:bg-red-950/20 p-3 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-red-700 dark:text-red-300">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Intercepted Outbound Exfiltration Targets
                </div>
                <ul className="mt-1.5 space-y-1 font-mono text-[11px] text-red-700 dark:text-red-200/90">
                  {event.exfilTargets.map((target) => (
                    <li key={target} className="break-all">
                      {target}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {/* Semantic AI Analysis */}
          <section className="border-t border-[#DCE4E0] dark:border-[#1A2B23] pt-6">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                Layer 3 Semantic Assessment
              </h3>
              {event.semanticAnalysis.model && (
                <span className="font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C]">
                  {event.semanticAnalysis.model}
                </span>
              )}
            </div>

            {event.semanticAnalysis.status === 'completed' &&
            event.semanticAnalysis.summary ? (
              <div className="mt-3 space-y-3">
                <p className="text-sm leading-relaxed text-[#1F3128] dark:text-[#C4D8CE]">
                  {event.semanticAnalysis.summary}
                </p>
                {event.semanticAnalysis.recommendedActions &&
                  event.semanticAnalysis.recommendedActions.length > 0 && (
                    <div>
                      <h4 className="text-xs font-semibold text-[#4B5F55] dark:text-[#8FA89C]">
                        Automated Incident Response Playbook
                      </h4>
                      <ol className="mt-2 space-y-1.5 text-xs text-[#1F3128] dark:text-[#C4D8CE] list-decimal list-inside">
                        {event.semanticAnalysis.recommendedActions.map((act, idx) => (
                          <li key={idx} className="leading-relaxed">
                            {act}
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}
              </div>
            ) : event.semanticAnalysis.status === 'error' ? (
              <p className="mt-2 rounded-md border border-amber-300 dark:border-amber-500/30 bg-amber-50 dark:bg-amber-950/20 p-3 text-xs text-amber-800 dark:text-amber-200">
                {event.semanticAnalysis.error}
              </p>
            ) : (
              <p className="mt-2 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
                Semantic LLM classification was skipped for this inspection.
              </p>
            )}
          </section>

          {/* MITRE ATT&CK / ATLAS Mapping */}
          {event.mitreMappings.length > 0 && (
            <section className="border-t border-[#DCE4E0] dark:border-[#1A2B23] pt-6">
              <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                Mapped MITRE ATT&CK & ATLAS Techniques
              </h3>
              <div className="mt-3 divide-y divide-[#DCE4E0] dark:divide-[#1A2B23] border border-[#DCE4E0] dark:border-[#1A2B23] rounded-md">
                {event.mitreMappings.map((m) => (
                  <div key={m.id} className="p-3.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-medium text-[#0B1410] dark:text-[#ECFDF5]">
                        <span className="font-mono text-emerald-700 dark:text-emerald-400">
                          {m.id}
                        </span>
                        <span className="mx-2 text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                          ·
                        </span>
                        <span>{m.technique}</span>
                      </div>
                      <span className="font-mono text-[#4B5F55] dark:text-[#8FA89C] tabular-nums shrink-0">
                        {m.confidence}% conf
                      </span>
                    </div>
                    <p className="mt-1 text-[#4B5F55] dark:text-[#8FA89C]">
                      {m.framework} / {m.tactic} — {m.description}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Analyst Override Note & Audit Trail */}
          <section className="border-t border-[#DCE4E0] dark:border-[#1A2B23] pt-6">
            <h3 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              Immutable Audit Log
            </h3>
            <div className="mt-3">
              <label
                htmlFor="drawer-analyst-note"
                className="block text-xs text-[#4B5F55] dark:text-[#8FA89C]"
              >
                Analyst audit note (attached to next Quarantine / Release action)
              </label>
              <input
                id="drawer-analyst-note"
                type="text"
                value={analystNote}
                onChange={(e) => setAnalystNote(e.target.value)}
                placeholder="e.g., Confirmed false positive after reviewing SharePoint revision"
                className="mt-1.5 w-full rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#050807] px-3 py-2 text-xs text-[#0B1410] dark:text-[#ECFDF5] placeholder:text-[#6E8278] dark:placeholder:text-[#5B7367] focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <ul className="mt-4 space-y-2.5 text-xs">
              {event.auditTrail.map((entry, idx) => (
                <li
                  key={`${entry.timestamp}-${idx}`}
                  className="border-b border-[#E8EFEA] dark:border-[#15241D] pb-2.5 last:border-b-0"
                >
                  <div className="flex items-center justify-between text-[#4B5F55] dark:text-[#8FA89C] font-mono text-[11px] tabular-nums">
                    <span>
                      {entry.action} · {entry.actor}
                    </span>
                    <span>{formatUtcTimestamp(entry.timestamp)}</span>
                  </div>
                  <p className="mt-1 text-[#1F3128] dark:text-[#C4D8CE]">
                    {entry.note}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </aside>
    </div>
  );
}
