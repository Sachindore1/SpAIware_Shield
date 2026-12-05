import { useEffect, useMemo, useState } from 'react';
import { Lock, Unlock, Download, Eye } from 'lucide-react';
import type { ForensicMemoryEvent, MemoryStatus } from '../types/siem';
import {
  formatOriginTrust,
  formatUtcTimestamp,
  getSeverityMeta,
  getStatusMeta,
} from '../utils/formatters';
import { generateIncidentPdfReport } from '../utils/pdfReport';
import { InfoTooltip } from './InfoTooltip';

interface QuarantineVaultViewProps {
  events: ForensicMemoryEvent[];
  autoQuarantineThreshold: number;
  onUpdateThreshold: (threshold: number) => Promise<void>;
  onQuarantine: (id: string, note: string) => Promise<void>;
  onRelease: (id: string, note: string) => Promise<void>;
  onInspectEvent: (event: ForensicMemoryEvent) => void;
}

export function QuarantineVaultView({
  events,
  autoQuarantineThreshold,
  onUpdateThreshold,
  onQuarantine,
  onRelease,
  onInspectEvent,
}: QuarantineVaultViewProps) {
  const [filter, setFilter] = useState<'all' | MemoryStatus>('quarantined');
  const [localThreshold, setLocalThreshold] = useState(autoQuarantineThreshold);
  const [savingThreshold, setSavingThreshold] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    setLocalThreshold(autoQuarantineThreshold);
  }, [autoQuarantineThreshold]);

  const filtered = useMemo(() => {
    if (filter === 'all') return events;
    return events.filter((e) => e.status === filter);
  }, [events, filter]);

  const counts = useMemo(
    () => ({
      all: events.length,
      quarantined: events.filter((e) => e.status === 'quarantined').length,
      active: events.filter((e) => e.status === 'active').length,
      released: events.filter((e) => e.status === 'released').length,
    }),
    [events]
  );

  const handleSaveThreshold = async () => {
    setSavingThreshold(true);
    try {
      await onUpdateThreshold(localThreshold);
    } finally {
      setSavingThreshold(false);
    }
  };

  const handleToggle = async (ev: ForensicMemoryEvent) => {
    setBusyId(ev.id);
    try {
      if (ev.status === 'quarantined') {
        await onRelease(
          ev.id,
          'Released from Quarantine Vault after forensic verification.'
        );
      } else {
        await onQuarantine(
          ev.id,
          'Manually quarantined in Forensic Vault by SOC analyst.'
        );
      }
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Policy Control Bar */}
      <section className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              Non-Destructive Forensic Quarantine Policy
            </h2>
            <InfoTooltip
              align="left"
              label="About Non-Destructive Quarantine"
              text="Blocks suspicious entries from entering future LLM context windows while keeping full raw evidence, SHA-256 hashes, and lineage intact for audits."
            />
          </div>
          <p className="mt-1 text-xs text-[#4B5F55] dark:text-[#8FA89C] max-w-2xl">
            Suspicious memory entries scoring at or above the enforcement threshold are isolated from LLM retrieval context while preserving their raw payload, SHA-256 hash, and full session lineage for incident forensics.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 shrink-0">
          <div className="flex items-center gap-3">
            <label
              htmlFor="quarantine-threshold-slider"
              className="inline-flex items-center gap-1 text-xs text-[#33463D] dark:text-[#B4C7BD] whitespace-nowrap"
            >
              <span>Auto-Quarantine Threshold</span>
              <InfoTooltip
                align="right"
                label="About Auto-Quarantine Threshold"
                text="Any memory write whose composite 0-100 risk score meets or exceeds this threshold is automatically quarantined in real time."
              />
            </label>
            <input
              id="quarantine-threshold-slider"
              type="range"
              min={20}
              max={95}
              step={5}
              value={localThreshold}
              onChange={(e) => setLocalThreshold(Number(e.target.value))}
              className="w-28 accent-emerald-600"
            />
            <span className="font-mono text-xs font-semibold text-[#0B1410] dark:text-[#ECFDF5] tabular-nums w-12 text-right">
              {localThreshold}/100
            </span>
          </div>
          <button
            type="button"
            disabled={savingThreshold || localThreshold === autoQuarantineThreshold}
            onClick={handleSaveThreshold}
            className="rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
          >
            {savingThreshold ? 'Saving...' : 'Apply Policy'}
          </button>
        </div>
      </section>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div
          className="flex items-center gap-1 rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-white dark:bg-[#0C1310] p-1"
          role="group"
          aria-label="Filter memory vault records"
        >
          {(
            [
              { id: 'quarantined', label: `Quarantined (${counts.quarantined})` },
              { id: 'active', label: `Active (${counts.active})` },
              { id: 'released', label: `Released (${counts.released})` },
              { id: 'all', label: `All Records (${counts.all})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                filter === tab.id
                  ? 'bg-emerald-600 text-white'
                  : 'text-[#4B5F55] hover:text-[#0B1410] dark:text-[#8FA89C] dark:hover:text-[#ECFDF5]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <span className="text-xs text-[#4B5F55] dark:text-[#8FA89C] font-mono tabular-nums">
          Showing {filtered.length} forensic memory record{filtered.length === 1 ? '' : 's'}
        </span>
      </div>

      {/* Vault Record List */}
      {filtered.length === 0 ? (
        <div className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-12 text-center">
          <p className="text-sm text-[#33463D] dark:text-[#B4C7BD]">
            No memory entries currently in this disposition state.
          </p>
        </div>
      ) : (
        <div className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] divide-y divide-[#DCE4E0] dark:divide-[#1A2B23]">
          {filtered.map((ev) => {
            const sev = getSeverityMeta(ev.severity);
            const st = getStatusMeta(ev.status);
            const isBusy = busyId === ev.id;

            return (
              <article key={ev.id} className="p-5 space-y-4">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#4B5F55] dark:text-[#8FA89C] font-mono tabular-nums">
                      <span className="text-[#0B1410] dark:text-[#ECFDF5] font-semibold">
                        {ev.incidentId}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{ev.memoryKey}</span>
                      <span aria-hidden="true">·</span>
                      <span className={sev.textClass}>
                        Risk {ev.riskScore}/100 ({sev.label})
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className={st.textClass}>{st.label}</span>
                    </div>

                    <h3 className="mt-1.5 text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                      {ev.attackCategory}
                    </h3>

                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
                      <span>{ev.modelProvider}</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatOriginTrust(ev.originTrust)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-[11px]">
                        sha256:{ev.sha256Hash.slice(0, 16)}…
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {formatUtcTimestamp(ev.timestamp)}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => onInspectEvent(ev)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#070B09] px-3 py-1.5 text-xs font-medium text-[#0B1410] dark:text-[#E6F4EC] hover:bg-[#E5ECE8] dark:hover:bg-[#13211B] transition-colors whitespace-nowrap"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      Inspect
                    </button>
                    <button
                      type="button"
                      onClick={() => generateIncidentPdfReport(ev)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#070B09] px-3 py-1.5 text-xs font-medium text-[#0B1410] dark:text-[#E6F4EC] hover:bg-[#E5ECE8] dark:hover:bg-[#13211B] transition-colors whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" />
                      PDF
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => handleToggle(ev)}
                      className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap disabled:opacity-50 ${
                        ev.status === 'quarantined'
                          ? 'border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20'
                          : 'border border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300 hover:bg-red-500/20'
                      }`}
                    >
                      {ev.status === 'quarantined' ? (
                        <>
                          <Unlock className="h-3.5 w-3.5" />
                          Release Override
                        </>
                      ) : (
                        <>
                          <Lock className="h-3.5 w-3.5" />
                          Quarantine
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Defanged Payload Evidence Preview */}
                <pre className="whitespace-pre-wrap break-words rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#070B09] p-3.5 font-mono text-xs text-[#1F3128] dark:text-[#C4D8CE] leading-relaxed">
                  {ev.defangedPayload}
                </pre>

                {/* Latest Audit Entry */}
                {ev.auditTrail[0] && (
                  <div className="text-[11px] text-[#4B5F55] dark:text-[#8FA89C] font-mono">
                    Latest custody entry ({ev.auditTrail[0].action}):{' '}
                    <span className="text-[#1F3128] dark:text-[#D1E5DB] font-sans">
                      {ev.auditTrail[0].note}
                    </span>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
