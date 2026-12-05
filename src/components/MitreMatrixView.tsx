import { useMemo, useState } from 'react';
import type { ForensicMemoryEvent, MitreMapping } from '../types/siem';
import { getSeverityMeta } from '../utils/formatters';
import { InfoTooltip } from './InfoTooltip';

interface MitreMatrixViewProps {
  events: ForensicMemoryEvent[];
  mitreCatalog: Omit<MitreMapping, 'confidence'>[];
  onSelectEvent: (event: ForensicMemoryEvent) => void;
}

const TACTIC_COLUMNS = [
  'Initial Access',
  'Persistence',
  'Defense Evasion',
  'Collection',
  'Exfiltration',
  'Impact',
] as const;

export function MitreMatrixView({
  events,
  mitreCatalog,
  onSelectEvent,
}: MitreMatrixViewProps) {
  const [selectedTechId, setSelectedTechId] = useState<string>(
    mitreCatalog[0]?.id ?? 'AML.T0080'
  );

  const techniqueTelemetry = useMemo(() => {
    const map = new Map<
      string,
      { hits: number; maxConfidence: number; linkedEvents: ForensicMemoryEvent[] }
    >();

    for (const tech of mitreCatalog) {
      map.set(tech.id, { hits: 0, maxConfidence: 0, linkedEvents: [] });
    }

    for (const ev of events) {
      for (const m of ev.mitreMappings) {
        const entry = map.get(m.id) ?? {
          hits: 0,
          maxConfidence: 0,
          linkedEvents: [],
        };
        entry.hits += 1;
        entry.maxConfidence = Math.max(entry.maxConfidence, m.confidence);
        entry.linkedEvents.push(ev);
        map.set(m.id, entry);
      }
    }
    return map;
  }, [events, mitreCatalog]);

  const activeTech =
    mitreCatalog.find((t) => t.id === selectedTechId) ?? mitreCatalog[0];
  const activeStats = activeTech
    ? techniqueTelemetry.get(activeTech.id)
    : undefined;

  return (
    <div className="space-y-6">
      {/* Header Summary */}
      <section className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              MITRE ATT&CK & ATLAS Adversarial AI Threat Matrix
            </h2>
            <InfoTooltip
              align="left"
              label="About MITRE ATT&CK and ATLAS Mapping"
              text="MITRE ATLAS catalogs adversarial ML/LLM tactics while ATT&CK tracks enterprise exfiltration and persistence. Click any technique cell to drill into correlated incidents."
            />
          </div>
          <p className="mt-1 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
            Live coverage mapping cross-session memory poisoning, Unicode evasion, and covert Markdown exfiltration signals directly to enterprise SOC threat taxonomy.
          </p>
        </div>
        <div className="font-mono text-xs text-emerald-700 dark:text-emerald-400 font-semibold tabular-nums whitespace-nowrap">
          {Array.from(techniqueTelemetry.values()).filter((v) => v.hits > 0).length} /{' '}
          {mitreCatalog.length} techniques active
        </div>
      </section>

      {/* Matrix Columns */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-6 gap-4">
        {TACTIC_COLUMNS.map((tactic) => {
          const items = mitreCatalog.filter((t) => t.tactic === tactic);
          return (
            <div
              key={tactic}
              className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] flex flex-col overflow-hidden"
            >
              <div className="border-b border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#101B16] px-3.5 py-2.5">
                <h3 className="text-xs font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                  {tactic}
                </h3>
                <div className="mt-0.5 font-mono text-[11px] text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                  {items.length} technique{items.length === 1 ? '' : 's'}
                </div>
              </div>

              <div className="p-2.5 space-y-2.5 flex-1">
                {items.map((tech) => {
                  const stat = techniqueTelemetry.get(tech.id);
                  const hits = stat?.hits ?? 0;
                  const isSelected = activeTech?.id === tech.id;

                  return (
                    <button
                      key={tech.id}
                      type="button"
                      onClick={() => setSelectedTechId(tech.id)}
                      className={`w-full text-left rounded-md border p-3 transition-colors ${
                        isSelected
                          ? 'border-emerald-600 dark:border-emerald-500 bg-emerald-50 dark:bg-emerald-950/40'
                          : hits > 0
                          ? 'border-red-300 dark:border-red-500/35 bg-red-50/70 dark:bg-red-950/15 hover:border-red-400'
                          : 'border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F8FAF9] dark:bg-[#070B09] hover:border-[#B6C7BF] dark:hover:border-[#284235]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 font-mono text-[11px] tabular-nums">
                        <span
                          className={
                            hits > 0
                              ? 'text-red-600 dark:text-red-300 font-semibold'
                              : 'text-[#4B5F55] dark:text-[#8FA89C]'
                          }
                        >
                          {tech.id}
                        </span>
                        <span className="text-[#4B5F55] dark:text-[#8FA89C]">
                          {hits > 0 ? `${hits} hits` : '0 hits'}
                        </span>
                      </div>
                      <div className="mt-1.5 text-xs font-medium text-[#0B1410] dark:text-[#ECFDF5] leading-snug">
                        {tech.technique}
                      </div>
                      <div className="mt-1.5 text-[11px] text-[#4B5F55] dark:text-[#8FA89C] font-mono tabular-nums">
                        {tech.framework}
                        {hits > 0 ? ` · ${stat?.maxConfidence}% conf` : ''}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </section>

      {/* Technique Forensic Drilldown */}
      {activeTech && (
        <section className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#DCE4E0] dark:border-[#1A2B23] pb-4">
            <div>
              <div className="font-mono text-xs text-emerald-700 dark:text-emerald-400 font-semibold">
                {activeTech.id} · {activeTech.framework} · {activeTech.tactic}
              </div>
              <h3 className="mt-1 text-base font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                {activeTech.technique}
              </h3>
              <p className="mt-1.5 text-xs text-[#33463D] dark:text-[#B4C7BD] max-w-3xl leading-relaxed">
                {activeTech.description}
              </p>
            </div>
            <div className="text-right font-mono text-xs tabular-nums">
              <div className="text-[#4B5F55] dark:text-[#8FA89C]">
                Observed Incidents
              </div>
              <div className="mt-0.5 text-xl font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                {activeStats?.hits ?? 0}
              </div>
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-[#33463D] dark:text-[#B4C7BD]">
              Correlated Forensic Memory Events
            </h4>
            {!activeStats || activeStats.linkedEvents.length === 0 ? (
              <p className="mt-2 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
                No observed memory events have triggered {activeTech.id} yet. Test payloads in the Live Scanner to simulate this tactic.
              </p>
            ) : (
              <div className="mt-3 divide-y divide-[#DCE4E0] dark:divide-[#1A2B23] border border-[#DCE4E0] dark:border-[#1A2B23] rounded-md">
                {activeStats.linkedEvents.map((ev) => {
                  const sev = getSeverityMeta(ev.severity);
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => onSelectEvent(ev)}
                      className="w-full text-left flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-[#F3F7F5] dark:hover:bg-[#111D17] transition-colors text-xs"
                    >
                      <div>
                        <span className="font-mono font-medium text-[#0B1410] dark:text-[#ECFDF5]">
                          {ev.incidentId}
                        </span>
                        <span className="mx-2 text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-[#1F3128] dark:text-[#D1E5DB]">
                          {ev.attackCategory}
                        </span>
                        <span className="mx-2 text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-[#4B5F55] dark:text-[#8FA89C]">
                          {ev.memoryKey}
                        </span>
                      </div>
                      <div className="font-mono tabular-nums">
                        <span className={`font-semibold ${sev.textClass}`}>
                          {ev.riskScore}/100
                        </span>
                        <span className="mx-2 text-[#94A89E] dark:text-[#3E584B]" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-[#4B5F55] dark:text-[#8FA89C]">
                          {ev.status}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
