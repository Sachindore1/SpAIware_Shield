import { useEffect, useMemo, useState } from 'react';
import {
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Download,
  Lock,
  Unlock,
} from 'lucide-react';
import type { ForensicMemoryEvent, ProvenanceHop } from '../types/siem';
import {
  formatUtcTimestamp,
  getSeverityMeta,
  getStatusMeta,
} from '../utils/formatters';
import { generateIncidentPdfReport } from '../utils/pdfReport';
import { InfoTooltip } from './InfoTooltip';

interface InvestigationGraphViewProps {
  events: ForensicMemoryEvent[];
  initialEventId?: string | null;
  isDark: boolean;
  onQuarantine: (id: string, note: string) => Promise<void>;
  onRelease: (id: string, note: string) => Promise<void>;
  onInspectFull: (event: ForensicMemoryEvent) => void;
}

function getTrustNodeStyle(
  trust: ProvenanceHop['trustLevel'],
  isDark: boolean
): { stroke: string; fill: string; label: string; badgeText: string } {
  switch (trust) {
    case 'untrusted':
      return {
        stroke: isDark ? '#F59E0B' : '#D97706',
        fill: isDark ? '#1A160D' : '#FFFBEB',
        label: 'Untrusted Input',
        badgeText: 'text-amber-600 dark:text-amber-400',
      };
    case 'tainted':
      return {
        stroke: isDark ? '#EF4444' : '#DC2626',
        fill: isDark ? '#1E1113' : '#FEF2F2',
        label: 'Tainted / Isolated',
        badgeText: 'text-red-600 dark:text-red-400',
      };
    case 'privileged':
      return {
        stroke: isDark ? '#10B981' : '#059669',
        fill: isDark ? '#0B1D15' : '#ECFDF5',
        label: 'Privileged Session',
        badgeText: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'external_sink':
      return {
        stroke: isDark ? '#EF4444' : '#DC2626',
        fill: isDark ? '#241013' : '#FEF2F2',
        label: 'Covert Exfil Sink',
        badgeText: 'text-red-600 dark:text-red-400',
      };
  }
}

export function InvestigationGraphView({
  events,
  initialEventId,
  isDark,
  onQuarantine,
  onRelease,
  onInspectFull,
}: InvestigationGraphViewProps) {
  const [selectedEventId, setSelectedEventId] = useState<string>(
    initialEventId || events[0]?.id || ''
  );
  const [selectedHopId, setSelectedHopId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (initialEventId && events.some((e) => e.id === initialEventId)) {
      setSelectedEventId(initialEventId);
    }
  }, [initialEventId, events]);

  const activeEvent = useMemo(
    () => events.find((e) => e.id === selectedEventId) ?? events[0] ?? null,
    [events, selectedEventId]
  );

  useEffect(() => {
    if (activeEvent) {
      setSelectedHopId(activeEvent.provenanceChain[0]?.hopId ?? null);
    }
  }, [activeEvent?.id]);

  if (!activeEvent) {
    return (
      <div className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-10 text-center text-sm text-[#4B5F55] dark:text-[#8FA89C]">
        No forensic incidents available to graph yet.
      </div>
    );
  }

  const hops = activeEvent.provenanceChain;
  const activeHop =
    hops.find((h) => h.hopId === selectedHopId) ?? hops[0] ?? null;

  const nodeWidth = 216;
  const nodeHeight = 86;
  const xSpacing = 268;
  const baseCanvasWidth = Math.max(820, hops.length * xSpacing + 80);
  const baseCanvasHeight = 340;

  const positionedNodes = hops.map((hop, idx) => {
    const x = 44 + idx * xSpacing;
    const y = idx % 2 === 0 ? 74 : 178;
    return { hop, x, y };
  });

  const sev = getSeverityMeta(activeEvent.severity);
  const statusMeta = getStatusMeta(activeEvent.status);

  const handleToggleQuarantine = async () => {
    setBusy(true);
    try {
      if (activeEvent.status === 'quarantined') {
        await onRelease(
          activeEvent.id,
          'Released directly from Investigation Graph console.'
        );
      } else {
        await onQuarantine(
          activeEvent.id,
          'Quarantined directly from Investigation Graph console.'
        );
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Left Incident Selector Rail */}
      <aside className="xl:col-span-3 border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] overflow-hidden">
        <div className="border-b border-[#DCE4E0] dark:border-[#1A2B23] px-4 py-3.5">
          <div className="flex items-center gap-1.5">
            <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              Attack Provenance Chains
            </h2>
            <InfoTooltip
              align="left"
              label="About Attack Provenance Chains"
              text="Shows the end-to-end chain of custody for each memory write from its untrusted source across session boundaries."
            />
          </div>
          <p className="mt-0.5 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
            Select an incident to trace cross-session lineage
          </p>
        </div>
        <div className="divide-y divide-[#E8EFEA] dark:divide-[#15241D] max-h-[600px] overflow-y-auto">
          {events.map((ev) => {
            const evSev = getSeverityMeta(ev.severity);
            const isActive = ev.id === activeEvent.id;
            return (
              <button
                key={ev.id}
                type="button"
                onClick={() => setSelectedEventId(ev.id)}
                className={`w-full text-left px-4 py-3.5 transition-colors ${
                  isActive
                    ? 'bg-emerald-50 dark:bg-emerald-950/35 text-[#0B1410] dark:text-[#ECFDF5]'
                    : 'hover:bg-[#F3F7F5] dark:hover:bg-[#111D17] text-[#33463D] dark:text-[#B4C7BD]'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs font-mono tabular-nums">
                  <span className="font-medium text-[#0B1410] dark:text-[#ECFDF5]">
                    {ev.incidentId}
                  </span>
                  <span className={`font-semibold ${evSev.textClass}`}>
                    {ev.riskScore}/100
                  </span>
                </div>
                <div className="mt-1 text-xs font-medium truncate">
                  {ev.attackCategory}
                </div>
                <div className="mt-0.5 text-[11px] text-[#4B5F55] dark:text-[#8FA89C] truncate">
                  {ev.provenanceChain.length} provenance hops · {ev.modelProvider}
                </div>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Main Graph Viewport & Node Inspector */}
      <div className="xl:col-span-9 space-y-6">
        <div className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] overflow-hidden">
          {/* Graph Header Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#DCE4E0] dark:border-[#1A2B23] px-5 py-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-[#4B5F55] dark:text-[#8FA89C] font-mono tabular-nums">
                <span className="text-[#0B1410] dark:text-[#ECFDF5] font-semibold">
                  {activeEvent.incidentId}
                </span>
                <span aria-hidden="true">·</span>
                <span className={sev.textClass}>
                  {sev.label} ({activeEvent.riskScore}/100)
                </span>
                <span aria-hidden="true">·</span>
                <span className={statusMeta.textClass}>
                  {statusMeta.label}
                </span>
              </div>
              <h2 className="mt-1 text-base font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                {activeEvent.attackCategory} — Cross-Session Lineage
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#070B09]">
                <button
                  type="button"
                  onClick={() =>
                    setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))
                  }
                  className="p-2 text-[#33463D] hover:text-[#0B1410] dark:text-[#B4C7BD] dark:hover:text-[#ECFDF5] transition-colors"
                  aria-label="Zoom out graph"
                >
                  <ZoomOut className="h-3.5 w-3.5" />
                </button>
                <span className="px-2 font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                  {Math.round(zoom * 100)}%
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setZoom((z) => Math.min(1.4, Number((z + 0.15).toFixed(2))))
                  }
                  className="p-2 text-[#33463D] hover:text-[#0B1410] dark:text-[#B4C7BD] dark:hover:text-[#ECFDF5] transition-colors"
                  aria-label="Zoom in graph"
                >
                  <ZoomIn className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setZoom(1)}
                  className="border-l border-[#CBD7D1] dark:border-[#21362C] p-2 text-[#33463D] hover:text-[#0B1410] dark:text-[#B4C7BD] dark:hover:text-[#ECFDF5] transition-colors"
                  aria-label="Reset zoom"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                </button>
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={handleToggleQuarantine}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#070B09] px-3 py-2 text-xs font-medium text-[#0B1410] dark:text-[#E6F4EC] hover:bg-[#E5ECE8] dark:hover:bg-[#13211B] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                {activeEvent.status === 'quarantined' ? (
                  <>
                    <Unlock className="h-3.5 w-3.5 text-amber-500" />
                    Release Memory
                  </>
                ) : (
                  <>
                    <Lock className="h-3.5 w-3.5 text-red-500" />
                    Quarantine
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => generateIncidentPdfReport(activeEvent)}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                Export PDF
              </button>
            </div>
          </div>

          {/* Interactive SVG Investigation Canvas */}
          <div className="overflow-x-auto bg-[#F8FAF9] dark:bg-[#050807] p-4">
            <svg
              width={baseCanvasWidth * zoom}
              height={baseCanvasHeight * zoom}
              viewBox={`0 0 ${baseCanvasWidth} ${baseCanvasHeight}`}
              className="block select-none"
              role="img"
              aria-label={`Provenance graph for ${activeEvent.incidentId}`}
            >
              <defs>
                <pattern
                  id="siem-grid"
                  width="24"
                  height="24"
                  patternUnits="userSpaceOnUse"
                >
                  <path
                    d="M 24 0 L 0 0 0 24"
                    fill="none"
                    stroke={isDark ? '#14231C' : '#E2EAE6'}
                    strokeWidth="0.7"
                  />
                </pattern>
                <marker
                  id="arrow-taint"
                  viewBox="0 0 10 10"
                  refX="9"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#EF4444" />
                </marker>
                <marker
                  id="arrow-clean"
                  viewBox="0 0 10 10"
                  refX="9"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#10B981" />
                </marker>
              </defs>

              <rect
                width={baseCanvasWidth}
                height={baseCanvasHeight}
                fill="url(#siem-grid)"
              />

              {/* Directed Provenance Edges */}
              {positionedNodes.map((node, idx) => {
                if (idx === positionedNodes.length - 1) return null;
                const next = positionedNodes[idx + 1];
                const startX = node.x + nodeWidth;
                const startY = node.y + nodeHeight / 2;
                const endX = next.x - 4;
                const endY = next.y + nodeHeight / 2;
                const midX = (startX + endX) / 2;
                const isMaliciousPath =
                  activeEvent.riskScore >= 50 ||
                  next.hop.trustLevel === 'tainted' ||
                  next.hop.trustLevel === 'external_sink';

                return (
                  <g key={`edge-${node.hop.hopId}`}>
                    <path
                      d={`M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${endY}, ${endX} ${endY}`}
                      fill="none"
                      stroke={isMaliciousPath ? '#EF4444' : '#10B981'}
                      strokeWidth="2"
                      strokeDasharray={
                        next.hop.stage === 'exfiltration' ? '6 4' : undefined
                      }
                      markerEnd={
                        isMaliciousPath
                          ? 'url(#arrow-taint)'
                          : 'url(#arrow-clean)'
                      }
                    />
                    <text
                      x={midX}
                      y={(startY + endY) / 2 - 10}
                      textAnchor="middle"
                      fill={isDark ? '#8FA89C' : '#4B5F55'}
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {next.hop.stage === 'exfiltration'
                        ? 'BLOCKED EGRESS'
                        : next.hop.stage === 'retrieval'
                        ? 'CROSS-SESSION'
                        : 'TAINT HOP'}
                    </text>
                  </g>
                );
              })}

              {/* Provenance Nodes */}
              {positionedNodes.map(({ hop, x, y }, idx) => {
                const style = getTrustNodeStyle(hop.trustLevel, isDark);
                const isSelected = activeHop?.hopId === hop.hopId;

                return (
                  <g
                    key={hop.hopId}
                    onClick={() => setSelectedHopId(hop.hopId)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={x}
                      y={y}
                      width={nodeWidth}
                      height={nodeHeight}
                      rx="6"
                      fill={style.fill}
                      stroke={isSelected ? '#10B981' : style.stroke}
                      strokeWidth={isSelected ? '2.4' : '1.2'}
                    />
                    <text
                      x={x + 12}
                      y={y + 22}
                      fill={isDark ? '#8FA89C' : '#4B5F55'}
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {`0${idx + 1} · ${style.label.toUpperCase()}`}
                    </text>
                    <text
                      x={x + 12}
                      y={y + 44}
                      fill={isDark ? '#ECFDF5' : '#0B1410'}
                      fontSize="12.5"
                      fontWeight="600"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                    >
                      {hop.label.length > 26
                        ? `${hop.label.slice(0, 25)}…`
                        : hop.label}
                    </text>
                    <text
                      x={x + 12}
                      y={y + 66}
                      fill={isDark ? '#8FA89C' : '#4B5F55'}
                      fontSize="10.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {hop.entityId.length > 29
                        ? `${hop.entityId.slice(0, 28)}…`
                        : hop.entityId}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Graph Legend Strip */}
          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#DCE4E0] dark:border-[#1A2B23] px-5 py-3 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
            <div className="flex flex-wrap items-center gap-4">
              <span>Click any node to inspect custody details</span>
              <span aria-hidden="true">·</span>
              <span>Untrusted (Amber) · Tainted/Blocked (Crimson) · Privileged (Emerald)</span>
            </div>
            <button
              type="button"
              onClick={() => onInspectFull(activeEvent)}
              className="font-medium text-emerald-700 hover:text-emerald-800 dark:text-emerald-400 dark:hover:text-emerald-300 transition-colors"
            >
              Open Full Forensic Dossier
            </button>
          </div>
        </div>

        {/* Selected Node Forensic Inspector Panel */}
        {activeHop && (
          <section className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs text-[#4B5F55] dark:text-[#8FA89C] font-mono">
                  Selected Provenance Node · {activeHop.stage} ·{' '}
                  {formatUtcTimestamp(activeHop.timestamp)}
                </div>
                <h3 className="mt-1 text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                  {activeHop.label}
                </h3>
              </div>
              <span
                className={`text-xs font-medium ${
                  getTrustNodeStyle(activeHop.trustLevel, isDark).badgeText
                }`}
              >
                {getTrustNodeStyle(activeHop.trustLevel, isDark).label}
              </span>
            </div>

            <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div>
                <div className="text-[#4B5F55] dark:text-[#8FA89C]">
                  Entity / Endpoint Identifier
                </div>
                <div className="mt-1 font-mono text-[#0B1410] dark:text-[#E6F4EC] break-all">
                  {activeHop.entityId}
                </div>
              </div>
              <div>
                <div className="flex items-center gap-1.5 text-[#4B5F55] dark:text-[#8FA89C]">
                  <span>Cryptographic Custody Digest</span>
                  <InfoTooltip
                    align="right"
                    label="About SHA-256 Digest"
                    text="Immutable SHA-256 hash of the raw intercepted memory payload verifying forensic chain of custody."
                  />
                </div>
                <div className="mt-1 font-mono text-[#0B1410] dark:text-[#E6F4EC] truncate">
                  sha256:{activeEvent.sha256Hash}
                </div>
              </div>
              <div className="md:col-span-2">
                <div className="text-[#4B5F55] dark:text-[#8FA89C]">
                  Forensic Observation
                </div>
                <p className="mt-1 text-[#1F3128] dark:text-[#C4D8CE] leading-relaxed">
                  {activeHop.detail}
                </p>
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
