import { useMemo, useState } from 'react';
import { Search, ArrowUpRight, Download } from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Cell,
} from 'recharts';
import type {
  ForensicMemoryEvent,
  SeverityLevel,
  SiemSummaryStats,
} from '../types/siem';
import {
  formatOriginTrust,
  formatRelativeTime,
  getSeverityMeta,
  getStatusMeta,
} from '../utils/formatters';
import { generateIncidentPdfReport } from '../utils/pdfReport';
import { InfoTooltip } from './InfoTooltip';

interface OverviewViewProps {
  events: ForensicMemoryEvent[];
  stats: SiemSummaryStats;
  isDark: boolean;
  onSelectEvent: (event: ForensicMemoryEvent) => void;
  onOpenScanner: () => void;
}

export function OverviewView({
  events,
  stats,
  isDark,
  onSelectEvent,
  onOpenScanner,
}: OverviewViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (severityFilter !== 'all' && ev.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ev.incidentId.toLowerCase().includes(q) ||
        ev.attackCategory.toLowerCase().includes(q) ||
        ev.memoryKey.toLowerCase().includes(q) ||
        ev.originSource.toLowerCase().includes(q) ||
        ev.modelProvider.toLowerCase().includes(q) ||
        ev.mitreMappings.some((m) => m.id.toLowerCase().includes(q))
      );
    });
  }, [events, searchQuery, severityFilter]);

  const timelineChartData = useMemo(() => {
    return [...events]
      .slice(0, 12)
      .reverse()
      .map((ev) => ({
        incident: ev.incidentId.replace('INC-2026-', '#'),
        risk: ev.riskScore,
        severity: ev.severity,
      }));
  }, [events]);

  const categoryBreakdown = useMemo(() => {
    const counts = new Map<string, { count: number; avgRisk: number; totalRisk: number }>();
    for (const ev of events) {
      const prev = counts.get(ev.attackCategory) ?? {
        count: 0,
        avgRisk: 0,
        totalRisk: 0,
      };
      const nextCount = prev.count + 1;
      const nextTotal = prev.totalRisk + ev.riskScore;
      counts.set(ev.attackCategory, {
        count: nextCount,
        totalRisk: nextTotal,
        avgRisk: Math.round(nextTotal / nextCount),
      });
    }
    return Array.from(counts.entries())
      .map(([category, info]) => ({ category, ...info }))
      .sort((a, b) => b.avgRisk - a.avgRisk);
  }, [events]);

  const gridStroke = isDark ? '#1A2B23' : '#DCE4E0';
  const tickFill = isDark ? '#8FA89C' : '#4B5F55';
  const tooltipBg = isDark ? '#080D0B' : '#FFFFFF';
  const tooltipBorder = isDark ? '#243B30' : '#CBD7D1';
  const tooltipText = isDark ? '#ECFDF5' : '#0B1410';

  return (
    <div className="space-y-8">
      {/* 4-Column Executive KPI Strip */}
      <section aria-label="SIEM key telemetry">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] divide-y sm:divide-y-0 sm:divide-x divide-[#DCE4E0] dark:divide-[#1A2B23]">
          <div className="p-5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-[#4B5F55] dark:text-[#8FA89C]">
              <span>Memory Writes Inspected</span>
              <InfoTooltip
                align="left"
                label="About Memory Writes Inspected"
                text="Total candidate LLM long-term memory writes intercepted in real time by Rust sidecars, Python SDK hooks, or webhook plugins."
              />
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-[#0B1410] dark:text-[#ECFDF5] tabular-nums">
                {stats.totalInspected}
              </span>
              <span className="font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                avg {stats.avgInspectionLatencyMs} ms
              </span>
            </div>
          </div>

          <div className="p-5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-[#4B5F55] dark:text-[#8FA89C]">
              <span>Quarantined Entries</span>
              <InfoTooltip
                label="About Quarantined Entries"
                text="Suspicious memory writes isolated from active LLM retrieval without destroying raw forensic evidence or SHA-256 hashes."
              />
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-red-600 dark:text-red-400 tabular-nums">
                {stats.activeQuarantines}
              </span>
              <span className="text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                {stats.criticalIncidents} critical
              </span>
            </div>
          </div>

          <div className="p-5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-[#4B5F55] dark:text-[#8FA89C]">
              <span>Covert Exfil Channels Blocked</span>
              <InfoTooltip
                label="About Covert Exfiltration Channels"
                text="Outbound Markdown images, HTML <img> tags, or parameterized telemetry URLs intercepted before client rendering could leak sensitive context."
              />
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
                {stats.exfilChannelsBlocked}
              </span>
              <span className="text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                {stats.crossSessionChainsDetected} cross-session chains
              </span>
            </div>
          </div>

          <div className="p-5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-[#4B5F55] dark:text-[#8FA89C]">
              <span>MITRE Techniques Observed</span>
              <InfoTooltip
                align="right"
                label="About MITRE Techniques Observed"
                text="Distinct adversarial AI and enterprise techniques mapped across MITRE ATLAS and MITRE ATT&CK from live incident detections."
              />
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-mono text-2xl font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                {stats.mitreTechniquesObserved}
              </span>
              <span className="font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums">
                mean risk {stats.meanRiskScore}/100
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Analytical Row */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Risk Score Timeline Chart */}
        <div className="lg:col-span-7 border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5 flex flex-col">
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-1.5">
                <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                  Composite Risk Score by Incident
                </h2>
                <InfoTooltip
                  label="About Composite Risk Score"
                  text="Fused 0-100 risk score combining L1 lexical/Unicode signals, L2 cross-session provenance taint, L3 LLM semantic classification, and L4 exfil checks."
                />
              </div>
              <p className="mt-0.5 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
                Real-time 0–100 fused detection telemetry across recent memory writes
              </p>
            </div>
            <span className="font-mono text-xs text-[#4B5F55] dark:text-[#8FA89C] tabular-nums whitespace-nowrap">
              Last {timelineChartData.length} events
            </span>
          </div>

          <div className="mt-4 h-56 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={timelineChartData}
                margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
              >
                <CartesianGrid
                  stroke={gridStroke}
                  strokeDasharray="3 3"
                  vertical={false}
                />
                <XAxis
                  dataKey="incident"
                  tick={{
                    fill: tickFill,
                    fontSize: 11,
                    fontFamily: 'JetBrains Mono',
                  }}
                  axisLine={{ stroke: gridStroke }}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{
                    fill: tickFill,
                    fontSize: 11,
                    fontFamily: 'JetBrains Mono',
                  }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{
                    fill: isDark
                      ? 'rgba(16, 185, 129, 0.08)'
                      : 'rgba(5, 150, 105, 0.06)',
                  }}
                  contentStyle={{
                    backgroundColor: tooltipBg,
                    borderColor: tooltipBorder,
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: tooltipText,
                  }}
                />
                <Bar
                  dataKey="risk"
                  name="Composite Risk"
                  radius={[3, 3, 0, 0]}
                  maxBarSize={32}
                >
                  {timelineChartData.map((entry, idx) => (
                    <Cell
                      key={idx}
                      fill={
                        entry.risk >= 80
                          ? '#EF4444'
                          : entry.risk >= 50
                          ? '#F59E0B'
                          : entry.risk >= 25
                          ? '#14B8A6'
                          : '#10B981'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Attack Vector Distribution */}
        <div className="lg:col-span-5 border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310] p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-1.5">
              <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
                Attack Class Distribution
              </h2>
              <InfoTooltip
                align="right"
                label="About Attack Class Distribution"
                text="Groups intercepted events by SpAIware threat vector so SOC teams can prioritize high-severity persistent memory campaigns."
              />
            </div>
            <p className="mt-0.5 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
              Cross-session threat taxonomy observed across connected LLM agents
            </p>

            <div className="mt-5 space-y-4">
              {categoryBreakdown.map((item) => {
                const barColor =
                  item.avgRisk >= 80
                    ? 'bg-red-600 dark:bg-red-500'
                    : item.avgRisk >= 50
                    ? 'bg-amber-500'
                    : 'bg-emerald-600 dark:bg-emerald-500';
                return (
                  <div key={item.category}>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#0B1410] dark:text-[#E6F4EC] font-medium truncate pr-3">
                        {item.category}
                      </span>
                      <span className="font-mono text-[#4B5F55] dark:text-[#8FA89C] tabular-nums whitespace-nowrap">
                        {item.count} events · avg {item.avgRisk}
                      </span>
                    </div>
                    <div className="mt-1.5 h-1.5 w-full rounded-sm bg-[#E5ECE8] dark:bg-[#17261F] overflow-hidden">
                      <div
                        className={`h-full ${barColor}`}
                        style={{ width: `${Math.max(4, item.avgRisk)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-[#DCE4E0] dark:border-[#1A2B23] flex items-center justify-between text-xs text-[#4B5F55] dark:text-[#8FA89C]">
            <span>Inspect a custom cross-session payload live</span>
            <button
              type="button"
              onClick={onOpenScanner}
              className="inline-flex items-center gap-1 font-medium text-emerald-700 hover:text-emerald-800 dark:text-emerald-400 dark:hover:text-emerald-300 transition-colors whitespace-nowrap"
            >
              Open Live Scanner
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* High-Density Forensic Event Stream Table */}
      <section className="border border-[#DCE4E0] dark:border-[#1A2B23] rounded-lg bg-white dark:bg-[#0C1310]">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE4E0] dark:border-[#1A2B23] px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-[#0B1410] dark:text-[#ECFDF5]">
              Live Forensic Memory Event Stream
            </h2>
            <p className="mt-0.5 text-xs text-[#4B5F55] dark:text-[#8FA89C]">
              Click any row to inspect SHA-256 provenance, multi-layer scores, and remediation controls
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Search input */}
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5E7368] dark:text-[#6B8578]" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search ID, MITRE, memory key..."
                className="w-56 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-[#F6F8F7] dark:bg-[#070B09] py-1.5 pl-8 pr-3 text-xs text-[#0B1410] dark:text-[#ECFDF5] placeholder:text-[#6E8278] dark:placeholder:text-[#5B7367] focus:border-emerald-500 focus:outline-none"
              />
            </div>

            {/* Interactive Segmented Severity Filter */}
            <div
              className="flex items-center gap-1 rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F6F8F7] dark:bg-[#070B09] p-1"
              role="group"
              aria-label="Filter events by severity"
            >
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'critical', label: 'Critical' },
                  { id: 'high', label: 'High' },
                  { id: 'low', label: 'Clean' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setSeverityFilter(tab.id)}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    severityFilter === tab.id
                      ? 'bg-emerald-600 text-white'
                      : 'text-[#4B5F55] hover:text-[#0B1410] dark:text-[#8FA89C] dark:hover:text-[#ECFDF5]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm text-[#33463D] dark:text-[#B4C7BD]">
              No forensic memory events match your current filter.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setSeverityFilter('all');
              }}
              className="mt-3 text-xs font-medium text-emerald-700 hover:text-emerald-800 dark:text-emerald-400 dark:hover:text-emerald-300"
            >
              Reset filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#DCE4E0] dark:border-[#1A2B23] text-xs font-medium text-[#4B5F55] dark:text-[#8FA89C]">
                  <th className="py-3 pl-5 pr-3 whitespace-nowrap">Incident</th>
                  <th className="py-3 px-3 whitespace-nowrap">Classification</th>
                  <th className="py-3 px-3 whitespace-nowrap">LLM & Origin</th>
                  <th className="py-3 px-3 whitespace-nowrap">MITRE IDs</th>
                  <th className="py-3 px-3 text-right whitespace-nowrap">Risk</th>
                  <th className="py-3 px-3 whitespace-nowrap">Status</th>
                  <th className="py-3 pl-3 pr-5 text-right whitespace-nowrap">Report</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E8EFEA] dark:divide-[#15241D] text-xs">
                {filteredEvents.map((ev) => {
                  const sev = getSeverityMeta(ev.severity);
                  const st = getStatusMeta(ev.status);
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => onSelectEvent(ev)}
                      className="cursor-pointer hover:bg-[#F3F7F5] dark:hover:bg-[#111D17] transition-colors"
                    >
                      <td className="py-3 pl-5 pr-3 whitespace-nowrap">
                        <div className="font-mono font-medium text-[#0B1410] dark:text-[#ECFDF5] tabular-nums">
                          {ev.incidentId}
                        </div>
                        <div className="text-[11px] text-[#5E7368] dark:text-[#6B8578] tabular-nums">
                          {formatRelativeTime(ev.timestamp)}
                        </div>
                      </td>

                      <td className="py-3 px-3">
                        <div className="font-medium text-[#0B1410] dark:text-[#ECFDF5]">
                          {ev.attackCategory}
                        </div>
                        <div className="font-mono text-[11px] text-[#4B5F55] dark:text-[#8FA89C] truncate max-w-[220px]">
                          {ev.memoryKey}
                        </div>
                      </td>

                      <td className="py-3 px-3">
                        <div className="text-[#1F3128] dark:text-[#D1E5DB]">
                          {ev.modelProvider}
                        </div>
                        <div className="text-[11px] text-[#4B5F55] dark:text-[#8FA89C] truncate max-w-[210px]">
                          {formatOriginTrust(ev.originTrust)} · {ev.agentRuntime}
                        </div>
                      </td>

                      <td className="py-3 px-3 font-mono text-[11px] text-[#33463D] dark:text-[#B4C7BD] whitespace-nowrap">
                        {ev.mitreMappings.length > 0
                          ? ev.mitreMappings
                              .slice(0, 2)
                              .map((m) => m.id)
                              .join(' · ')
                          : '—'}
                      </td>

                      <td className="py-3 px-3 text-right whitespace-nowrap font-mono tabular-nums">
                        <span className={`font-semibold ${sev.textClass}`}>
                          {ev.riskScore}
                        </span>
                        <span className="text-[#6E8278] dark:text-[#5B7367]">/100</span>
                      </td>

                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className={`font-medium ${st.textClass}`}>
                          {st.label}
                        </span>
                      </td>

                      <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            generateIncidentPdfReport(ev);
                          }}
                          className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-[#33463D] hover:bg-[#E5ECE8] hover:text-[#0B1410] dark:text-[#B4C7BD] dark:hover:bg-[#192A22] dark:hover:text-[#ECFDF5] transition-colors"
                          aria-label={`Download PDF report for ${ev.incidentId}`}
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>PDF</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
