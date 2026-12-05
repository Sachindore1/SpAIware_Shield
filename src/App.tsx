import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  GitBranch,
  Lock,
  Grid2x2,
  Terminal,
  BookOpen,
  Download,
  Menu,
  X,
  Play,
  Sun,
  Moon,
} from 'lucide-react';
import type {
  ForensicMemoryEvent,
  MitreMapping,
  SiemSummaryStats,
} from './types/siem';
import { OverviewView } from './components/OverviewView';
import { InvestigationGraphView } from './components/InvestigationGraphView';
import { QuarantineVaultView } from './components/QuarantineVaultView';
import { MitreMatrixView } from './components/MitreMatrixView';
import { LiveScannerAndPluginsView } from './components/LiveScannerAndPluginsView';
import { UsageGuideView } from './components/UsageGuideView';
import { ForensicDrawer } from './components/ForensicDrawer';
import { generateExecutiveSocPdfReport } from './utils/pdfReport';

type WorkspaceView =
  | 'overview'
  | 'graph'
  | 'quarantine'
  | 'mitre'
  | 'scanner'
  | 'guide';

const NAV_ITEMS: {
  id: WorkspaceView;
  label: string;
  breadcrumb: string;
  icon: typeof Activity;
}[] = [
  {
    id: 'overview',
    label: 'SIEM Overview',
    breadcrumb: 'Operations / Live SIEM Feed',
    icon: Activity,
  },
  {
    id: 'graph',
    label: 'Investigation Graph',
    breadcrumb: 'Forensics / Cross-Session Provenance Graph',
    icon: GitBranch,
  },
  {
    id: 'quarantine',
    label: 'Quarantine Vault',
    breadcrumb: 'Containment / Non-Destructive Memory Vault',
    icon: Lock,
  },
  {
    id: 'mitre',
    label: 'MITRE ATT&CK Matrix',
    breadcrumb: 'Threat Intelligence / ATT&CK & ATLAS',
    icon: Grid2x2,
  },
  {
    id: 'scanner',
    label: 'Live Scanner & Plugins',
    breadcrumb: 'Sensors / Real-Time Interceptor & SDKs',
    icon: Terminal,
  },
  {
    id: 'guide',
    label: 'How to Use & Guide',
    breadcrumb: 'Documentation / Real-Time Walkthrough & Setup',
    icon: BookOpen,
  },
];

const EMPTY_STATS: SiemSummaryStats = {
  totalInspected: 0,
  activeQuarantines: 0,
  criticalIncidents: 0,
  exfilChannelsBlocked: 0,
  meanRiskScore: 0,
  avgInspectionLatencyMs: 0,
  crossSessionChainsDetected: 0,
  mitreTechniquesObserved: 0,
};

export default function App() {
  const [activeView, setActiveView] = useState<WorkspaceView>('overview');
  const [isDark, setIsDark] = useState<boolean>(() => {
    if (typeof window === 'undefined') return true;
    const saved = window.localStorage.getItem('spaiware-theme');
    return saved ? saved === 'dark' : true;
  });
  const [events, setEvents] = useState<ForensicMemoryEvent[]>([]);
  const [stats, setStats] = useState<SiemSummaryStats>(EMPTY_STATS);
  const [mitreCatalog, setMitreCatalog] = useState<
    Omit<MitreMapping, 'confidence'>[]
  >([]);
  const [autoQuarantineThreshold, setAutoQuarantineThreshold] = useState(60);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<ForensicMemoryEvent | null>(
    null
  );
  const [graphTargetEventId, setGraphTargetEventId] = useState<string | null>(
    null
  );
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [liveBanner, setLiveBanner] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    window.localStorage.setItem('spaiware-theme', isDark ? 'dark' : 'light');
  }, [isDark]);

  const fetchDashboard = useCallback(async () => {
    try {
      const resp = await fetch('/api/dashboard');
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      setEvents(data.events ?? []);
      setStats(data.stats ?? EMPTY_STATS);
      setAutoQuarantineThreshold(data.autoQuarantineThreshold ?? 60);
      setMitreCatalog(data.mitreCatalog ?? []);
      setLoadError(null);
    } catch (err: unknown) {
      setLoadError(
        err instanceof Error
          ? err.message
          : 'Failed to load SIEM telemetry from backend.'
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboard();
  }, [fetchDashboard]);

  // Real-time Server-Sent Events subscription
  useEffect(() => {
    const source = new EventSource('/api/stream');

    source.addEventListener('connected', () => {
      setStreamConnected(true);
    });

    source.addEventListener('event_ingested', (e) => {
      try {
        const parsed = JSON.parse((e as MessageEvent).data);
        const incoming = parsed.payload as ForensicMemoryEvent;
        setEvents((prev) => {
          if (prev.some((item) => item.id === incoming.id)) return prev;
          return [incoming, ...prev];
        });
        if (parsed.stats) setStats(parsed.stats);
        setLiveBanner(
          `Intercepted ${incoming.incidentId}: ${incoming.attackCategory} (${incoming.riskScore}/100 · ${incoming.status})`
        );
        setTimeout(() => setLiveBanner(null), 5000);
      } catch {
        // Ignore malformed frame
      }
    });

    source.addEventListener('event_updated', (e) => {
      try {
        const parsed = JSON.parse((e as MessageEvent).data);
        const updated = parsed.payload as ForensicMemoryEvent;
        setEvents((prev) =>
          prev.map((item) => (item.id === updated.id ? updated : item))
        );
        setSelectedEvent((prev) =>
          prev && prev.id === updated.id ? updated : prev
        );
        if (parsed.stats) setStats(parsed.stats);
      } catch {
        // Ignore malformed frame
      }
    });

    source.addEventListener('threshold_updated', (e) => {
      try {
        const parsed = JSON.parse((e as MessageEvent).data);
        if (typeof parsed.autoQuarantineThreshold === 'number') {
          setAutoQuarantineThreshold(parsed.autoQuarantineThreshold);
        }
      } catch {
        // Ignore
      }
    });

    source.onerror = () => {
      setStreamConnected(false);
    };

    return () => {
      source.close();
    };
  }, []);

  const handleQuarantine = async (id: string, note: string) => {
    const resp = await fetch(`/api/memories/${id}/quarantine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
    if (resp.ok) {
      const data = await resp.json();
      setEvents((prev) =>
        prev.map((item) => (item.id === id ? data.event : item))
      );
      setSelectedEvent((prev) => (prev && prev.id === id ? data.event : prev));
      if (data.stats) setStats(data.stats);
    }
  };

  const handleRelease = async (id: string, note: string) => {
    const resp = await fetch(`/api/memories/${id}/release`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
    if (resp.ok) {
      const data = await resp.json();
      setEvents((prev) =>
        prev.map((item) => (item.id === id ? data.event : item))
      );
      setSelectedEvent((prev) => (prev && prev.id === id ? data.event : prev));
      if (data.stats) setStats(data.stats);
    }
  };

  const handleUpdateThreshold = async (threshold: number) => {
    const resp = await fetch('/api/settings/threshold', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ threshold }),
    });
    if (resp.ok) {
      const data = await resp.json();
      setAutoQuarantineThreshold(data.autoQuarantineThreshold);
    }
  };

  const handleEventAnalyzed = (ev: ForensicMemoryEvent) => {
    setEvents((prev) => {
      if (prev.some((item) => item.id === ev.id)) return prev;
      return [ev, ...prev];
    });
    fetchDashboard();
  };

  const handleOpenGraphForEvent = (eventId: string) => {
    setGraphTargetEventId(eventId);
    setActiveView('graph');
  };

  const currentNav =
    NAV_ITEMS.find((item) => item.id === activeView) ?? NAV_ITEMS[0];

  const SidebarContent = (
    <div className="flex h-full flex-col bg-white dark:bg-[#080D0B] border-r border-[#DCE4E0] dark:border-[#1A2B23]">
      {/* Wordmark */}
      <div className="flex h-14 items-center px-5 border-b border-[#DCE4E0] dark:border-[#1A2B23]">
        <span className="font-display text-base font-bold tracking-tight text-[#0B1410] dark:text-[#ECFDF5] whitespace-nowrap">
          SpAIware Shield
        </span>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-4 space-y-1" aria-label="SIEM sections">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveView(item.id);
                setMobileNavOpen(false);
              }}
              className={`w-full flex items-center justify-between rounded-md px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-emerald-600/12 text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300'
                  : 'text-[#4B5F55] hover:bg-[#F3F7F5] hover:text-[#0B1410] dark:text-[#8FA89C] dark:hover:bg-[#101B16] dark:hover:text-[#ECFDF5]'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </span>
              {item.id === 'quarantine' && stats.activeQuarantines > 0 && (
                <span className="font-mono text-xs text-red-600 dark:text-red-400 tabular-nums">
                  {stats.activeQuarantines}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Theme Mode Switcher + Real-Time SSE Stream Connection Footer */}
      <div className="border-t border-[#DCE4E0] dark:border-[#1A2B23] px-4 py-4 space-y-3.5 text-xs">
        <div
          className="grid grid-cols-2 gap-1 rounded-md border border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F4F7F5] dark:bg-[#050807] p-1"
          role="group"
          aria-label="Color theme"
        >
          <button
            type="button"
            onClick={() => setIsDark(true)}
            className={`inline-flex items-center justify-center gap-1.5 rounded py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              isDark
                ? 'bg-emerald-600 text-white'
                : 'text-[#4B5F55] hover:text-[#0B1410]'
            }`}
          >
            <Moon className="h-3.5 w-3.5" />
            <span>Dark</span>
          </button>
          <button
            type="button"
            onClick={() => setIsDark(false)}
            className={`inline-flex items-center justify-center gap-1.5 rounded py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              !isDark
                ? 'bg-emerald-600 text-white'
                : 'text-[#8FA89C] hover:text-[#ECFDF5]'
            }`}
          >
            <Sun className="h-3.5 w-3.5" />
            <span>Light</span>
          </button>
        </div>

        <div className="px-1 space-y-1 text-[#4B5F55] dark:text-[#8FA89C]">
          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                streamConnected ? 'bg-emerald-500' : 'bg-amber-500'
              }`}
              aria-hidden="true"
            />
            <span className="text-[#1F3128] dark:text-[#D1E5DB]">
              {streamConnected ? 'Live SSE Stream Active' : 'Reconnecting Stream'}
            </span>
          </div>
          <div className="font-mono text-[11px] text-[#5E7368] dark:text-[#6B8578] tabular-nums">
            Threshold: {autoQuarantineThreshold}/100 · Rust/Py SDK
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F6F8F7] text-[#0B1410] dark:bg-[#050807] dark:text-[#ECFDF5]">
      {/* Desktop Fixed Sidebar */}
      <aside className="hidden lg:block w-[248px] shrink-0 sticky top-0 h-screen">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden bg-black/60"
          onClick={() => setMobileNavOpen(false)}
        >
          <div
            className="w-[260px] h-full relative"
            onClick={(e) => e.stopPropagation()}
          >
            {SidebarContent}
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="absolute right-3 top-3.5 rounded p-1.5 text-[#4B5F55] dark:text-[#8FA89C] hover:text-[#0B1410] dark:hover:text-[#ECFDF5]"
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Contextual Breadcrumb Left + 2 Actions Right */}
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-[#DCE4E0] dark:border-[#1A2B23] bg-[#F6F8F7]/95 dark:bg-[#050807]/95 backdrop-blur px-4 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden rounded-md p-2 text-[#4B5F55] dark:text-[#8FA89C] hover:bg-[#E5ECE8] dark:hover:bg-[#13211B]"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="truncate text-sm font-medium text-[#4B5F55] dark:text-[#8FA89C]">
              <span>SpAIware Shield / </span>
              <span className="text-[#0B1410] dark:text-[#ECFDF5]">
                {currentNav.breadcrumb}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setActiveView('scanner')}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD7D1] dark:border-[#21362C] bg-white dark:bg-[#0C1310] px-3.5 py-2 text-xs font-medium text-[#0B1410] dark:text-[#E6F4EC] hover:bg-[#E8EFEA] dark:hover:bg-[#13211B] transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              Run Inspection
            </button>
            <button
              type="button"
              onClick={() => generateExecutiveSocPdfReport(events, stats)}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              Export SOC PDF
            </button>
          </div>
        </header>

        {/* Real-Time SSE Ingestion Notification */}
        {liveBanner && (
          <div className="border-b border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/40 px-6 py-2.5 text-xs text-emerald-900 dark:text-emerald-200 flex items-center justify-between">
            <span>{liveBanner}</span>
            <button
              type="button"
              onClick={() => setLiveBanner(null)}
              className="text-emerald-700 dark:text-emerald-300 hover:underline"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Active Workspace Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1480px] w-full mx-auto">
          {loading ? (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {[1, 2, 3, 4].map((n) => (
                  <div
                    key={n}
                    className="h-24 rounded-lg border border-[#DCE4E0] dark:border-[#1A2B23] bg-white dark:bg-[#0C1310] animate-pulse"
                  />
                ))}
              </div>
              <div className="h-72 rounded-lg border border-[#DCE4E0] dark:border-[#1A2B23] bg-white dark:bg-[#0C1310] animate-pulse" />
            </div>
          ) : loadError ? (
            <div className="rounded-lg border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-950/20 p-6 text-sm text-red-700 dark:text-red-200 space-y-3">
              <p>Unable to connect to SpAIware Shield backend: {loadError}</p>
              <button
                type="button"
                onClick={fetchDashboard}
                className="rounded-md bg-red-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-red-500"
              >
                Retry Connection
              </button>
            </div>
          ) : (
            <>
              {activeView === 'overview' && (
                <OverviewView
                  events={events}
                  stats={stats}
                  isDark={isDark}
                  onSelectEvent={setSelectedEvent}
                  onOpenScanner={() => setActiveView('scanner')}
                />
              )}

              {activeView === 'graph' && (
                <InvestigationGraphView
                  events={events}
                  initialEventId={graphTargetEventId}
                  isDark={isDark}
                  onQuarantine={handleQuarantine}
                  onRelease={handleRelease}
                  onInspectFull={setSelectedEvent}
                />
              )}

              {activeView === 'quarantine' && (
                <QuarantineVaultView
                  events={events}
                  autoQuarantineThreshold={autoQuarantineThreshold}
                  onUpdateThreshold={handleUpdateThreshold}
                  onQuarantine={handleQuarantine}
                  onRelease={handleRelease}
                  onInspectEvent={setSelectedEvent}
                />
              )}

              {activeView === 'mitre' && (
                <MitreMatrixView
                  events={events}
                  mitreCatalog={mitreCatalog}
                  onSelectEvent={setSelectedEvent}
                />
              )}

              {activeView === 'scanner' && (
                <LiveScannerAndPluginsView
                  onEventAnalyzed={handleEventAnalyzed}
                  onOpenGraph={handleOpenGraphForEvent}
                  onInspectEvent={setSelectedEvent}
                />
              )}

              {activeView === 'guide' && (
                <UsageGuideView onNavigate={(view) => setActiveView(view)} />
              )}
            </>
          )}
        </main>
      </div>

      {/* Slide-Over Forensic Inspector */}
      <ForensicDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onQuarantine={handleQuarantine}
        onRelease={handleRelease}
        onOpenGraph={handleOpenGraphForEvent}
      />
    </div>
  );
}
