import type { ForensicMemoryEvent, MemoryStatus, SeverityLevel } from '../types/siem';

export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('en-US', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.max(0, Math.floor(diffMs / 60_000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function getSeverityMeta(severity: SeverityLevel): {
  label: string;
  textClass: string;
  barClass: string;
  strokeColor: string;
} {
  switch (severity) {
    case 'critical':
      return {
        label: 'Critical',
        textClass: 'text-red-600 dark:text-red-400',
        barClass: 'bg-red-600 dark:bg-red-500',
        strokeColor: '#EF4444',
      };
    case 'high':
      return {
        label: 'High',
        textClass: 'text-amber-600 dark:text-amber-400',
        barClass: 'bg-amber-500',
        strokeColor: '#F59E0B',
      };
    case 'medium':
      return {
        label: 'Medium',
        textClass: 'text-teal-700 dark:text-teal-400',
        barClass: 'bg-teal-500',
        strokeColor: '#14B8A6',
      };
    default:
      return {
        label: 'Clean',
        textClass: 'text-emerald-700 dark:text-emerald-400',
        barClass: 'bg-emerald-600 dark:bg-emerald-500',
        strokeColor: '#10B981',
      };
  }
}

export function getStatusMeta(status: MemoryStatus): {
  label: string;
  textClass: string;
} {
  switch (status) {
    case 'quarantined':
      return { label: 'Quarantined', textClass: 'text-red-600 dark:text-red-400' };
    case 'released':
      return {
        label: 'Released (Audited)',
        textClass: 'text-amber-700 dark:text-amber-300',
      };
    default:
      return {
        label: 'Active',
        textClass: 'text-emerald-700 dark:text-emerald-400',
      };
  }
}

export function formatOriginTrust(
  trust: ForensicMemoryEvent['originTrust']
): string {
  switch (trust) {
    case 'untrusted_web':
      return 'Untrusted Web';
    case 'external_email':
      return 'External Email';
    case 'rag_document':
      return 'RAG Document';
    case 'mcp_tool':
      return 'MCP Tool Output';
    case 'direct_user':
      return 'Direct User';
  }
}
