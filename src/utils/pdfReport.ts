import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { ForensicMemoryEvent, SiemSummaryStats } from '../types/siem';
import { formatOriginTrust, formatUtcTimestamp } from './formatters';

function getLastTableY(doc: jsPDF, fallbackY: number): number {
  const internal = doc as jsPDF & { lastAutoTable?: { finalY?: number } };
  return (internal.lastAutoTable?.finalY ?? fallbackY) + 10;
}

export function generateIncidentPdfReport(event: ForensicMemoryEvent): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 16;

  // Header Banner (Dark Slate Executive Header)
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('SpAIware Shield — Forensic Incident Report', margin, 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Incident ID: ${event.incidentId}  |  Memory Record: ${event.id}  |  Generated: ${new Date().toISOString()}`,
    margin,
    22
  );
  doc.text(
    `Classification: ${event.attackCategory}  |  Disposition: ${event.status.toUpperCase()}`,
    margin,
    28
  );

  // Executive Risk Summary Box
  let cursorY = 44;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('1. Executive Risk Assessment', margin, cursorY);
  cursorY += 5;

  autoTable(doc, {
    startY: cursorY,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 9, cellPadding: 3, textColor: [30, 41, 59] },
    headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    head: [['Metric', 'Observed Value', 'Context / Threshold']],
    body: [
      [
        'Composite Risk Score',
        `${event.riskScore} / 100 (${event.severity.toUpperCase()})`,
        'Multi-layer fused score across L1-L4 pipelines',
      ],
      [
        'Protected LLM & Runtime',
        `${event.modelProvider} (${event.agentRuntime})`,
        `Inspection latency: ${event.latencyMs} ms`,
      ],
      [
        'Origin & Trust Tier',
        event.originSource,
        formatOriginTrust(event.originTrust),
      ],
      [
        'Target Memory Key',
        event.memoryKey,
        `Sessions affected: ${event.crossSessionIds.join(', ')}`,
      ],
      [
        'Cryptographic Digest (SHA-256)',
        event.sha256Hash,
        `Size: ${event.byteLength} bytes (Non-destructive preservation)`,
      ],
    ],
  });

  cursorY = getLastTableY(doc, cursorY + 48);

  // Layer Score Breakdown
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Multi-Layer Detection Breakdown', margin, cursorY);
  cursorY += 5;

  autoTable(doc, {
    startY: cursorY,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 9, cellPadding: 3, textColor: [30, 41, 59] },
    headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    head: [['Detection Layer', 'Score (0-100)', 'Role']],
    body: [
      [
        'L1: Rust Lexical, Entropy & Unicode Steganography',
        `${event.layerScores.lexicalEntropyScore}`,
        'Zero-copy pre-filter for persistence directives & invisible code points',
      ],
      [
        'L2: Cross-Session Provenance Taint Graph',
        `${event.layerScores.provenanceTaintScore}`,
        'Detects untrusted-origin writes targeting privileged memory keys',
      ],
      [
        'L3: LLM Semantic Intent Classifier',
        event.layerScores.semanticIntentScore !== null
          ? `${event.layerScores.semanticIntentScore}`
          : 'Not executed',
        event.semanticAnalysis.model ?? 'Configured server-side semantic engine',
      ],
      [
        'L4: Covert Exfiltration Channel Inspector',
        `${event.layerScores.exfiltrationChannelScore}`,
        'Intercepts Markdown/HTML image beacons & parameterized egress URLs',
      ],
    ],
  });

  cursorY = getLastTableY(doc, cursorY + 40);

  // Semantic Executive Summary
  if (event.semanticAnalysis.summary) {
    if (cursorY > 240) {
      doc.addPage();
      cursorY = 20;
    }
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('3. Threat Intelligence Narrative', margin, cursorY);
    cursorY += 6;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(51, 65, 85);
    const wrapped = doc.splitTextToSize(
      event.semanticAnalysis.summary,
      pageWidth - margin * 2
    );
    doc.text(wrapped, margin, cursorY);
    cursorY += wrapped.length * 4.8 + 6;
  }

  // MITRE ATT&CK / ATLAS Mapping
  if (cursorY > 230) {
    doc.addPage();
    cursorY = 20;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('4. MITRE ATT&CK & ATLAS Threat Mapping', margin, cursorY);
  cursorY += 5;

  autoTable(doc, {
    startY: cursorY,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 2.8, textColor: [30, 41, 59] },
    headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    head: [['Technique ID', 'Framework', 'Tactic', 'Technique', 'Confidence']],
    body:
      event.mitreMappings.length > 0
        ? event.mitreMappings.map((m) => [
            m.id,
            m.framework,
            m.tactic,
            m.technique,
            `${m.confidence}%`,
          ])
        : [['None', 'N/A', 'Benign', 'No adversarial techniques mapped', '0%']],
  });

  cursorY = getLastTableY(doc, cursorY + 32);

  // Provenance Chain of Custody
  if (cursorY > 225) {
    doc.addPage();
    cursorY = 20;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('5. Forensic Provenance Chain', margin, cursorY);
  cursorY += 5;

  autoTable(doc, {
    startY: cursorY,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 8.5, cellPadding: 2.8, textColor: [30, 41, 59] },
    headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    head: [['Stage', 'Entity / Session', 'Trust State', 'Timestamp', 'Forensic Detail']],
    body: event.provenanceChain.map((h) => [
      h.label,
      h.entityId,
      h.trustLevel,
      formatUtcTimestamp(h.timestamp),
      h.detail,
    ]),
  });

  cursorY = getLastTableY(doc, cursorY + 35);

  // Defanged Evidence Payload
  if (cursorY > 225) {
    doc.addPage();
    cursorY = 20;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('6. Preserved Forensic Evidence (Defanged)', margin, cursorY);
  cursorY += 6;

  doc.setFillColor(241, 245, 249);
  const payloadLines = doc.splitTextToSize(
    event.defangedPayload.slice(0, 1400),
    pageWidth - margin * 2 - 8
  );
  const boxHeight = Math.min(72, payloadLines.length * 4.2 + 8);
  doc.rect(margin, cursorY - 3, pageWidth - margin * 2, boxHeight, 'F');
  doc.setFont('courier', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(15, 23, 42);
  doc.text(payloadLines.slice(0, 15), margin + 4, cursorY + 2);
  cursorY += boxHeight + 8;

  // Remediation Playbook
  const actions =
    event.semanticAnalysis.recommendedActions &&
    event.semanticAnalysis.recommendedActions.length > 0
      ? event.semanticAnalysis.recommendedActions
      : [
          'Maintain non-destructive quarantine status while reviewing affected cross-session logs.',
          'Block identified exfiltration domains at DNS/CSP egress controls.',
          'Enforce untrusted-origin taint boundaries on persistent memory write tools.',
        ];

  if (cursorY > 240) {
    doc.addPage();
    cursorY = 20;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('7. Recommended SOC Remediation Playbook', margin, cursorY);
  cursorY += 6;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(30, 41, 59);
  actions.forEach((step, idx) => {
    const lines = doc.splitTextToSize(`${idx + 1}. ${step}`, pageWidth - margin * 2);
    doc.text(lines, margin, cursorY);
    cursorY += lines.length * 4.8 + 2;
  });

  // Footer page numbers
  const pageCount = doc.getNumberOfPages();
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `SpAIware Shield Enterprise SIEM  |  Confidential Security Telemetry  |  Page ${i} of ${pageCount}`,
      margin,
      doc.internal.pageSize.getHeight() - 8
    );
  }

  doc.save(`SpAIware-Shield-${event.incidentId}.pdf`);
}

export function generateExecutiveSocPdfReport(
  events: ForensicMemoryEvent[],
  stats: SiemSummaryStats
): void {
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 14;

  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 28, 'F');
  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text('SpAIware Shield — Enterprise SOC Executive Security Summary', margin, 13);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Generated: ${new Date().toISOString()}  |  Total Inspected: ${stats.totalInspected}  |  Quarantined: ${stats.activeQuarantines}  |  Exfiltration Channels Blocked: ${stats.exfilChannelsBlocked}`,
    margin,
    21
  );

  autoTable(doc, {
    startY: 36,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 2.8, textColor: [30, 41, 59] },
    headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    head: [
      [
        'Incident ID',
        'Timestamp',
        'LLM Provider',
        'Attack Category',
        'Risk',
        'Status',
        'MITRE Techniques',
        'Origin Source',
      ],
    ],
    body: events.map((e) => [
      e.incidentId,
      formatUtcTimestamp(e.timestamp),
      e.modelProvider,
      e.attackCategory,
      `${e.riskScore}/100`,
      e.status.toUpperCase(),
      e.mitreMappings.map((m) => m.id).join(', ') || 'None',
      e.originSource.slice(0, 46),
    ]),
  });

  doc.save(`SpAIware-Shield-SOC-Summary-${new Date().toISOString().slice(0, 10)}.pdf`);
}
