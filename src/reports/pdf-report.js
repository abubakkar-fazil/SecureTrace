const PDFDocument = require('pdfkit');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function buildReportData(scan) {
  if (!scan || !Array.isArray(scan.findings)) {
    throw new TypeError('A scan with persisted findings is required.');
  }

  const severityCounts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of scan.findings) {
    if (Object.hasOwn(severityCounts, finding.severity)) {
      severityCounts[finding.severity] += 1;
    }
  }

  return {
    scan: {
      id: scan.id,
      target: scan.target,
      scanType: scan.scan_type,
      status: scan.status,
      createdAt: scan.created_at,
      completedAt: scan.completed_at,
    },
    findings: scan.findings.map((finding) => ({
      title: finding.title,
      ruleId: finding.rule_id,
      severity: finding.severity,
      description: finding.description,
      evidence: finding.evidence,
      recommendation: finding.recommendation,
      status: finding.status,
    })),
    severityCounts,
  };
}

function createPdfReport(scan) {
  const report = buildReportData(scan);

  return new Promise((resolve, reject) => {
    const document = new PDFDocument({ size: 'A4', margin: 52, bufferPages: true });
    const chunks = [];
    document.on('data', (chunk) => chunks.push(chunk));
    document.on('error', reject);
    document.on('end', () => resolve(Buffer.concat(chunks)));

    const width = document.page.width - document.page.margins.left - document.page.margins.right;
    const text = (value) => (value === null || value === undefined || value === '' ? 'Not recorded' : String(value));

    function ensureSpace(height) {
      if (document.y + height > document.page.height - document.page.margins.bottom) {
        document.addPage();
      }
    }

    function sectionHeading(value) {
      ensureSpace(42);
      document.moveDown(0.7).font('Helvetica-Bold').fontSize(13).fillColor('#172033').text(value, { width });
      document.moveDown(0.25);
    }

    function labeledText(label, value) {
      document.font('Helvetica-Bold').fontSize(9).fillColor('#475569').text(label.toUpperCase(), { width });
      document.moveDown(0.15).font('Helvetica').fontSize(10).fillColor('#172033').text(text(value), {
        width,
        lineGap: 2,
      });
      document.moveDown(0.4);
    }

    document.info.Title = `SecureTrace Security Audit Report - Scan ${report.scan.id}`;
    document.info.Author = 'SecureTrace';
    document.info.Subject = 'Passive web security configuration audit';
    document.font('Helvetica-Bold').fontSize(22).fillColor('#172033').text('SecureTrace', { width });
    document.moveDown(0.2).font('Helvetica').fontSize(15).fillColor('#2563EB').text('Security Audit Report', { width });
    document.moveDown(0.6).fontSize(9).fillColor('#64748B')
      .text('Generated from persisted scan records', { width });

    sectionHeading('Scan overview');
    labeledText('Target URL', report.scan.target);
    labeledText('Scan ID', report.scan.id);
    labeledText('Scan type', report.scan.scanType);
    labeledText('Scan status', report.scan.status);
    labeledText('Created at (UTC)', report.scan.createdAt);
    labeledText('Completed at (UTC)', report.scan.completedAt);

    sectionHeading('Executive summary');
    const total = report.findings.length;
    document.font('Helvetica').fontSize(10).fillColor('#172033').text(
      total === 0
        ? 'The completed scan recorded no findings.'
        : `The completed scan recorded ${total} finding${total === 1 ? '' : 's'}. Findings are listed below using the values persisted for this scan.`,
      { width, lineGap: 2 },
    );

    sectionHeading('Severity distribution');
    for (const severity of SEVERITIES) {
      const label = severity === 'info' ? 'Informational' : severity[0].toUpperCase() + severity.slice(1);
      document.font('Helvetica').fontSize(10).fillColor('#172033')
        .text(`${label}: ${report.severityCounts[severity]}`, { width });
    }

    sectionHeading('Detailed findings');
    if (report.findings.length === 0) {
      document.font('Helvetica').fontSize(10).fillColor('#475569')
        .text('There are no findings to display for this scan.', { width });
    } else {
      report.findings.forEach((finding, index) => {
        ensureSpace(70);
        document.moveDown(0.4).font('Helvetica-Bold').fontSize(12).fillColor('#172033')
          .text(`${index + 1}. ${text(finding.title)}`, { width, lineGap: 2 });
        document.moveDown(0.2);
        labeledText('Rule ID', finding.ruleId);
        labeledText('Severity', finding.severity);
        labeledText('Finding status', finding.status);
        labeledText('Description', finding.description);
        labeledText('Evidence', finding.evidence);
        labeledText('Recommendation', finding.recommendation);
      });
    }

    sectionHeading('Methodology and limitations');
    document.font('Helvetica').fontSize(9).fillColor('#475569').text(
      'SecureTrace performs passive checks of web response security configuration. It does not exploit vulnerabilities, crawl the target, or test application behavior with attack payloads. Results reflect the single response retrieved during this scan and may not represent every route, user state, or deployment configuration.',
      { width, lineGap: 2 },
    );
    document.moveDown(0.7).font('Helvetica-Bold').fontSize(9).fillColor('#172033').text(
      'Disclaimer: SecureTrace performs passive security configuration checks and does not guarantee that a website is free from vulnerabilities.',
      { width, lineGap: 2 },
    );

    document.end();
  });
}

module.exports = { buildReportData, createPdfReport };
