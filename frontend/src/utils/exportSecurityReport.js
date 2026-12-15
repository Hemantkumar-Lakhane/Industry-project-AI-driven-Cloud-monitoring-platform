const escapeHtml = (v) =>
  String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const shortResource = (val) => {
  const s = String(val ?? '');
  if (s.startsWith('arn:aws:')) {
    const parts = s.split(':');
    return parts[parts.length - 1] || s;
  }
  return s;
};

const severityBadgeStyle = (sev) => {
  const s = (sev || '').toUpperCase();
  if (s === 'CRITICAL') return 'color:#b42318;background:#fef3f2;border:1px solid #fecdca;';
  if (s === 'HIGH') return 'color:#c2410c;background:#fff7ed;border:1px solid #fed7aa;';
  if (s === 'MEDIUM') return 'color:#a16207;background:#fefce8;border:1px solid #fef08a;';
  return 'color:#475569;background:#f1f5f9;border:1px solid #e2e8f0;';
};

export function exportSecurityReportPdf({
  incidents = [],
  findings = [],
  vulnerabilities = [],
  filters = {},
  onToast
}) {
  const now = new Date();
  const dateFormatted = now.toUTCString();
  const dateStr = now.toISOString().slice(0, 10);

  const critCount = incidents.filter((i) => (i.severity || '').toLowerCase() === 'critical').length;
  const highCount = incidents.filter((i) => (i.severity || '').toLowerCase() === 'high').length;
  const medCount = incidents.filter((i) => (i.severity || '').toLowerCase() === 'medium').length;
  const lowCount = incidents.filter((i) => (i.severity || '').toLowerCase() === 'low').length;
  const totalCount = incidents.length || 1;

  const critPct = Math.round((critCount / totalCount) * 100);
  const highPct = Math.round((highCount / totalCount) * 100);
  const medPct = Math.round((medCount / totalCount) * 100);
  const lowPct = Math.round((lowCount / totalCount) * 100);

  const activeFilters = [
    filters.category && filters.category !== 'All'
      ? `Category: ${filters.category.replace(/_/g, ' ')}`
      : null,
    filters.severity && filters.severity !== 'All' ? `Severity: ${filters.severity}` : null,
    filters.status && filters.status !== 'All' ? `Status: ${filters.status}` : null,
    filters.search ? `Search: "${filters.search}"` : null
  ].filter(Boolean);

  const incidentsRowsHtml = incidents
    .map((inc, idx) => {
      const sev = (inc.severity || 'high').toUpperCase();
      const rawIps = Array.isArray(inc.source_ips)
        ? inc.source_ips.filter(Boolean)
        : inc.source_ips
        ? [inc.source_ips]
        : [];
      const ips = rawIps.join(', ');
      const rawPrincs = Array.isArray(inc.principals)
        ? inc.principals.filter(Boolean)
        : inc.principals
        ? [inc.principals]
        : [];
      const princs = rawPrincs.map(shortResource).join(', ');
      const rawRes = Array.isArray(inc.resources)
        ? inc.resources.filter(Boolean)
        : inc.resources
        ? [inc.resources]
        : [];
      const res = rawRes.map(shortResource).join(', ');
      const stages =
        (inc.attack_stages || inc.kill_chain_stages || []).slice(0, 2).join(', ') ||
        'General Security';
      const statusLabel = (inc.status || 'open').toUpperCase();
      const fCount = inc.finding_count || (inc.findings || []).length || 1;
      const conf =
        typeof inc.correlation_score === 'number'
          ? `${Math.round(inc.correlation_score * 100)}%`
          : '—';

      return `
        <tr>
          <td style="font-family:monospace;font-size:10.5px;font-weight:700;white-space:nowrap;">${escapeHtml(
            inc.incident_id || `INC-${idx + 100}`
          )}</td>
          <td style="white-space:nowrap;"><span class="pill" style="${severityBadgeStyle(
            sev
          )}">${escapeHtml(sev)}</span></td>
          <td>
            <div style="font-weight:700;color:#0f172a;">${escapeHtml(inc.title)}</div>
            <div style="font-size:10.5px;color:#475569;margin-top:2px;">${escapeHtml(
              inc.summary || inc.description || 'No additional narrative recorded.'
            )}</div>
          </td>
          <td style="font-size:10.5px;color:#334155;">
            ${res ? `<div><strong>Resource:</strong> ${escapeHtml(res)}</div>` : ''}
            ${princs ? `<div><strong>Identity:</strong> ${escapeHtml(princs)}</div>` : ''}
            ${ips ? `<div><strong>Source IP:</strong> ${escapeHtml(ips)}</div>` : ''}
            ${!res && !princs && !ips ? '<div>—</div>' : ''}
          </td>
          <td style="font-size:10.5px;color:#334155;">
            <div><strong>${escapeHtml(statusLabel)}</strong> (${escapeHtml(conf)})</div>
            <div style="color:#64748b;margin-top:2px;">${escapeHtml(stages)}</div>
          </td>
          <td style="text-align:center;font-weight:700;">${fCount}</td>
        </tr>
      `;
    })
    .join('');

  const findingsRowsHtml = findings
    .slice(0, 25)
    .map((f) => {
      const sev = (f.severity || 'medium').toUpperCase();
      return `
        <tr>
          <td style="font-family:monospace;font-size:10px;white-space:nowrap;">${escapeHtml(
            f.finding_id || '—'
          )}</td>
          <td style="white-space:nowrap;"><span class="pill" style="${severityBadgeStyle(
            sev
          )}">${escapeHtml(sev)}</span></td>
          <td style="font-weight:600;color:#0f172a;">${escapeHtml(f.title || f.finding_id)}</td>
          <td style="font-size:10.5px;color:#475569;">${escapeHtml(
            (f.attack_category || 'general').replace(/_/g, ' ')
          )}</td>
          <td style="font-size:10.5px;color:#334155;">${escapeHtml(
            shortResource(f.resource_id || f.affected_resource || f.entity_name || '—')
          )}</td>
          <td style="font-size:10.5px;color:#475569;text-transform:capitalize;">${escapeHtml(
            f.status || 'open'
          )}</td>
        </tr>
      `;
    })
    .join('');

  const vulnSectionHtml =
    vulnerabilities.length > 0
      ? `
        <div class="section-block">
          <h3>Cloud Vulnerability Summary (${vulnerabilities.length})</h3>
          <table class="table">
            <thead>
              <tr>
                <th style="width:120px;">CVE / ID</th>
                <th style="width:76px;">Severity</th>
                <th>Summary</th>
                <th style="width:150px;">Affected Asset</th>
              </tr>
            </thead>
            <tbody>
              ${vulnerabilities
                .slice(0, 15)
                .map((v) => {
                  const vSev = (v.severity || 'medium').toUpperCase();
                  return `
                    <tr>
                      <td style="font-family:monospace;font-size:10.5px;font-weight:600;">${escapeHtml(
                        v.cve_id || v.id || '—'
                      )}</td>
                      <td><span class="pill" style="${severityBadgeStyle(vSev)}">${escapeHtml(
                    vSev
                  )}</span></td>
                      <td>${escapeHtml(v.title || v.description || 'Vulnerability detected')}</td>
                      <td style="font-size:10.5px;color:#475569;">${escapeHtml(
                        shortResource(v.asset_name || v.resource || v.package_name || '—')
                      )}</td>
                    </tr>
                  `;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      `
      : '';

  const scopeSlug = [
    filters.severity && filters.severity !== 'All' ? filters.severity : null,
    filters.category && filters.category !== 'All'
      ? filters.category.replace(/_/g, '-')
      : null
  ]
    .filter(Boolean)
    .join('-');

  const reportFilename = scopeSlug
    ? `RAM-Antivirus-${scopeSlug}-Security-Report-${dateStr}`
    : `RAM-Antivirus-Cloud-Security-Report-${dateStr}`;

  const htmlContent = `
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <title>${escapeHtml(reportFilename)}</title>
      <style>
        @page { size: A4 portrait; margin: 14mm; }
        * { box-sizing: border-box; }
        body {
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
          color: #0f172a;
          line-height: 1.45;
          background: #ffffff;
          margin: 0;
          padding: 0;
          -webkit-print-color-adjust: exact !important;
          print-color-adjust: exact !important;
        }
        .report-header {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          border-bottom: 2px solid #0f172a;
          padding-bottom: 14px;
          margin-bottom: 18px;
        }
        .brand-title { font-size: 19px; font-weight: 800; color: #0f172a; }
        .brand-accent { color: #f06a1a; }
        .brand-subtitle { font-size: 11.5px; color: #475569; margin-top: 2px; }
        .meta-right { text-align: right; font-size: 10.5px; color: #475569; line-height: 1.55; }
        .kpi-grid {
          display: grid;
          grid-template-columns: repeat(4, 1fr);
          gap: 10px;
          margin-bottom: 16px;
        }
        .kpi-card {
          border: 1px solid #e2e8f0;
          border-radius: 8px;
          padding: 10px 12px;
          background: #f8fafc;
        }
        .kpi-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; color: #64748b; }
        .kpi-value { font-size: 22px; font-weight: 800; color: #0f172a; margin-top: 2px; }
        .kpi-sub { font-size: 10px; color: #64748b; margin-top: 2px; }
        .dist-wrap { margin-bottom: 20px; padding: 10px 12px; border: 1px solid #e2e8f0; border-radius: 8px; }
        .dist-bar { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: #e2e8f0; margin: 8px 0 6px; }
        .dist-legend { display: flex; gap: 14px; font-size: 10.5px; color: #334155; flex-wrap: wrap; }
        .section-block { margin-bottom: 20px; }
        h3 { font-size: 13px; font-weight: 700; color: #0f172a; margin: 0 0 8px; }
        .table { width: 100%; border-collapse: collapse; font-size: 11px; }
        .table th {
          text-align: left;
          padding: 7px 8px;
          background: #f1f5f9;
          border-top: 1px solid #cbd5e1;
          border-bottom: 1px solid #cbd5e1;
          font-size: 10px;
          text-transform: uppercase;
          letter-spacing: 0.3px;
          color: #334155;
        }
        .table td {
          padding: 7px 8px;
          border-bottom: 1px solid #e2e8f0;
          vertical-align: top;
          word-break: break-word;
        }
        .table tr { page-break-inside: avoid; }
        .pill {
          display: inline-block;
          padding: 1px 6px;
          border-radius: 999px;
          font-size: 9.5px;
          font-weight: 700;
        }
        .report-footer {
          border-top: 1px solid #cbd5e1;
          padding-top: 10px;
          margin-top: 18px;
          font-size: 10px;
          color: #64748b;
          display: flex;
          justify-content: space-between;
        }
      </style>
    </head>
    <body>
      <div class="report-header">
        <div>
          <div class="brand-title"><span class="brand-accent">RAM</span> Antivirus — Cloud Security Report</div>
          <div class="brand-subtitle">Incident Summary, Affected Assets &amp; Compliance Evidence</div>
        </div>
        <div class="meta-right">
          <div><strong>Generated:</strong> ${escapeHtml(dateFormatted)}</div>
          <div><strong>Scope:</strong> ${escapeHtml(
            activeFilters.length ? activeFilters.join(' · ') : 'All monitored incidents & findings'
          )}</div>
          <div><strong>Classification:</strong> Confidential</div>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Incidents</div>
          <div class="kpi-value">${incidents.length}</div>
          <div class="kpi-sub">${findings.length} total findings</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Critical</div>
          <div class="kpi-value" style="color:${critCount > 0 ? '#b42318' : '#0f172a'};">${critCount}</div>
          <div class="kpi-sub">${critPct}% of incidents</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">High</div>
          <div class="kpi-value" style="color:${highCount > 0 ? '#c2410c' : '#0f172a'};">${highCount}</div>
          <div class="kpi-sub">${highPct}% of incidents</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Medium / Low</div>
          <div class="kpi-value">${medCount + lowCount}</div>
          <div class="kpi-sub">${medPct + lowPct}% of incidents</div>
        </div>
      </div>

      <div class="dist-wrap">
        <div class="kpi-label">Severity Distribution</div>
        <div class="dist-bar">
          ${critPct > 0 ? `<div style="width:${critPct}%;background:#dc2626;"></div>` : ''}
          ${highPct > 0 ? `<div style="width:${highPct}%;background:#f06a1a;"></div>` : ''}
          ${medPct > 0 ? `<div style="width:${medPct}%;background:#eab308;"></div>` : ''}
          ${lowPct > 0 ? `<div style="width:${lowPct}%;background:#64748b;"></div>` : ''}
        </div>
        <div class="dist-legend">
          <span><strong>Critical:</strong> ${critCount} (${critPct}%)</span>
          <span><strong>High:</strong> ${highCount} (${highPct}%)</span>
          <span><strong>Medium:</strong> ${medCount} (${medPct}%)</span>
          <span><strong>Low:</strong> ${lowCount} (${lowPct}%)</span>
        </div>
      </div>

      <div class="section-block">
        <h3>Correlated Incidents (${incidents.length})</h3>
        <table class="table">
          <thead>
            <tr>
              <th style="width:94px;">Incident ID</th>
              <th style="width:74px;">Severity</th>
              <th>Title &amp; Summary</th>
              <th style="width:160px;">Impacted Entities</th>
              <th style="width:110px;">Status / Stage</th>
              <th style="width:52px;text-align:center;">Count</th>
            </tr>
          </thead>
          <tbody>
            ${
              incidentsRowsHtml ||
              '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:16px;">No incidents recorded for the selected scope.</td></tr>'
            }
          </tbody>
        </table>
      </div>

      <div class="section-block">
        <h3>Atomic Security Findings (${findings.length}${
    findings.length > 25 ? ' — showing first 25' : ''
  })</h3>
        <table class="table">
          <thead>
            <tr>
              <th style="width:115px;">Finding ID</th>
              <th style="width:74px;">Severity</th>
              <th>Title</th>
              <th style="width:115px;">Category</th>
              <th style="width:110px;">Resource</th>
              <th style="width:68px;">Status</th>
            </tr>
          </thead>
          <tbody>
            ${
              findingsRowsHtml ||
              '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:16px;">No individual findings recorded.</td></tr>'
            }
          </tbody>
        </table>
      </div>

      ${vulnSectionHtml}

      <div class="report-footer">
        <span>RAM Antivirus Cloud Security Platform</span>
        <span>Report Date: ${escapeHtml(dateStr)}</span>
      </div>
    </body>
    </html>
  `;

  const existing = document.getElementById('ram-pdf-print-frame');
  if (existing) existing.remove();

  const iframe = document.createElement('iframe');
  iframe.id = 'ram-pdf-print-frame';
  iframe.style.cssText = 'position:fixed;right:0;bottom:0;width:0;height:0;border:0;';
  iframe.setAttribute('aria-hidden', 'true');
  document.body.appendChild(iframe);

  const frameDoc = iframe.contentWindow.document;
  frameDoc.open();
  frameDoc.write(htmlContent);
  frameDoc.close();

  const originalTitle = document.title;
  document.title = reportFilename;

  setTimeout(() => {
    try {
      iframe.contentWindow.focus();
      iframe.contentWindow.print();
    } catch (e) {
      console.warn('Print trigger error:', e);
    } finally {
      setTimeout(() => {
        document.title = originalTitle;
        iframe.remove();
      }, 2000);
    }
  }, 250);

  if (onToast) {
    onToast('Print dialog opened — choose "Save as PDF".');
  }
}
