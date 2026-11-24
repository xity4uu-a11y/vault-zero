import type { AuditReport, AuditSeverity } from "../lib/types";
import { IconRefresh } from "./Icons";

type Props = {
  report: AuditReport | null;
  onRefresh: () => void;
};

function severityBadge(sev: AuditSeverity): string {
  if (sev === "critical" || sev === "high") return "badge-fail";
  if (sev === "medium") return "badge-warn";
  return "badge";
}

export function AuditPanel({ report, onRefresh }: Props) {
  if (!report) {
    return <div className="card card-pad">Running local security audit...</div>;
  }

  const scoreClass =
    report.score >= 85 ? "badge-pass" : report.score >= 65 ? "badge-warn" : "badge-fail";

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Rotation &amp; Entropy Audit</h2>
          <p className="page-subtitle">
            100% offline hygiene scanner checking Shannon entropy, cross-environment reuse, and 90-day rotation SLA.
          </p>
        </div>
        <button type="button" className="btn" onClick={onRefresh}>
          <IconRefresh size={14} />
          Re-scan Vault
        </button>
      </div>

      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-label">Security Score</div>
          <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
            <span className="metric-value">{report.score}/100</span>
            <span className={`badge ${scoreClass}`}>Grade {report.grade}</span>
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Healthy Secrets</div>
          <div className="metric-value">
            {report.metrics.healthy_secrets}/{report.total_secrets}
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Avg Entropy</div>
          <div className="metric-value">{report.metrics.average_entropy_bits.toFixed(1)} b</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Overdue (&gt;90d)</div>
          <div className="metric-value">{report.metrics.overdue_rotation_count}</div>
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <strong>Findings ({report.findings.length})</strong>
          <div style={{ display: "flex", gap: 8 }}>
            <span className="badge">Weak: {report.metrics.weak_entropy_count}</span>
            <span className="badge">Duplicates: {report.metrics.duplicate_value_count}</span>
          </div>
        </div>
        {report.findings.length === 0 ? (
          <div className="empty-state">
            <span className="badge badge-pass" style={{ marginBottom: 8 }}>
              All checks passed
            </span>
            <div>No weak entropy, cross-environment duplicates, or overdue rotations detected.</div>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="secret-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Target</th>
                  <th>Details &amp; Remediation</th>
                </tr>
              </thead>
              <tbody>
                {report.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="mono">{f.id}</td>
                    <td>
                      <span className={`badge ${severityBadge(f.severity)}`}>
                        {f.severity.toUpperCase()}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {f.rule}
                    </td>
                    <td className="mono" style={{ fontSize: 12.5 }}>
                      {f.env}/{f.key}
                    </td>
                    <td>
                      <div style={{ fontSize: 13 }}>{f.message}</div>
                      <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                        {f.recommendation}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
