import { useState } from "react";

export function TrendLineChart({ series = [] }) {
  const [hovered, setHovered] = useState(null);

  if (!series.length) {
    return <div className="chart-empty">No trend data collected yet.</div>;
  }

  const maxVal = Math.max(4, ...series.map((d) => d.total || 0));
  const yTicks = [maxVal, Math.round(maxVal * 0.75), Math.round(maxVal * 0.5), Math.round(maxVal * 0.25), 0];

  const width = 700;
  const height = 210;
  const padX = 8;
  const padY = 12;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;

  const toPoints = (key) =>
    series
      .map((d, idx) => {
        const x = padX + (series.length === 1 ? plotW / 2 : (idx / (series.length - 1)) * plotW);
        const y = padY + plotH - ((d[key] || 0) / maxVal) * plotH;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  const xLabelIndices =
    series.length <= 5
      ? series.map((_, i) => i)
      : [0, Math.floor((series.length - 1) * 0.25), Math.floor((series.length - 1) * 0.5), Math.floor((series.length - 1) * 0.75), series.length - 1];

  return (
    <div className="chart">
      <div className="y-axis">
        {yTicks.map((tick, i) => (
          <span key={i}>{tick}</span>
        ))}
      </div>
      <div className="chart-area">
        <div className="grid-line one"></div>
        <div className="grid-line two"></div>
        <div className="grid-line three"></div>
        <div className="grid-line four"></div>
        <svg className="line-chart" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none">
          <polyline
            points={toPoints("total")}
            fill="none"
            stroke="#4daef3"
            strokeWidth="2.8"
            strokeLinejoin="round"
          />
          <polyline
            points={toPoints("high_priority")}
            fill="none"
            stroke="#ff7078"
            strokeWidth="2"
            strokeDasharray="4 3"
            strokeLinejoin="round"
          />
          {series.map((d, idx) => {
            const x = padX + (series.length === 1 ? plotW / 2 : (idx / (series.length - 1)) * plotW);
            const y = padY + plotH - ((d.total || 0) / maxVal) * plotH;
            return (
              <circle
                key={d.date}
                cx={x}
                cy={y}
                r={hovered?.date === d.date ? 5 : 3}
                fill="#4daef3"
                opacity={hovered?.date === d.date ? 1 : 0.0}
                style={{ cursor: "pointer" }}
                onMouseEnter={() => setHovered({ ...d, xPct: (x / width) * 100 })}
                onMouseLeave={() => setHovered(null)}
              />
            );
          })}
        </svg>

        {hovered && (
          <div
            className="chart-tooltip"
            style={{ left: `${Math.min(82, Math.max(6, hovered.xPct))}%` }}
          >
            <strong>{hovered.label}</strong>
            <div>Published CVEs: {hovered.total}</div>
            <div>P0 / P1 Priority: {hovered.high_priority}</div>
          </div>
        )}

        <div className="x-axis">
          {xLabelIndices.map((idx) => (
            <span key={idx}>{series[idx]?.label}</span>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SeverityDonutChart({ distribution = {}, total = 0 }) {
  const segments = [
    { key: "Critical", color: "#ee5e67", className: "critical" },
    { key: "High", color: "#e59b45", className: "high" },
    { key: "Medium", color: "#4c94ce", className: "medium" },
    { key: "Low", color: "#4f657d", className: "low" },
    { key: "Not Available", color: "#28323e", className: "unassessed" },
  ];

  const sum = segments.reduce((acc, seg) => acc + (distribution[seg.key] || 0), 0);

  let gradient = "#1b2530 0deg 360deg";
  if (sum > 0) {
    let cursor = 0;
    const stops = segments.map((seg) => {
      const val = distribution[seg.key] || 0;
      const deg = (val / sum) * 360;
      const start = cursor;
      cursor += deg;
      return `${seg.color} ${start.toFixed(2)}deg ${cursor.toFixed(2)}deg`;
    });
    gradient = stops.join(", ");
  }

  const formatCompact = (n) => {
    if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
    return String(n);
  };

  return (
    <div className="donut-wrap">
      <div className="donut" style={{ background: `conic-gradient(${gradient})` }}>
        <div className="donut-center">
          <strong>{formatCompact(total)}</strong>
          <span>Total CVEs</span>
        </div>
      </div>

      <div className="legend">
        {segments.map((seg) => (
          <div className="legend-row" key={seg.key}>
            <span className={`legend-dot ${seg.className}`}></span>
            <span>{seg.key}</span>
            <strong>{(distribution[seg.key] || 0).toLocaleString()}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CvssVsEpssScatterChart({ points = [], onSelectCve }) {
  const [hovered, setHovered] = useState(null);

  if (!points.length) {
    return (
      <div className="chart-empty">
        Not enough correlated CVSS + EPSS records yet. Run sync to populate.
      </div>
    );
  }

  const w = 520;
  const h = 230;
  const padL = 40;
  const padR = 16;
  const padT = 14;
  const padB = 28;
  const pw = w - padL - padR;
  const ph = h - padT - padB;

  const toX = (cvss) => padL + (Math.min(10, Math.max(0, cvss)) / 10) * pw;
  const toY = (epssPct) => padT + ph - (Math.min(100, Math.max(0, epssPct)) / 100) * ph;

  return (
    <div className="scatter-wrap">
      <svg viewBox={`0 0 ${w} ${h}`} className="scatter-svg">
        {/* Grid */}
        {[0, 25, 50, 75, 100].map((pct) => {
          const y = toY(pct);
          return (
            <g key={pct}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#1a2430" strokeDasharray="3 3" />
              <text x={padL - 6} y={y + 3} textAnchor="end" fill="#5b697c" fontSize="9">
                {pct}%
              </text>
            </g>
          );
        })}
        {[0, 2, 4, 6, 8, 10].map((score) => {
          const x = toX(score);
          return (
            <g key={score}>
              <line x1={x} y1={padT} x2={x} y2={h - padB} stroke="#151f2b" />
              <text x={x} y={h - 10} textAnchor="middle" fill="#5b697c" fontSize="9">
                {score}
              </text>
            </g>
          );
        })}

        {/* Threshold guide lines: EPSS 70% & CVSS 9.0 */}
        <line
          x1={padL}
          y1={toY(70)}
          x2={w - padR}
          y2={toY(70)}
          stroke="#bd8cff"
          strokeOpacity="0.35"
          strokeDasharray="4 4"
        />
        <line
          x1={toX(9.0)}
          y1={padT}
          x2={toX(9.0)}
          y2={h - padB}
          stroke="#ff7078"
          strokeOpacity="0.35"
          strokeDasharray="4 4"
        />

        {/* Points */}
        {points.map((pt) => {
          const cx = toX(pt.cvss);
          const cy = toY(pt.epss_pct);
          const color = pt.is_kev
            ? "#e6b05b"
            : pt.priority_level === "P1"
            ? "#ff7078"
            : "#59b6ff";
          return (
            <circle
              key={pt.cve_id}
              cx={cx}
              cy={cy}
              r={pt.is_kev ? 4.2 : 3.2}
              fill={color}
              fillOpacity={pt.is_kev ? 0.9 : 0.7}
              stroke="#080b12"
              strokeWidth="0.8"
              style={{ cursor: "pointer" }}
              onMouseEnter={() => setHovered(pt)}
              onMouseLeave={() => setHovered(null)}
              onClick={() => onSelectCve && onSelectCve(pt.cve_id)}
            />
          );
        })}
      </svg>

      <div className="scatter-footer">
        <div className="scatter-legend">
          <span><i style={{ background: "#e6b05b" }} /> CISA KEV (P0)</span>
          <span><i style={{ background: "#ff7078" }} /> High Priority (P1)</span>
          <span><i style={{ background: "#59b6ff" }} /> Non-KEV (P2/P3)</span>
        </div>
        <div className="scatter-hover">
          {hovered ? (
            <span>
              <strong>{hovered.cve_id}</strong> • CVSS {hovered.cvss} • EPSS {hovered.epss_pct}% •{" "}
              {hovered.is_kev ? "CISA KEV" : hovered.priority_level}
            </span>
          ) : (
            <span>Hover or click any point to inspect CVE</span>
          )}
        </div>
      </div>
    </div>
  );
}

export function EpssHistogramChart({ buckets = [] }) {
  if (!buckets.length) {
    return <div className="chart-empty">No EPSS score distribution available yet.</div>;
  }

  const maxCount = Math.max(1, ...buckets.map((b) => b.count || 0));

  return (
    <div className="bars">
      {buckets.map((bucket) => {
        const pctHeight = bucket.count > 0 ? Math.max(6, Math.round((bucket.count / maxCount) * 100)) : 2;
        return (
          <div className="bar-wrap" key={bucket.label} title={`${bucket.label}: ${bucket.count} CVEs`}>
            <small className="bar-count">{bucket.count}</small>
            <div className="bar" style={{ height: `${pctHeight}%` }}></div>
            <span>{bucket.short_label}</span>
          </div>
        );
      })}
    </div>
  );
}
