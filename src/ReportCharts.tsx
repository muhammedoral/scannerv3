import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";

ChartJS.register(
  ArcElement,
  BarElement,
  CategoryScale,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
);

type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

type ScanHistoryEntry = {
  scan_id: string;
  created_at: string;
  security_score: number | null;
};

type ReportChartsProps = {
  severity: Record<Severity, number>;
  owasp: Record<string, number>;
  history: ScanHistoryEntry[];
};

const SEVERITIES: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
];

const gridColor = "rgba(148, 163, 184, 0.14)";
const tickColor = "#94a3b8";

export default function ReportCharts({
  severity,
  owasp,
  history,
}: ReportChartsProps) {
  const orderedHistory = [...history].reverse();
  return (
    <>
      <div className="chart-grid">
        <div className="chart-card">
          <h3>Ciddiyet dağılımı</h3>
          <Doughnut
            data={{
              labels: SEVERITIES,
              datasets: [
                {
                  data: SEVERITIES.map((label) => severity[label]),
                  backgroundColor: [
                    "#ef4444",
                    "#f97316",
                    "#eab308",
                    "#10b981",
                    "#38bdf8",
                    "#64748b",
                  ],
                  borderColor: "#090d18",
                  borderWidth: 2,
                },
              ],
            }}
            options={{
              plugins: {
                legend: {
                  position: "bottom",
                  labels: { color: "#cbd5e1", padding: 12 },
                },
              },
            }}
          />
        </div>
        <div className="chart-card">
          <h3>OWASP Top 10 dağılımı</h3>
          <Bar
            data={{
              labels: Object.keys(owasp),
              datasets: [
                {
                  label: "Bulgu",
                  data: Object.values(owasp),
                  backgroundColor: "#38bdf8",
                  borderRadius: 6,
                },
              ],
            }}
            options={{
              indexAxis: "y",
              responsive: true,
              plugins: { legend: { display: false } },
              scales: {
                x: {
                  beginAtZero: true,
                  ticks: { precision: 0, color: tickColor },
                  grid: { color: gridColor },
                },
                y: {
                  ticks: { color: tickColor },
                  grid: { display: false },
                },
              },
            }}
          />
        </div>
      </div>
      <div className="history-panel">
        <h3>Geçmiş tarama puan değişimi</h3>
        {orderedHistory.length > 0 ? (
          <Line
            data={{
              labels: orderedHistory.map((entry) =>
                new Date(entry.created_at).toLocaleDateString("tr-TR"),
              ),
              datasets: [
                {
                  label: "Güvenlik puanı",
                  data: orderedHistory.map((entry) => entry.security_score),
                  borderColor: "#38bdf8",
                  backgroundColor: "rgba(56, 189, 248, 0.16)",
                  pointBackgroundColor: "#818cf8",
                  fill: true,
                  tension: 0.3,
                },
              ],
            }}
            options={{
              responsive: true,
              plugins: { legend: { display: false } },
              scales: {
                x: {
                  ticks: { color: tickColor },
                  grid: { color: gridColor },
                },
                y: {
                  min: 0,
                  max: 100,
                  ticks: { color: tickColor },
                  grid: { color: gridColor },
                },
              },
            }}
          />
        ) : (
          <p className="report-explainer">Henüz karşılaştırılabilir geçmiş tarama yok.</p>
        )}
      </div>
    </>
  );
}