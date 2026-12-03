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
              datasets: [{
                data: SEVERITIES.map((label) => severity[label]),
                backgroundColor: ["#a63d50", "#c75d62", "#db9b42", "#58a27d", "#588db2", "#a4a8b7"],
                borderWidth: 0,
              }],
            }}
            options={{ plugins: { legend: { position: "bottom" } } }}
          />
        </div>
        <div className="chart-card">
          <h3>OWASP Top 10 dağılımı</h3>
          <Bar
            data={{
              labels: Object.keys(owasp),
              datasets: [{
                label: "Bulgu",
                data: Object.values(owasp),
                backgroundColor: "#7667d9",
                borderRadius: 6,
              }],
            }}
            options={{
              indexAxis: "y",
              responsive: true,
              plugins: { legend: { display: false } },
              scales: { x: { beginAtZero: true, ticks: { precision: 0 } } },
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
              datasets: [{
                label: "Güvenlik puanı",
                data: orderedHistory.map((entry) => entry.security_score),
                borderColor: "#7667d9",
                backgroundColor: "rgb(118 103 217 / 15%)",
                fill: true,
                tension: 0.25,
              }],
            }}
            options={{
              responsive: true,
              plugins: { legend: { display: false } },
              scales: { y: { min: 0, max: 100 } },
            }}
          />
        ) : (
          <p className="report-explainer">Henüz karşılaştırılabilir geçmiş tarama yok.</p>
        )}
      </div>
    </>
  );
}
