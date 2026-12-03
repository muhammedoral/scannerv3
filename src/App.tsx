import { lazy, Suspense, useEffect, useState, type FormEvent } from "react";

const ReportCharts = lazy(() => import("./ReportCharts"));

type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

type DomainChallenge = {
  id: string;
  hostname: string;
  verified: boolean;
  dns_record_name: string | null;
  dns_record_value: string | null;
  expires_at: string | null;
};

type DomainChallengeResponse = DomainChallenge & {
  owner_key?: string | null;
};

type ScanHistoryEntry = {
  scan_id: string;
  created_at: string;
  security_score: number | null;
  iso_27005_risk_level: "Düşük" | "Orta" | "Yüksek" | "Kritik" | null;
};

type ScanJob = {
  id: string;
  domain_id: string;
  target_url: string;
  status: "queued" | "running" | "blocked" | "failed" | "completed";
  progress: number;
  message: string;
  created_at: string;
  updated_at: string;
};

type EngineFinding = {
  finding_id: string;
  title: string;
  severity: Severity;
  description: string;
  url: string | null;
  confidence: string | null;
  evidence: Record<string, string | number | boolean | null>;
};

type EngineResult = {
  tool_name: string;
  status: "completed" | "partial" | "failed" | "timed_out";
  findings: EngineFinding[];
  raw_summary: Record<string, unknown>;
  severity_hints: Record<string, string>;
};

type AIAnalysisFinding = {
  title: string;
  severity: Severity;
  owasp_category: string;
  source_tool: string;
  location: string;
  threat_scenario: string;
  impact: string;
  risk_likelihood: "Düşük" | "Orta" | "Yüksek";
  confidentiality_impact: "Yok" | "Düşük" | "Orta" | "Yüksek" | "Belirsiz";
  integrity_impact: "Yok" | "Düşük" | "Orta" | "Yüksek" | "Belirsiz";
  availability_impact: "Yok" | "Düşük" | "Orta" | "Yüksek" | "Belirsiz";
  business_continuity_impact: string;
  risk_rationale: string;
  risk_treatment: "Azaltma" | "Kabul" | "Kaçınma" | "Paylaşma";
  risk_level?: "Düşük" | "Orta" | "Yüksek" | "Kritik";
  risk_score?: number;
  description: string;
  short_term_actions: string[];
  long_term_actions: string[];
  remediation_code: string;
};

type SeverityDistribution = Record<Severity, number>;

type ScanReport = {
  scan_id: string;
  target_url: string;
  scan_mode: "public" | "external" | "lab";
  checked_at: string;
  checked_ip: string | null;
  http_status: number | null;
  http_error: string | null;
  tls: {
    valid: boolean;
    subject: string | null;
    issuer: string | null;
    not_before: string | null;
    not_after: string | null;
    days_remaining: number | null;
    error: string | null;
  };
  security_headers: {
    name: string;
    description: string;
    present: boolean;
    value: string | null;
  }[];
  engines: EngineResult[];
  security_score: number | null;
  iso_27005_risk_level?: "Düşük" | "Orta" | "Yüksek" | "Kritik" | null;
  executive_summary: string | null;
  finding_locations_summary: string | null;
  severity_distribution?: SeverityDistribution | null;
  findings: AIAnalysisFinding[];
  owasp_distribution?: Record<string, number>;
};

const PROJECT_TITLE =
  "Yapay Zekâ Destekli Web Uygulamaları Güvenlik Açığı Taraması ve Akıllı Raporlama Platformu";
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";
const ADMIN_STORAGE_KEY = "scannerv3-admin-key";

const SCAN_STATUS_LABELS: Record<ScanJob["status"], string> = {
  queued: "Kuyruğa Alındı",
  running: "Aktif Tarama Sürüyor",
  blocked: "Politika Nedeniyle Durduruldu",
  failed: "Tarama Başarısız",
  completed: "Denetim Tamamlandı",
};

const ENGINE_PIPELINE: { key: string; label: string; desc: string; threshold: number }[] = [
  { key: "nmap", label: "Nmap", desc: "Port & Servis", threshold: 45 },
  { key: "zap", label: "OWASP ZAP", desc: "Web & Spider", threshold: 55 },
  { key: "wapiti", label: "Wapiti", desc: "Form & Param", threshold: 65 },
  { key: "nuclei", label: "Nuclei", desc: "CVE Şablon", threshold: 75 },
  { key: "nikto", label: "Nikto", desc: "Sunucu & Dizin", threshold: 82 },
  { key: "fuzz", label: "ffuf", desc: "Gizli Yol", threshold: 88 },
  { key: "cmseek", label: "CMSeeK", desc: "CMS Tespiti", threshold: 94 },
  { key: "shodan", label: "Shodan", desc: "IP İstihbarat", threshold: 95 },
  { key: "observatory", label: "Observatory", desc: "HTTP Başlık", threshold: 96 },
  { key: "sslyze", label: "SSLyze", desc: "TLS / SSL", threshold: 97 },
];

const ENGINE_TITLES: Record<string, string> = {
  nmap: "Nmap — Tüm Portlar (-p- -A -T2)",
  zap: "OWASP ZAP — Spider & Web Analizi",
  wapiti: "Wapiti — Form & Parametre Zafiyetleri",
  nuclei: "Nuclei — Güvenlik Şablonları",
  nikto: "Nikto — Sunucu & Dizin Kontrolleri",
  fuzz: "ffuf — Gizli Yol Keşfi",
  cmseek: "CMSeeK — CMS & Sürüm Tespiti",
  shodan: "Shodan InternetDB — IP & CVE Gözlemleri",
  observatory: "Mozilla Observatory — HTTP Başlık Puanı",
  sslyze: "SSLyze — TLS/SSL & Sertifika Analizi",
};

const SEVERITY_LABELS: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
];

const SEVERITY_TR: Record<Severity, string> = {
  critical: "Kritik",
  high: "Yüksek",
  medium: "Orta",
  low: "Düşük",
  info: "Bilgi",
  unknown: "Belirsiz",
};

function getSeverityDistribution(report: ScanReport): SeverityDistribution {
  if (report.severity_distribution) return report.severity_distribution;
  return report.findings.reduce<SeverityDistribution>(
    (counts, finding) => {
      counts[finding.severity] += 1;
      return counts;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
  );
}

function getOwaspDistribution(report: ScanReport): Record<string, number> {
  if (report.owasp_distribution && Object.keys(report.owasp_distribution).length > 0) {
    return report.owasp_distribution;
  }
  const counts: Record<string, number> = {};
  for (const finding of report.findings) {
    const key = finding.owasp_category || "Diğer";
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}

function normalizeUserTarget(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Lütfen taramak istediğiniz web sitesi adresini girin.");
  }
  const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Geçerli bir alan adı girin (ör. testphp.vulnweb.com).");
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new Error("Yalnızca geçerli HTTP veya HTTPS adresleri taranabilir.");
  }
  return parsed.hostname.toLowerCase();
}

async function request<T>(
  path: string,
  init?: RequestInit,
  explicitAdminKey?: string,
): Promise<T> {
  const requestUrl = API_BASE_URL ? new URL(path, API_BASE_URL).toString() : path;
  const adminKey = explicitAdminKey ?? sessionStorage.getItem(ADMIN_STORAGE_KEY) ?? "";
  const response = await fetch(requestUrl, {
    ...init,
    headers: {
      ...(init?.body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
      ...init?.headers,
    },
  });

  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const detail =
      typeof body === "object" &&
      body !== null &&
      "detail" in body &&
      typeof body.detail === "string"
        ? body.detail
        : `İstek tamamlanamadı (HTTP ${response.status}).`;
    const err = new Error(detail) as Error & { status?: number };
    err.status = response.status;
    throw err;
  }

  return body as T;
}

function formatReportText(report: ScanReport): string {
  const date = new Date(report.checked_at).toLocaleString("tr-TR");
  const dist = getSeverityDistribution(report);
  const findingsText = report.findings.length
    ? report.findings
        .map(
          (f, i) =>
            `${i + 1}. ${f.title} [${SEVERITY_TR[f.severity]}]\n` +
            `   OWASP: ${f.owasp_category} | Motor: ${f.source_tool}\n` +
            `   Konum: ${f.location}\n` +
            `   Tehdit Senaryosu: ${f.threat_scenario}\n` +
            `   Etki: ${f.impact}\n` +
            `   CIA: Gizlilik=${f.confidentiality_impact}, Bütünlük=${f.integrity_impact}, Erişilebilirlik=${f.availability_impact}\n` +
            `   Çözüm Kodu:\n${f.remediation_code}\n`,
        )
        .join("\n")
    : "Raporlanan zafiyet bulgusu yok.";

  return [
    PROJECT_TITLE,
    "GÜVENLİK DEĞERLENDİRME RAPORU",
    `Hedef: ${report.target_url}`,
    `Tarih: ${date}`,
    `Güvenlik Puanı: ${report.security_score ?? "-"}/100`,
    `Dağılım: Kritik ${dist.critical} | Yüksek ${dist.high} | Orta ${dist.medium} | Düşük ${dist.low} | Bilgi ${dist.info}`,
    "",
    "YÖNETİCİ ÖZETİ",
    report.executive_summary ?? "Özet mevcut değil.",
    "",
    "AYRINTILI BULGULAR",
    findingsText,
  ].join("\n");
}

function GlobeIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <circle cx="12" cy="12" r="9" />
      <path d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="M12 3 5 6v6c0 4.6 3 8.1 7 9.5 4-1.4 7-4.9 7-9.5V6l-7-3Z" />
      <path d="m9.2 12.2 1.9 1.9 3.8-4.2" />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

function ArrowIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
      <path d="M4.5 10h11M10.5 4.5 16 10l-5.5 5.5" />
    </svg>
  );
}

function SparkIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="M12 3l1.9 5.3L19 10l-5.1 1.7L12 17l-1.9-5.3L5 10l5.1-1.7L12 3Z" />
      <path d="M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16Z" />
    </svg>
  );
}

function RadarIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <path d="M12 12 18.5 5.5" />
      <circle cx="12" cy="12" r="1.5" fill="currentColor" />
    </svg>
  );
}

function LayersIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" />
      <path d="m3 12 9 4.5 9-4.5" />
      <path d="m3 16.5 9 4.5 9-4.5" />
    </svg>
  );
}

function ScoreGauge({ score }: { score: number | null }) {
  const safeScore = score === null ? 0 : Math.max(0, Math.min(100, score));
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (safeScore / 100) * circumference;
  const tone =
    score === null
      ? "neutral"
      : score >= 80
        ? "good"
        : score >= 50
          ? "mid"
          : "bad";

  return (
    <div className={`score-gauge gauge-${tone}`}>
      <svg viewBox="0 0 96 96" aria-hidden="true">
        <circle className="gauge-track" cx="48" cy="48" r={radius} />
        <circle
          className="gauge-fill"
          cx="48"
          cy="48"
          r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
        />
      </svg>
      <div className="gauge-value">
        <strong>{score ?? "—"}</strong>
        <span>/100</span>
      </div>
    </div>
  );
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(
    Boolean(sessionStorage.getItem(ADMIN_STORAGE_KEY)),
  );
  const [adminInput, setAdminInput] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");

  const [address, setAddress] = useState("");
  const [domain, setDomain] = useState<DomainChallenge | null>(null);
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>([]);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [copiedFinding, setCopiedFinding] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [error, setError] = useState("");

  async function handleAdminLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const candidate = adminInput.trim();
    if (!candidate) return;
    setAuthBusy(true);
    setAuthError("");

    try {
      await request<{ authenticated: boolean }>("/api/v1/auth/check", undefined, candidate);
      sessionStorage.setItem(ADMIN_STORAGE_KEY, candidate);
      setAuthenticated(true);
      setAdminInput("");
    } catch (reason) {
      setAuthError(
        reason instanceof Error ? reason.message : "Erişim anahtarı doğrulanamadı.",
      );
    } finally {
      setAuthBusy(false);
    }
  }

  function handleLogout() {
    sessionStorage.removeItem(ADMIN_STORAGE_KEY);
    setAuthenticated(false);
    setDomain(null);
    setScan(null);
    setReport(null);
    setSeverityFilter("all");
    setError("");
  }

  useEffect(() => {
    if (!authenticated || !scan || !["queued", "running"].includes(scan.status)) return;
    const ownerKey = domain
      ? sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`)
      : null;
    if (!ownerKey) return;

    const controller = new AbortController();
    let timeoutId: number | undefined;

    async function pollStatus() {
      try {
        const updatedScan = await request<ScanJob>(`/api/v1/scans/${scan!.id}`, {
          headers: { "X-Domain-Key": ownerKey! },
          signal: controller.signal,
        });
        setScan(updatedScan);
        setError("");
      } catch (reason) {
        if (!controller.signal.aborted) {
          const err = reason as Error & { status?: number };
          if (err.status === 401) {
            handleLogout();
            return;
          }
          setError(err.message || "Tarama durumu alınamadı.");
        }
      }
      if (!controller.signal.aborted) {
        timeoutId = window.setTimeout(() => void pollStatus(), 2000);
      }
    }

    void pollStatus();
    return () => {
      controller.abort();
      if (timeoutId !== undefined) window.clearTimeout(timeoutId);
    };
  }, [authenticated, scan?.id, scan?.status, domain?.hostname]);

  useEffect(() => {
    if (!authenticated || !scan || scan.status !== "completed" || !domain || report) return;
    const ownerKey = sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`);
    if (!ownerKey) return;

    request<ScanReport>(`/api/v1/scans/${scan.id}/report`, {
      headers: { "X-Domain-Key": ownerKey },
    })
      .then((loaded) => {
        setReport(loaded);
        setSeverityFilter("all");
        request<ScanHistoryEntry[]>(`/api/v1/domains/${domain.id}/scans/history`, {
          headers: { "X-Domain-Key": ownerKey },
        })
          .then(setScanHistory)
          .catch(() => setScanHistory([]));
      })
      .catch((reason: unknown) => {
        setError(reason instanceof Error ? reason.message : "Rapor yüklenemedi.");
      });
  }, [authenticated, scan?.id, scan?.status, domain?.id, domain?.hostname, report]);

  async function handlePrepareTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    setDomain(null);
    setScan(null);
    setReport(null);
    setSeverityFilter("all");
    setAuthorizationConfirmed(false);

    try {
      const hostname = normalizeUserTarget(address);
      const ownerStorageKey = `scannerv3-owner:${hostname}`;
      const challenge = await request<DomainChallengeResponse>(
        "/api/v1/domains/verification-challenges",
        {
          method: "POST",
          body: JSON.stringify({
            hostname,
            owner_key: sessionStorage.getItem(ownerStorageKey),
          }),
        },
      );
      if (challenge.owner_key) {
        sessionStorage.setItem(ownerStorageKey, challenge.owner_key);
      }
      setDomain({
        id: challenge.id,
        hostname: challenge.hostname,
        verified: challenge.verified,
        dns_record_name: challenge.dns_record_name,
        dns_record_value: challenge.dns_record_value,
        expires_at: challenge.expires_at,
      });
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      setError(err.message || "Hedef hazırlanamadı.");
    } finally {
      setBusy(false);
    }
  }

  async function startScan() {
    if (!domain || !authorizationConfirmed) return;
    setError("");
    setBusy(true);

    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`);
      if (!ownerKey) {
        throw new Error("Oturum anahtarı bulunamadı. Hedefi yeniden girin.");
      }
      const createdScan = await request<ScanJob>("/api/v1/scans", {
        method: "POST",
        headers: { "X-Domain-Key": ownerKey },
        body: JSON.stringify({
          domain_id: domain.id,
          authorization_confirmed: true,
        }),
      });
      setReport(null);
      setScan(createdScan);
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      setError(err.message || "Tarama başlatılamadı.");
    } finally {
      setBusy(false);
    }
  }

  async function downloadReportPdf() {
    const reportElement = document.getElementById("scan-report-content");
    if (!report || !reportElement) return;

    const previousFilter = severityFilter;
    setSeverityFilter("all");
    setPdfBusy(true);
    setError("");

    await new Promise((resolve) => window.setTimeout(resolve, 60));
    reportElement.classList.add("pdf-export");
    try {
      const { default: html2pdf } = await import("html2pdf.js");
      await html2pdf()
        .set({
          margin: [10, 10, 12, 10],
          filename: `scannerv3-rapor-${report.scan_id.slice(0, 8)}.pdf`,
          image: { type: "jpeg", quality: 0.98 },
          html2canvas: { scale: 2, useCORS: true, backgroundColor: "#ffffff" },
          jsPDF: { unit: "mm", format: "a4", orientation: "portrait" },
          pagebreak: {
            mode: ["css", "legacy"],
            before: [".report-section"],
            avoid: [".pdf-keep-together", ".finding-card", ".finding-section"],
          },
        })
        .from(reportElement)
        .save();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "PDF oluşturulamadı.");
    } finally {
      reportElement.classList.remove("pdf-export");
      setSeverityFilter(previousFilter);
      setPdfBusy(false);
    }
  }

  function downloadReportText() {
    if (!report) return;
    const blob = new Blob(["\uFEFF", formatReportText(report)], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `scannerv3-rapor-${report.scan_id.slice(0, 8)}.txt`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyRemediation(code: string, key: string) {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedFinding(key);
      window.setTimeout(() => {
        setCopiedFinding((curr) => (curr === key ? null : curr));
      }, 2000);
    } catch {
      setError("Kod panoya kopyalanamadı.");
    }
  }

  function resetAll() {
    setAddress("");
    setDomain(null);
    setScan(null);
    setReport(null);
    setSeverityFilter("all");
    setAuthorizationConfirmed(false);
    setError("");
  }

  if (!authenticated) {
    return (
      <main className="page page-lock">
        <div className="cyber-grid" aria-hidden="true" />
        <div className="orb orb-1" aria-hidden="true" />
        <div className="orb orb-2" aria-hidden="true" />

        <section className="lock-shell" aria-label="Yönetici erişim kilidi">
          <div className="vault-card">
            <div className="vault-ring">
              <div className="vault-badge">
                <LockIcon />
              </div>
            </div>
            <span className="eyebrow">ScannerV3 · Güvenlik Komuta Merkezi</span>
            <h1>Yetkili Erişim Doğrulaması</h1>
            <p className="vault-desc">
              Yapay zekâ destekli çoklu güvenlik tarama platformu yalnızca yetkili proje
              sahibinin kullanımına açıktır.
            </p>
            <form className="lock-form" onSubmit={handleAdminLogin}>
              <input
                autoComplete="current-password"
                disabled={authBusy}
                onChange={(e) => setAdminInput(e.target.value)}
                placeholder="Yönetici erişim anahtarını girin..."
                type="password"
                value={adminInput}
              />
              <button
                className="cyber-btn cyber-btn-primary"
                disabled={authBusy || !adminInput.trim()}
                type="submit"
              >
                <span>{authBusy ? "Doğrulanıyor…" : "Komuta Merkezini Aç"}</span>
                <span className="btn-icon">
                  <ArrowIcon />
                </span>
              </button>
            </form>
            {authError && (
              <p className="feedback-error" role="alert">
                {authError}
              </p>
            )}
            <div className="vault-footer">
              <span>10 Motor</span>
              <span>·</span>
              <span>OWASP Top 10</span>
              <span>·</span>
              <span>ISO 27005</span>
            </div>
          </div>
        </section>
      </main>
    );
  }

  const distribution = report ? getSeverityDistribution(report) : null;
  const filteredFindings = report
    ? severityFilter === "all"
      ? report.findings
      : report.findings.filter((f) => f.severity === severityFilter)
    : [];

  return (
    <main className="page">
      <div className="cyber-grid" aria-hidden="true" />
      <div className="orb orb-1" aria-hidden="true" />
      <div className="orb orb-2" aria-hidden="true" />

      <nav className="navbar">
        <div className="navbar-inner">
          <div className="nav-brand" onClick={resetAll} role="button" tabIndex={0}>
            <span className="nav-logo">
              <ShieldIcon />
            </span>
            <div className="nav-brand-text">
              <strong>ScannerV3</strong>
              <span>AI Security Command</span>
            </div>
          </div>

          <div className="nav-right">
            <div className="live-pill">
              <span className="live-dot" />
              <span>10 Motor Çevrimiçi</span>
            </div>
            <button className="cyber-btn cyber-btn-ghost nav-logout" onClick={handleLogout} type="button">
              Kilitle / Çıkış
            </button>
          </div>
        </div>
      </nav>

      <div className="shell">
        <header className="hero">
          <div className="hero-badge">
            <SparkIcon />
            <span>Yapay Zekâ Destekli Otomatik Sızma &amp; Risk Denetimi</span>
          </div>
          <h1 className="hero-title">
            Web Uygulamanızı <span>10 Güvenlik Motoru</span> ile Derinlemesine Analiz Edin
          </h1>
          <p className="hero-subtitle">
            Nmap, OWASP ZAP, Nuclei, Wapiti ve 6 uzman motorun bulgularını tek merkezde
            birleştirin; Gemini AI ile ISO/IEC 27005 risk skoru ve kopyalanabilir çözüm
            kodları üretin.
          </p>
        </header>

        <section className="command-deck" aria-label="Hedef web sitesi girişi">
          <form className="command-form" onSubmit={handlePrepareTarget}>
            <label className="visually-hidden" htmlFor="site-address">
              Web sitesi adresi
            </label>
            <div className="command-input-wrap">
              <span className="command-icon">
                <GlobeIcon />
              </span>
              <input
                autoComplete="off"
                disabled={busy || Boolean(scan && ["queued", "running"].includes(scan.status))}
                id="site-address"
                onChange={(e) => {
                  setAddress(e.target.value);
                  if (error) setError("");
                }}
                placeholder="Hedef alan adını girin (ör. testphp.vulnweb.com)"
                type="text"
                value={address}
              />
              <button
                className="cyber-btn cyber-btn-primary command-submit"
                disabled={busy || !address.trim()}
                type="submit"
              >
                <span>{busy ? "Kontrol Ediliyor…" : "Hedefi Hazırla"}</span>
                <span className="btn-icon">
                  <ArrowIcon />
                </span>
              </button>
            </div>
          </form>

          <div className="command-bar-footer">
            <div className="quick-presets">
              <span className="preset-label">Hızlı Test Hedefi:</span>
              <button
                className="preset-chip"
                disabled={busy || Boolean(scan && ["queued", "running"].includes(scan.status))}
                onClick={() => {
                  setAddress("testphp.vulnweb.com");
                  if (error) setError("");
                }}
                type="button"
              >
                testphp.vulnweb.com
              </button>
            </div>
            <span className="deck-hint">SSRF korumalı · Yalnızca yetkili hedefler</span>
          </div>

          {error && (
            <p className="feedback-error" role="alert">
              {error}
            </p>
          )}
        </section>

        {!domain && !scan && !report && (
          <section className="bento-grid" aria-label="Platform yetenekleri">
            <article className="bento-card">
              <div className="bento-icon icon-cyan">
                <RadarIcon />
              </div>
              <h3>10 Paralel Güvenlik Motoru</h3>
              <p>
                Nmap, OWASP ZAP, Wapiti, Nuclei, Nikto, ffuf, CMSeeK, Shodan, Observatory ve
                SSLyze ile tam spektrum tarama.
              </p>
            </article>
            <article className="bento-card">
              <div className="bento-icon icon-indigo">
                <LayersIcon />
              </div>
              <h3>OWASP Top 10 &amp; ISO 27005</h3>
              <p>
                Ham tarama çıktıları korele edilir; CIA etki matrisi, risk olasılığı ve
                standartlara uygun puanlama çıkarılır.
              </p>
            </article>
            <article className="bento-card">
              <div className="bento-icon icon-emerald">
                <SparkIcon />
              </div>
              <h3>Gemini AI Çözüm Kodları</h3>
              <p>
                Her bulgu için yönetici özeti, kısa/uzun vadeli aksiyonlar ve doğrudan
                kopyalanabilir düzeltme kodları + PDF raporu.
              </p>
            </article>
          </section>
        )}

        {domain && !scan && (
          <section className="panel verify-panel" aria-live="polite">
            <div className="panel-head">
              <div>
                <span className="eyebrow">Adım 02 · Yetki &amp; Kapsam Onayı</span>
                <h2>{domain.hostname}</h2>
              </div>
              <span className="pill pill-emerald">Güvenlik Kontrolünden Geçti</span>
            </div>

            <p className="panel-desc">
              Hedef SSRF ve kara liste kontrollerinden başarıyla geçti. Onay verdiğinizde
              Nmap tüm portları tarayacak, ardından 9 güvenlik motoru ve Gemini AI analiz
              hattı sırayla devreye girecektir.
            </p>

            <label className="auth-box">
              <input
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                type="checkbox"
              />
              <span>
                <strong>{domain.hostname}</strong> üzerinde aktif güvenlik denetimi yapmaya
                yasal yetkim olduğunu ve etik kurallara uyacağımı onaylıyorum.
              </span>
            </label>

            <div className="action-row">
              <button
                className="cyber-btn cyber-btn-primary"
                disabled={busy || !authorizationConfirmed}
                onClick={startScan}
                type="button"
              >
                <span>{busy ? "Tarama Başlatılıyor…" : "Tam Güvenlik Taramasını Başlat"}</span>
                <span className="btn-icon">
                  <ArrowIcon />
                </span>
              </button>
              <button className="cyber-btn cyber-btn-ghost" onClick={resetAll} type="button">
                Farklı Hedef Gir
              </button>
            </div>
          </section>
        )}

        {scan && (
          <section className="panel mission-panel" aria-live="polite">
            <div className="panel-head">
              <div className="mission-title-row">
                <span className={`pulse-dot status-${scan.status}`} />
                <div>
                  <span className="eyebrow">Canlı Denetim Hattı</span>
                  <h2>{SCAN_STATUS_LABELS[scan.status]}</h2>
                </div>
              </div>
              <div className="mission-percent">%{scan.progress}</div>
            </div>

            <div className="terminal-line">
              <span className="terminal-prompt">SCANNER &gt;</span>
              <span className={scan.status === "failed" ? "text-danger" : ""}>
                {scan.message}
              </span>
            </div>

            <div
              aria-label={`İş ilerlemesi yüzde ${scan.progress}`}
              aria-valuemax={100}
              aria-valuemin={0}
              aria-valuenow={scan.progress}
              className="cyber-progress"
              role="progressbar"
            >
              <div className="cyber-progress-fill" style={{ width: `${scan.progress}%` }} />
            </div>

            <div className="pipeline-grid">
              {ENGINE_PIPELINE.map((item) => {
                const done = scan.progress > item.threshold || scan.status === "completed";
                const active =
                  scan.status === "running" &&
                  scan.progress >= item.threshold - 9 &&
                  scan.progress <= item.threshold;
                const stateClass = done ? "pipe-done" : active ? "pipe-active" : "pipe-wait";
                return (
                  <div className={`pipeline-node ${stateClass}`} key={item.key}>
                    <div className="pipe-top">
                      <strong>{item.label}</strong>
                      <span className="pipe-indicator" />
                    </div>
                    <small>{item.desc}</small>
                  </div>
                );
              })}
            </div>

            <div className="mission-footer">
              <code className="job-id">
                Hedef: {scan.target_url} · İş No: {scan.id}
              </code>
              {["completed", "failed", "blocked"].includes(scan.status) && (
                <button className="cyber-btn cyber-btn-ghost" onClick={resetAll} type="button">
                  Yeni Tarama Başlat
                </button>
              )}
            </div>
          </section>
        )}

        {report && distribution && (
          <section
            aria-live="polite"
            className="panel report-panel"
            id="scan-report-content"
          >
            <div className="report-top-bar" data-html2canvas-ignore="true">
              <div>
                <span className="eyebrow">Akıllı Güvenlik Değerlendirme Raporu</span>
                <h2>{report.target_url}</h2>
              </div>
              <div className="report-actions">
                <button
                  className="cyber-btn cyber-btn-secondary"
                  disabled={pdfBusy}
                  onClick={downloadReportPdf}
                  type="button"
                >
                  {pdfBusy ? "PDF Hazırlanıyor…" : "PDF İndir"}
                </button>
                <button
                  className="cyber-btn cyber-btn-ghost"
                  onClick={downloadReportText}
                  type="button"
                >
                  TXT İndir
                </button>
              </div>
            </div>

            <section className="report-section report-cover">
              <div className="executive-hero">
                <div className="score-card">
                  <ScoreGauge score={report.security_score} />
                  <div className="score-meta">
                    <span className="eyebrow">Güvenlik Skoru</span>
                    <strong>
                      {report.iso_27005_risk_level
                        ? `Risk: ${report.iso_27005_risk_level}`
                        : "Genel Değerlendirme"}
                    </strong>
                    <small>{new Date(report.checked_at).toLocaleString("tr-TR")}</small>
                  </div>
                </div>

                <div className="kpi-bento">
                  <div className="kpi-tile">
                    <span>Toplam Bulgu</span>
                    <strong>{report.findings.length}</strong>
                  </div>
                  <div className="kpi-tile kpi-critical">
                    <span>Kritik &amp; Yüksek</span>
                    <strong>{distribution.critical + distribution.high}</strong>
                  </div>
                  <div className="kpi-tile">
                    <span>HTTP Durumu</span>
                    <strong>{report.http_status ? `HTTP ${report.http_status}` : "—"}</strong>
                  </div>
                  <div className="kpi-tile">
                    <span>TLS / SSL</span>
                    <strong className={report.tls.valid ? "text-ok" : "text-danger"}>
                      {report.tls.valid ? "Geçerli" : "Yok / Hatalı"}
                    </strong>
                  </div>
                </div>
              </div>

              {report.executive_summary && (
                <div className="exec-summary-box">
                  <h3>Yönetici Özeti</h3>
                  <p>{report.executive_summary}</p>
                </div>
              )}

              <p className="legal-banner">
                Bu rapor yalnızca yetki sahibi olunan hedefler için karar destek amaçlı
                üretilmiştir. Önerilen kod değişiklikleri canlı ortama alınmadan önce test
                edilmelidir.
              </p>
            </section>

            <section className="report-section">
              <div className="section-title-row">
                <h3>Risk Dağılımı &amp; OWASP Top 10 Analizi</h3>
              </div>

              <div className="sev-strip">
                {SEVERITY_LABELS.map((sev) => (
                  <div className={`sev-tile sev-${sev}`} key={sev}>
                    <span>{SEVERITY_TR[sev]}</span>
                    <strong>{distribution[sev]}</strong>
                  </div>
                ))}
              </div>

              <Suspense fallback={<p className="muted-text">Grafikler yükleniyor…</p>}>
                <ReportCharts
                  history={scanHistory}
                  owasp={getOwaspDistribution(report)}
                  severity={distribution}
                />
              </Suspense>
            </section>

            <section className="report-section">
              <div className="section-title-row">
                <div>
                  <h3>Ayrıntılı Zafiyet Kartları &amp; Çözüm Kodları</h3>
                  {report.finding_locations_summary && (
                    <p className="muted-text">{report.finding_locations_summary}</p>
                  )}
                </div>

                <div className="filter-tabs" data-html2canvas-ignore="true">
                  <button
                    className={`filter-tab ${severityFilter === "all" ? "is-active" : ""}`}
                    onClick={() => setSeverityFilter("all")}
                    type="button"
                  >
                    Tümü ({report.findings.length})
                  </button>
                  {(["critical", "high", "medium", "low", "info"] as Severity[]).map((sev) =>
                    distribution[sev] > 0 ? (
                      <button
                        className={`filter-tab ${severityFilter === sev ? "is-active" : ""}`}
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        type="button"
                      >
                        {SEVERITY_TR[sev]} ({distribution[sev]})
                      </button>
                    ) : null,
                  )}
                </div>
              </div>

              <ul className="findings-list">
                {filteredFindings.length > 0 ? (
                  filteredFindings.map((finding, index) => {
                    const key = `${report.scan_id}-${finding.source_tool}-${index}`;
                    return (
                      <li
                        className={`finding-card border-sev-${finding.severity}`}
                        key={key}
                      >
                        <div className="finding-top pdf-keep-together">
                          <div>
                            <h4>{finding.title}</h4>
                            <p className="finding-meta">
                              <span className="meta-chip">{finding.owasp_category}</span>
                              <span className="meta-chip">Motor: {finding.source_tool}</span>
                              <span className="meta-chip">Olasılık: {finding.risk_likelihood}</span>
                              <span className="meta-chip">İşleme: {finding.risk_treatment}</span>
                            </p>
                          </div>
                          <span className={`severity-badge severity-${finding.severity}`}>
                            {SEVERITY_TR[finding.severity]}
                          </span>
                        </div>

                        <div className="finding-grid pdf-keep-together">
                          <div>
                            <strong>Konum</strong>
                            <p>{finding.location}</p>
                          </div>
                          <div>
                            <strong>CIA Etki Matrisi</strong>
                            <p>
                              Gizlilik: {finding.confidentiality_impact} · Bütünlük:{" "}
                              {finding.integrity_impact} · Erişilebilirlik:{" "}
                              {finding.availability_impact}
                            </p>
                          </div>
                        </div>

                        <div className="finding-section pdf-keep-together">
                          <strong>Tehdit Senaryosu &amp; Etki</strong>
                          <p>{finding.threat_scenario}</p>
                          <p>{finding.impact}</p>
                          <p>{finding.description}</p>
                        </div>

                        <div className="finding-section pdf-keep-together">
                          <div className="action-columns">
                            <div>
                              <strong>Kısa Vadeli Aksiyonlar</strong>
                              <ul>
                                {finding.short_term_actions.map((a, i) => (
                                  <li key={`s-${i}`}>{a}</li>
                                ))}
                              </ul>
                            </div>
                            <div>
                              <strong>Uzun Vadeli Aksiyonlar</strong>
                              <ul>
                                {finding.long_term_actions.map((a, i) => (
                                  <li key={`l-${i}`}>{a}</li>
                                ))}
                              </ul>
                            </div>
                          </div>

                          <div className="code-window">
                            <div className="code-window-bar">
                              <div className="code-dots" aria-hidden="true">
                                <span />
                                <span />
                                <span />
                              </div>
                              <span className="code-label">Önerilen Düzeltme Kodu</span>
                              <button
                                className="copy-button"
                                data-html2canvas-ignore="true"
                                onClick={() => void copyRemediation(finding.remediation_code, key)}
                                type="button"
                              >
                                {copiedFinding === key ? "Kopyalandı ✓" : "Kodu Kopyala"}
                              </button>
                            </div>
                            <pre className="remediation-code">
                              <code>{finding.remediation_code}</code>
                            </pre>
                          </div>
                        </div>
                      </li>
                    );
                  })
                ) : (
                  <li className="empty-state">
                    Seçili filtre için raporlanan zafiyet bulgusu bulunamadı.
                  </li>
                )}
              </ul>
            </section>

            <section className="report-section">
              <h3>HTTP Güvenlik Başlıkları ve 10 Motor Özeti</h3>
              <ul className="headers-grid">
                {report.security_headers.map((h) => (
                  <li className="header-pill-card" key={h.name}>
                    <div className="header-title">
                      <strong>{h.name}</strong>
                      <span className={h.present ? "check-good" : "check-bad"}>
                        {report.http_status === null
                          ? "Bilinmiyor"
                          : h.present
                            ? "Mevcut"
                            : "Eksik"}
                      </span>
                    </div>
                    <p>{h.description}</p>
                  </li>
                ))}
              </ul>

              <div className="engines-summary-grid">
                {report.engines.map((engine) => {
                  const msg =
                    typeof engine.raw_summary.message === "string"
                      ? engine.raw_summary.message
                      : `Durum: ${engine.status}`;
                  return (
                    <div className="engine-summary-card pdf-keep-together" key={engine.tool_name}>
                      <div className="header-title">
                        <strong>{ENGINE_TITLES[engine.tool_name] ?? engine.tool_name}</strong>
                        <span className={`engine-state state-${engine.status}`}>
                          {engine.status}
                        </span>
                      </div>
                      <p>{msg}</p>
                      <small>{engine.findings.length} ham bulgu</small>
                    </div>
                  );
                })}
              </div>
            </section>
          </section>
        )}
      </div>
    </main>
  );
}