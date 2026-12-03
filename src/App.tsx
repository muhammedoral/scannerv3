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
  running: "Tarama Devam Ediyor",
  blocked: "Politika Nedeniyle Durduruldu",
  failed: "Tarama Başarısız",
  completed: "Tarama Tamamlandı",
};

const ENGINE_PIPELINE: { key: string; label: string; threshold: number }[] = [
  { key: "nmap", label: "Nmap", threshold: 45 },
  { key: "zap", label: "OWASP ZAP", threshold: 55 },
  { key: "wapiti", label: "Wapiti", threshold: 65 },
  { key: "nuclei", label: "Nuclei", threshold: 75 },
  { key: "nikto", label: "Nikto", threshold: 82 },
  { key: "fuzz", label: "ffuf", threshold: 88 },
  { key: "cmseek", label: "CMSeeK", threshold: 94 },
  { key: "shodan", label: "Shodan", threshold: 95 },
  { key: "observatory", label: "Observatory", threshold: 96 },
  { key: "sslyze", label: "SSLyze", threshold: 97 },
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

    setPdfBusy(true);
    setError("");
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
    setAuthorizationConfirmed(false);
    setError("");
  }

  if (!authenticated) {
    return (
      <main className="page">
        <div className="glow glow-left" aria-hidden="true" />
        <div className="glow glow-right" aria-hidden="true" />
        <section className="lock-shell" aria-label="Yönetici erişim kilidi">
          <div className="flow-card lock-card">
            <div className="lock-badge">
              <LockIcon />
            </div>
            <h1>ELİFİM SANA AŞIĞIM GÜZELİMMMM YAVRUMMM</h1>
            <p>
              Bu güvenlik tarama platformu yalnızca yetkili proje sahibinin kullanımına
              açıktır. Devam etmek için yönetici erişim anahtarınızı girin.
            </p>
            <form className="lock-form" onSubmit={handleAdminLogin}>
              <input
                autoComplete="current-password"
                disabled={authBusy}
                onChange={(e) => setAdminInput(e.target.value)}
                placeholder="Yönetici erişim anahtarı"
                type="password"
                value={adminInput}
              />
              <button
                className="primary-cta"
                disabled={authBusy || !adminInput.trim()}
                type="submit"
              >
                {authBusy ? "Doğrulanıyor…" : "Kilidi Aç"}
              </button>
            </form>
            {authError && (
              <p className="feedback-error" role="alert">
                {authError}
              </p>
            )}
          </div>
        </section>
      </main>
    );
  }

  const scoreTone =
    report?.security_score === null || report?.security_score === undefined
      ? ""
      : report.security_score >= 80
        ? "score-good"
        : report.security_score >= 50
          ? "score-mid"
          : "score-bad";

  return (
    <main className="page">
      <div className="glow glow-left" aria-hidden="true" />
      <div className="glow glow-right" aria-hidden="true" />

      <div className="shell">
        <div className="top-bar">
          <div className="brand-pill">
            <span className="brand-icon">
              <ShieldIcon />
            </span>
            <span>ScannerV3 · AI Security Audit</span>
          </div>
          <button className="ghost-button lock-out-btn" onClick={handleLogout} type="button">
            Kilitle / Çıkış
          </button>
        </div>

        <header className="hero">
          <h1 className="hero-title">
            Web Uygulamanızı <span>10 Güvenlik Motoru</span> ve Yapay Zekâ ile Denetleyin
          </h1>
          <p className="hero-subtitle">
            OWASP Top 10 zafiyet tespiti, ISO/IEC 27001–27005 risk analizi ve mimarinize
            özel kopyalanabilir çözüm kodları tek raporda.
          </p>
        </header>

        <section className="search-card" aria-label="Hedef web sitesi girişi">
          <form className="search-form" onSubmit={handlePrepareTarget}>
            <label className="visually-hidden" htmlFor="site-address">
              Web sitesi adresi
            </label>
            <div className="search-box">
              <span className="search-icon">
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
                placeholder="testphp.vulnweb.com veya izinli hedef adresi"
                type="text"
                value={address}
              />
              <button
                className="scan-button"
                disabled={busy || !address.trim()}
                type="submit"
              >
                <span>{busy ? "Kontrol ediliyor" : "Hedefi Hazırla"}</span>
                <span className="scan-arrow">
                  <ArrowIcon />
                </span>
              </button>
            </div>
          </form>

          <div className="feature-strip">
            <span>Nmap (-p- -A -T2)</span>
            <span>OWASP ZAP</span>
            <span>Wapiti</span>
            <span>Nuclei</span>
            <span>Nikto</span>
            <span>ffuf</span>
            <span>CMSeeK</span>
            <span>Shodan</span>
            <span>Observatory</span>
            <span>SSLyze</span>
          </div>

          {error && (
            <p className="feedback feedback-error" role="alert">
              {error}
            </p>
          )}
        </section>

        {domain && !scan && (
          <section className="flow-card verified-card" aria-live="polite">
            <div className="card-header-row">
              <div>
                <span className="step-badge">Adım 2 · Yetki Onayı</span>
                <h2>{domain.hostname}</h2>
              </div>
              <span className="status-pill status-pill-ok">Hedef Hazır</span>
            </div>
            <p>
              Hedef kara liste ve SSRF güvenlik kontrollerinden geçti. Tarama başlatıldığında
              Nmap tüm 65.535 portu tarayacak ve diğer 9 motor + Gemini AI sırayla çalışacaktır.
            </p>

            <label className="authorization">
              <input
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                type="checkbox"
              />
              <span>
                <strong>{domain.hostname}</strong> üzerinde güvenlik testi yapmaya yasal
                yetkim olduğunu ve etik kurallara uyacağımı onaylıyorum.
              </span>
            </label>

            <div className="action-row">
              <button
                className="primary-cta"
                disabled={busy || !authorizationConfirmed}
                onClick={startScan}
                type="button"
              >
                {busy ? "Tarama Başlatılıyor…" : "Tam Güvenlik Taramasını Başlat"}
              </button>
              <button className="ghost-button" onClick={resetAll} type="button">
                Farklı Site Gir
              </button>
            </div>
          </section>
        )}

        {scan && (
          <section className="flow-card scan-status" aria-live="polite">
            <div className="card-header-row">
              <div className="status-heading">
                <span className={`status-dot status-${scan.status}`} />
                <h2>{SCAN_STATUS_LABELS[scan.status]}</h2>
              </div>
              <span className="progress-percent">%{scan.progress}</span>
            </div>

            <p className={scan.status === "failed" ? "scan-failure" : "status-message"}>
              {scan.message}
            </p>

            <div
              aria-label={`İş ilerlemesi yüzde ${scan.progress}`}
              aria-valuemax={100}
              aria-valuemin={0}
              aria-valuenow={scan.progress}
              className="progress-track"
              role="progressbar"
            >
              <span style={{ width: `${scan.progress}%` }} />
            </div>

            <div className="engine-chips">
              {ENGINE_PIPELINE.map((item) => {
                const done = scan.progress > item.threshold || scan.status === "completed";
                const active =
                  scan.status === "running" &&
                  scan.progress >= item.threshold - 9 &&
                  scan.progress <= item.threshold;
                return (
                  <span
                    className={`engine-chip ${done ? "chip-done" : active ? "chip-active" : ""}`}
                    key={item.key}
                  >
                    {item.label}
                  </span>
                );
              })}
            </div>

            <div className="scan-meta-row">
              <code className="job-id">Hedef: {scan.target_url} · İş No: {scan.id}</code>
              {["completed", "failed", "blocked"].includes(scan.status) && (
                <button className="ghost-button" onClick={resetAll} type="button">
                  Yeni Tarama
                </button>
              )}
            </div>
          </section>
        )}

        {report && (
          <section
            aria-live="polite"
            className="flow-card report-card"
            id="scan-report-content"
          >
            <div className="report-toolbar" data-html2canvas-ignore="true">
              <div>
                <span className="step-badge">Akıllı Güvenlik Raporu</span>
                <h2>{report.target_url}</h2>
              </div>
              <div className="report-actions">
                <button
                  className="secondary-button"
                  disabled={pdfBusy}
                  onClick={downloadReportPdf}
                  type="button"
                >
                  {pdfBusy ? "PDF Hazırlanıyor…" : "PDF İndir"}
                </button>
                <button
                  className="ghost-button"
                  onClick={downloadReportText}
                  type="button"
                >
                  TXT İndir
                </button>
              </div>
            </div>

            <section className="report-cover report-section">
              <div className="kpi-grid">
                <div className={`kpi-card ${scoreTone}`}>
                  <span>Güvenlik Puanı</span>
                  <strong>{report.security_score ?? "-"}/100</strong>
                </div>
                <div className="kpi-card">
                  <span>Tespit Edilen Bulgu</span>
                  <strong>{report.findings.length}</strong>
                </div>
                <div className="kpi-card">
                  <span>HTTP / TLS Durumu</span>
                  <strong>
                    {report.http_status ? `HTTP ${report.http_status}` : "—"} ·{" "}
                    {report.tls.valid ? "TLS Geçerli" : "TLS Yok/Hatalı"}
                  </strong>
                </div>
                <div className="kpi-card">
                  <span>Rapor Tarihi</span>
                  <strong>{new Date(report.checked_at).toLocaleString("tr-TR")}</strong>
                </div>
              </div>

              {report.executive_summary && (
                <div className="executive-summary">
                  <h3>Yönetici Özeti</h3>
                  <p>{report.executive_summary}</p>
                </div>
              )}

              <p className="legal-notice">
                Bu rapor yalnızca yetki sahibi olunan hedefler için karar destek amaçlı
                üretilmiştir. Önerilen kod değişiklikleri canlı ortama alınmadan önce test
                edilmelidir.
              </p>
            </section>

            <section className="report-section">
              <h3>Risk Dağılımı &amp; OWASP Top 10 Analizi</h3>
              <div className="severity-distribution">
                {SEVERITY_LABELS.map((sev) => (
                  <div className={`severity-count severity-${sev}`} key={sev}>
                    <span>{SEVERITY_TR[sev]}</span>
                    <strong>{getSeverityDistribution(report)[sev]}</strong>
                  </div>
                ))}
              </div>
              <Suspense fallback={<p className="muted-text">Grafikler yükleniyor…</p>}>
                <ReportCharts
                  history={scanHistory}
                  owasp={getOwaspDistribution(report)}
                  severity={getSeverityDistribution(report)}
                />
              </Suspense>
            </section>

            <section className="report-section">
              <h3>Ayrıntılı Zafiyet Kartları ve Çözüm Kodları</h3>
              {report.finding_locations_summary && (
                <p className="muted-text">{report.finding_locations_summary}</p>
              )}

              <ul className="findings-list">
                {report.findings.length > 0 ? (
                  report.findings.map((finding, index) => {
                    const key = `${report.scan_id}-${finding.source_tool}-${index}`;
                    return (
                      <li className="finding-card" key={key}>
                        <div className="finding-top pdf-keep-together">
                          <div>
                            <h4>{finding.title}</h4>
                            <p className="finding-meta">
                              <span>{finding.owasp_category}</span>
                              <span>·</span>
                              <span>Motor: {finding.source_tool}</span>
                              <span>·</span>
                              <span>Olasılık: {finding.risk_likelihood}</span>
                              <span>·</span>
                              <span>İşleme: {finding.risk_treatment}</span>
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
                            <strong>CIA Etkisi</strong>
                            <p>
                              G: {finding.confidentiality_impact} · B:{" "}
                              {finding.integrity_impact} · E: {finding.availability_impact}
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

                          <div className="remediation-heading">
                            <strong>Önerilen Düzeltme Kodu</strong>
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
                      </li>
                    );
                  })
                ) : (
                  <li className="muted-text">
                    Yapay zekâ analizinde raporlanacak kritik zafiyet bulunmadı.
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