import {
  lazy,
  Suspense,
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { ObsidianBubbleWave } from "./components/ObsidianBubbleWave";

import { exportBersezReportPdf } from "./pdfReport";

const ReportCharts = lazy(() => import("./ReportCharts"));

type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type ReportTab = "overview" | "findings" | "infra";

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

type VerifyDomainResponse = {
  id: string;
  hostname: string;
  verified: boolean;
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
  detected_stack?: string[];
  security_score: number | null;
  iso_27005_risk_level?: "Düşük" | "Orta" | "Yüksek" | "Kritik" | null;
  executive_summary: string | null;
  finding_locations_summary: string | null;
  severity_distribution?: SeverityDistribution | null;
  findings: AIAnalysisFinding[];
  owasp_distribution?: Record<string, number>;
};

const PROJECT_TITLE = "BERSEZ — Web Güvenlik Denetim ve Raporlama Platformu";
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";
const ADMIN_STORAGE_KEY = "scannerv3-admin-key";
const ACTIVE_SCAN_STORAGE_KEY = "scannerv3-active-scan";

const SCAN_STATUS_LABELS: Record<ScanJob["status"], string> = {
  queued: "Sıraya Alındı",
  running: "Derin Tarama Sürüyor",
  blocked: "Politika Engeli",
  failed: "Tarama Hatası",
  completed: "Denetim Tamamlandı",
};

const ENGINE_PIPELINE: { key: string; label: string; tag: string }[] = [
  { key: "zap", label: "OWASP ZAP", tag: "DAST" },
  { key: "wapiti", label: "Wapiti", tag: "INJECT" },
  { key: "nuclei", label: "Nuclei", tag: "CVE" },
  { key: "nikto", label: "Nikto", tag: "SERVER" },
  { key: "fuzz", label: "ffuf", tag: "FUZZ" },
  { key: "active_web", label: "Aktif Web", tag: "OWASP" },
  { key: "cmseek", label: "CMSeeK", tag: "CMS" },
  { key: "shodan", label: "Shodan", tag: "INTEL" },
  { key: "observatory", label: "Observatory", tag: "HTTP" },
  { key: "sslyze", label: "SSLyze", tag: "TLS" },
  { key: "nmap", label: "Nmap", tag: "PORTS-T4" },
];

const ENGINE_TITLES: Record<string, string> = {
  zap: "OWASP ZAP — Spider & Web Analizi",
  wapiti: "Wapiti — Form & Parametre Zafiyetleri",
  nuclei: "Nuclei — Güvenlik & Güncel CVE Şablonları",
  nikto: "Nikto — Sunucu & Dizin Kontrolleri",
  fuzz: "ffuf — Gizli Yol Keşfi",
  active_web: "Aktif Web — OWASP Top 10, Brute-Force Hız Sınırı, Çerez & SRI",
  cmseek: "CMSeeK — CMS & Sürüm Tespiti",
  shodan: "Shodan InternetDB — IP & CVE Gözlemleri",
  observatory: "Mozilla Observatory — HTTP Başlık Puanı",
  sslyze: "SSLyze — TLS/SSL & Sertifika Analizi",
  nmap: "Nmap — Portlar, Sürümler & Eski Protokoller (-T4)",
};

const ENGINE_STATUS_TR: Record<EngineResult["status"], string> = {
  completed: "Tamamlandı",
  partial: "Kısmi",
  failed: "Başarısız",
  timed_out: "Zaman Aşımı",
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
    throw new Error("Geçerli bir alan adı girin (ör. ornek-siteniz.com).");
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new Error("Yalnızca geçerli HTTP veya HTTPS adresleri taranabilir.");
  }
  return parsed.hostname.toLowerCase();
}

function isValidEmailInput(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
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

function ShieldMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="M12 2.8 4.5 6v5.8c0 4.9 3.2 8.7 7.5 10.2 4.3-1.5 7.5-5.3 7.5-10.2V6L12 2.8Z" />
      <path d="m9 12 2.1 2.1 4.1-4.4" />
    </svg>
  );
}

function KeyMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <circle cx="8.5" cy="12" r="4" />
      <path d="M12.5 12H21M18 12v3M21 12v2.2" />
    </svg>
  );
}

function ArrowMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
      <path d="M4 10h12M11 5l5 5-5 5" />
    </svg>
  );
}

function GlobeMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <circle cx="12" cy="12" r="9" />
      <path d="M3.5 9.2h17M3.5 14.8h17M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18" />
    </svg>
  );
}

function ChevronMark({ open }: { open: boolean }) {
  return (
    <svg
      aria-hidden="true"
      className={open ? "chev chev-open" : "chev"}
      viewBox="0 0 20 20"
      fill="none"
    >
      <path d="m6 8 4 4 4-4" />
    </svg>
  );
}

function RadialScore({ score }: { score: number | null }) {
  const val = score === null ? 0 : Math.max(0, Math.min(100, score));
  const r = 46;
  const c = 2 * Math.PI * r;
  const offset = c - (val / 100) * c;
  const tone =
    score === null ? "neutral" : score >= 80 ? "good" : score >= 50 ? "mid" : "bad";

  return (
    <div className={`radial-score tone-${tone}`}>
      <svg viewBox="0 0 112 112" aria-hidden="true">
        <circle className="radial-bg" cx="56" cy="56" r={r} />
        <circle
          className="radial-arc"
          cx="56"
          cy="56"
          r={r}
          strokeDasharray={c}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="radial-center">
        <strong>{score ?? "—"}</strong>
        <span>SKOR</span>
      </div>
    </div>
  );
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(
    Boolean(sessionStorage.getItem(ADMIN_STORAGE_KEY)),
  );
  const [adminInput, setAdminInput] = useState("");
  const [isKeyFocused, setIsKeyFocused] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");

  const [address, setAddress] = useState("");
  const [notifyEmail, setNotifyEmail] = useState("");
  const [domain, setDomain] = useState<DomainChallenge | null>(null);
  const [liveFailedEngines, setLiveFailedEngines] = useState<Record<string, boolean>>({});
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>([]);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfMode, setPdfMode] = useState(false);
  const [activeTab, setActiveTab] = useState<ReportTab>("overview");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [openFindings, setOpenFindings] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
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
    sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
    setAuthenticated(false);
    setDomain(null);
    setScan(null);
    setReport(null);
    setNotifyEmail("");
    setLiveFailedEngines({});
    setError("");
  }

  async function attachActiveScan(
    targetDomain: DomainChallenge,
    ownerKey: string,
  ): Promise<boolean> {
    try {
      const existingScan = await request<ScanJob | null>(
        `/api/v1/domains/${targetDomain.id}/active-scan`,
        {
          headers: { "X-Domain-Key": ownerKey },
        },
      );
      if (existingScan && existingScan.id) {
        setReport(null);
        setScan(existingScan);
        sessionStorage.setItem(
          ACTIVE_SCAN_STORAGE_KEY,
          JSON.stringify({
            scan: existingScan,
            domain: targetDomain,
            notifyEmail: notifyEmail.trim(),
          }),
        );
        return true;
      }
    } catch {
      // Aktif tarama yoksa normal ekrana devam edilir
    }
    return false;
  }

  useEffect(() => {
    if (!authenticated || scan) return;
    const raw = sessionStorage.getItem(ACTIVE_SCAN_STORAGE_KEY);
    if (!raw) return;
    try {
      const saved = JSON.parse(raw) as {
        scan: ScanJob;
        domain: DomainChallenge;
        notifyEmail?: string;
      };
      if (saved?.scan?.id && saved?.domain?.hostname) {
        setDomain(saved.domain);
        setAddress(saved.domain.hostname);
        if (typeof saved.notifyEmail === "string") {
          setNotifyEmail(saved.notifyEmail);
        }
        setScan(saved.scan);
      }
    } catch {
      sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
    }
  }, [authenticated]);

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

        if (["completed", "failed", "blocked"].includes(updatedScan.status)) {
          sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
        } else if (domain) {
          sessionStorage.setItem(
            ACTIVE_SCAN_STORAGE_KEY,
            JSON.stringify({
              scan: updatedScan,
              domain,
              notifyEmail: notifyEmail.trim(),
            }),
          );
        }

        const failMatch = updatedScan.message.match(/\[FAIL:([a-z_]+)\]/i);
        if (failMatch?.[1]) {
          const failedKey = failMatch[1].toLowerCase();
          setLiveFailedEngines((prev) => ({ ...prev, [failedKey]: true }));
        }
        setError("");
      } catch (reason) {
        if (!controller.signal.aborted) {
          const err = reason as Error & { status?: number };
          if (err.status === 401) {
            handleLogout();
            return;
          }
          if (err.status === 404) {
            sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
            setScan(null);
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
        setActiveTab("overview");
        setSeverityFilter("all");
        const initialOpen: Record<string, boolean> = {};
        if (loaded.findings[0]) {
          initialOpen[`${loaded.scan_id}-${loaded.findings[0].source_tool}-0`] = true;
        }
        setOpenFindings(initialOpen);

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
    setLiveFailedEngines({});
    setAuthorizationConfirmed(false);
    sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);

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
      const effectiveOwnerKey =
        challenge.owner_key ?? sessionStorage.getItem(ownerStorageKey) ?? "";
      if (challenge.owner_key) {
        sessionStorage.setItem(ownerStorageKey, challenge.owner_key);
      }
      const nextDomain: DomainChallenge = {
        id: challenge.id,
        hostname: challenge.hostname,
        verified: Boolean(challenge.verified),
        dns_record_name: challenge.dns_record_name,
        dns_record_value: challenge.dns_record_value,
        expires_at: challenge.expires_at,
      };
      setDomain(nextDomain);

      if (effectiveOwnerKey) {
        await attachActiveScan(nextDomain, effectiveOwnerKey);
      }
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

  async function verifyDomainOwnership() {
    if (!domain) return;
    setError("");
    setVerifyBusy(true);
    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`);
      if (!ownerKey) {
        throw new Error("Oturum anahtarı bulunamadı. Hedefi yeniden girin.");
      }
      const res = await request<VerifyDomainResponse>(
        `/api/v1/domains/${domain.id}/verify`,
        {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
        },
      );
      if (res.verified) {
        setDomain({
          ...domain,
          verified: true,
          dns_record_name: null,
          dns_record_value: null,
        });
      }
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      setError(err.message || "DNS TXT doğrulaması tamamlanamadı.");
    } finally {
      setVerifyBusy(false);
    }
  }

  async function startScan() {
    if (!domain || !domain.verified || !authorizationConfirmed) return;

    const trimmedEmail = notifyEmail.trim();
    if (!trimmedEmail || !isValidEmailInput(trimmedEmail)) {
      setError("PDF rapor ve ham verilerin iletilebilmesi için geçerli bir e-posta adresi girmelisiniz.");
      return;
    }

    setError("");
    setBusy(true);
    setLiveFailedEngines({});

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
          notify_email: trimmedEmail,
        }),
      });
      setReport(null);
      setScan(createdScan);
      sessionStorage.setItem(
        ACTIVE_SCAN_STORAGE_KEY,
        JSON.stringify({
          scan: createdScan,
          domain,
          notifyEmail: trimmedEmail,
        }),
      );
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      if (err.status === 409) {
        const ownerKey = sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`);
        if (ownerKey && (await attachActiveScan(domain, ownerKey))) {
          setError("");
          return;
        }
      }
      setError(err.message || "Tarama başlatılamadı.");
    } finally {
      setBusy(false);
    }
  }

  async function cancelActiveScan() {
    if (!scan || !domain) return;
    setCancelBusy(true);
    setError("");
    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`);
      if (ownerKey) {
        await request<ScanJob>(`/api/v1/scans/${scan.id}/cancel`, {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
        });
      }
      sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
      setScan(null);
      setReport(null);
      setLiveFailedEngines({});
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      setError(err.message || "Tarama iptal edilemedi.");
    } finally {
      setCancelBusy(false);
    }
  }

  async function downloadSingleEngineArtifact(toolName: string) {
    if (!report) return;
    setError("");
    try {
      const ownerKey = domain
        ? sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`) ?? ""
        : "";
      const adminKey = sessionStorage.getItem(ADMIN_STORAGE_KEY) ?? "";
      const path = `/api/v1/scans/${report.scan_id}/artifacts/${encodeURIComponent(toolName)}`;
      const requestUrl = API_BASE_URL ? new URL(path, API_BASE_URL).toString() : path;
      const response = await fetch(requestUrl, {
        headers: {
          ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
          ...(ownerKey ? { "X-Domain-Key": ownerKey } : {}),
        },
      });
      if (!response.ok) {
        throw new Error(`${toolName} ham çıktısı indirilemedi (HTTP ${response.status}).`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `bersez-${report.scan_id.slice(0, 8)}-${toolName}-raw.json`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Motor çıktısı indirilemedi.");
    }
  }

  async function downloadAllArtifactsArchive() {
    if (!report) return;
    setArchiveBusy(true);
    setError("");
    try {
      const ownerKey = domain
        ? sessionStorage.getItem(`scannerv3-owner:${domain.hostname}`) ?? ""
        : "";
      const adminKey = sessionStorage.getItem(ADMIN_STORAGE_KEY) ?? "";
      const path = `/api/v1/scans/${report.scan_id}/artifacts-archive`;
      const requestUrl = API_BASE_URL ? new URL(path, API_BASE_URL).toString() : path;
      const response = await fetch(requestUrl, {
        headers: {
          ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
          ...(ownerKey ? { "X-Domain-Key": ownerKey } : {}),
        },
      });
      if (!response.ok) {
        throw new Error(`Arşiv indirilemedi (HTTP ${response.status}).`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `bersez-${report.scan_id.slice(0, 8)}-motor-arsivi.zip`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Toplu çıktı indirilemedi.");
    } finally {
      setArchiveBusy(false);
    }
  }

  async function downloadReportPdf() {
    if (!report) return;

    setPdfBusy(true);
    setPdfMode(false);
    setError("");

    try {
      await exportBersezReportPdf(report);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "PDF oluşturulamadı.");
    } finally {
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
    link.download = `bersez-rapor-${report.scan_id.slice(0, 8)}.txt`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyText(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 2000);
    } catch {
      setError("Panoya kopyalanamadı.");
    }
  }

  function toggleFinding(key: string) {
    setOpenFindings((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  function resetAll() {
    sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
    setAddress("");
    setNotifyEmail("");
    setDomain(null);
    setScan(null);
    setReport(null);
    setLiveFailedEngines({});
    setAuthorizationConfirmed(false);
    setError("");
  }

  /* ================== GİRİŞ PORTALI ================== */
  if (!authenticated) {
    return (
      <main className="canvas canvas-center">
        <div className="dot-matrix" aria-hidden="true" />
        <div className="aurora-horizon" aria-hidden="true" />
        <ObsidianBubbleWave />

        <section
          className="portal"
          aria-label="Yönetici erişimi"
          style={{ position: "relative", zIndex: 2 }}
        >
          <div className="orbital-emblem" aria-hidden="true">
            <span className="orbit orbit-a" />
            <span className="orbit orbit-b" />
            <span className="orbit-core">
              <ShieldMark />
            </span>
          </div>

          <span className="kicker">BERSEZ</span>
          <h1 className="portal-title">Erişim Doğrulaması</h1>

          <form className="portal-form" onSubmit={handleAdminLogin}>
            <div className="portal-bar">
              <span className="portal-bar-icon">
                <KeyMark />
              </span>
              <input
                autoComplete="current-password"
                disabled={authBusy}
                onChange={(e) => setAdminInput(e.target.value)}
                onFocus={() => setIsKeyFocused(true)}
                onBlur={() => setIsKeyFocused(false)}
                placeholder={isKeyFocused ? "" : "Yönetici erişim anahtarı"}
                type="password"
                value={adminInput}
              />
            </div>

            <button
              className="beam-btn portal-submit-btn"
              disabled={authBusy}
              type="submit"
            >
              <span className="beam-btn-inner">
                <span>{authBusy ? "Doğrulanıyor" : "Giriş"}</span>
                <ArrowMark />
              </span>
            </button>
          </form>

          {authError && (
            <p className="alert-line" role="alert">
              {authError}
            </p>
          )}
        </section>
      </main>
    );
  }

  /* ================== ANA PLATFORM ================== */
  const distribution = report ? getSeverityDistribution(report) : null;
  const totalSeverityCount = distribution
    ? SEVERITY_LABELS.reduce((sum, s) => sum + distribution[s], 0)
    : 0;
  const filteredFindings = report
    ? pdfMode || severityFilter === "all"
      ? report.findings
      : report.findings.filter((f) => f.severity === severityFilter)
    : [];

  const isScanning = Boolean(scan && ["queued", "running"].includes(scan.status));
  const emailValid = isValidEmailInput(notifyEmail.trim());

  return (
    <main className="canvas">
      <div className="dot-matrix" aria-hidden="true" />
      <div className="aurora-horizon" aria-hidden="true" />
      <ObsidianBubbleWave />

      {/* Yüzen Üst Şerit */}
      <header className="floating-nav" style={{ position: "relative", zIndex: 3 }}>
        <div className="nav-dock">
          <button className="brand-btn" onClick={resetAll} type="button">
            <span className="brand-glyph">
              <ShieldMark />
            </span>
            <span className="brand-name">BERSEZ</span>
          </button>

          <div className="nav-meta">
            <span className="signal-tag">
              <span className="signal-dot" />
              <span>{ENGINE_PIPELINE.length} Güvenlik Motoru Aktif</span>
            </span>
            <button className="whisper-btn" onClick={handleLogout} type="button">
              Oturumu Kilitle
            </button>
          </div>
        </div>
      </header>

      <div className="stage" style={{ position: "relative", zIndex: 2 }}>
        {/* Hero + Tek Parça Komuta Barı */}
        <section className={report ? "hero hero-compact" : "hero"}>
          <h1 className="display-title">
            Uygulamanızın güvenliğini
            <br />
            <span>tek satırda denetleyin.</span>
          </h1>

          <form className="raycast-bar" onSubmit={handlePrepareTarget}>
            <div className="raycast-halo" aria-hidden="true" />
            <div className="raycast-surface">
              <label className="visually-hidden" htmlFor="site-address">
                Hedef web sitesi
              </label>
              <span className="raycast-icon">
                <GlobeMark />
              </span>
              <input
                autoComplete="off"
                disabled={busy || isScanning}
                id="site-address"
                onChange={(e) => {
                  setAddress(e.target.value);
                  if (error) setError("");
                }}
                placeholder="Hedef alan adını yazın — ör. bersez.tech"
                type="text"
                value={address}
              />
              {!address && !isScanning && (
                <button
                  className="ghost-hint-chip"
                  onClick={() => setAddress("bersez.tech")}
                  type="button"
                >
                  bersez.tech
                </button>
              )}
              <button
                className="beam-btn"
                disabled={busy || isScanning || !address.trim()}
                type="submit"
              >
                <span className="beam-btn-inner">
                  <span>{busy ? "Hazırlanıyor" : "Hedefi Hazırla"}</span>
                  <ArrowMark />
                </span>
              </button>
            </div>
          </form>

          {error && (
            <p className="alert-line" role="alert">
              {error}
            </p>
          )}

          {!domain && !scan && !report && (
            <div className="engine-ticker" aria-label="Aktif güvenlik motorları">
              {ENGINE_PIPELINE.map((eng) => (
                <span className="ticker-item" key={eng.key}>
                  <b>{eng.label}</b>
                  <i>{eng.tag}</i>
                </span>
              ))}
            </div>
          )}
        </section>

        {/* Boş Durumda Bento Vitrini */}
        {!domain && !scan && !report && (
          <section className="showcase-grid" aria-label="Mimari genel bakış">
            <article className="spot-card spot-wide">
              <div className="spot-content">
                <span className="kicker">01 · TAM ORKESTRASYON</span>
                <h3>11 Motorlu Otomatik OWASP Top 10 Denetim Hattı</h3>
                <p>
                  ZAP, Wapiti, Nuclei (CVE), Nikto, ffuf, Aktif Web, CMSeeK, Shodan,
                  Observatory, SSLyze ve Nmap tek tıkla izole konteynerde sırayla çalışır.
                </p>
                <div className="mini-pipeline" aria-hidden="true">
                  <span>DNS TXT</span>
                  <span>→</span>
                  <span>11 Motor</span>
                  <span>→</span>
                  <span>Yapay Zekâ</span>
                  <span>→</span>
                  <span className="accent">PDF + ZIP Mail</span>
                </div>
              </div>
            </article>

            <article className="spot-card">
              <div className="spot-content">
                <span className="kicker">02 · ETİK &amp; ISO 27001/27005</span>
                <h3>DNS TXT Doğrulama &amp; Denetim Kaydı</h3>
                <p>
                  Yalnızca sahipliği DNS TXT kaydıyla doğrulanan alan adları taranır; her
                  işlem ISO/IEC 27005 risk skoru ve denetim iziyle kaydedilir.
                </p>
                <div className="mini-spectrum" aria-hidden="true">
                  <i style={{ width: "16%", background: "#f43f5e" }} />
                  <i style={{ width: "26%", background: "#f97316" }} />
                  <i style={{ width: "30%", background: "#eab308" }} />
                  <i style={{ width: "28%", background: "#10b981" }} />
                </div>
              </div>
            </article>

            <article className="spot-card">
              <div className="spot-content">
                <span className="kicker">03 · OTOMATİK TESLİMAT</span>
                <h3>Kod Çözümlü PDF &amp; Ham Veri Arşivi</h3>
                <p>
                  Tarama bittiğinde teknolojiye özel çözüm kodlu PDF rapor ve 11 motorun ham
                  çıktıları (ZIP) doğrudan e-posta adresinize gönderilir.
                </p>
                <code className="mini-code" aria-hidden="true">
                  rapor.pdf + ham-veriler.zip
                </code>
              </div>
            </article>
          </section>
        )}

        {/* Adım 2: DNS TXT Sahiplik Doğrulama & Tam Denetim Başlatma */}
        {domain && !scan && (
          <section className="glass-sheet verify-sheet" aria-live="polite">
            <div className="sheet-top">
              <div>
                <span className="kicker">
                  {domain.verified
                    ? "ALAN ADI DOĞRULANDI · 11 MOTOR HAZIR"
                    : "ADIM 1/2 · DNS TXT SAHİPLİK DOĞRULAMASI"}
                </span>
                <h2 className="sheet-domain">{domain.hostname}</h2>
              </div>
              <span
                className={`status-chip ${domain.verified ? "chip-ok" : ""}`}
                style={
                  domain.verified
                    ? undefined
                    : {
                        background: "rgba(245, 158, 11, 0.16)",
                        color: "#fcd34d",
                        border: "1px solid rgba(245, 158, 11, 0.35)",
                      }
                }
              >
                {domain.verified ? "Doğrulandı ✓" : "Doğrulama Bekliyor"}
              </span>
            </div>

            {!domain.verified ? (
              <div style={{ margin: "18px 0" }}>
                <p style={{ color: "#cbd5e1", fontSize: 13.5, lineHeight: 1.6, marginBottom: 14 }}>
                  Etik güvenlik politikası gereği <strong>{domain.hostname}</strong> üzerinde
                  tarama başlatmadan önce DNS yönetim panelinize aşağıdaki{" "}
                  <strong>TXT</strong> kaydını ekleyip doğrulama yapmanız gerekir:
                </p>

                <div
                  style={{
                    display: "grid",
                    gap: 10,
                    padding: 14,
                    borderRadius: 12,
                    background: "rgba(15, 23, 42, 0.65)",
                    border: "1px solid rgba(255, 255, 255, 0.1)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <div>
                      <span className="kicker" style={{ display: "block", marginBottom: 4 }}>
                        TXT KAYIT ADI (HOST / NAME)
                      </span>
                      <code style={{ color: "#38bdf8", fontSize: 13 }}>
                        {domain.dns_record_name ?? `_bersez-verify.${domain.hostname}`}
                      </code>
                    </div>
                    <button
                      className="whisper-btn whisper-sm"
                      onClick={() =>
                        void copyText(
                          domain.dns_record_name ?? `_bersez-verify.${domain.hostname}`,
                          "dns-name",
                        )
                      }
                      type="button"
                    >
                      {copiedKey === "dns-name" ? "Kopyalandı ✓" : "Adı Kopyala"}
                    </button>
                  </div>

                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                      flexWrap: "wrap",
                      paddingTop: 10,
                      borderTop: "1px solid rgba(255, 255, 255, 0.08)",
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <span className="kicker" style={{ display: "block", marginBottom: 4 }}>
                        TXT KAYIT DEĞERİ (VALUE)
                      </span>
                      <code style={{ color: "#a7f3d0", fontSize: 13, wordBreak: "break-all" }}>
                        {domain.dns_record_value ?? ""}
                      </code>
                    </div>
                    <button
                      className="whisper-btn whisper-sm"
                      onClick={() =>
                        void copyText(domain.dns_record_value ?? "", "dns-val")
                      }
                      type="button"
                    >
                      {copiedKey === "dns-val" ? "Kopyalandı ✓" : "Değeri Kopyala"}
                    </button>
                  </div>
                </div>

                <div className="sheet-actions" style={{ marginTop: 18 }}>
                  <button
                    className="beam-btn"
                    disabled={verifyBusy}
                    onClick={() => void verifyDomainOwnership()}
                    type="button"
                  >
                    <span className="beam-btn-inner">
                      <span>{verifyBusy ? "DNS Sorgulanıyor…" : "DNS Kaydını Doğrula"}</span>
                      <ArrowMark />
                    </span>
                  </button>
                  <button className="whisper-btn" onClick={resetAll} type="button">
                    Farklı Hedef
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div
                  style={{
                    margin: "16px 0",
                    padding: "12px 14px",
                    borderRadius: 10,
                    background: "rgba(56, 189, 248, 0.08)",
                    border: "1px solid rgba(56, 189, 248, 0.25)",
                    color: "#cbd5e1",
                    fontSize: 13,
                    lineHeight: 1.55,
                  }}
                >
                  <strong>Tam Kapsamlı Denetim:</strong> Tüm 11 güvenlik motoru (OWASP ZAP,
                  Wapiti, Nuclei/CVE, Nikto, ffuf, Aktif Web + Brute-Force Hız Sınırı, CMSeeK,
                  Shodan, Observatory, SSLyze, Nmap) otomatik olarak sırayla yürütülür.
                </div>

                <div style={{ margin: "16px 0" }}>
                  <label
                    className="kicker"
                    htmlFor="notify-email-input"
                    style={{ display: "block", marginBottom: 8 }}
                  >
                    RAPORUN GÖNDERİLECEĞİ E-POSTA ADRESİNİZ (ZORUNLU)
                  </label>
                  <input
                    autoComplete="email"
                    disabled={busy}
                    id="notify-email-input"
                    onChange={(e) => {
                      setNotifyEmail(e.target.value);
                      if (error) setError("");
                    }}
                    placeholder="ör. adiniz@domain.com"
                    required
                    style={{
                      width: "100%",
                      boxSizing: "border-box",
                      padding: "11px 14px",
                      borderRadius: 10,
                      border:
                        notifyEmail.trim() && !emailValid
                          ? "1px solid rgba(244, 63, 94, 0.75)"
                          : emailValid
                            ? "1px solid rgba(16, 185, 129, 0.65)"
                            : "1px solid rgba(255, 255, 255, 0.18)",
                      background: "rgba(15, 23, 42, 0.55)",
                      color: "#f8fafc",
                      fontSize: 14,
                      outline: "none",
                    }}
                    type="email"
                    value={notifyEmail}
                  />
                  <small style={{ display: "block", marginTop: 6, color: "#94a3b8", fontSize: 12 }}>
                    Tarama tamamlandığında (veya iptal/hata durumunda) kod çözümlü PDF rapor ve
                    ham motor verileri (ZIP) otomatik olarak bu adrese gönderilir.
                  </small>
                </div>

                <label className="switch-row">
                  <input
                    checked={authorizationConfirmed}
                    className="switch-input"
                    onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                    type="checkbox"
                  />
                  <span className="switch-track" aria-hidden="true">
                    <span className="switch-thumb" />
                  </span>
                  <span className="switch-text">
                    <strong>{domain.hostname}</strong> üzerinde aktif güvenlik testi ve hız
                    sınırı kontrolü yapmaya yasal yetkim olduğunu onaylıyorum.
                  </span>
                </label>

                <div className="sheet-actions">
                  <button
                    className="beam-btn"
                    disabled={busy || !authorizationConfirmed || !emailValid}
                    onClick={() => void startScan()}
                    type="button"
                  >
                    <span className="beam-btn-inner">
                      <span>{busy ? "Başlatılıyor" : "Tam Denetimi Başlat (11 Motor)"}</span>
                      <ArrowMark />
                    </span>
                  </button>
                  <button className="whisper-btn" onClick={resetAll} type="button">
                    İptal / Farklı Hedef
                  </button>
                </div>
              </>
            )}
          </section>
        )}

        {/* Canlı Tarama Telemetri Merkezi */}
        {scan && (
          <section className="glass-sheet telemetry-sheet" aria-live="polite">
            <div className="telemetry-grid">
              <div className="telemetry-left">
                <span className="kicker">CANLI TELEMETRİ</span>
                <div className="telemetry-status-row">
                  <span className={`beacon beacon-${scan.status}`} />
                  <h2>{SCAN_STATUS_LABELS[scan.status]}</h2>
                </div>

                <div className="telemetry-big-num">
                  <strong>{scan.progress}</strong>
                  <span>%</span>
                </div>

                <div
                  aria-valuemax={100}
                  aria-valuemin={0}
                  aria-valuenow={scan.progress}
                  className="laser-track"
                  role="progressbar"
                >
                  <div className="laser-fill" style={{ width: `${scan.progress}%` }} />
                </div>

                <div className="live-log">
                  <span className="log-prefix">LOG</span>
                  <span className={scan.status === "failed" ? "text-err" : ""}>
                    {scan.message.replace(/\[FAIL:[a-z_]+\]\s*/i, "")}
                  </span>
                </div>

                <div className="telemetry-meta">
                  <code>{scan.target_url}</code>
                  <code>ID: {scan.id.slice(0, 12)}</code>
                  {notifyEmail.trim() && <code>Rapor E-postası: {notifyEmail.trim()}</code>}
                </div>

                <div className="telemetry-reset" style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                  {isScanning && (
                    <button
                      className="whisper-btn"
                      disabled={cancelBusy}
                      onClick={() => void cancelActiveScan()}
                      style={{ borderColor: "rgba(251, 113, 133, 0.45)", color: "#fda4af" }}
                      type="button"
                    >
                      {cancelBusy ? "İptal Ediliyor…" : "Taramayı İptal Et"}
                    </button>
                  )}
                  {["completed", "failed", "blocked"].includes(scan.status) && (
                    <button className="whisper-btn" onClick={resetAll} type="button">
                      Yeni Hedef Tara
                    </button>
                  )}
                </div>
              </div>

              <div className="telemetry-right">
                <span className="kicker">MOTOR YÜRÜTME MATRİSİ (11 MOTOR)</span>
                <div className="matrix-list">
                  {ENGINE_PIPELINE.map((item, idx) => {
                    const total = ENGINE_PIPELINE.length;
                    const startThreshold = 20 + Math.floor((idx / total) * 72);
                    const endThreshold = 20 + Math.floor(((idx + 1) / total) * 72);

                    const reportEngine = report?.engines?.find(
                      (e) => e.tool_name === item.key,
                    );
                    const isFailed =
                      Boolean(
                        reportEngine &&
                          ["failed", "timed_out"].includes(reportEngine.status),
                      ) ||
                      Boolean(liveFailedEngines[item.key]) ||
                      (scan.status === "failed" &&
                        scan.progress >= startThreshold &&
                        scan.progress < endThreshold);

                    const done =
                      !isFailed &&
                      (reportEngine?.status === "completed" ||
                        scan.progress >= endThreshold ||
                        scan.status === "completed");

                    const active =
                      !isFailed &&
                      !done &&
                      scan.status === "running" &&
                      scan.progress >= startThreshold &&
                      scan.progress < endThreshold;

                    const st = isFailed
                      ? "failed"
                      : done
                        ? "done"
                        : active
                          ? "active"
                          : "wait";

                    return (
                      <div className={`matrix-row state-${st}`} key={item.key}>
                        <div className="matrix-name">
                          <span className="matrix-dot" />
                          <strong>{item.label}</strong>
                          <small>{item.tag}</small>
                        </div>
                        <span
                          className="matrix-state"
                          style={isFailed ? { color: "#fb7185" } : undefined}
                        >
                          {isFailed
                            ? "Başarısız"
                            : done
                              ? "Tamamlandı"
                              : active
                                ? "Çalışıyor…"
                                : "Bekliyor"}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>
        )}

        {/* Akıllı Rapor Paneli */}
        {report && distribution && (
          <section
            aria-live="polite"
            className="report-shell"
            id="scan-report-content"
          >
            <div className="report-header">
              <div>
                <span className="kicker">BERSEZ GÜVENLİK RAPORU</span>
                <h2>{report.target_url}</h2>
                <p className="report-sub-meta">
                  {new Date(report.checked_at).toLocaleString("tr-TR")}
                  {report.checked_ip ? ` · IP ${report.checked_ip}` : ""}
                  {report.http_status ? ` · HTTP ${report.http_status}` : ""}
                </p>
              </div>

              <div className="report-tools" data-html2canvas-ignore="true">
                <button
                  className="beam-btn"
                  disabled={pdfBusy}
                  onClick={() => void downloadReportPdf()}
                  type="button"
                >
                  <span className="beam-btn-inner">
                    <span>{pdfBusy ? "Hazırlanıyor…" : "PDF Raporu"}</span>
                  </span>
                </button>
                <button className="whisper-btn" onClick={downloadReportText} type="button">
                  TXT Dışa Aktar
                </button>
                <button
                  className="whisper-btn"
                  disabled={archiveBusy}
                  onClick={() => void downloadAllArtifactsArchive()}
                  type="button"
                >
                  {archiveBusy ? "Arşivleniyor…" : "Tüm Ham Verileri İndir"}
                </button>
              </div>
            </div>

            <div className="report-hero-strip pdf-keep-together">
              <div className="score-block">
                <RadialScore score={report.security_score} />
                <div>
                  <span className="kicker">RİSK SEVİYESİ</span>
                  <strong className="risk-label">
                    {report.iso_27005_risk_level ?? "Değerlendirildi"}
                  </strong>
                  <span className="tls-note">
                    TLS: {report.tls.valid ? "Geçerli Sertifika" : "Yok / Hatalı"}
                  </span>
                </div>
              </div>

              <div className="metric-strip">
                <div className="metric-cell">
                  <span>Toplam Bulgu</span>
                  <strong>{report.findings.length}</strong>
                </div>
                <div className="metric-cell">
                  <span>Kritik</span>
                  <strong className="c-crit">{distribution.critical}</strong>
                </div>
                <div className="metric-cell">
                  <span>Yüksek</span>
                  <strong className="c-high">{distribution.high}</strong>
                </div>
                <div className="metric-cell">
                  <span>Orta</span>
                  <strong className="c-med">{distribution.medium}</strong>
                </div>
                <div className="metric-cell">
                  <span>Düşük / Bilgi</span>
                  <strong className="c-low">
                    {distribution.low + distribution.info}
                  </strong>
                </div>
              </div>
            </div>

            {totalSeverityCount > 0 && (
              <div className="spectrum-bar" aria-label="Ciddiyet dağılım çubuğu">
                {SEVERITY_LABELS.map((sev) =>
                  distribution[sev] > 0 ? (
                    <span
                      className={`spec-${sev}`}
                      key={sev}
                      style={{ width: `${(distribution[sev] / totalSeverityCount) * 100}%` }}
                      title={`${SEVERITY_TR[sev]}: ${distribution[sev]}`}
                    />
                  ) : null,
                )}
              </div>
            )}

            {!pdfMode && (
              <div className="segmented-tabs" data-html2canvas-ignore="true" role="tablist">
                <button
                  className={activeTab === "overview" ? "seg-tab is-active" : "seg-tab"}
                  onClick={() => setActiveTab("overview")}
                  role="tab"
                  type="button"
                >
                  Genel Bakış &amp; Grafikler
                </button>
                <button
                  className={activeTab === "findings" ? "seg-tab is-active" : "seg-tab"}
                  onClick={() => setActiveTab("findings")}
                  role="tab"
                  type="button"
                >
                  Zafiyetler ({report.findings.length})
                </button>
                <button
                  className={activeTab === "infra" ? "seg-tab is-active" : "seg-tab"}
                  onClick={() => setActiveTab("infra")}
                  role="tab"
                  type="button"
                >
                  Altyapı &amp; Motorlar
                </button>
              </div>
            )}

            {(pdfMode || activeTab === "overview") && (
              <section className="tab-pane">
                {report.detected_stack && report.detected_stack.length > 0 && (
                  <div className="summary-glass pdf-keep-together" style={{ marginBottom: 14 }}>
                    <span className="kicker">TESPİT EDİLEN TEKNOLOJİ YIĞINI</span>
                    <p>{report.detected_stack.join(" · ")}</p>
                  </div>
                )}

                {report.executive_summary && (
                  <div className="summary-glass pdf-keep-together">
                    <span className="kicker">YÖNETİCİ ÖZETİ</span>
                    <p>{report.executive_summary}</p>
                  </div>
                )}

                <Suspense fallback={<p className="muted-note">Grafikler yükleniyor…</p>}>
                  <ReportCharts
                    history={scanHistory}
                    owasp={getOwaspDistribution(report)}
                    severity={distribution}
                  />
                </Suspense>

                <p className="legal-note">
                  Bu rapor yalnızca yetki sahibi olunan hedefler için karar destek amaçlı
                  üretilmiştir. Önerilen kod yamaları canlı ortama alınmadan önce test
                  edilmelidir.
                </p>
              </section>
            )}

            {(pdfMode || activeTab === "findings") && (
              <section className="tab-pane pdf-break">
                <div className="findings-bar">
                  <div>
                    <h3>Tespit Edilen Zafiyetler</h3>
                    {report.finding_locations_summary && (
                      <p className="muted-note">{report.finding_locations_summary}</p>
                    )}
                  </div>

                  {!pdfMode && (
                    <div className="pill-filters" data-html2canvas-ignore="true">
                      <button
                        className={severityFilter === "all" ? "p-filter active" : "p-filter"}
                        onClick={() => setSeverityFilter("all")}
                        type="button"
                      >
                        Tümü
                      </button>
                      {(["critical", "high", "medium", "low", "info"] as Severity[]).map(
                        (sev) =>
                          distribution[sev] > 0 ? (
                            <button
                              className={
                                severityFilter === sev ? "p-filter active" : "p-filter"
                              }
                              key={sev}
                              onClick={() => setSeverityFilter(sev)}
                              type="button"
                            >
                              {SEVERITY_TR[sev]} ({distribution[sev]})
                            </button>
                          ) : null,
                      )}
                    </div>
                  )}
                </div>

                <div className="findings-stack">
                  {filteredFindings.length > 0 ? (
                    filteredFindings.map((finding, index) => {
                      const key = `${report.scan_id}-${finding.source_tool}-${index}`;
                      const isOpen = pdfMode || Boolean(openFindings[key]);
                      return (
                        <article
                          className={`finding-row sev-line-${finding.severity}`}
                          key={key}
                        >
                          <button
                            className="finding-trigger"
                            onClick={() => toggleFinding(key)}
                            type="button"
                          >
                            <div className="finding-head-left">
                              <span className={`sev-pill s-${finding.severity}`}>
                                {SEVERITY_TR[finding.severity]}
                              </span>
                              <div>
                                <h4>{finding.title}</h4>
                                <div className="finding-tags">
                                  <span>{finding.owasp_category}</span>
                                  <span>·</span>
                                  <span>{finding.source_tool}</span>
                                  <span>·</span>
                                  <span>{finding.location}</span>
                                </div>
                              </div>
                            </div>
                            {!pdfMode && <ChevronMark open={isOpen} />}
                          </button>

                          {isOpen && (
                            <div className="finding-body">
                              <div className="cia-row">
                                <span>Olasılık: <b>{finding.risk_likelihood}</b></span>
                                <span>İşleme: <b>{finding.risk_treatment}</b></span>
                                <span>Gizlilik: <b>{finding.confidentiality_impact}</b></span>
                                <span>Bütünlük: <b>{finding.integrity_impact}</b></span>
                                <span>Erişilebilirlik: <b>{finding.availability_impact}</b></span>
                              </div>

                              <div className="detail-prose">
                                <p><strong>Tehdit Senaryosu:</strong> {finding.threat_scenario}</p>
                                <p><strong>Etki:</strong> {finding.impact}</p>
                                <p>{finding.description}</p>
                              </div>

                              <div className="actions-split">
                                <div>
                                  <span className="kicker">KISA VADELİ AKSİYONLAR</span>
                                  <ul>
                                    {finding.short_term_actions.map((a, i) => (
                                      <li key={`s-${i}`}>{a}</li>
                                    ))}
                                  </ul>
                                </div>
                                <div>
                                  <span className="kicker">UZUN VADELİ AKSİYONLAR</span>
                                  <ul>
                                    {finding.long_term_actions.map((a, i) => (
                                      <li key={`l-${i}`}>{a}</li>
                                    ))}
                                  </ul>
                                </div>
                              </div>

                              <div className="ide-block">
                                <div className="ide-bar">
                                  <span className="ide-title">REMEDIATION PATCH</span>
                                  <button
                                    className="whisper-btn whisper-sm"
                                    data-html2canvas-ignore="true"
                                    onClick={() =>
                                      void copyText(finding.remediation_code, key)
                                    }
                                    type="button"
                                  >
                                    {copiedKey === key ? "Kopyalandı ✓" : "Kodu Kopyala"}
                                  </button>
                                </div>
                                <pre>
                                  <code>{finding.remediation_code}</code>
                                </pre>
                              </div>
                            </div>
                          )}
                        </article>
                      );
                    })
                  ) : (
                    <p className="muted-note">
                      Bu kategoride raporlanan zafiyet bulunamadı.
                    </p>
                  )}
                </div>
              </section>
            )}

            {(pdfMode || activeTab === "infra") && (
              <section className="tab-pane pdf-break">
                <h3 className="pane-heading">HTTP Güvenlik Başlıkları</h3>
                <div className="infra-grid">
                  {report.security_headers.map((h) => (
                    <div className="infra-card" key={h.name}>
                      <div className="infra-top">
                        <strong>{h.name}</strong>
                        <span className={h.present ? "tag-ok" : "tag-miss"}>
                          {report.http_status === null
                            ? "Bilinmiyor"
                            : h.present
                              ? "Aktif"
                              : "Eksik"}
                        </span>
                      </div>
                      <p>{h.description}</p>
                    </div>
                  ))}
                </div>

                <h3 className="pane-heading" style={{ marginTop: 28 }}>
                  Motor Telemetri Özeti
                </h3>
                <div className="infra-grid">
                  {report.engines.map((engine) => {
                    const msg =
                      typeof engine.raw_summary.message === "string"
                        ? engine.raw_summary.message
                        : `Durum: ${ENGINE_STATUS_TR[engine.status]}`;
                    return (
                      <div className="infra-card pdf-keep-together" key={engine.tool_name}>
                        <div className="infra-top">
                          <strong>{ENGINE_TITLES[engine.tool_name] ?? engine.tool_name}</strong>
                          <span className={`eng-pill eng-${engine.status}`}>
                            {ENGINE_STATUS_TR[engine.status]}
                          </span>
                        </div>
                        <p>{msg}</p>
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 12,
                            marginTop: 10,
                          }}
                        >
                          <small>{engine.findings.length} ham bulgu</small>
                          <button
                            className="whisper-btn whisper-sm"
                            data-html2canvas-ignore="true"
                            onClick={() => void downloadSingleEngineArtifact(engine.tool_name)}
                            type="button"
                          >
                            Ham Dosyayı İndir
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </section>
        )}
      </div>
    </main>
  );
}