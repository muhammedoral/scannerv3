import {
  lazy,
  Suspense,
  useEffect,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import { ObsidianBubbleWave } from "./components/ObsidianBubbleWave";

import { exportBersezReportPdf, type SectorProfile } from "./pdfReport";

const ReportCharts = lazy(() => import("./ReportCharts"));

type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type ReportTab = "overview" | "findings" | "info" | "patch" | "infra";
type ConfigType = "caddyfile" | "nginx" | "htaccess" | "vercel";

type TargetSession = {
  id: string;
  hostname: string;
  verified: boolean;
};

type TargetSessionResponse = TargetSession & {
  owner_key?: string | null;
};

type ScanHistoryEntry = {
  scan_id: string;
  created_at: string;
  sector_profile?: SectorProfile;
  security_score: number | null;
  info_exposure_score?: number | null;
  iso_27005_risk_level: "Düşük" | "Orta" | "Yüksek" | "Kritik" | null;
};

type ScanJob = {
  id: string;
  domain_id: string;
  target_url: string;
  sector_profile?: SectorProfile;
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
  is_informational?: boolean;
  iso_likelihood_5?: number;
  iso_consequence_5?: number;
  iso_matrix_level?: string;
  iso_acceptance_decision?: string;
  iso_acceptance_color?: "green" | "amber" | "red";
  iso_controls?: string[];
  sector_controls?: string[];
  info_exposure_tier?: string | null;
  info_penalty?: number;
  auto_patchable?: boolean;
  patch_rule_id?: string | null;
  patch_scope_note?: string | null;
};

type SeverityDistribution = Record<Severity, number>;

type ScanReport = {
  scan_id: string;
  target_url: string;
  scan_mode: "public" | "external" | "lab";
  sector_profile?: SectorProfile;
  sector_profile_label?: string;
  applied_standards?: string[];
  risk_appetite?: string;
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
  info_exposure_score?: number | null;
  info_exposure_level?: "Düşük" | "Orta" | "Yüksek" | null;
  actionable_findings_count?: number;
  info_findings_count?: number;
  auto_patchable_count?: number;
  risk_assessment_methodology?: string;
  iso_matrix_summary?: {
    matrix_counts?: Record<string, number>;
    acceptance_counts?: Record<string, number>;
    info_tier_counts?: Record<string, number>;
  };
  executive_summary: string | null;
  finding_locations_summary: string | null;
  severity_distribution?: SeverityDistribution | null;
  findings: AIAnalysisFinding[];
  owasp_distribution?: Record<string, number>;
};

type SafePatchRuleInfo = {
  id: string;
  title: string;
  iso_control: string;
  header_name: string;
  header_value: string;
  description: string;
};

type ConfigRevision = {
  id: string;
  scan_id: string;
  filename: string;
  config_type: ConfigType | string;
  version_number: number;
  action_type: "original" | "patched" | "rollback";
  parent_revision_id: string | null;
  sha256_hash: string;
  applied_rules: string[];
  diff_text: string;
  content: string;
  created_at: string;
};

type ConfigWorkspace = {
  scan_id: string;
  recommended_rules: SafePatchRuleInfo[];
  all_safe_rules: SafePatchRuleInfo[];
  revisions: ConfigRevision[];
};

const PROJECT_TITLE = "BERSEZ — ISO Uyumlu Web Güvenlik Denetim ve İyileştirme Paneli";
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";
const ADMIN_STORAGE_KEY = "scannerv3-admin-key";
const ACTIVE_SCAN_STORAGE_KEY = "scannerv3-active-scan";

const SECTOR_OPTIONS: {
  id: SectorProfile;
  label: string;
  standards: string;
  note: string;
}[] = [
  {
    id: "general",
    label: "Genel Web Uygulaması",
    standards: "ISO/IEC 27001 · 27002 · 27005:2022 + OWASP Top 10",
    note: "Dengeli risk iştahı ve standart 5×5 ISO/IEC 27005 matrisi.",
  },
  {
    id: "finance",
    label: "Finans / Ödeme Sistemi",
    standards: "Ana ISO + PCI-DSS v4.0 + BDDK",
    note: "Çok düşük risk iştahı; TLS, HSTS, CSP ve sürüm ifşasında sıkı eşik.",
  },
  {
    id: "privacy",
    label: "Kişisel Veri / Sağlık (Gizlilik)",
    standards: "Ana ISO + ISO/IEC 27701:2025 + KVKK",
    note: "PII gizliliği, önbellek ve veri aktarımı koruması önceliklendirilir.",
  },
  {
    id: "cloud",
    label: "Bulut / SaaS Altyapısı",
    standards: "Ana ISO + ISO/IEC 27017",
    note: "Ağ izolasyonu, sunucu yapılandırması ve çok kiracılı sıkılaştırma odaklı.",
  },
];

const SCAN_STATUS_LABELS: Record<ScanJob["status"], string> = {
  queued: "Sıraya Alındı",
  running: "Derin Tarama Sürüyor",
  blocked: "Politika Engeli",
  failed: "Tarama Hatası",
  completed: "Denetim Tamamlandı",
};

const ENGINE_TITLES: Record<string, string> = {
  zap: "Web Uygulama ve Sayfa Keşfi",
  wapiti: "Form ve Parametre Zafiyet Analizi",
  nuclei: "Şablon ve Güncel CVE Analizi",
  nikto: "Sunucu ve Dizin Yapılandırma Kontrolü",
  fuzz: "Gizli Yol ve Kaynak Keşfi",
  active_web: "OWASP Top 10, Çerez, Hız Sınırı ve SRI Kontrolü",
  sslyze: "TLS/SSL ve Sertifika Analizi",
  nmap: "Açık Portlar ve Servis Sürüm Analizi",
};

const ENGINE_STATUS_TR: Record<EngineResult["status"], string> = {
  completed: "Tamamlandı",
  partial: "Kısmi",
  failed: "Başarısız",
  timed_out: "Zaman Aşımı",
};

const ENGINE_STATUS_DESC: Record<EngineResult["status"], string> = {
  completed: "Analiz aşaması başarıyla tamamlandı.",
  partial: "Analiz aşaması kısmi veriyle tamamlandı.",
  failed: "Analiz aşaması tamamlanamadı; sonraki aşamalarla devam edildi.",
  timed_out: "Analiz aşaması zaman aşımına uğradı; sonraki aşamalarla devam edildi.",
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

const ACTION_TYPE_TR: Record<ConfigRevision["action_type"], string> = {
  original: "Orijinal Yedek",
  patched: "Güvenli Yama",
  rollback: "Geri Alım (Rollback)",
};

const ACCEPTANCE_BADGE_STYLES: Record<
  "green" | "amber" | "red",
  { bg: string; border: string; color: string }
> = {
  green: {
    bg: "rgba(16, 185, 129, 0.14)",
    border: "rgba(16, 185, 129, 0.45)",
    color: "#6ee7b7",
  },
  amber: {
    bg: "rgba(245, 158, 11, 0.14)",
    border: "rgba(245, 158, 11, 0.45)",
    color: "#fcd34d",
  },
  red: {
    bg: "rgba(244, 63, 94, 0.16)",
    border: "rgba(244, 63, 94, 0.5)",
    color: "#fda4af",
  },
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
    throw new Error("Geçerli bir web adresi girin (ör. ornek-siteniz.com).");
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new Error("Yalnızca geçerli HTTP veya HTTPS adresleri taranabilir.");
  }
  return parsed.hostname.toLowerCase();
}

function isValidEmailInput(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function guessConfigType(filename: string): ConfigType {
  const lower = filename.toLowerCase();
  if (lower.includes("caddy")) return "caddyfile";
  if (lower.includes("nginx") || lower.endsWith(".conf")) return "nginx";
  if (lower.includes("htaccess")) return "htaccess";
  if (lower.endsWith(".json")) return "vercel";
  return "caddyfile";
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
            `   OWASP: ${f.owasp_category}\n` +
            `   ISO Kontrolleri: ${[...(f.iso_controls ?? []), ...(f.sector_controls ?? [])].join(", ") || "-"}\n` +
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
    "ISO/IEC 27001·27002·27005 GÜVENLİK DEĞERLENDİRME RAPORU",
    `Hedef: ${report.target_url}`,
    `Profil: ${report.sector_profile_label ?? "Genel"}`,
    `Tarih: ${date}`,
    `Zafiyet Skoru (ISO 27005): ${report.security_score ?? "-"}/100 (${report.iso_27005_risk_level ?? "-"})`,
    `Bilgi & Maruziyet Skoru: ${report.info_exposure_score ?? "-"}/100 (${report.info_exposure_level ?? "-"})`,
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

function RadialScore({ score, label = "SKOR" }: { score: number | null; label?: string }) {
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
        <span>{label}</span>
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
  const [sectorProfile, setSectorProfile] = useState<SectorProfile>("general");
  const [target, setTarget] = useState<TargetSession | null>(null);
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>([]);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [activeTab, setActiveTab] = useState<ReportTab>("overview");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [openFindings, setOpenFindings] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [error, setError] = useState("");

  // Güvenli Yapılandırma Yama & Sürüm Geri Alma (Rollback) Paneli
  const [workspace, setWorkspace] = useState<ConfigWorkspace | null>(null);
  const [workspaceBusy, setWorkspaceBusy] = useState(false);
  const [workspaceNotice, setWorkspaceNotice] = useState("");
  const [configFilename, setConfigFilename] = useState("Caddyfile");
  const [configType, setConfigType] = useState<ConfigType>("caddyfile");
  const [configContent, setConfigContent] = useState("");
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [activeRevisionId, setActiveRevisionId] = useState<string | null>(null);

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
    setTarget(null);
    setScan(null);
    setReport(null);
    setWorkspace(null);
    setNotifyEmail("");
    setError("");
  }

  async function loadConfigWorkspace(scanId: string, ownerKey: string) {
    try {
      const ws = await request<ConfigWorkspace>(
        `/api/v1/scans/${scanId}/config-workspace`,
        {
          headers: { "X-Domain-Key": ownerKey },
        },
      );
      setWorkspace(ws);
      setSelectedRuleIds(ws.recommended_rules.map((r) => r.id));
      if (ws.revisions[0]) {
        setActiveRevisionId(ws.revisions[0].id);
      }
    } catch {
      // Çalışma alanı yüklenemezse sekmede hata gösterilir
    }
  }

  async function attachActiveScan(
    targetSession: TargetSession,
    ownerKey: string,
  ): Promise<boolean> {
    try {
      const existingScan = await request<ScanJob | null>(
        `/api/v1/domains/${targetSession.id}/active-scan`,
        {
          headers: { "X-Domain-Key": ownerKey },
        },
      );
      if (existingScan && existingScan.id) {
        setReport(null);
        setWorkspace(null);
        setScan(existingScan);
        sessionStorage.setItem(
          ACTIVE_SCAN_STORAGE_KEY,
          JSON.stringify({
            scan: existingScan,
            domain: targetSession,
            notifyEmail: notifyEmail.trim(),
            sectorProfile: existingScan.sector_profile ?? sectorProfile,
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
        domain: TargetSession;
        notifyEmail?: string;
        sectorProfile?: SectorProfile;
      };
      if (saved?.scan?.id && saved?.domain?.hostname) {
        setTarget(saved.domain);
        setAddress(saved.domain.hostname);
        if (typeof saved.notifyEmail === "string") {
          setNotifyEmail(saved.notifyEmail);
        }
        if (saved.sectorProfile) {
          setSectorProfile(saved.sectorProfile);
        }
        setScan(saved.scan);
      }
    } catch {
      sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
    }
  }, [authenticated]);

  useEffect(() => {
    if (!authenticated || !scan || !["queued", "running"].includes(scan.status)) return;
    const ownerKey = target
      ? sessionStorage.getItem(`scannerv3-owner:${target.hostname}`)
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
        } else if (target) {
          sessionStorage.setItem(
            ACTIVE_SCAN_STORAGE_KEY,
            JSON.stringify({
              scan: updatedScan,
              domain: target,
              notifyEmail: notifyEmail.trim(),
              sectorProfile: updatedScan.sector_profile ?? sectorProfile,
            }),
          );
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
  }, [authenticated, scan?.id, scan?.status, target?.hostname]);

  useEffect(() => {
    if (!authenticated || !scan || scan.status !== "completed" || !target || report) return;
    const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
    if (!ownerKey) return;

    request<ScanReport>(`/api/v1/scans/${scan.id}/report`, {
      headers: { "X-Domain-Key": ownerKey },
    })
      .then((loaded) => {
        setReport(loaded);
        setActiveTab("overview");
        setSeverityFilter("all");
        const initialOpen: Record<string, boolean> = {};
        const firstActionableIdx = loaded.findings.findIndex((f) => f.severity !== "info");
        if (firstActionableIdx >= 0) {
          const f = loaded.findings[firstActionableIdx];
          initialOpen[`${loaded.scan_id}-${f.source_tool}-0`] = true;
        }
        setOpenFindings(initialOpen);

        void loadConfigWorkspace(loaded.scan_id, ownerKey);

        request<ScanHistoryEntry[]>(`/api/v1/domains/${target.id}/scans/history`, {
          headers: { "X-Domain-Key": ownerKey },
        })
          .then(setScanHistory)
          .catch(() => setScanHistory([]));
      })
      .catch((reason: unknown) => {
        setError(reason instanceof Error ? reason.message : "Rapor yüklenemedi.");
      });
  }, [authenticated, scan?.id, scan?.status, target?.id, target?.hostname, report]);

  async function handlePrepareTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    setTarget(null);
    setScan(null);
    setReport(null);
    setWorkspace(null);
    setAuthorizationConfirmed(false);
    sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);

    try {
      const hostname = normalizeUserTarget(address);
      const ownerStorageKey = `scannerv3-owner:${hostname}`;
      const challenge = await request<TargetSessionResponse>(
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
      const nextTarget: TargetSession = {
        id: challenge.id,
        hostname: challenge.hostname,
        verified: true,
      };
      setTarget(nextTarget);

      if (effectiveOwnerKey) {
        await attachActiveScan(nextTarget, effectiveOwnerKey);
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

  async function startScan() {
    if (!target || !authorizationConfirmed) return;

    const trimmedEmail = notifyEmail.trim();
    if (!trimmedEmail || !isValidEmailInput(trimmedEmail)) {
      setError(
        "PDF rapor ve ham verilerin iletilebilmesi için geçerli bir e-posta adresi girmelisiniz.",
      );
      return;
    }

    setError("");
    setBusy(true);

    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
      if (!ownerKey) {
        throw new Error("Oturum anahtarı bulunamadı. Hedefi yeniden girin.");
      }
      const createdScan = await request<ScanJob>("/api/v1/scans", {
        method: "POST",
        headers: { "X-Domain-Key": ownerKey },
        body: JSON.stringify({
          domain_id: target.id,
          authorization_confirmed: true,
          notify_email: trimmedEmail,
          sector_profile: sectorProfile,
        }),
      });
      setReport(null);
      setWorkspace(null);
      setScan(createdScan);
      sessionStorage.setItem(
        ACTIVE_SCAN_STORAGE_KEY,
        JSON.stringify({
          scan: createdScan,
          domain: target,
          notifyEmail: trimmedEmail,
          sectorProfile,
        }),
      );
    } catch (reason) {
      const err = reason as Error & { status?: number };
      if (err.status === 401) {
        handleLogout();
        return;
      }
      if (err.status === 409) {
        const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
        if (ownerKey && (await attachActiveScan(target, ownerKey))) {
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
    if (!scan || !target) return;
    setCancelBusy(true);
    setError("");
    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
      if (ownerKey) {
        await request<ScanJob>(`/api/v1/scans/${scan.id}/cancel`, {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
        });
      }
      sessionStorage.removeItem(ACTIVE_SCAN_STORAGE_KEY);
      setScan(null);
      setReport(null);
      setWorkspace(null);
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

  async function handleConfigFileSelect(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setConfigFilename(file.name);
      setConfigType(guessConfigType(file.name));
      setConfigContent(text);
      setWorkspaceNotice(`"${file.name}" dosyası yüklendi. Şimdi v1 yedeği olarak kaydedebilirsiniz.`);
      setError("");
    } catch {
      setError("Dosya okunamadı.");
    } finally {
      event.target.value = "";
    }
  }

  async function handleUploadConfigBackup() {
    if (!report || !target) return;
    const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
    if (!ownerKey) {
      setError("Oturum anahtarı bulunamadı.");
      return;
    }
    if (!configContent.trim()) {
      setError("Önce bir yapılandırma dosyası yükleyin veya metnini yapıştırın.");
      return;
    }

    setWorkspaceBusy(true);
    setError("");
    setWorkspaceNotice("");
    try {
      const created = await request<ConfigRevision>(
        `/api/v1/scans/${report.scan_id}/config-revisions/upload`,
        {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
          body: JSON.stringify({
            filename: configFilename.trim() || "Caddyfile",
            config_type: configType,
            content: configContent,
          }),
        },
      );
      setWorkspace((prev) =>
        prev
          ? { ...prev, revisions: [created, ...prev.revisions] }
          : {
              scan_id: report.scan_id,
              recommended_rules: [],
              all_safe_rules: [],
              revisions: [created],
            },
      );
      setActiveRevisionId(created.id);
      setWorkspaceNotice(
        `Orijinal yedek v${created.version_number} (SHA-256: ${created.sha256_hash.slice(0, 10)}) olarak güvenli biçimde arşivlendi.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Yapılandırma yedeği kaydedilemedi.");
    } finally {
      setWorkspaceBusy(false);
    }
  }

  async function handleApplySafePatch() {
    if (!report || !target || !workspace || workspace.revisions.length === 0) return;
    const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
    if (!ownerKey) {
      setError("Oturum anahtarı bulunamadı.");
      return;
    }
    const baseRev =
      workspace.revisions.find((r) => r.id === activeRevisionId) ?? workspace.revisions[0];
    if (!baseRev || selectedRuleIds.length === 0) {
      setError("Uygulanacak en az bir güvenli yama kuralı seçmelisiniz.");
      return;
    }

    setWorkspaceBusy(true);
    setError("");
    setWorkspaceNotice("");
    try {
      const patched = await request<ConfigRevision>(
        `/api/v1/scans/${report.scan_id}/config-revisions/patch`,
        {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
          body: JSON.stringify({
            base_revision_id: baseRev.id,
            rule_ids: selectedRuleIds,
          }),
        },
      );
      setWorkspace((prev) =>
        prev ? { ...prev, revisions: [patched, ...prev.revisions] } : prev,
      );
      setActiveRevisionId(patched.id);
      setWorkspaceNotice(
        `v${patched.version_number} yamalı sürüm üretildi (${patched.applied_rules.length} güvenli kural uygulandı). Eski v${baseRev.version_number} yedeği korundu.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Güvenli yama uygulanamadı.");
    } finally {
      setWorkspaceBusy(false);
    }
  }

  async function handleRollbackRevision(rev: ConfigRevision) {
    if (!report || !target) return;
    const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`);
    if (!ownerKey) return;

    setWorkspaceBusy(true);
    setError("");
    setWorkspaceNotice("");
    try {
      const restored = await request<ConfigRevision>(
        `/api/v1/scans/${report.scan_id}/config-revisions/${rev.id}/rollback`,
        {
          method: "POST",
          headers: { "X-Domain-Key": ownerKey },
        },
      );
      setWorkspace((prev) =>
        prev ? { ...prev, revisions: [restored, ...prev.revisions] } : prev,
      );
      setActiveRevisionId(restored.id);
      setWorkspaceNotice(
        `v${rev.version_number} içeriği geri yüklendi ve v${restored.version_number} (Rollback) olarak kaydedildi.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Eski sürüme dönülemedi.");
    } finally {
      setWorkspaceBusy(false);
    }
  }

  async function downloadConfigRevision(rev: ConfigRevision) {
    if (!report || !target) return;
    setError("");
    try {
      const ownerKey = sessionStorage.getItem(`scannerv3-owner:${target.hostname}`) ?? "";
      const adminKey = sessionStorage.getItem(ADMIN_STORAGE_KEY) ?? "";
      const path = `/api/v1/scans/${report.scan_id}/config-revisions/${rev.id}/download`;
      const requestUrl = API_BASE_URL ? new URL(path, API_BASE_URL).toString() : path;
      const response = await fetch(requestUrl, {
        headers: {
          ...(adminKey ? { "X-Admin-Key": adminKey } : {}),
          ...(ownerKey ? { "X-Domain-Key": ownerKey } : {}),
        },
      });
      if (!response.ok) {
        throw new Error(`Dosya indirilemedi (HTTP ${response.status}).`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `v${rev.version_number}-${rev.filename}`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Yapılandırma dosyası indirilemedi.");
    }
  }

  function toggleRuleSelection(ruleId: string) {
    setSelectedRuleIds((prev) =>
      prev.includes(ruleId) ? prev.filter((id) => id !== ruleId) : [...prev, ruleId],
    );
  }

  async function downloadSingleEngineArtifact(toolName: string) {
    if (!report) return;
    setError("");
    try {
      const ownerKey = target
        ? sessionStorage.getItem(`scannerv3-owner:${target.hostname}`) ?? ""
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
        throw new Error(`Ham çıktı indirilemedi (HTTP ${response.status}).`);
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
      setError(reason instanceof Error ? reason.message : "Ham çıktı indirilemedi.");
    }
  }

  async function downloadAllArtifactsArchive() {
    if (!report) return;
    setArchiveBusy(true);
    setError("");
    try {
      const ownerKey = target
        ? sessionStorage.getItem(`scannerv3-owner:${target.hostname}`) ?? ""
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
      link.download = `bersez-${report.scan_id.slice(0, 8)}-analiz-arsivi.zip`;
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
    setTarget(null);
    setScan(null);
    setReport(null);
    setWorkspace(null);
    setActiveRevisionId(null);
    setWorkspaceNotice("");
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

  const actionableFindings = report
    ? report.findings.filter((f) => f.severity !== "info")
    : [];
  const infoFindings = report
    ? report.findings.filter((f) => f.severity === "info")
    : [];

  const filteredActionable =
    severityFilter === "all"
      ? actionableFindings
      : actionableFindings.filter((f) => f.severity === severityFilter);

  const activeRevision =
    workspace?.revisions.find((r) => r.id === activeRevisionId) ??
    workspace?.revisions[0] ??
    null;

  const isScanning = Boolean(scan && ["queued", "running"].includes(scan.status));
  const emailValid = isValidEmailInput(notifyEmail.trim());
  const selectedSectorMeta =
    SECTOR_OPTIONS.find((opt) => opt.id === sectorProfile) ?? SECTOR_OPTIONS[0];

  function renderFindingCard(finding: AIAnalysisFinding, key: string, isInfoView: boolean) {
    const isOpen = Boolean(openFindings[key]);
    const accColor = finding.iso_acceptance_color ?? (isInfoView ? "green" : "amber");
    const accStyle = ACCEPTANCE_BADGE_STYLES[accColor] ?? ACCEPTANCE_BADGE_STYLES.amber;
    const controls = [...(finding.iso_controls ?? []), ...(finding.sector_controls ?? [])];

    return (
      <article className={`finding-row sev-line-${finding.severity}`} key={key}>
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
                <span>{finding.location}</span>
                {isInfoView && finding.info_exposure_tier && (
                  <>
                    <span>·</span>
                    <span style={{ color: "#38bdf8", fontWeight: 600 }}>
                      {finding.info_exposure_tier} (-{finding.info_penalty ?? 0} puan)
                    </span>
                  </>
                )}
                {!isInfoView && finding.iso_matrix_level && (
                  <>
                    <span>·</span>
                    <span style={{ color: accStyle.color, fontWeight: 600 }}>
                      ISO 5×5: {finding.iso_matrix_level}
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>
          <ChevronMark open={isOpen} />
        </button>

        {isOpen && (
          <div className="finding-body">
            {/* ISO & Sektör Kontrol Etiketleri + Otomatik Yama Kapsam Rozeti */}
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 12 }}>
              {finding.iso_acceptance_decision && (
                <span
                  style={{
                    padding: "3px 9px",
                    borderRadius: 6,
                    background: accStyle.bg,
                    border: `1px solid ${accStyle.border}`,
                    color: accStyle.color,
                    fontSize: 11.5,
                    fontWeight: 600,
                  }}
                >
                  {finding.iso_acceptance_decision}
                </span>
              )}
              {controls.map((ctrl) => (
                <span
                  key={ctrl}
                  style={{
                    padding: "3px 8px",
                    borderRadius: 6,
                    background: "rgba(56, 189, 248, 0.12)",
                    border: "1px solid rgba(56, 189, 248, 0.35)",
                    color: "#7dd3fc",
                    fontSize: 11.5,
                    fontWeight: 600,
                  }}
                >
                  {ctrl}
                </span>
              ))}
              {finding.auto_patchable ? (
                <button
                  onClick={() => {
                    if (finding.patch_rule_id && !selectedRuleIds.includes(finding.patch_rule_id)) {
                      setSelectedRuleIds((prev) => [...prev, finding.patch_rule_id!]);
                    }
                    setActiveTab("patch");
                  }}
                  style={{
                    padding: "3px 9px",
                    borderRadius: 6,
                    background: "rgba(16, 185, 129, 0.16)",
                    border: "1px solid rgba(16, 185, 129, 0.5)",
                    color: "#6ee7b7",
                    fontSize: 11.5,
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                  type="button"
                >
                  ✓ Güvenli Yama Panelinde Düzelt →
                </button>
              ) : (
                <span
                  style={{
                    padding: "3px 9px",
                    borderRadius: 6,
                    background: "rgba(148, 163, 184, 0.12)",
                    border: "1px solid rgba(148, 163, 184, 0.3)",
                    color: "#cbd5e1",
                    fontSize: 11.5,
                  }}
                >
                  Manuel Geliştirici Müdahalesi (Otomatik Yama Sınırı Dışı)
                </span>
              )}
            </div>

            <div className="cia-row">
              {!isInfoView ? (
                <>
                  <span>
                    ISO 5×5:{" "}
                    <b>
                      O:{finding.iso_likelihood_5 ?? "-"} × E:{finding.iso_consequence_5 ?? "-"}
                    </b>
                  </span>
                  <span>
                    İşleme: <b>{finding.risk_treatment}</b>
                  </span>
                  <span>
                    Gizlilik: <b>{finding.confidentiality_impact}</b>
                  </span>
                  <span>
                    Bütünlük: <b>{finding.integrity_impact}</b>
                  </span>
                  <span>
                    Erişilebilirlik: <b>{finding.availability_impact}</b>
                  </span>
                </>
              ) : (
                <>
                  <span>
                    Maruziyet: <b>{finding.info_exposure_tier ?? "Düşük Maruziyet"}</b>
                  </span>
                  <span>
                    Skor Etkisi: <b>-{finding.info_penalty ?? 0} puan</b>
                  </span>
                  <span>
                    İşleme: <b>{finding.risk_treatment}</b>
                  </span>
                </>
              )}
            </div>

            <div className="detail-prose">
              <p>
                <strong>Tehdit Senaryosu:</strong> {finding.threat_scenario}
              </p>
              <p>
                <strong>Etki:</strong> {finding.impact}
              </p>
              <p>{finding.description}</p>
              {finding.patch_scope_note && (
                <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
                  <strong>Yama Kapsam Notu:</strong> {finding.patch_scope_note}
                </p>
              )}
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
                <span className="ide-title">REMEDIATION PATCH (KARAR DESTEK)</span>
                <button
                  className="whisper-btn whisper-sm"
                  onClick={() => void copyText(finding.remediation_code, key)}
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
  }

  return (
    <main className="canvas">
      <div className="dot-matrix" aria-hidden="true" />
      <div className="aurora-horizon" aria-hidden="true" />
      <ObsidianBubbleWave />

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
              <span>ISO/IEC 27001·27002·27005 Paneli Aktif</span>
            </span>
            <button className="whisper-btn" onClick={handleLogout} type="button">
              Oturumu Kilitle
            </button>
          </div>
        </div>
      </header>

      <div className="stage" style={{ position: "relative", zIndex: 2 }}>
        <section className={report ? "hero hero-compact" : "hero"}>
          <h1 className="display-title">
            Uygulamanızın güvenliğini
            <br />
            <span>ISO standartlarıyla yönetin.</span>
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
                placeholder="Hedef web adresini yazın — ör. bersez.tech"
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
        </section>

        {!target && !scan && !report && (
          <section className="showcase-grid" aria-label="Mimari genel bakış">
            <article className="spot-card spot-wide">
              <div className="spot-content">
                <span className="kicker">01 · ISO/IEC 27005:2022 &amp; SEKTÖR PROFİLLERİ</span>
                <h3>Bağlam Duyarlı 5×5 Risk Motoru</h3>
                <p>
                  Genel, Finans (PCI-DSS/BDDK), Gizlilik (ISO 27701:2025/KVKK) ve Bulut (ISO 27017)
                  profillerine göre zafiyetler ve bilgi maruziyeti iki ayrı skorda ölçülür.
                </p>
                <div className="mini-pipeline" aria-hidden="true">
                  <span>Sektör Profili</span>
                  <span>→</span>
                  <span>8 Analiz Aşaması</span>
                  <span>→</span>
                  <span>ISO 5×5 Matris</span>
                  <span>→</span>
                  <span className="accent">PDF + Rollback</span>
                </div>
              </div>
            </article>

            <article className="spot-card">
              <div className="spot-content">
                <span className="kicker">02 · AYRILMIŞ BİLGİ &amp; MARUZİYET SKORU</span>
                <h3>Temiz Zafiyet ve Bilgi Ayrımı</h3>
                <p>
                  Bilgilendirme kayıtları zafiyet puanını kirletmeden kendi saldırı yüzeyi
                  maruziyet ölçeğinde (0–100) ayrı olarak puanlanır.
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
                <span className="kicker">03 · ISO 27002 A.8.8 &amp; A.8.19 ROLLBACK</span>
                <h3>Güvenli Yama &amp; Sürüm Geri Alma</h3>
                <p>
                  Caddyfile, nginx.conf, .htaccess veya vercel.json dosyanızı yükleyin; orijinal v1
                  yedeği korunarak güvenli başlık yaması üretin ve tek tıkla geri dönün.
                </p>
                <code className="mini-code" aria-hidden="true">
                  v1 (orijinal) → v2 (diff/yama) → rollback
                </code>
              </div>
            </article>
          </section>
        )}

        {/* Adım 2: Sektör Profili + E-posta & Yetki Onayı */}
        {target && !scan && (
          <section className="glass-sheet verify-sheet" aria-live="polite">
            <div className="sheet-top">
              <div>
                <span className="kicker">HEDEF BAĞLAMI (ISO 27005 MADDE 6)</span>
                <h2 className="sheet-domain">{target.hostname}</h2>
              </div>
              <span className="status-chip chip-ok">Taramaya Hazır ✓</span>
            </div>

            <div style={{ margin: "16px 0" }}>
              <label
                className="kicker"
                htmlFor="sector-profile-select"
                style={{ display: "block", marginBottom: 8 }}
              >
                HEDEF SEKTÖR VE STANDART PROFİLİ
              </label>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
                  gap: 10,
                }}
              >
                {SECTOR_OPTIONS.map((opt) => {
                  const selected = sectorProfile === opt.id;
                  return (
                    <button
                      disabled={busy}
                      key={opt.id}
                      onClick={() => setSectorProfile(opt.id)}
                      style={{
                        textAlign: "left",
                        padding: "11px 13px",
                        borderRadius: 10,
                        border: selected
                          ? "1.5px solid rgba(56, 189, 248, 0.85)"
                          : "1px solid rgba(255, 255, 255, 0.14)",
                        background: selected
                          ? "rgba(56, 189, 248, 0.14)"
                          : "rgba(15, 23, 42, 0.5)",
                        color: "#f8fafc",
                        cursor: "pointer",
                      }}
                      type="button"
                    >
                      <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 3 }}>
                        {opt.label}
                      </div>
                      <div style={{ fontSize: 11, color: "#7dd3fc", marginBottom: 4 }}>
                        {opt.standards}
                      </div>
                      <div style={{ fontSize: 11.5, color: "#94a3b8", lineHeight: 1.4 }}>
                        {opt.note}
                      </div>
                    </button>
                  );
                })}
              </div>
              <small style={{ display: "block", marginTop: 7, color: "#94a3b8", fontSize: 12 }}>
                Seçili Profil: <strong style={{ color: "#e2e8f0" }}>{selectedSectorMeta.label}</strong>{" "}
                — {selectedSectorMeta.standards}
              </small>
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
                Tarama tamamlandığında (veya iptal/hata durumunda) kod çözümlü PDF rapor ve ham analiz
                verileri (ZIP) otomatik olarak bu adrese gönderilir.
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
                <strong>{target.hostname}</strong> üzerinde aktif güvenlik testi yapmaya yetkim
                olduğunu onaylıyorum.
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
                  <span>{busy ? "Başlatılıyor" : "Tam Denetimi Başlat"}</span>
                  <ArrowMark />
                </span>
              </button>
              <button className="whisper-btn" onClick={resetAll} type="button">
                İptal / Farklı Hedef
              </button>
            </div>
          </section>
        )}

        {/* Canlı Tarama Durumu */}
        {scan && (
          <section className="glass-sheet telemetry-sheet" aria-live="polite">
            <div className="telemetry-grid" style={{ gridTemplateColumns: "1fr" }}>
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
                  <span className="log-prefix">DURUM</span>
                  <span className={scan.status === "failed" ? "text-err" : ""}>
                    {scan.message.replace(/\[FAIL:[a-z_]+\]\s*/i, "")}
                  </span>
                </div>

                <div className="telemetry-meta">
                  <code>{scan.target_url}</code>
                  <code>ID: {scan.id.slice(0, 12)}</code>
                  <code>
                    Profil:{" "}
                    {SECTOR_OPTIONS.find((o) => o.id === (scan.sector_profile ?? sectorProfile))
                      ?.label ?? "Genel"}
                  </code>
                  {notifyEmail.trim() && <code>E-posta: {notifyEmail.trim()}</code>}
                </div>

                <div
                  className="telemetry-reset"
                  style={{ display: "flex", gap: 10, flexWrap: "wrap" }}
                >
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
            </div>
          </section>
        )}

        {/* Akıllı 5 Sekmeli Web Paneli */}
        {report && distribution && (
          <section aria-live="polite" className="report-shell" id="scan-report-content">
            <div className="report-header">
              <div>
                <span className="kicker">BERSEZ ISO GÜVENLİK PANELİ</span>
                <h2>{report.target_url}</h2>
                <p className="report-sub-meta">
                  {new Date(report.checked_at).toLocaleString("tr-TR")}
                  {report.checked_ip ? ` · IP ${report.checked_ip}` : ""}
                  {report.http_status ? ` · HTTP ${report.http_status}` : ""}
                </p>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
                  <span
                    style={{
                      padding: "3px 9px",
                      borderRadius: 6,
                      background: "rgba(56, 189, 248, 0.18)",
                      border: "1px solid rgba(56, 189, 248, 0.45)",
                      color: "#e0f2fe",
                      fontSize: 11.5,
                      fontWeight: 700,
                    }}
                  >
                    {report.sector_profile_label ?? "Genel (ISO 27001/27002/27005)"}
                  </span>
                  {(report.applied_standards ?? []).map((st) => (
                    <span
                      key={st}
                      style={{
                        padding: "3px 8px",
                        borderRadius: 6,
                        background: "rgba(255, 255, 255, 0.06)",
                        border: "1px solid rgba(255, 255, 255, 0.14)",
                        color: "#cbd5e1",
                        fontSize: 11,
                      }}
                    >
                      {st}
                    </span>
                  ))}
                </div>
              </div>

              <div className="report-tools">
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

            {/* Çift Skor Şeridi: ISO 27005 Zafiyet Skoru + Ayrı Bilgi/Maruziyet Skoru */}
            <div className="report-hero-strip">
              <div className="score-block">
                <RadialScore label="ZAFİYET" score={report.security_score} />
                <div>
                  <span className="kicker">ISO 27005 RİSKİ</span>
                  <strong className="risk-label">
                    {report.iso_27005_risk_level ?? "Değerlendirildi"}
                  </strong>
                  <span className="tls-note">
                    Risk İştahı: {report.risk_appetite ?? "Dengeli"}
                  </span>
                </div>
              </div>

              <div className="score-block">
                <RadialScore label="BİLGİ" score={report.info_exposure_score ?? 100} />
                <div>
                  <span className="kicker">BİLGİ &amp; MARUZİYET</span>
                  <strong className="risk-label">
                    {report.info_exposure_level ?? "Düşük"} Maruziyet
                  </strong>
                  <span className="tls-note">
                    {infoFindings.length} bilgi kaydı · TLS:{" "}
                    {report.tls.valid ? "Geçerli" : "Hatalı"}
                  </span>
                </div>
              </div>

              <div className="metric-strip">
                <div className="metric-cell">
                  <span>Zafiyet</span>
                  <strong>{actionableFindings.length}</strong>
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
                  <span>Oto-Yama</span>
                  <strong className="c-low">{report.auto_patchable_count ?? 0}</strong>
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

            {/* 5 Sekmeli Panel Gezintisi */}
            <div className="segmented-tabs" role="tablist">
              <button
                className={activeTab === "overview" ? "seg-tab is-active" : "seg-tab"}
                onClick={() => setActiveTab("overview")}
                role="tab"
                type="button"
              >
                Genel Bakış &amp; ISO Matrisi
              </button>
              <button
                className={activeTab === "findings" ? "seg-tab is-active" : "seg-tab"}
                onClick={() => setActiveTab("findings")}
                role="tab"
                type="button"
              >
                Zafiyetler ({actionableFindings.length})
              </button>
              <button
                className={activeTab === "info" ? "seg-tab is-active" : "seg-tab"}
                onClick={() => setActiveTab("info")}
                role="tab"
                type="button"
              >
                Bilgi &amp; Maruziyet ({infoFindings.length})
              </button>
              <button
                className={activeTab === "patch" ? "seg-tab is-active" : "seg-tab"}
                onClick={() => setActiveTab("patch")}
                role="tab"
                type="button"
              >
                Güvenli Yama &amp; Rollback ({workspace?.revisions.length ?? 0})
              </button>
              <button
                className={activeTab === "infra" ? "seg-tab is-active" : "seg-tab"}
                onClick={() => setActiveTab("infra")}
                role="tab"
                type="button"
              >
                Altyapı &amp; Çıktılar
              </button>
            </div>

            {/* SEKME 1: GENEL BAKIŞ & ISO MATRİSİ */}
            {activeTab === "overview" && (
              <section className="tab-pane">
                {report.detected_stack && report.detected_stack.length > 0 && (
                  <div className="summary-glass" style={{ marginBottom: 14 }}>
                    <span className="kicker">TESPİT EDİLEN TEKNOLOJİ YIĞINI</span>
                    <p>{report.detected_stack.join(" · ")}</p>
                  </div>
                )}

                {report.executive_summary && (
                  <div className="summary-glass" style={{ marginBottom: 14 }}>
                    <span className="kicker">YÖNETİCİ ÖZETİ</span>
                    <p>{report.executive_summary}</p>
                  </div>
                )}

                {report.risk_assessment_methodology && (
                  <div
                    className="summary-glass"
                    style={{
                      marginBottom: 16,
                      borderColor: "rgba(56, 189, 248, 0.3)",
                      background: "rgba(56, 189, 248, 0.06)",
                    }}
                  >
                    <span className="kicker">ISO/IEC 27005:2022 PUANLAMA VE KABUL ÖZETİ</span>
                    <p style={{ marginBottom: 10 }}>{report.risk_assessment_methodology}</p>
                    {report.iso_matrix_summary?.acceptance_counts && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                        <span
                          style={{
                            padding: "4px 10px",
                            borderRadius: 6,
                            background: ACCEPTANCE_BADGE_STYLES.red.bg,
                            border: `1px solid ${ACCEPTANCE_BADGE_STYLES.red.border}`,
                            color: ACCEPTANCE_BADGE_STYLES.red.color,
                            fontSize: 12,
                            fontWeight: 600,
                          }}
                        >
                          Kabul Edilemez (Kırmızı):{" "}
                          {report.iso_matrix_summary.acceptance_counts.red ?? 0}
                        </span>
                        <span
                          style={{
                            padding: "4px 10px",
                            borderRadius: 6,
                            background: ACCEPTANCE_BADGE_STYLES.amber.bg,
                            border: `1px solid ${ACCEPTANCE_BADGE_STYLES.amber.border}`,
                            color: ACCEPTANCE_BADGE_STYLES.amber.color,
                            fontSize: 12,
                            fontWeight: 600,
                          }}
                        >
                          Kontrol Altında (Sarı):{" "}
                          {report.iso_matrix_summary.acceptance_counts.amber ?? 0}
                        </span>
                        <span
                          style={{
                            padding: "4px 10px",
                            borderRadius: 6,
                            background: ACCEPTANCE_BADGE_STYLES.green.bg,
                            border: `1px solid ${ACCEPTANCE_BADGE_STYLES.green.border}`,
                            color: ACCEPTANCE_BADGE_STYLES.green.color,
                            fontSize: 12,
                            fontWeight: 600,
                          }}
                        >
                          Kabul Edilebilir (Yeşil):{" "}
                          {report.iso_matrix_summary.acceptance_counts.green ?? 0}
                        </span>
                      </div>
                    )}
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
                  üretilmiştir. Önerilen kod yamaları canlı ortama alınmadan önce test edilmelidir.
                </p>
              </section>
            )}

            {/* SEKME 2: ZAFİYETLER (YALNIZCA EYLEM GEREKTİREN TEHLİKE BOYUTU) */}
            {activeTab === "findings" && (
              <section className="tab-pane">
                <div className="findings-bar">
                  <div>
                    <h3>Tespit Edilen Zafiyetler — Tehlike Boyutu ({actionableFindings.length})</h3>
                    {report.finding_locations_summary && (
                      <p className="muted-note">{report.finding_locations_summary}</p>
                    )}
                  </div>

                  <div className="pill-filters">
                    <button
                      className={severityFilter === "all" ? "p-filter active" : "p-filter"}
                      onClick={() => setSeverityFilter("all")}
                      type="button"
                    >
                      Tümü ({actionableFindings.length})
                    </button>
                    {(["critical", "high", "medium", "low", "unknown"] as Severity[]).map((sev) =>
                      distribution[sev] > 0 ? (
                        <button
                          className={severityFilter === sev ? "p-filter active" : "p-filter"}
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

                <div className="findings-stack">
                  {filteredActionable.length > 0 ? (
                    filteredActionable.map((finding, index) =>
                      renderFindingCard(
                        finding,
                        `${report.scan_id}-${finding.source_tool}-${index}`,
                        false,
                      ),
                    )
                  ) : (
                    <p className="muted-note">
                      Bu kategoride eylem gerektiren zafiyet bulunamadı. Bilgilendirme kayıtlarını{" "}
                      <strong>Bilgi &amp; Maruziyet</strong> sekmesinden inceleyebilirsiniz.
                    </p>
                  )}
                </div>
              </section>
            )}

            {/* SEKME 3: BİLGİ & MARUZİYET (AYRI PUANLAMA BOYUTU) */}
            {activeTab === "info" && (
              <section className="tab-pane">
                <div className="summary-glass" style={{ marginBottom: 16 }}>
                  <span className="kicker">AYRIŞTIRILMIŞ BİLGİ &amp; SIKILAŞTIRMA BOYUTU</span>
                  <p style={{ marginBottom: 10 }}>
                    Bilgilendirme (<code>info</code>) bulguları ana ISO/IEC 27005 zafiyet puanını
                    düşürmeden kendi saldırı yüzeyi maruziyet skorunda (
                    <strong>{report.info_exposure_score ?? 100}/100</strong> —{" "}
                    <strong>{report.info_exposure_level ?? "Düşük"} Maruziyet</strong>)
                    değerlendirilir.
                  </p>
                  {report.iso_matrix_summary?.info_tier_counts && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      <span className="status-chip" style={{ background: "rgba(244,63,94,0.16)", color: "#fda4af" }}>
                        Yüksek Maruziyet:{" "}
                        {report.iso_matrix_summary.info_tier_counts["Yüksek Maruziyet"] ?? 0}
                      </span>
                      <span className="status-chip" style={{ background: "rgba(245,158,11,0.16)", color: "#fcd34d" }}>
                        Orta Maruziyet:{" "}
                        {report.iso_matrix_summary.info_tier_counts["Orta Maruziyet"] ?? 0}
                      </span>
                      <span className="status-chip" style={{ background: "rgba(56,189,248,0.16)", color: "#7dd3fc" }}>
                        Düşük Maruziyet:{" "}
                        {report.iso_matrix_summary.info_tier_counts["Düşük Maruziyet"] ?? 0}
                      </span>
                    </div>
                  )}
                </div>

                <div className="findings-stack">
                  {infoFindings.length > 0 ? (
                    infoFindings.map((finding, index) =>
                      renderFindingCard(
                        finding,
                        `${report.scan_id}-info-${finding.source_tool}-${index}`,
                        true,
                      ),
                    )
                  ) : (
                    <p className="muted-note">Bilgilendirme veya maruziyet kaydı bulunamadı.</p>
                  )}
                </div>
              </section>
            )}

            {/* SEKME 4: GÜVENLİ YAMA & SÜRÜM GERİ ALMA (ISO 27002 A.8.8 / A.8.13 / A.8.19 / A.8.32) */}
            {activeTab === "patch" && (
              <section className="tab-pane">
                <div
                  className="summary-glass"
                  style={{
                    marginBottom: 16,
                    borderColor: "rgba(16, 185, 129, 0.35)",
                    background: "rgba(16, 185, 129, 0.06)",
                  }}
                >
                  <span className="kicker">
                    KONTROLLÜ YAMA SINIRI &amp; SÜRÜM YÖNETİMİ (ISO/IEC 27002:2022 A.8.8 · A.8.13 · A.8.19 · A.8.32)
                  </span>
                  <p>
                    Otomatik düzeltme motoru bilinçli olarak yalnızca bildirimsel yapılandırma
                    dosyalarındaki (<strong>Caddyfile, nginx.conf, .htaccess, vercel.json</strong>)
                    basit HTTP güvenlik başlığı ve sunucu banner gizleme kurallarıyla sınırlıdır.
                    Karmaşık uygulama kaynak kodu veya işletim sistemi değişiklikleri kapsam dışı
                    tutulur. Yüklenen her dosya önce değiştirilemez <strong>v1 (Orijinal)</strong>{" "}
                    olarak arşivlenir; beğenmezseniz tek tıkla eski sürüme geri dönebilirsiniz.
                  </p>
                </div>

                {workspaceNotice && (
                  <div
                    style={{
                      marginBottom: 14,
                      padding: "10px 14px",
                      borderRadius: 10,
                      background: "rgba(16, 185, 129, 0.14)",
                      border: "1px solid rgba(16, 185, 129, 0.45)",
                      color: "#a7f3d0",
                      fontSize: 13,
                    }}
                  >
                    {workspaceNotice}
                  </div>
                )}

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
                    gap: 16,
                    marginBottom: 20,
                  }}
                >
                  {/* Adım A: Dosya Yükle & Orijinal Yedek Al */}
                  <div className="infra-card" style={{ padding: 16 }}>
                    <span className="kicker">ADIM 1 · YAPILANDIRMA DOSYASI YÜKLE (v1 YEDEK)</span>
                    <div
                      style={{
                        display: "flex",
                        gap: 8,
                        marginTop: 10,
                        marginBottom: 10,
                        flexWrap: "wrap",
                      }}
                    >
                      <label
                        className="whisper-btn whisper-sm"
                        style={{ cursor: "pointer", display: "inline-flex", alignItems: "center" }}
                      >
                        Dosya Seç (.conf / Caddyfile / .json)
                        <input
                          accept=".conf,.json,.txt,.htaccess,*"
                          onChange={(e) => void handleConfigFileSelect(e)}
                          style={{ display: "none" }}
                          type="file"
                        />
                      </label>
                      <select
                        onChange={(e) => setConfigType(e.target.value as ConfigType)}
                        style={{
                          padding: "6px 10px",
                          borderRadius: 8,
                          background: "rgba(15, 23, 42, 0.75)",
                          border: "1px solid rgba(255, 255, 255, 0.18)",
                          color: "#f8fafc",
                          fontSize: 12.5,
                        }}
                        value={configType}
                      >
                        <option value="caddyfile">Caddyfile</option>
                        <option value="nginx">nginx.conf</option>
                        <option value="htaccess">.htaccess</option>
                        <option value="vercel">vercel.json</option>
                      </select>
                      <input
                        onChange={(e) => setConfigFilename(e.target.value)}
                        placeholder="Dosya adı"
                        style={{
                          flex: 1,
                          minWidth: 120,
                          padding: "6px 10px",
                          borderRadius: 8,
                          background: "rgba(15, 23, 42, 0.75)",
                          border: "1px solid rgba(255, 255, 255, 0.18)",
                          color: "#f8fafc",
                          fontSize: 12.5,
                        }}
                        type="text"
                        value={configFilename}
                      />
                    </div>

                    <textarea
                      onChange={(e) => setConfigContent(e.target.value)}
                      placeholder={"Mevcut Caddyfile, nginx.conf, .htaccess veya vercel.json içeriğini buraya yapıştırın ya da yukarıdan dosya seçin...\n\nÖrnek:\nbersez.tech {\n\theader {\n\t\tContent-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'\"\n\t}\n}"}
                      rows={9}
                      style={{
                        width: "100%",
                        boxSizing: "border-box",
                        padding: 10,
                        borderRadius: 8,
                        background: "rgba(2, 6, 23, 0.85)",
                        border: "1px solid rgba(255, 255, 255, 0.16)",
                        color: "#e2e8f0",
                        fontFamily: "ui-monospace, Consolas, monospace",
                        fontSize: 12,
                        resize: "vertical",
                      }}
                      value={configContent}
                    />

                    <div style={{ marginTop: 10, display: "flex", gap: 8 }}>
                      <button
                        className="beam-btn"
                        disabled={workspaceBusy || !configContent.trim()}
                        onClick={() => void handleUploadConfigBackup()}
                        type="button"
                      >
                        <span className="beam-btn-inner">
                          <span>{workspaceBusy ? "Kaydediliyor…" : "Orijinal Yedek Olarak Kaydet"}</span>
                        </span>
                      </button>
                    </div>
                  </div>

                  {/* Adım B: Güvenli Kuralları Seç ve Yama Üret */}
                  <div className="infra-card" style={{ padding: 16 }}>
                    <span className="kicker">ADIM 2 · GÜVENLİ YAMA KURALLARINI SEÇ &amp; UYGULA</span>
                    <p style={{ fontSize: 12, color: "#94a3b8", margin: "8px 0 10px" }}>
                      Taramadan önerilen kurallar otomatik seçilmiştir. Seçili taban sürüm:{" "}
                      <strong style={{ color: "#f8fafc" }}>
                        {activeRevision
                          ? `v${activeRevision.version_number} (${activeRevision.filename})`
                          : "Önce Adım 1'de dosya kaydedin"}
                      </strong>
                    </p>

                    <div
                      style={{
                        maxHeight: 225,
                        overflowY: "auto",
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                        paddingRight: 4,
                      }}
                    >
                      {(workspace?.all_safe_rules ?? []).map((rule) => {
                        const checked = selectedRuleIds.includes(rule.id);
                        const isRecommended = workspace?.recommended_rules.some(
                          (r) => r.id === rule.id,
                        );
                        return (
                          <label
                            key={rule.id}
                            style={{
                              display: "flex",
                              alignItems: "flex-start",
                              gap: 8,
                              padding: "7px 9px",
                              borderRadius: 8,
                              border: checked
                                ? "1px solid rgba(56, 189, 248, 0.5)"
                                : "1px solid rgba(255, 255, 255, 0.1)",
                              background: checked
                                ? "rgba(56, 189, 248, 0.1)"
                                : "rgba(15, 23, 42, 0.45)",
                              cursor: "pointer",
                            }}
                          >
                            <input
                              checked={checked}
                              onChange={() => toggleRuleSelection(rule.id)}
                              style={{ marginTop: 3 }}
                              type="checkbox"
                            />
                            <div style={{ flex: 1 }}>
                              <div style={{ fontSize: 12.2, fontWeight: 600, color: "#f8fafc" }}>
                                {rule.title}{" "}
                                {isRecommended && (
                                  <span style={{ color: "#38bdf8", fontSize: 10.5 }}>
                                    (Taramada Önerildi)
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: 11, color: "#94a3b8" }}>
                                {rule.iso_control} — {rule.description}
                              </div>
                            </div>
                          </label>
                        );
                      })}
                    </div>

                    <div style={{ marginTop: 12 }}>
                      <button
                        className="beam-btn"
                        disabled={
                          workspaceBusy || !activeRevision || selectedRuleIds.length === 0
                        }
                        onClick={() => void handleApplySafePatch()}
                        type="button"
                      >
                        <span className="beam-btn-inner">
                          <span>
                            {workspaceBusy
                              ? "Yama Üretiliyor…"
                              : `Seçili ${selectedRuleIds.length} Kuralı Uygula (Yeni Sürüm)`}
                          </span>
                        </span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* Adım C: Sürüm Geçmişi + Rollback + Diff Önizleme */}
                <h3 className="pane-heading">
                  Sürüm Geçmişi ve Geri Alma (Rollback) Arşivi ({workspace?.revisions.length ?? 0})
                </h3>
                {workspace && workspace.revisions.length > 0 ? (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "minmax(260px, 1fr) minmax(320px, 1.5fr)",
                      gap: 16,
                    }}
                  >
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      {workspace.revisions.map((rev) => {
                        const selected = activeRevision?.id === rev.id;
                        return (
                          <div
                            className="infra-card"
                            key={rev.id}
                            style={{
                              padding: 12,
                              borderColor: selected
                                ? "rgba(56, 189, 248, 0.75)"
                                : "rgba(255, 255, 255, 0.12)",
                            }}
                          >
                            <div className="infra-top">
                              <strong>
                                v{rev.version_number} · {rev.filename}
                              </strong>
                              <span className="eng-pill eng-completed">
                                {ACTION_TYPE_TR[rev.action_type]}
                              </span>
                            </div>
                            <p style={{ fontSize: 11.5, margin: "6px 0" }}>
                              {new Date(rev.created_at).toLocaleString("tr-TR")} · SHA-256:{" "}
                              <code>{rev.sha256_hash.slice(0, 12)}</code>
                            </p>
                            {rev.applied_rules.length > 0 && (
                              <p style={{ fontSize: 11, color: "#7dd3fc", margin: "0 0 8px" }}>
                                Kurallar: {rev.applied_rules.join(", ")}
                              </p>
                            )}
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              <button
                                className="whisper-btn whisper-sm"
                                onClick={() => setActiveRevisionId(rev.id)}
                                type="button"
                              >
                                {selected ? "Seçili ✓" : "İncele / Diff"}
                              </button>
                              <button
                                className="whisper-btn whisper-sm"
                                onClick={() => void downloadConfigRevision(rev)}
                                type="button"
                              >
                                İndir
                              </button>
                              <button
                                className="whisper-btn whisper-sm"
                                disabled={workspaceBusy}
                                onClick={() => void handleRollbackRevision(rev)}
                                style={{
                                  borderColor: "rgba(245, 158, 11, 0.5)",
                                  color: "#fcd34d",
                                }}
                                type="button"
                              >
                                Bu Sürüme Dön
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>

                    {activeRevision && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                        {activeRevision.diff_text && (
                          <div className="ide-block" style={{ margin: 0 }}>
                            <div className="ide-bar">
                              <span className="ide-title">
                                ÖNCE / SONRA FARK ÖNİZLEMESİ (v{activeRevision.version_number})
                              </span>
                            </div>
                            <pre style={{ margin: 0, maxHeight: 240, overflow: "auto" }}>
                              <code>
                                {activeRevision.diff_text.split("\n").map((line, i) => {
                                  const color = line.startsWith("+") && !line.startsWith("+++")
                                    ? "#6ee7b7"
                                    : line.startsWith("-") && !line.startsWith("---")
                                      ? "#fda4af"
                                      : line.startsWith("@@")
                                        ? "#7dd3fc"
                                        : "#cbd5e1";
                                  return (
                                    <span
                                      key={`d-${i}`}
                                      style={{ display: "block", color }}
                                    >
                                      {line}
                                    </span>
                                  );
                                })}
                              </code>
                            </pre>
                          </div>
                        )}

                        <div className="ide-block" style={{ margin: 0 }}>
                          <div className="ide-bar">
                            <span className="ide-title">
                              DOSYA İÇERİĞİ — v{activeRevision.version_number} ({activeRevision.filename})
                            </span>
                            <div style={{ display: "flex", gap: 6 }}>
                              <button
                                className="whisper-btn whisper-sm"
                                onClick={() =>
                                  void copyText(activeRevision.content, `rev-${activeRevision.id}`)
                                }
                                type="button"
                              >
                                {copiedKey === `rev-${activeRevision.id}`
                                  ? "Kopyalandı ✓"
                                  : "Kopyala"}
                              </button>
                              <button
                                className="whisper-btn whisper-sm"
                                onClick={() => void downloadConfigRevision(activeRevision)}
                                type="button"
                              >
                                Dosyayı İndir
                              </button>
                            </div>
                          </div>
                          <pre style={{ margin: 0, maxHeight: 320, overflow: "auto" }}>
                            <code>{activeRevision.content}</code>
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="muted-note">
                    Henüz kaydedilmiş bir yapılandırma sürümü yok. Yukarıdan dosyanızı yükleyip
                    orijinal v1 yedeğini oluşturabilirsiniz.
                  </p>
                )}
              </section>
            )}

            {/* SEKME 5: ALTYAPI & HAM ÇIKTILAR */}
            {activeTab === "infra" && (
              <section className="tab-pane">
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
                  Analiz Çıktıları
                </h3>
                <div className="infra-grid">
                  {report.engines.map((engine) => {
                    const msg =
                      ENGINE_STATUS_DESC[engine.status] ??
                      `Durum: ${ENGINE_STATUS_TR[engine.status]}`;
                    return (
                      <div className="infra-card" key={engine.tool_name}>
                        <div className="infra-top">
                          <strong>{ENGINE_TITLES[engine.tool_name] ?? "Güvenlik Analizi"}</strong>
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