import {
  useEffect,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import { ObsidianBubbleWave } from "./components/ObsidianBubbleWave";

import {
  exportBersezReportPdf,
  type AssetCriticality,
  type PdfReportData,
  type PdfReportFinding,
  type PiiRole,
  type SectorProfile,
} from "./pdfReport";

type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type ReportTab = "findings" | "info" | "patch" | "infra";
type ConfigType = "caddyfile" | "nginx" | "htaccess" | "vercel";

type TargetSession = {
  id: string;
  hostname: string;
  verified: boolean;
};

type TargetSessionResponse = TargetSession & {
  owner_key?: string | null;
};

type ScanJob = {
  id: string;
  domain_id: string;
  target_url: string;
  sector_profile?: SectorProfile;
  risk_owner?: string;
  asset_criticality?: AssetCriticality;
  pii_role?: PiiRole;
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

type AIAnalysisFinding = PdfReportFinding & {
  business_continuity_impact?: string;
  risk_rationale?: string;
};

type SeverityDistribution = Record<Severity, number>;

type ScanReport = Omit<PdfReportData, "engines" | "findings"> & {
  scan_mode: "public" | "external" | "lab";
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
  engines: EngineResult[];
  detected_stack?: string[];
  findings: AIAnalysisFinding[];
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

const PROJECT_TITLE = "BERSEZ — ISO/IEC 27001·27002·27005 Güvenlik Paneli";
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
    note: "Veri Sorumlusu/İşleyen rolü ve İlgili Kişi (PII) etkisi dahil edilir.",
  },
  {
    id: "cloud",
    label: "Bulut / SaaS Altyapısı",
    standards: "Ana ISO + ISO/IEC 27017",
    note: "Ağ izolasyonu, sunucu yapılandırması ve çok kiracılı sıkılaştırma odaklı.",
  },
];

const CRITICALITY_OPTIONS: { id: AssetCriticality; label: string }[] = [
  { id: "standard", label: "Standart İş Varlığı" },
  { id: "high", label: "Yüksek Kritik Varlık (+1 Çekirdek Etki)" },
  { id: "critical", label: "Kritik Kesintisiz Varlık (+1 Genel Etki)" },
];

const PII_ROLE_OPTIONS: { id: PiiRole; label: string }[] = [
  { id: "none", label: "Kişisel Veri İşleme Yok / Belirtilmedi" },
  { id: "controller", label: "Veri Sorumlusu (PII Controller — A.1)" },
  { id: "processor", label: "Veri İşleyen (PII Processor — A.2)" },
  { id: "both", label: "Her İkisi (Veri Sorumlusu & İşleyen)" },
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
  "unknown",
  "info",
];

const SEVERITY_TR: Record<Severity, string> = {
  critical: "Kritik",
  high: "Yüksek",
  medium: "Orta",
  low: "Düşük",
  unknown: "Belirsiz",
  info: "Bilgi",
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#f59e0b",
  low: "#10b981",
  unknown: "#94a3b8",
  info: "#38bdf8",
};

const ACTION_TYPE_TR: Record<ConfigRevision["action_type"], string> = {
  original: "v1 Orijinal Yedek",
  patched: "1-Satır Yama",
  rollback: "Eski Sürüme Dönüş",
};

const ACCEPTANCE_STYLES: Record<
  "green" | "amber" | "red",
  { bg: string; border: string; color: string; label: string }
> = {
  green: {
    bg: "rgba(16, 185, 129, 0.14)",
    border: "rgba(16, 185, 129, 0.45)",
    color: "#6ee7b7",
    label: "Kabul Edilebilir",
  },
  amber: {
    bg: "rgba(245, 158, 11, 0.14)",
    border: "rgba(245, 158, 11, 0.45)",
    color: "#fcd34d",
    label: "Kontrol Altında",
  },
  red: {
    bg: "rgba(244, 63, 94, 0.16)",
    border: "rgba(244, 63, 94, 0.52)",
    color: "#fda4af",
    label: "Kabul Edilemez",
  },
};

const SOA_DARK_STYLES: Record<string, { bg: string; color: string }> = {
  Uygun: { bg: "rgba(16, 185, 129, 0.18)", color: "#6ee7b7" },
  Kısmi: { bg: "rgba(245, 158, 11, 0.18)", color: "#fcd34d" },
  Eksik: { bg: "rgba(244, 63, 94, 0.2)", color: "#fda4af" },
  "Kapsam Dışı": { bg: "rgba(148, 163, 184, 0.15)", color: "#cbd5e1" },
};

const ISO_TABLE_A3: Record<number, Record<number, string>> = {
  1: { 1: "Çok Düşük", 2: "Çok Düşük", 3: "Düşük", 4: "Düşük", 5: "Düşük" },
  2: { 1: "Çok Düşük", 2: "Düşük", 3: "Düşük", 4: "Orta", 5: "Orta" },
  3: { 1: "Düşük", 2: "Düşük", 3: "Orta", 4: "Yüksek", 5: "Yüksek" },
  4: { 1: "Düşük", 2: "Orta", 3: "Yüksek", 4: "Yüksek", 5: "Çok Yüksek" },
  5: { 1: "Orta", 2: "Yüksek", 3: "Yüksek", 4: "Çok Yüksek", 5: "Çok Yüksek" },
};

const MATRIX_DARK_CELL: Record<string, { bg: string; color: string }> = {
  "Çok Düşük": { bg: "rgba(16, 185, 129, 0.14)", color: "#6ee7b7" },
  Düşük: { bg: "rgba(34, 197, 94, 0.22)", color: "#86efac" },
  Orta: { bg: "rgba(245, 158, 11, 0.24)", color: "#fde68a" },
  Yüksek: { bg: "rgba(249, 115, 22, 0.28)", color: "#fdba74" },
  "Çok Yüksek": { bg: "rgba(244, 63, 94, 0.34)", color: "#fda4af" },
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

function getOwaspDistribution(report: ScanReport): [string, number][] {
  const source =
    report.owasp_distribution && Object.keys(report.owasp_distribution).length > 0
      ? report.owasp_distribution
      : report.findings.reduce<Record<string, number>>((acc, f) => {
          const k = f.owasp_category || "N/A";
          acc[k] = (acc[k] ?? 0) + 1;
          return acc;
        }, {});
  return Object.entries(source).sort((a, b) => b[1] - a[1]);
}

function getMatrixGrid(report: ScanReport, mode: "current" | "residual"): number[][] {
  const existing =
    mode === "residual"
      ? report.iso_matrix_summary?.residual_matrix_grid
      : report.iso_matrix_summary?.matrix_grid;
  if (Array.isArray(existing) && existing.length === 5) return existing;

  const grid = Array.from({ length: 5 }, () => [0, 0, 0, 0, 0]);
  for (const f of report.findings) {
    if (f.severity === "info") continue;
    const rawL = mode === "residual" ? (f.residual_likelihood_5 ?? 1) : (f.iso_likelihood_5 ?? 2);
    const rawC = mode === "residual" ? (f.residual_consequence_5 ?? 1) : (f.iso_consequence_5 ?? 2);
    const l = Math.max(1, Math.min(5, rawL));
    const c = Math.max(1, Math.min(5, rawC));
    grid[l - 1][c - 1] += 1;
  }
  return grid;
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
            `   Mevcut Risk (ISO 5x5): ${f.iso_risk_score_25 ?? "-"}/25 (${f.iso_matrix_level ?? "-"}) -> Artık Risk: ${f.residual_risk_score_25 ?? "-"}/25 (${f.residual_matrix_level ?? "-"})\n` +
            `   Kabul Kararı: ${f.iso_acceptance_decision ?? "-"}\n` +
            `   ISO Kontrolleri: ${[...(f.iso_controls ?? []), ...(f.sector_controls ?? [])].join(", ") || "-"}\n` +
            `   OWASP: ${f.owasp_category} | Konum: ${f.location}\n` +
            `   Tehdit: ${f.threat_scenario}\n` +
            `   Sonuç / Etki: ${f.impact}\n` +
            `   Çözüm Kodu:\n${f.remediation_code}\n`,
        )
        .join("\n")
    : "Raporlanan bulgu yok.";

  return [
    PROJECT_TITLE,
    `Hedef: ${report.target_url}`,
    `Profil: ${report.sector_profile_label ?? "Genel"} | Risk Sahibi: ${report.risk_owner ?? "Sistem Yöneticisi"} | Varlık: ${report.asset_criticality_label ?? "Standart"}`,
    `Tarih: ${date}`,
    `Mevcut Risk (ISO/IEC 27005:2022 5x5): ${report.iso_risk_score_25 ?? 0}/25 (${report.iso_matrix_level ?? "Çok Düşük"}) — ${report.iso_acceptance_decision ?? "Kabul Edilebilir"}`,
    `Kontrol Sonrası Artık Risk: ${report.residual_iso_risk_score_25 ?? 0}/25 (${report.residual_iso_matrix_level ?? "Çok Düşük"})`,
    `Bilgi & Maruziyet Ölçeği (Ayrı 1–5): ${report.info_exposure_scale_5 ?? 0}/5 (${report.info_exposure_level ?? "Düşük"} Maruziyet)`,
    `Dağılım: Kritik ${dist.critical} | Yüksek ${dist.high} | Orta ${dist.medium} | Düşük ${dist.low} | Belirsiz ${dist.unknown} | Bilgi ${dist.info}`,
    "",
    "YÖNETİCİ ÖZETİ",
    report.executive_summary ?? "Özet mevcut değil.",
    "",
    "BULGULAR",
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
  const [riskOwner, setRiskOwner] = useState("Sistem Yöneticisi");
  const [assetCriticality, setAssetCriticality] = useState<AssetCriticality>("standard");
  const [piiRole, setPiiRole] = useState<PiiRole>("none");

  const [target, setTarget] = useState<TargetSession | null>(null);
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [activeTab, setActiveTab] = useState<ReportTab>("findings");
  const [matrixMode, setMatrixMode] = useState<"current" | "residual">("current");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [openFindings, setOpenFindings] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [error, setError] = useState("");

  // Basit 1-Satır Yama & Sürüm Geri Alma (Rollback) Paneli
  const [workspace, setWorkspace] = useState<ConfigWorkspace | null>(null);
  const [workspaceBusy, setWorkspaceBusy] = useState(false);
  const [workspaceNotice, setWorkspaceNotice] = useState("");
  const [configFilename, setConfigFilename] = useState("Caddyfile");
  const [configType, setConfigType] = useState<ConfigType>("caddyfile");
  const [configContent, setConfigContent] = useState("");
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [activeRevisionId, setActiveRevisionId] = useState<string | null>(null);

  function handleSelectSector(next: SectorProfile) {
    setSectorProfile(next);
    if (next === "privacy" && piiRole === "none") {
      setPiiRole("controller");
    } else if (next !== "privacy" && piiRole === "controller") {
      setPiiRole("none");
    }
  }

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
        { headers: { "X-Domain-Key": ownerKey } },
      );
      setWorkspace(ws);
      setSelectedRuleIds(ws.recommended_rules.map((r) => r.id));
      if (ws.revisions[0]) {
        setActiveRevisionId(ws.revisions[0].id);
      }
    } catch {
      // Yama sekmesinde yeniden denenebilir
    }
  }

  async function attachActiveScan(
    targetSession: TargetSession,
    ownerKey: string,
  ): Promise<boolean> {
    try {
      const existingScan = await request<ScanJob | null>(
        `/api/v1/domains/${targetSession.id}/active-scan`,
        { headers: { "X-Domain-Key": ownerKey } },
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
      // Aktif tarama yok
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
        if (typeof saved.notifyEmail === "string") setNotifyEmail(saved.notifyEmail);
        if (saved.sectorProfile) setSectorProfile(saved.sectorProfile);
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
        setActiveTab("findings");
        setMatrixMode("current");
        setSeverityFilter("all");
        const initialOpen: Record<string, boolean> = {};
        const firstAct = loaded.findings.find((f) => f.severity !== "info");
        if (firstAct) {
          initialOpen[`${loaded.scan_id}-${firstAct.source_tool}-0`] = true;
        }
        setOpenFindings(initialOpen);
        void loadConfigWorkspace(loaded.scan_id, ownerKey);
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
          risk_owner: riskOwner.trim() || "Sistem Yöneticisi",
          asset_criticality: assetCriticality,
          pii_role: piiRole,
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
      setWorkspaceNotice(`"${file.name}" yüklendi. Şimdi v1 Orijinal Yedek olarak kaydedin.`);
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
    if (!ownerKey) return;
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
        `Orijinal yedek v${created.version_number} (SHA-256: ${created.sha256_hash.slice(0, 10)}) olarak arşivlendi.`,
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
    if (!ownerKey) return;
    const baseRev =
      workspace.revisions.find((r) => r.id === activeRevisionId) ?? workspace.revisions[0];
    if (!baseRev || selectedRuleIds.length === 0) {
      setError("Uygulanacak en az bir basit 1-satır kuralı seçmelisiniz.");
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
        `v${patched.version_number} yamalı sürüm oluşturuldu (${patched.applied_rules.length} basit 1-satır kuralı eklendi). Eski v${baseRev.version_number} yedeği korundu.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Basit yama uygulanamadı.");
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
        `v${rev.version_number} yedeğine geri dönüldü ve v${restored.version_number} (Rollback) olarak kaydedildi.`,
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
      if (!response.ok) throw new Error(`Dosya indirilemedi (HTTP ${response.status}).`);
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
      setError(reason instanceof Error ? reason.message : "Dosya indirilemedi.");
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
      if (!response.ok) throw new Error(`Ham çıktı indirilemedi (HTTP ${response.status}).`);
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
      if (!response.ok) throw new Error(`Arşiv indirilemedi (HTTP ${response.status}).`);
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
    link.download = `bersez-iso-rapor-${report.scan_id.slice(0, 8)}.txt`;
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
  const owaspEntries = report ? getOwaspDistribution(report) : [];
  const maxOwasp = Math.max(1, ...owaspEntries.map(([, v]) => v));
  const activeMatrixGrid = report ? getMatrixGrid(report, matrixMode) : [];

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

  const displayAccColor =
    matrixMode === "residual"
      ? (report?.residual_iso_acceptance_color ?? "green")
      : (report?.iso_acceptance_color ?? "green");
  const displayAccStyle = ACCEPTANCE_STYLES[displayAccColor] ?? ACCEPTANCE_STYLES.green;
  const infoScale5 = report?.info_exposure_scale_5 ?? 0;

  function renderFindingCard(finding: AIAnalysisFinding, key: string, isInfoView: boolean) {
    const isOpen = Boolean(openFindings[key]);
    const accColor = finding.iso_acceptance_color ?? (isInfoView ? "green" : "amber");
    const accStyle = ACCEPTANCE_STYLES[accColor] ?? ACCEPTANCE_STYLES.amber;
    const controls = [...(finding.iso_controls ?? []), ...(finding.sector_controls ?? [])];
    const l5 = finding.iso_likelihood_5 ?? 2;
    const c5 = finding.iso_consequence_5 ?? 2;
    const r25 = finding.iso_risk_score_25 ?? l5 * c5;
    const resL = finding.residual_likelihood_5 ?? 1;
    const resC = finding.residual_consequence_5 ?? Math.max(1, c5 - 1);
    const res25 = finding.residual_risk_score_25 ?? resL * resC;
    const s5 = finding.info_exposure_scale_5 ?? finding.info_penalty ?? 1;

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
                <span>·</span>
                {isInfoView ? (
                  <span style={{ color: "#38bdf8", fontWeight: 700 }}>
                    Maruziyet: {s5}/5 ({finding.info_exposure_tier ?? "Düşük"})
                  </span>
                ) : (
                  <span style={{ color: accStyle.color, fontWeight: 700 }}>
                    Mevcut: {r25}/25 (O{l5}×E{c5}) → Artık: {res25}/25 ({finding.residual_matrix_level ?? "Çok Düşük"})
                  </span>
                )}
              </div>
            </div>
          </div>
          <ChevronMark open={isOpen} />
        </button>

        {isOpen && (
          <div className="finding-body">
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
              <span
                style={{
                  padding: "3px 9px",
                  borderRadius: 6,
                  background: accStyle.bg,
                  border: `1px solid ${accStyle.border}`,
                  color: accStyle.color,
                  fontSize: 11.5,
                  fontWeight: 700,
                }}
              >
                {finding.iso_acceptance_decision ?? accStyle.label}
              </span>
              {controls.map((ctrl) => (
                <span
                  key={ctrl}
                  style={{
                    padding: "3px 8px",
                    borderRadius: 6,
                    background: "rgba(56, 189, 248, 0.12)",
                    border: "1px solid rgba(56, 189, 248, 0.32)",
                    color: "#7dd3fc",
                    fontSize: 11,
                    fontWeight: 600,
                  }}
                >
                  {ctrl}
                </span>
              ))}
              {finding.auto_patchable ? (
                <button
                  onClick={() => {
                    if (
                      finding.patch_rule_id &&
                      !selectedRuleIds.includes(finding.patch_rule_id)
                    ) {
                      setSelectedRuleIds((prev) => [...prev, finding.patch_rule_id!]);
                    }
                    setActiveTab("patch");
                  }}
                  style={{
                    padding: "3px 9px",
                    borderRadius: 6,
                    background: "rgba(16, 185, 129, 0.18)",
                    border: "1px solid rgba(16, 185, 129, 0.55)",
                    color: "#6ee7b7",
                    fontSize: 11.5,
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                  type="button"
                >
                  ✓ Basit 1-Satır Yama Panelinde Düzelt →
                </button>
              ) : (
                <span
                  style={{
                    padding: "3px 9px",
                    borderRadius: 6,
                    background: "rgba(148, 163, 184, 0.12)",
                    border: "1px solid rgba(148, 163, 184, 0.28)",
                    color: "#cbd5e1",
                    fontSize: 11,
                  }}
                >
                  Kapsam Sınırı — Manuel Geliştirici Müdahalesi
                </span>
              )}
            </div>

            <div className="cia-row">
              {!isInfoView ? (
                <>
                  <span>
                    Olasılık × Sonuç/Etki: <b>O{l5}×E{c5} = {r25}/25 ({finding.iso_matrix_level ?? "-"})</b>
                  </span>
                  <span>
                    Artık Risk: <b>O{resL}×E{resC} = {res25}/25 ({finding.residual_matrix_level ?? "Çok Düşük"})</b>
                  </span>
                  <span>
                    İşleme: <b>{finding.risk_treatment}</b>
                  </span>
                  <span>
                    CIA: <b>G:{finding.confidentiality_impact} / B:{finding.integrity_impact} / E:{finding.availability_impact}</b>
                  </span>
                </>
              ) : (
                <>
                  <span>
                    Maruziyet Ölçeği: <b>{s5}/5</b>
                  </span>
                  <span>
                    Sınıf: <b>{finding.info_exposure_tier ?? "Düşük Maruziyet"}</b>
                  </span>
                  <span>
                    İşleme: <b>{finding.risk_treatment}</b>
                  </span>
                </>
              )}
            </div>

            {finding.pii_principal_impact && (
              <div
                style={{
                  margin: "10px 0",
                  padding: "8px 11px",
                  borderRadius: 8,
                  background: "rgba(139, 92, 246, 0.12)",
                  border: "1px solid rgba(139, 92, 246, 0.35)",
                  color: "#ddd6fe",
                  fontSize: 12,
                }}
              >
                <strong>ISO/IEC 27701:2025 İlgili Kişi (PII Principal) Etkisi:</strong>{" "}
                {finding.pii_principal_impact}
              </div>
            )}

            <div className="detail-prose">
              <p>
                <strong>Tehdit Senaryosu:</strong> {finding.threat_scenario}
              </p>
              <p>
                <strong>Sonuç / Etki:</strong> {finding.impact}
              </p>
              <p>{finding.description}</p>
              {finding.patch_scope_note && (
                <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
                  <strong>Kapsam Notu:</strong> {finding.patch_scope_note}
                </p>
              )}
            </div>

            <div className="actions-split">
              <div>
                <span className="kicker">KISA VADELİ AKSİYONLAR (ISO 27002)</span>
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
                <span className="ide-title">KARAR DESTEK ÇÖZÜM KODU</span>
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
      <style>{`
        .bersez-dashboard-grid {
          display: grid;
          grid-template-columns: minmax(310px, 360px) minmax(0, 1fr);
          gap: 20px;
          align-items: start;
          width: 100%;
        }
        .bersez-left-rail {
          position: sticky;
          top: 84px;
          display: flex;
          flex-direction: column;
          gap: 12px;
        }
        .bersez-rail-card {
          background: rgba(15, 23, 42, 0.72);
          border: 1px solid rgba(255, 255, 255, 0.11);
          border-radius: 14px;
          padding: 14px;
          backdrop-filter: blur(12px);
        }
        .bersez-right-main {
          min-width: 0;
          display: flex;
          flex-direction: column;
          gap: 14px;
        }
        @media (max-width: 980px) {
          .bersez-dashboard-grid {
            grid-template-columns: 1fr;
          }
          .bersez-left-rail {
            position: static;
          }
        }
      `}</style>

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
              <span>ISO/IEC 27001·27002·27005 Paneli</span>
            </span>
            <button className="whisper-btn" onClick={handleLogout} type="button">
              Oturumu Kilitle
            </button>
          </div>
        </div>
      </header>

      <div
        className="stage"
        style={{
          position: "relative",
          zIndex: 2,
          maxWidth: report ? 1420 : undefined,
        }}
      >
        {!report && (
          <section className="hero">
            <h1 className="display-title">
              Uygulamanızın güvenliğini
              <br />
              <span>ISO 5×5 matrisiyle yönetin.</span>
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
        )}

        {!target && !scan && !report && (
          <section className="showcase-grid" aria-label="Mimari genel bakış">
            <article className="spot-card spot-wide">
              <div className="spot-content">
                <span className="kicker">01 · ISO/IEC 27005:2022 5×5 MATRİS &amp; ARTIK RİSK</span>
                <h3>Olasılık × Sonuç / Etki = Risk Düzeyi</h3>
                <p>
                  Keyfi 0–100 puanı yerine doğrudan ISO/IEC 27005 Tablo A.3 5×5 matrisi,
                  Risk Sahibi, Varlık Kritikliği, Artık Risk hesabı ve Ek A Uygulanabilirlik
                  Bildirgesi (SoA) otomatik üretilir.
                </p>
              </div>
            </article>

            <article className="spot-card">
              <div className="spot-content">
                <span className="kicker">02 · AYRI 1–5 BİLGİ MARUZİYETİ</span>
                <h3>Zafiyet ve Bilgi Ayrımı</h3>
                <p>
                  Bilgilendirme kayıtları ana 5×5 zafiyet matrisine karıştırılmadan kendi
                  1–5 maruziyet ölçeğinde ayrı değerlendirilir.
                </p>
              </div>
            </article>

            <article className="spot-card">
              <div className="spot-content">
                <span className="kicker">03 · ISO/IEC 27002 BASİT YAMA &amp; ROLLBACK</span>
                <h3>7 Güvenli 1-Satır Kuralı &amp; v1 Yedek</h3>
                <p>
                  Yalnızca canlı uygulamayı bozmayan 7 tek-satırlık başlık kuralı uygulanır;
                  orijinal v1 yedeğine tek tıkla geri dönebilirsiniz.
                </p>
              </div>
            </article>
          </section>
        )}

        {/* Adım 2: ISO 27005 Bağlam Kurulumu + E-posta & Yetki Onayı */}
        {target && !scan && (
          <section className="glass-sheet verify-sheet" aria-live="polite">
            <div className="sheet-top">
              <div>
                <span className="kicker">BAĞLAM KURULUMU (ISO/IEC 27005 MADDE 6 &amp; ISO 27001 6.1.2)</span>
                <h2 className="sheet-domain">{target.hostname}</h2>
              </div>
              <span className="status-chip chip-ok">Taramaya Hazır ✓</span>
            </div>

            <div style={{ margin: "16px 0" }}>
              <span className="kicker" style={{ display: "block", marginBottom: 8 }}>
                1. HEDEF SEKTÖR VE STANDART PROFİLİ
              </span>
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
                      onClick={() => handleSelectSector(opt.id)}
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
              <small style={{ display: "block", marginTop: 6, color: "#94a3b8", fontSize: 12 }}>
                Seçili Profil: <strong style={{ color: "#e2e8f0" }}>{selectedSectorMeta.label}</strong>{" "}
                — {selectedSectorMeta.standards}
              </small>
            </div>

            {/* Risk Sahibi + Varlık Kritikliği + ISO 27701 PII Rolü */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
                gap: 12,
                margin: "16px 0",
              }}
            >
              <div>
                <label
                  className="kicker"
                  htmlFor="risk-owner-input"
                  style={{ display: "block", marginBottom: 6 }}
                >
                  2. RİSK SAHİBİ (ISO 27001 6.1.2)
                </label>
                <input
                  disabled={busy}
                  id="risk-owner-input"
                  onChange={(e) => setRiskOwner(e.target.value)}
                  placeholder="ör. Bilgi Güvenliği Sorumlusu"
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "10px 12px",
                    borderRadius: 10,
                    border: "1px solid rgba(255, 255, 255, 0.18)",
                    background: "rgba(15, 23, 42, 0.55)",
                    color: "#f8fafc",
                    fontSize: 13.5,
                  }}
                  type="text"
                  value={riskOwner}
                />
              </div>

              <div>
                <label
                  className="kicker"
                  htmlFor="asset-criticality-select"
                  style={{ display: "block", marginBottom: 6 }}
                >
                  3. VARLIK KRİTİKLİĞİ (ISO 27005 A.2.2)
                </label>
                <select
                  disabled={busy}
                  id="asset-criticality-select"
                  onChange={(e) => setAssetCriticality(e.target.value as AssetCriticality)}
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "10px 12px",
                    borderRadius: 10,
                    border: "1px solid rgba(255, 255, 255, 0.18)",
                    background: "rgba(15, 23, 42, 0.85)",
                    color: "#f8fafc",
                    fontSize: 13,
                  }}
                  value={assetCriticality}
                >
                  {CRITICALITY_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  className="kicker"
                  htmlFor="pii-role-select"
                  style={{ display: "block", marginBottom: 6 }}
                >
                  4. KİŞİSEL VERİ ROLÜ (ISO 27701:2025)
                </label>
                <select
                  disabled={busy}
                  id="pii-role-select"
                  onChange={(e) => setPiiRole(e.target.value as PiiRole)}
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "10px 12px",
                    borderRadius: 10,
                    border:
                      sectorProfile === "privacy"
                        ? "1px solid rgba(139, 92, 246, 0.65)"
                        : "1px solid rgba(255, 255, 255, 0.18)",
                    background: "rgba(15, 23, 42, 0.85)",
                    color: "#f8fafc",
                    fontSize: 13,
                  }}
                  value={piiRole}
                >
                  {PII_ROLE_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div style={{ margin: "16px 0" }}>
              <label
                className="kicker"
                htmlFor="notify-email-input"
                style={{ display: "block", marginBottom: 8 }}
              >
                5. RAPORUN GÖNDERİLECEĞİ E-POSTA ADRESİNİZ (ZORUNLU)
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
                olduğunu onaylıyorum (ISO/IEC 27002 A.8.34).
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
        {scan && !report && (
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
                  <code>Risk Sahibi: {scan.risk_owner ?? riskOwner}</code>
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

        {/* ================== 2 SÜTUNLU WEB PANELİ ================== */}
        {report && distribution && (
          <section aria-live="polite" style={{ width: "100%" }}>
            {error && (
              <p className="alert-line" role="alert" style={{ marginBottom: 12 }}>
                {error}
              </p>
            )}

            <div className="bersez-dashboard-grid">
              {/* ============ SOL SÜTUN: İNDİRME + 5×5 ISO MATRİS (MEVCUT/ARTIK) + 1–5 BİLGİ + GRAFİKLER ============ */}
              <aside className="bersez-left-rail">
                {/* 1. Hedef & Bağlam + PDF/TXT/ZIP İndirme */}
                <div className="bersez-rail-card">
                  <span className="kicker">HEDEF &amp; ISO BAĞLAMI</span>
                  <h2
                    style={{
                      fontSize: 16.5,
                      fontWeight: 700,
                      color: "#f8fafc",
                      margin: "4px 0 4px",
                      wordBreak: "break-all",
                    }}
                  >
                    {report.target_url}
                  </h2>
                  <p style={{ fontSize: 11, color: "#94a3b8", margin: "0 0 8px" }}>
                    {new Date(report.checked_at).toLocaleString("tr-TR")}
                    {report.checked_ip ? ` · ${report.checked_ip}` : ""}
                    {report.http_status ? ` · HTTP ${report.http_status}` : ""}
                  </p>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginBottom: 8 }}>
                    <span
                      style={{
                        padding: "2px 7px",
                        borderRadius: 5,
                        background: "rgba(56, 189, 248, 0.18)",
                        border: "1px solid rgba(56, 189, 248, 0.45)",
                        color: "#e0f2fe",
                        fontSize: 10.5,
                        fontWeight: 700,
                      }}
                    >
                      {report.sector_profile_label ?? "Genel (ISO 27001/27002/27005)"}
                    </span>
                    <span
                      style={{
                        padding: "2px 7px",
                        borderRadius: 5,
                        background: report.tls.valid
                          ? "rgba(16, 185, 129, 0.14)"
                          : "rgba(244, 63, 94, 0.16)",
                        color: report.tls.valid ? "#6ee7b7" : "#fda4af",
                        fontSize: 10.5,
                        fontWeight: 600,
                      }}
                    >
                      TLS: {report.tls.valid ? "Geçerli" : "Hatalı"}
                    </span>
                  </div>

                  <div
                    style={{
                      fontSize: 11,
                      color: "#cbd5e1",
                      lineHeight: 1.5,
                      marginBottom: 10,
                      padding: "6px 8px",
                      borderRadius: 8,
                      background: "rgba(255,255,255,0.04)",
                    }}
                  >
                    <div>
                      <span style={{ color: "#94a3b8" }}>Risk Sahibi:</span>{" "}
                      <strong>{report.risk_owner ?? "Sistem Yöneticisi"}</strong>
                    </div>
                    <div>
                      <span style={{ color: "#94a3b8" }}>Varlık:</span>{" "}
                      <strong>{report.asset_criticality_label ?? "Standart İş Varlığı"}</strong>
                    </div>
                    {report.pii_role && report.pii_role !== "none" && (
                      <div>
                        <span style={{ color: "#c4b5fd" }}>ISO 27701:</span>{" "}
                        <strong>{report.pii_role_label ?? report.pii_role}</strong>
                      </div>
                    )}
                  </div>

                  {/* PDF / TXT / ZIP İndirme Butonları Solda */}
                  <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                    <button
                      className="beam-btn"
                      disabled={pdfBusy}
                      onClick={() => void downloadReportPdf()}
                      style={{ width: "100%" }}
                      type="button"
                    >
                      <span className="beam-btn-inner" style={{ justifyContent: "center" }}>
                        <span>{pdfBusy ? "PDF Hazırlanıyor…" : "PDF Raporu İndir"}</span>
                      </span>
                    </button>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                      <button
                        className="whisper-btn whisper-sm"
                        onClick={downloadReportText}
                        type="button"
                      >
                        TXT Özet
                      </button>
                      <button
                        className="whisper-btn whisper-sm"
                        disabled={archiveBusy}
                        onClick={() => void downloadAllArtifactsArchive()}
                        type="button"
                      >
                        {archiveBusy ? "ZIP…" : "Ham ZIP"}
                      </button>
                    </div>
                    <button
                      className="whisper-btn whisper-sm"
                      onClick={resetAll}
                      style={{ width: "100%", opacity: 0.85 }}
                      type="button"
                    >
                      + Yeni Hedef Tara
                    </button>
                  </div>
                </div>

                {/* 2. ISO/IEC 27005:2022 5×5 Risk Matrisi (Mevcut / Artık Risk Geçişli) */}
                <div className="bersez-rail-card">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 6,
                      marginBottom: 8,
                    }}
                  >
                    <span className="kicker">ISO 27005 · 5×5 MATRİS</span>
                    <div style={{ display: "flex", gap: 4 }}>
                      <button
                        onClick={() => setMatrixMode("current")}
                        style={{
                          padding: "2px 7px",
                          borderRadius: 5,
                          fontSize: 10,
                          fontWeight: 700,
                          cursor: "pointer",
                          border:
                            matrixMode === "current"
                              ? "1px solid #38bdf8"
                              : "1px solid rgba(255,255,255,0.14)",
                          background:
                            matrixMode === "current"
                              ? "rgba(56,189,248,0.2)"
                              : "transparent",
                          color: matrixMode === "current" ? "#e0f2fe" : "#94a3b8",
                        }}
                        type="button"
                      >
                        Mevcut
                      </button>
                      <button
                        onClick={() => setMatrixMode("residual")}
                        style={{
                          padding: "2px 7px",
                          borderRadius: 5,
                          fontSize: 10,
                          fontWeight: 700,
                          cursor: "pointer",
                          border:
                            matrixMode === "residual"
                              ? "1px solid #10b981"
                              : "1px solid rgba(255,255,255,0.14)",
                          background:
                            matrixMode === "residual"
                              ? "rgba(16,185,129,0.2)"
                              : "transparent",
                          color: matrixMode === "residual" ? "#a7f3d0" : "#94a3b8",
                        }}
                        type="button"
                      >
                        Artık Risk
                      </button>
                    </div>
                  </div>

                  <div
                    style={{
                      padding: "7px 9px",
                      borderRadius: 8,
                      background: displayAccStyle.bg,
                      border: `1px solid ${displayAccStyle.border}`,
                      color: displayAccStyle.color,
                      fontSize: 11.2,
                      fontWeight: 700,
                      marginBottom: 9,
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "baseline",
                      }}
                    >
                      <span>
                        {matrixMode === "residual"
                          ? `Artık Risk: ${report.residual_iso_matrix_level ?? "Çok Düşük"}`
                          : `Risk Düzeyi: ${report.iso_matrix_level ?? "Çok Düşük"}`}
                      </span>
                      <strong style={{ fontSize: 14, color: "#f8fafc" }}>
                        {matrixMode === "residual"
                          ? `${report.residual_iso_risk_score_25 ?? 0} / 25`
                          : `${report.iso_risk_score_25 ?? 0} / 25`}
                      </strong>
                    </div>
                    <div style={{ fontSize: 10.2, fontWeight: 600, marginTop: 2 }}>
                      {matrixMode === "residual"
                        ? (report.residual_iso_acceptance_decision ?? displayAccStyle.label)
                        : (report.iso_acceptance_decision ?? displayAccStyle.label)}
                    </div>
                  </div>

                  {/* 5×5 Görsel Matris Tablosu: Olasılık (O1–O5) × Sonuç / Etki (E1–E5) */}
                  <table
                    style={{
                      width: "100%",
                      borderCollapse: "separate",
                      borderSpacing: 3,
                      tableLayout: "fixed",
                    }}
                  >
                    <thead>
                      <tr>
                        <th style={{ fontSize: 9, color: "#64748b", padding: 2 }}>O\E</th>
                        {[1, 2, 3, 4, 5].map((c) => (
                          <th key={c} style={{ fontSize: 9.5, color: "#94a3b8", padding: 2 }}>
                            E{c}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {[5, 4, 3, 2, 1].map((l) => (
                        <tr key={l}>
                          <td
                            style={{
                              fontSize: 9.5,
                              color: "#94a3b8",
                              textAlign: "center",
                              fontWeight: 700,
                            }}
                          >
                            O{l}
                          </td>
                          {[1, 2, 3, 4, 5].map((c) => {
                            const lvl = ISO_TABLE_A3[l][c];
                            const cellColor = MATRIX_DARK_CELL[lvl];
                            const count = activeMatrixGrid[l - 1]?.[c - 1] ?? 0;
                            return (
                              <td
                                key={`${l}-${c}`}
                                style={{
                                  height: 26,
                                  textAlign: "center",
                                  borderRadius: 5,
                                  background: cellColor.bg,
                                  color: count > 0 ? "#ffffff" : cellColor.color,
                                  border:
                                    count > 0
                                      ? "1.5px solid #f8fafc"
                                      : "1px solid rgba(255,255,255,0.06)",
                                  fontSize: count > 0 ? 11.5 : 9.5,
                                  fontWeight: count > 0 ? 800 : 500,
                                }}
                                title={`Olasılık ${l} × Sonuç/Etki ${c} = ${l * c} (${lvl}) · ${count} zafiyet`}
                              >
                                {count > 0 ? count : <span style={{ opacity: 0.4 }}>{l * c}</span>}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div style={{ fontSize: 9.8, color: "#94a3b8", marginTop: 6, lineHeight: 1.4 }}>
                    Dikey: <b>Olasılık (O1–O5)</b> · Yatay: <b>Sonuç / Etki (E1–E5)</b>.
                    Kontrol sonrası düşüş:{" "}
                    <strong style={{ color: "#6ee7b7" }}>
                      {report.iso_risk_score_25 ?? 0}/25 → {report.residual_iso_risk_score_25 ?? 0}/25
                    </strong>
                  </div>
                </div>

                {/* 3. Ayrı Bilgi & Maruziyet Ölçeği (1–5) */}
                <div className="bersez-rail-card">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "baseline",
                    }}
                  >
                    <span className="kicker">BİLGİ &amp; MARUZİYET (AYRI)</span>
                    <strong style={{ fontSize: 15, color: "#38bdf8" }}>{infoScale5} / 5</strong>
                  </div>
                  <div style={{ fontSize: 12, color: "#e2e8f0", fontWeight: 600, marginTop: 3 }}>
                    {report.info_exposure_level ?? "Düşük"} Maruziyet ({infoFindings.length} kayıt)
                  </div>
                  <div style={{ display: "flex", gap: 4, margin: "8px 0" }}>
                    {[1, 2, 3, 4, 5].map((step) => {
                      const barColors = ["#10b981", "#22c55e", "#f59e0b", "#f97316", "#f43f5e"];
                      return (
                        <span
                          key={step}
                          style={{
                            flex: 1,
                            height: 7,
                            borderRadius: 4,
                            background:
                              step <= infoScale5 ? barColors[step - 1] : "rgba(255,255,255,0.1)",
                          }}
                        />
                      );
                    })}
                  </div>
                  {report.iso_matrix_summary?.info_tier_counts && (
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        fontSize: 10.5,
                        color: "#94a3b8",
                      }}
                    >
                      <span>
                        Yüksek:{" "}
                        <b style={{ color: "#fda4af" }}>
                          {report.iso_matrix_summary.info_tier_counts["Yüksek Maruziyet"] ?? 0}
                        </b>
                      </span>
                      <span>
                        Orta:{" "}
                        <b style={{ color: "#fcd34d" }}>
                          {report.iso_matrix_summary.info_tier_counts["Orta Maruziyet"] ?? 0}
                        </b>
                      </span>
                      <span>
                        Düşük:{" "}
                        <b style={{ color: "#6ee7b7" }}>
                          {report.iso_matrix_summary.info_tier_counts["Düşük Maruziyet"] ?? 0}
                        </b>
                      </span>
                    </div>
                  )}
                </div>

                {/* 4. Dağılım Grafikleri (Ciddiyet + OWASP) */}
                <div className="bersez-rail-card">
                  <span className="kicker" style={{ display: "block", marginBottom: 8 }}>
                    CİDDİYET DAĞILIMI
                  </span>
                  {SEVERITY_LABELS.map((sev) => {
                    const val = distribution[sev] ?? 0;
                    const maxVal = Math.max(1, ...SEVERITY_LABELS.map((s) => distribution[s] ?? 0));
                    const pct = val > 0 ? Math.max(10, Math.round((val / maxVal) * 100)) : 0;
                    return (
                      <div
                        key={sev}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          marginBottom: 5,
                          fontSize: 11.5,
                        }}
                      >
                        <span style={{ width: 58, color: "#cbd5e1" }}>{SEVERITY_TR[sev]}</span>
                        <div
                          style={{
                            flex: 1,
                            height: 6,
                            borderRadius: 4,
                            background: "rgba(255,255,255,0.08)",
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              width: `${pct}%`,
                              height: "100%",
                              background: SEVERITY_COLORS[sev],
                            }}
                          />
                        </div>
                        <strong style={{ width: 18, textAlign: "right", color: "#f8fafc" }}>
                          {val}
                        </strong>
                      </div>
                    );
                  })}

                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 10,
                      borderTop: "1px solid rgba(255,255,255,0.08)",
                    }}
                  >
                    <span className="kicker" style={{ display: "block", marginBottom: 8 }}>
                      OWASP TOP 10 (2021)
                    </span>
                    {owaspEntries.slice(0, 5).map(([cat, count]) => (
                      <div key={cat} style={{ marginBottom: 6 }}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            fontSize: 10.5,
                            color: "#cbd5e1",
                            marginBottom: 2,
                            gap: 6,
                          }}
                        >
                          <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                            {cat}
                          </span>
                          <strong style={{ color: "#f8fafc" }}>{count}</strong>
                        </div>
                        <div
                          style={{
                            height: 5,
                            borderRadius: 4,
                            background: "rgba(255,255,255,0.08)",
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              width: `${Math.max(10, Math.round((count / maxOwasp) * 100))}%`,
                              height: "100%",
                              background: "#38bdf8",
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </aside>

              {/* ============ SAĞ YATAY ALAN: ZAFİYETLER · BİLGİ · BASİT YAMA & ROLLBACK · ISO SoA & ALTYAPI ============ */}
              <div className="bersez-right-main">
                <div className="segmented-tabs" role="tablist" style={{ margin: 0 }}>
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
                    Basit 1-Satır Yama &amp; Rollback ({workspace?.revisions.length ?? 0})
                  </button>
                  <button
                    className={activeTab === "infra" ? "seg-tab is-active" : "seg-tab"}
                    onClick={() => setActiveTab("infra")}
                    role="tab"
                    type="button"
                  >
                    ISO SoA, Kapsam &amp; Altyapı
                  </button>
                </div>

                {/* SEKME 1: ZAFİYETLER (ISO/IEC 27005 RİSK DEĞERLENDİRMESİ) */}
                {activeTab === "findings" && (
                  <section className="tab-pane" style={{ marginTop: 0 }}>
                    {report.executive_summary && (
                      <div className="summary-glass" style={{ marginBottom: 14 }}>
                        <span className="kicker">YÖNETİCİ ÖZETİ</span>
                        <p>{report.executive_summary}</p>
                        {report.existing_controls_notes &&
                          report.existing_controls_notes.length > 0 && (
                            <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 8 }}>
                              <strong>Mevcut Kontrol Kalibrasyonu (ISO 27005 7.3.2–7.3.3):</strong>{" "}
                              {report.existing_controls_notes.join(" · ")}
                            </p>
                          )}
                      </div>
                    )}

                    <div className="findings-bar">
                      <div>
                        <h3>
                          Zafiyetler — ISO/IEC 27005 Risk Değerlendirmesi ({actionableFindings.length})
                        </h3>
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
                        {(["critical", "high", "medium", "low", "unknown"] as Severity[]).map(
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
                          Bu kategoride eylem gerektiren zafiyet bulunamadı.
                        </p>
                      )}
                    </div>
                  </section>
                )}

                {/* SEKME 2: BİLGİ & MARUZİYET (AYRI 1–5 ÖLÇEĞİ) */}
                {activeTab === "info" && (
                  <section className="tab-pane" style={{ marginTop: 0 }}>
                    <div className="summary-glass" style={{ marginBottom: 14 }}>
                      <span className="kicker">AYRIŞTIRILMIŞ BİLGİ &amp; MARUZİYET (1–5)</span>
                      <p>
                        Bilgilendirme kayıtları ana 5×5 risk matrisinden ayrılmıştır. En yüksek
                        maruziyet düzeyi:{" "}
                        <strong>
                          {infoScale5}/5 ({report.info_exposure_level ?? "Düşük"} Maruziyet)
                        </strong>
                        .
                      </p>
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
                        <p className="muted-note">Bilgilendirme kaydı bulunamadı.</p>
                      )}
                    </div>
                  </section>
                )}

                {/* SEKME 3: BASİT 1-SATIR YAMA & ROLLBACK */}
                {activeTab === "patch" && (
                  <section className="tab-pane" style={{ marginTop: 0 }}>
                    <div
                      className="summary-glass"
                      style={{
                        marginBottom: 14,
                        borderColor: "rgba(16, 185, 129, 0.35)",
                        background: "rgba(16, 185, 129, 0.06)",
                      }}
                    >
                      <span className="kicker">
                        ISO/IEC 27002:2022 A.8.8 · A.8.13 · A.8.19 · A.8.32 — KONTROLLÜ YAMA SINIRI
                      </span>
                      <p>
                        Bu panel <strong>her hatayı değil</strong>, yalnızca canlı siteyi bozmayacak{" "}
                        <strong>7 basit tek-satırlık HTTP başlığı ekleme/çıkarma kuralını</strong>{" "}
                        uygular (<code>Caddyfile, nginx.conf, .htaccess, vercel.json</code>). CSP,
                        COEP/COOP/CORP, Cache-Control, TLS, SSH ve uygulama kodu bilinçli olarak
                        manuel geliştirici kapsamındadır. Orijinal dosya <strong>v1</strong> olarak
                        yedeklenir; beğenmezseniz tek tıkla eski dosyaya dönebilirsiniz.
                      </p>
                    </div>

                    {workspaceNotice && (
                      <div
                        style={{
                          marginBottom: 12,
                          padding: "10px 13px",
                          borderRadius: 10,
                          background: "rgba(16, 185, 129, 0.14)",
                          border: "1px solid rgba(16, 185, 129, 0.45)",
                          color: "#a7f3d0",
                          fontSize: 12.5,
                        }}
                      >
                        {workspaceNotice}
                      </div>
                    )}

                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
                        gap: 14,
                        marginBottom: 18,
                      }}
                    >
                      <div className="infra-card" style={{ padding: 14 }}>
                        <span className="kicker">ADIM 1 · DOSYAYI YÜKLE &amp; v1 YEDEĞİ AL</span>
                        <div
                          style={{
                            display: "flex",
                            gap: 6,
                            margin: "10px 0",
                            flexWrap: "wrap",
                          }}
                        >
                          <label
                            className="whisper-btn whisper-sm"
                            style={{ cursor: "pointer", display: "inline-flex", alignItems: "center" }}
                          >
                            Dosya Seç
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
                              padding: "6px 9px",
                              borderRadius: 8,
                              background: "rgba(15, 23, 42, 0.8)",
                              border: "1px solid rgba(255, 255, 255, 0.18)",
                              color: "#f8fafc",
                              fontSize: 12,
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
                              minWidth: 100,
                              padding: "6px 9px",
                              borderRadius: 8,
                              background: "rgba(15, 23, 42, 0.8)",
                              border: "1px solid rgba(255, 255, 255, 0.18)",
                              color: "#f8fafc",
                              fontSize: 12,
                            }}
                            type="text"
                            value={configFilename}
                          />
                        </div>

                        <textarea
                          onChange={(e) => setConfigContent(e.target.value)}
                          placeholder={"Mevcut Caddyfile, nginx.conf, .htaccess veya vercel.json içeriğini buraya yapıştırın..."}
                          rows={8}
                          style={{
                            width: "100%",
                            boxSizing: "border-box",
                            padding: 9,
                            borderRadius: 8,
                            background: "rgba(2, 6, 23, 0.85)",
                            border: "1px solid rgba(255, 255, 255, 0.16)",
                            color: "#e2e8f0",
                            fontFamily: "ui-monospace, Consolas, monospace",
                            fontSize: 11.5,
                            resize: "vertical",
                          }}
                          value={configContent}
                        />

                        <div style={{ marginTop: 10 }}>
                          <button
                            className="beam-btn"
                            disabled={workspaceBusy || !configContent.trim()}
                            onClick={() => void handleUploadConfigBackup()}
                            type="button"
                          >
                            <span className="beam-btn-inner">
                              <span>{workspaceBusy ? "Kaydediliyor…" : "v1 Orijinal Yedek Kaydet"}</span>
                            </span>
                          </button>
                        </div>
                      </div>

                      <div className="infra-card" style={{ padding: 14 }}>
                        <span className="kicker">ADIM 2 · BASİT 1-SATIR KURALLARI SEÇ (7 KURAL)</span>
                        <p style={{ fontSize: 11.5, color: "#94a3b8", margin: "7px 0 9px" }}>
                          Taban sürüm:{" "}
                          <strong style={{ color: "#f8fafc" }}>
                            {activeRevision
                              ? `v${activeRevision.version_number} (${activeRevision.filename})`
                              : "Önce Adım 1'de v1 kaydedin"}
                          </strong>
                        </p>

                        <div
                          style={{
                            maxHeight: 215,
                            overflowY: "auto",
                            display: "flex",
                            flexDirection: "column",
                            gap: 5,
                            paddingRight: 4,
                          }}
                        >
                          {(workspace?.all_safe_rules ?? []).map((rule) => {
                            const checked = selectedRuleIds.includes(rule.id);
                            const isRec = workspace?.recommended_rules.some(
                              (r) => r.id === rule.id,
                            );
                            return (
                              <label
                                key={rule.id}
                                style={{
                                  display: "flex",
                                  alignItems: "flex-start",
                                  gap: 8,
                                  padding: "6px 8px",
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
                                  <div style={{ fontSize: 11.8, fontWeight: 600, color: "#f8fafc" }}>
                                    {rule.title}{" "}
                                    {isRec && (
                                      <span style={{ color: "#38bdf8", fontSize: 10 }}>
                                        (Önerilen)
                                      </span>
                                    )}
                                  </div>
                                  <div style={{ fontSize: 10.5, color: "#94a3b8" }}>
                                    {rule.iso_control} — {rule.description}
                                  </div>
                                </div>
                              </label>
                            );
                          })}
                        </div>

                        <div style={{ marginTop: 10 }}>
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
                                  ? "Uygulanıyor…"
                                  : `Seçili ${selectedRuleIds.length} Basit Kuralı Uygula`}
                              </span>
                            </span>
                          </button>
                        </div>
                      </div>
                    </div>

                    <h3 className="pane-heading" style={{ marginBottom: 10 }}>
                      Sürüm Geçmişi, Fark (Diff) ve Geri Alma ({workspace?.revisions.length ?? 0})
                    </h3>
                    {workspace && workspace.revisions.length > 0 ? (
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "minmax(240px, 1fr) minmax(300px, 1.45fr)",
                          gap: 14,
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
                                  padding: 11,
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
                                <p style={{ fontSize: 11, margin: "5px 0" }}>
                                  {new Date(rev.created_at).toLocaleString("tr-TR")} · SHA:{" "}
                                  <code>{rev.sha256_hash.slice(0, 10)}</code>
                                </p>
                                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                  <button
                                    className="whisper-btn whisper-sm"
                                    onClick={() => setActiveRevisionId(rev.id)}
                                    type="button"
                                  >
                                    {selected ? "Seçili ✓" : "Diff Gör"}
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
                                    Eski Sürüme Dön
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>

                        {activeRevision && (
                          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                            {activeRevision.diff_text && (
                              <div className="ide-block" style={{ margin: 0 }}>
                                <div className="ide-bar">
                                  <span className="ide-title">
                                    ÖNCE / SONRA FARK (v{activeRevision.version_number})
                                  </span>
                                </div>
                                <pre style={{ margin: 0, maxHeight: 220, overflow: "auto" }}>
                                  <code>
                                    {activeRevision.diff_text.split("\n").map((line, i) => {
                                      const color =
                                        line.startsWith("+") && !line.startsWith("+++")
                                          ? "#6ee7b7"
                                          : line.startsWith("-") && !line.startsWith("---")
                                            ? "#fda4af"
                                            : line.startsWith("@@")
                                              ? "#7dd3fc"
                                              : "#cbd5e1";
                                      return (
                                        <span key={`d-${i}`} style={{ display: "block", color }}>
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
                                  v{activeRevision.version_number} · {activeRevision.filename}
                                </span>
                                <div style={{ display: "flex", gap: 6 }}>
                                  <button
                                    className="whisper-btn whisper-sm"
                                    onClick={() =>
                                      void copyText(
                                        activeRevision.content,
                                        `rev-${activeRevision.id}`,
                                      )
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
                                    İndir
                                  </button>
                                </div>
                              </div>
                              <pre style={{ margin: 0, maxHeight: 280, overflow: "auto" }}>
                                <code>{activeRevision.content}</code>
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="muted-note">
                        Henüz yedeklenmiş sürüm yok. Yukarıdan dosyanızı yükleyip v1 yedeğini
                        oluşturun.
                      </p>
                    )}
                  </section>
                )}

                {/* SEKME 4: ISO SoA, KAPSAM vs. MEZUNİYET YOL HARİTASI & ALTYAPI */}
                {activeTab === "infra" && (
                  <section className="tab-pane" style={{ marginTop: 0 }}>
                    {report.soa_entries && report.soa_entries.length > 0 && (
                      <div className="summary-glass" style={{ marginBottom: 16 }}>
                        <span className="kicker" style={{ display: "block", marginBottom: 8 }}>
                          ISO/IEC 27001:2022 EK A — UYGULANABİLİRLİK BİLDİRGESİ (SoA)
                        </span>
                        <div style={{ overflowX: "auto" }}>
                          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                            <thead>
                              <tr style={{ borderBottom: "1px solid rgba(255,255,255,0.14)" }}>
                                <th style={{ textAlign: "left", padding: "7px 8px", color: "#94a3b8" }}>
                                  Kontrol
                                </th>
                                <th style={{ textAlign: "left", padding: "7px 8px", color: "#94a3b8" }}>
                                  Başlık
                                </th>
                                <th style={{ textAlign: "center", padding: "7px 8px", color: "#94a3b8" }}>
                                  Durum
                                </th>
                                <th style={{ textAlign: "left", padding: "7px 8px", color: "#94a3b8" }}>
                                  Kanıt / Gerekçe
                                </th>
                              </tr>
                            </thead>
                            <tbody>
                              {report.soa_entries.map((entry) => {
                                const st = SOA_DARK_STYLES[entry.status] ?? {
                                  bg: "rgba(148,163,184,0.15)",
                                  color: "#cbd5e1",
                                };
                                return (
                                  <tr
                                    key={entry.control_id}
                                    style={{ borderBottom: "1px solid rgba(255,255,255,0.06)" }}
                                  >
                                    <td
                                      style={{
                                        padding: "7px 8px",
                                        fontWeight: 700,
                                        color: "#7dd3fc",
                                        whiteSpace: "nowrap",
                                      }}
                                    >
                                      {entry.control_id}
                                    </td>
                                    <td style={{ padding: "7px 8px", color: "#f8fafc", fontWeight: 600 }}>
                                      {entry.control_name}
                                    </td>
                                    <td style={{ padding: "7px 8px", textAlign: "center" }}>
                                      <span
                                        style={{
                                          padding: "2px 8px",
                                          borderRadius: 6,
                                          background: st.bg,
                                          color: st.color,
                                          fontSize: 11,
                                          fontWeight: 700,
                                          whiteSpace: "nowrap",
                                        }}
                                      >
                                        {entry.status}
                                      </span>
                                    </td>
                                    <td style={{ padding: "7px 8px", color: "#cbd5e1", lineHeight: 1.4 }}>
                                      {entry.justification}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Gerçek Kapsam Sınırları vs. Mezuniyet Projesi (Faz 2) */}
                    {((report.scope_boundaries && report.scope_boundaries.length > 0) ||
                      (report.future_roadmap && report.future_roadmap.length > 0)) && (
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
                          gap: 14,
                          marginBottom: 16,
                        }}
                      >
                        <div className="summary-glass" style={{ margin: 0 }}>
                          <span className="kicker">GERÇEK KAPSAM SINIRLARI (MİMARİ / DOĞAL)</span>
                          <ul style={{ margin: "8px 0 0", paddingLeft: 18, fontSize: 12.5, lineHeight: 1.55, color: "#cbd5e1" }}>
                            {(report.scope_boundaries ?? []).map((b, i) => (
                              <li key={`b-${i}`} style={{ marginBottom: 4 }}>
                                {b}
                              </li>
                            ))}
                          </ul>
                        </div>

                        <div
                          className="summary-glass"
                          style={{
                            margin: 0,
                            borderColor: "rgba(56, 189, 248, 0.35)",
                            background: "rgba(56, 189, 248, 0.06)",
                          }}
                        >
                          <span className="kicker">MEZUNİYET PROJESİ (FAZ 2) YOL HARİTASI</span>
                          <ul style={{ margin: "8px 0 0", paddingLeft: 18, fontSize: 12.5, lineHeight: 1.55, color: "#e0f2fe" }}>
                            {(report.future_roadmap ?? []).map((r, i) => (
                              <li key={`r-${i}`} style={{ marginBottom: 4 }}>
                                {r}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}

                    {report.risk_assessment_methodology && (
                      <div className="summary-glass" style={{ marginBottom: 14 }}>
                        <span className="kicker">ISO/IEC 27005:2022 METODOLOJİSİ</span>
                        <p>{report.risk_assessment_methodology}</p>
                      </div>
                    )}

                    {report.detected_stack && report.detected_stack.length > 0 && (
                      <div className="summary-glass" style={{ marginBottom: 18 }}>
                        <span className="kicker">TESPİT EDİLEN TEKNOLOJİ YIĞINI</span>
                        <p>{report.detected_stack.join(" · ")}</p>
                      </div>
                    )}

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

                    <h3 className="pane-heading" style={{ marginTop: 22 }}>
                      8 Analiz Aşaması ve Ham Çıktılar
                    </h3>
                    <div className="infra-grid">
                      {report.engines.map((engine) => {
                        const msg =
                          ENGINE_STATUS_DESC[engine.status] ??
                          `Durum: ${ENGINE_STATUS_TR[engine.status]}`;
                        return (
                          <div className="infra-card" key={engine.tool_name}>
                            <div className="infra-top">
                              <strong>
                                {ENGINE_TITLES[engine.tool_name] ?? "Güvenlik Analizi"}
                              </strong>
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
              </div>
            </div>
          </section>
        )}
      </div>
    </main>
  );
}