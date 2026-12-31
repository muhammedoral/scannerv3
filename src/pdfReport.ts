export type SectorProfile = "general" | "finance" | "privacy" | "cloud";
export type AssetCriticality = "standard" | "high" | "critical";
export type PiiRole = "none" | "controller" | "processor" | "both";
export type IsoRiskLevel =
  | "Çok Yüksek"
  | "Yüksek"
  | "Orta"
  | "Düşük"
  | "Çok Düşük";

export const ISO_RISK_LEVELS: IsoRiskLevel[] = [
  "Çok Yüksek",
  "Yüksek",
  "Orta",
  "Düşük",
  "Çok Düşük",
];

export type SoAEntry = {
  control_id: string;
  control_name: string;
  status: string;
  justification: string;
};

export type PdfReportFinding = {
  title: string;
  severity?: string;
  owasp_category: string;
  source_tool: string;
  location: string;
  threat_scenario: string;
  impact: string;
  risk_likelihood: string;
  confidentiality_impact: string;
  integrity_impact: string;
  availability_impact: string;
  risk_treatment: string;
  description: string;
  short_term_actions: string[];
  long_term_actions: string[];
  remediation_code: string;
  is_informational?: boolean;
  iso_likelihood_5?: number;
  iso_consequence_5?: number;
  iso_likelihood_label?: string;
  iso_consequence_label?: string;
  iso_risk_score_25?: number;
  iso_matrix_level?: IsoRiskLevel | string;
  iso_acceptance_decision?: string;
  iso_acceptance_color?: "green" | "amber" | "red";
  residual_likelihood_5?: number;
  residual_consequence_5?: number;
  residual_risk_score_25?: number;
  residual_matrix_level?: IsoRiskLevel | string;
  residual_acceptance_decision?: string;
  residual_acceptance_color?: "green" | "amber" | "red";
  iso_controls?: string[];
  sector_controls?: string[];
  pii_principal_impact?: string | null;
  info_exposure_tier?: string | null;
  info_exposure_scale_5?: number;
  info_penalty?: number;
  auto_patchable?: boolean;
  patch_rule_id?: string | null;
  patch_scope_note?: string | null;
};

export type PdfReportData = {
  scan_id: string;
  target_url: string;
  sector_profile?: SectorProfile;
  sector_profile_label?: string;
  applied_standards?: string[];
  risk_appetite?: string;
  risk_owner?: string;
  asset_criticality?: AssetCriticality;
  asset_criticality_label?: string;
  pii_role?: PiiRole;
  pii_role_label?: string;
  existing_controls_notes?: string[];
  checked_at: string;
  checked_ip: string | null;
  http_status: number | null;
  tls: {
    valid: boolean;
    issuer?: string | null;
    days_remaining?: number | null;
  };
  security_headers: {
    name: string;
    description: string;
    present: boolean;
    value: string | null;
  }[];
  engines: {
    tool_name: string;
    status: "completed" | "partial" | "failed" | "timed_out";
    findings: unknown[];
    raw_summary: Record<string, unknown>;
  }[];
  iso_risk_score_25?: number;
  iso_max_likelihood_5?: number;
  iso_max_consequence_5?: number;
  iso_matrix_level?: IsoRiskLevel | string;
  iso_acceptance_color?: "green" | "amber" | "red";
  iso_acceptance_decision?: string;
  residual_iso_risk_score_25?: number;
  residual_iso_matrix_level?: IsoRiskLevel | string;
  residual_iso_acceptance_color?: "green" | "amber" | "red";
  residual_iso_acceptance_decision?: string;
  iso_27005_risk_level?: string | null;
  info_iso_risk_score_25?: number;
  info_iso_max_likelihood_5?: number;
  info_iso_max_consequence_5?: number;
  info_iso_matrix_level?: IsoRiskLevel | string;
  info_iso_acceptance_color?: "green" | "amber" | "red";
  info_iso_acceptance_decision?: string;
  info_exposure_scale_5?: number;
  info_exposure_level?: string | null;
  actionable_findings_count?: number;
  info_findings_count?: number;
  auto_patchable_count?: number;
  risk_assessment_methodology?: string;
  soa_entries?: SoAEntry[];
  scope_boundaries?: string[];
  future_roadmap?: string[];
  iso_matrix_summary?: {
    matrix_grid?: number[][];
    residual_matrix_grid?: number[][];
    matrix_counts?: Record<string, number>;
    acceptance_counts?: Record<string, number>;
    info_matrix_grid?: number[][];
    info_matrix_counts?: Record<string, number>;
    info_tier_counts?: Record<string, number>;
  };
  executive_summary: string | null;
  finding_locations_summary: string | null;
  findings: PdfReportFinding[];
  owasp_distribution?: Record<string, number>;
};

const ISO_LEVEL_META: Record<
  IsoRiskLevel,
  { color: string; bg: string; text: string }
> = {
  "Çok Yüksek": { color: "#dc2626", bg: "#fee2e2", text: "#991b1b" },
  Yüksek: { color: "#ea580c", bg: "#ffedd5", text: "#9a3412" },
  Orta: { color: "#d97706", bg: "#fef3c7", text: "#92400e" },
  Düşük: { color: "#16a34a", bg: "#dcfce7", text: "#166534" },
  "Çok Düşük": { color: "#059669", bg: "#ecfdf5", text: "#065f46" },
};

const ACCEPTANCE_META: Record<
  "green" | "amber" | "red",
  { label: string; bg: string; text: string; border: string }
> = {
  green: { label: "Kabul Edilebilir", bg: "#dcfce7", text: "#166534", border: "#86efac" },
  amber: { label: "Kontrol Altında", bg: "#fef3c7", text: "#92400e", border: "#fcd34d" },
  red: { label: "Kabul Edilemez", bg: "#fee2e2", text: "#991b1b", border: "#fca5a5" },
};

const SOA_STATUS_META: Record<string, { bg: string; text: string }> = {
  Uygun: { bg: "#dcfce7", text: "#166534" },
  Kısmi: { bg: "#fef3c7", text: "#92400e" },
  Eksik: { bg: "#fee2e2", text: "#991b1b" },
  "Kapsam Dışı": { bg: "#f1f5f9", text: "#475569" },
};

const STAGE_TITLES: Record<string, string> = {
  zap: "Web Uygulama ve Sayfa Keşfi",
  wapiti: "Form ve Parametre Zafiyet Analizi",
  nuclei: "Şablon ve Güncel CVE Analizi",
  nikto: "Sunucu ve Dizin Yapılandırma Kontrolü",
  fuzz: "Gizli Yol ve Kaynak Keşfi",
  active_web: "OWASP Top 10, Çerez, Hız Sınırı ve SRI Kontrolü",
  sslyze: "TLS/SSL ve Sertifika Analizi",
  nmap: "Açık Portlar ve Servis Sürüm Analizi",
};

const ENGINE_STATUS_LABEL: Record<string, { label: string; bg: string; color: string }> = {
  completed: { label: "Tamamlandı", bg: "#dcfce7", color: "#166534" },
  partial: { label: "Kısmi", bg: "#fef3c7", color: "#92400e" },
  failed: { label: "Başarısız", bg: "#fee2e2", color: "#991b1b" },
  timed_out: { label: "Zaman Aşımı", bg: "#fee2e2", color: "#991b1b" },
};

// ISO/IEC 27005:2022 Ek A Tablo A.3 (Olasılık 1..5 × Sonuç / Etki 1..5)
const TABLE_A3: Record<number, Record<number, IsoRiskLevel>> = {
  1: { 1: "Çok Düşük", 2: "Çok Düşük", 3: "Düşük", 4: "Düşük", 5: "Düşük" },
  2: { 1: "Çok Düşük", 2: "Düşük", 3: "Düşük", 4: "Orta", 5: "Orta" },
  3: { 1: "Düşük", 2: "Düşük", 3: "Orta", 4: "Yüksek", 5: "Yüksek" },
  4: { 1: "Düşük", 2: "Orta", 3: "Yüksek", 4: "Yüksek", 5: "Çok Yüksek" },
  5: { 1: "Orta", 2: "Yüksek", 3: "Yüksek", 4: "Çok Yüksek", 5: "Çok Yüksek" },
};

const MATRIX_CELL_COLORS: Record<IsoRiskLevel, { bg: string; text: string }> = {
  "Çok Düşük": { bg: "#ecfdf5", text: "#065f46" },
  Düşük: { bg: "#dcfce7", text: "#166534" },
  Orta: { bg: "#fef3c7", text: "#92400e" },
  Yüksek: { bg: "#ffedd5", text: "#9a3412" },
  "Çok Yüksek": { bg: "#fee2e2", text: "#991b1b" },
};

function esc(value: string | number | null | undefined): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isInfoFinding(f: PdfReportFinding): boolean {
  return Boolean(f.is_informational) || f.severity === "info";
}

function resolveIsoLevel(f: PdfReportFinding): IsoRiskLevel {
  if (f.iso_matrix_level && f.iso_matrix_level in ISO_LEVEL_META) {
    return f.iso_matrix_level as IsoRiskLevel;
  }
  const l = Math.max(1, Math.min(5, f.iso_likelihood_5 ?? 2));
  const c = Math.max(1, Math.min(5, f.iso_consequence_5 ?? 2));
  return TABLE_A3[l][c];
}

function computeIsoLevelDist(report: PdfReportData): Record<IsoRiskLevel, number> {
  const counts: Record<IsoRiskLevel, number> = {
    "Çok Yüksek": 0,
    Yüksek: 0,
    Orta: 0,
    Düşük: 0,
    "Çok Düşük": 0,
  };
  const fromSummary = report.iso_matrix_summary?.matrix_counts;
  if (fromSummary) {
    for (const lvl of ISO_RISK_LEVELS) {
      counts[lvl] = Number(fromSummary[lvl] ?? 0);
    }
    return counts;
  }
  for (const f of report.findings) {
    if (isInfoFinding(f)) continue;
    counts[resolveIsoLevel(f)] += 1;
  }
  return counts;
}

function computeOwaspDist(report: PdfReportData): [string, number][] {
  const source =
    report.owasp_distribution && Object.keys(report.owasp_distribution).length > 0
      ? report.owasp_distribution
      : report.findings.reduce<Record<string, number>>((acc, f) => {
          if (isInfoFinding(f)) return acc;
          const k = f.owasp_category || "N/A";
          acc[k] = (acc[k] ?? 0) + 1;
          return acc;
        }, {});
  return Object.entries(source).sort((a, b) => b[1] - a[1]);
}

function getMatrixGrid(report: PdfReportData): number[][] {
  const existing = report.iso_matrix_summary?.matrix_grid;
  if (Array.isArray(existing) && existing.length === 5) {
    return existing;
  }
  const grid = Array.from({ length: 5 }, () => [0, 0, 0, 0, 0]);
  for (const f of report.findings) {
    if (isInfoFinding(f)) continue;
    const l = Math.max(1, Math.min(5, f.iso_likelihood_5 ?? 2));
    const c = Math.max(1, Math.min(5, f.iso_consequence_5 ?? 2));
    grid[l - 1][c - 1] += 1;
  }
  return grid;
}

function createBlock(html: string, keepWithNext = false): HTMLDivElement {
  const div = document.createElement("div");
  div.style.cssText = "width:100%;box-sizing:border-box;margin:0 0 10px 0;";
  if (keepWithNext) {
    div.dataset.keepWithNext = "1";
  }
  div.innerHTML = html;
  return div;
}

function buildIsoMatrixTableHtml(grid: number[][]): string {
  const rowsHtml = [5, 4, 3, 2, 1]
    .map((l) => {
      const cells = [1, 2, 3, 4, 5]
        .map((c) => {
          const level = TABLE_A3[l][c];
          const count = grid[l - 1]?.[c - 1] ?? 0;
          const colors = MATRIX_CELL_COLORS[level];
          const border = count > 0 ? "2px solid #0f172a" : "1px solid #cbd5e1";
          return `
            <td style="width:18%;height:26px;text-align:center;vertical-align:middle;background:${colors.bg};color:${colors.text};border:${border};font-size:10px;font-weight:${count > 0 ? "800" : "500"};">
              ${count > 0 ? `${count}` : `<span style="opacity:0.45;">${l * c}</span>`}
            </td>`;
        })
        .join("");
      return `
        <tr>
          <td style="width:10%;text-align:center;font-size:9px;font-weight:700;color:#475569;background:#f8fafc;border:1px solid #cbd5e1;">O${l}</td>
          ${cells}
        </tr>`;
    })
    .join("");

  return `
    <table style="width:100%;border-collapse:collapse;table-layout:fixed;">
      <thead>
        <tr>
          <th style="width:10%;font-size:8.3px;color:#64748b;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">O\\E</th>
          <th style="font-size:8.3px;color:#475569;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">E1</th>
          <th style="font-size:8.3px;color:#475569;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">E2</th>
          <th style="font-size:8.3px;color:#475569;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">E3</th>
          <th style="font-size:8.3px;color:#475569;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">E4</th>
          <th style="font-size:8.3px;color:#475569;background:#f1f5f9;border:1px solid #cbd5e1;padding:3px 0;">E5</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table>
    <div style="font-size:8.2px;color:#64748b;margin-top:4px;line-height:1.35;">
      Dikey: <strong>Olasılık (O1–O5, Tablo A.2)</strong> · Yatay: <strong>Sonuç / Etki (E1–E5, Tablo A.1)</strong>. Koyu çerçeve aktif zafiyet adedini gösterir.
    </div>
  `;
}

function renderActionableCardHtml(f: PdfReportFinding, index: number): string {
  const isoLevel = resolveIsoLevel(f);
  const lm = ISO_LEVEL_META[isoLevel];
  const accColor = f.iso_acceptance_color ?? "amber";
  const acc = ACCEPTANCE_META[accColor] ?? ACCEPTANCE_META.amber;
  const l5 = f.iso_likelihood_5 ?? 2;
  const c5 = f.iso_consequence_5 ?? 2;
  const score25 = f.iso_risk_score_25 ?? l5 * c5;

  const resL = f.residual_likelihood_5 ?? 1;
  const resC = f.residual_consequence_5 ?? Math.max(1, c5 - 1);
  const res25 = f.residual_risk_score_25 ?? resL * resC;
  const resLevel = f.residual_matrix_level ?? "Çok Düşük";

  const controls = [...(f.iso_controls ?? []), ...(f.sector_controls ?? [])];
  const shortList = (f.short_term_actions ?? [])
    .slice(0, 3)
    .map((a) => `<li style="margin-bottom:2px;">${esc(a)}</li>`)
    .join("");
  const longList = (f.long_term_actions ?? [])
    .slice(0, 3)
    .map((a) => `<li style="margin-bottom:2px;">${esc(a)}</li>`)
    .join("");
  const patchCode = (f.remediation_code || "").trim().slice(0, 620);

  return `
    <div style="border:1px solid #cbd5e1;border-left:4px solid ${lm.color};border-radius:8px;background:#ffffff;padding:10px 12px;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
        <div style="flex:1;min-width:0;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span style="padding:2px 6px;border-radius:4px;background:${lm.bg};color:${lm.text};font-size:8.6px;font-weight:800;text-transform:uppercase;">${esc(isoLevel)}</span>
            <span style="font-size:11.8px;font-weight:700;color:#0f172a;">#${index + 1} ${esc(f.title)}</span>
          </div>
          <div style="font-size:9.3px;color:#475569;margin-top:3px;font-family:ui-monospace,Consolas,monospace;word-break:break-word;">
            ${esc(f.owasp_category)} · ${esc(f.location)}
          </div>
        </div>
        <div style="text-align:right;flex-shrink:0;">
          <div style="font-size:10.5px;font-weight:800;color:#0f172a;">
            Mevcut: ${score25}/25 (O${l5}×E${c5}) → Artık: ${res25}/25 (${esc(resLevel)})
          </div>
          <span style="display:inline-block;margin-top:3px;padding:2px 6px;border-radius:4px;border:1px solid ${acc.border};background:${acc.bg};color:${acc.text};font-size:8.4px;font-weight:700;">
            ${esc(f.iso_acceptance_decision ?? acc.label)}
          </span>
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;">
        ${controls
          .map(
            (ctrl) =>
              `<span style="border:1px solid #bae6fd;background:#f0f9ff;color:#0369a1;border-radius:4px;padding:1.5px 6px;font-size:8.5px;font-weight:700;">${esc(ctrl)}</span>`,
          )
          .join("")}
        <span style="border:1px solid ${f.auto_patchable ? "#86efac" : "#cbd5e1"};background:${f.auto_patchable ? "#dcfce7" : "#f8fafc"};color:${f.auto_patchable ? "#166534" : "#475569"};border-radius:4px;padding:1.5px 6px;font-size:8.5px;font-weight:700;">
          ${f.auto_patchable ? "Basit 1-Satır Yama Kapsamında (ISO 27002)" : "Kapsam Sınırı — Manuel Geliştirici Müdahalesi"}
        </span>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;padding:5px 8px;border-radius:6px;background:#f8fafc;border:1px solid #e2e8f0;font-size:9.1px;color:#334155;">
        <span>Olasılık: <strong>${esc(f.iso_likelihood_label ?? `O${l5}`)}</strong></span>
        <span>·</span>
        <span>Sonuç / Etki: <strong>${esc(f.iso_consequence_label ?? `E${c5}`)}</strong></span>
        <span>·</span>
        <span>İşleme: <strong>${esc(f.risk_treatment)}</strong></span>
        <span>·</span>
        <span>CIA: <strong>G:${esc(f.confidentiality_impact)} / B:${esc(f.integrity_impact)} / E:${esc(f.availability_impact)}</strong></span>
      </div>

      ${
        f.pii_principal_impact
          ? `<div style="margin-top:5px;padding:4px 8px;border-radius:5px;background:#f5f3ff;border:1px solid #ddd6fe;font-size:9px;color:#5b21b6;">
               <strong>ISO/IEC 27701:2025 İlgili Kişi (PII Principal) Etkisi:</strong> ${esc(f.pii_principal_impact)}
             </div>`
          : ""
      }

      <div style="margin-top:6px;font-size:10px;line-height:1.45;color:#1e293b;">
        <div style="margin-bottom:2px;"><strong>Tehdit Senaryosu:</strong> ${esc(f.threat_scenario)}</div>
        <div style="margin-bottom:2px;"><strong>Sonuç / Etki:</strong> ${esc(f.impact)}</div>
        <div>${esc(f.description)}</div>
      </div>

      <div style="display:flex;gap:12px;margin-top:6px;">
        <div style="flex:1;">
          <div style="font-size:8.4px;font-weight:700;letter-spacing:0.6px;color:#475569;">KISA VADELİ AKSİYON (ISO 27002)</div>
          <ul style="margin:3px 0 0;padding-left:14px;font-size:9.4px;line-height:1.4;color:#334155;">${shortList}</ul>
        </div>
        <div style="flex:1;">
          <div style="font-size:8.4px;font-weight:700;letter-spacing:0.6px;color:#475569;">UZUN VADELİ AKSİYON</div>
          <ul style="margin:3px 0 0;padding-left:14px;font-size:9.4px;line-height:1.4;color:#334155;">${longList}</ul>
        </div>
      </div>

      ${
        patchCode
          ? `<div style="margin-top:6px;border-radius:6px;background:#0f172a;padding:6px 9px;">
              <div style="font-size:8px;font-weight:700;letter-spacing:0.8px;color:#94a3b8;margin-bottom:2px;">KARAR DESTEK ÇÖZÜM KODU</div>
              <pre style="margin:0;font-family:ui-monospace,Consolas,monospace;font-size:8.9px;line-height:1.38;color:#f8fafc;white-space:pre-wrap;word-break:break-word;">${esc(patchCode)}</pre>
            </div>`
          : ""
      }
    </div>
  `;
}

export async function exportBersezReportPdf(report: PdfReportData): Promise<void> {
  const isoDist = computeIsoLevelDist(report);
  const owaspEntries = computeOwaspDist(report);
  const maxOwasp = Math.max(1, ...owaspEntries.map(([, v]) => v));
  const formattedDate = new Date(report.checked_at).toLocaleString("tr-TR");

  const actionableFindings = report.findings.filter((f) => !isInfoFinding(f));
  const infoFindings = report.findings.filter((f) => isInfoFinding(f));
  const standards = report.applied_standards?.length
    ? report.applied_standards
    : ["ISO/IEC 27001:2022", "ISO/IEC 27002:2022", "ISO/IEC 27005:2022"];

  const grid = getMatrixGrid(report);
  const risk25 = report.iso_risk_score_25 ?? 0;
  const maxL = report.iso_max_likelihood_5 ?? 0;
  const maxC = report.iso_max_consequence_5 ?? 0;
  const matrixLevel = report.iso_matrix_level ?? "Çok Düşük";
  const accColor = report.iso_acceptance_color ?? "green";
  const acc = ACCEPTANCE_META[accColor] ?? ACCEPTANCE_META.green;

  const res25 = report.residual_iso_risk_score_25 ?? 0;
  const resLevel = report.residual_iso_matrix_level ?? "Çok Düşük";
  const resColor = report.residual_iso_acceptance_color ?? "green";
  const resAcc = ACCEPTANCE_META[resColor] ?? ACCEPTANCE_META.green;

  // 2. ISO 0–25 bilgi puanı (0/25 fallback korumalı)
  const topInfo = infoFindings.reduce<PdfReportFinding | null>((best, cur) => {
    const curScore =
      cur.iso_risk_score_25 ?? (cur.iso_likelihood_5 ?? 1) * (cur.iso_consequence_5 ?? 1);
    const bestScore = best
      ? (best.iso_risk_score_25 ?? (best.iso_likelihood_5 ?? 1) * (best.iso_consequence_5 ?? 1))
      : -1;
    return curScore > bestScore ? cur : best;
  }, null);

  const infoMaxL =
    report.info_iso_max_likelihood_5 && report.info_iso_max_likelihood_5 > 0
      ? report.info_iso_max_likelihood_5
      : (topInfo?.iso_likelihood_5 ?? 0);
  const infoMaxC =
    report.info_iso_max_consequence_5 && report.info_iso_max_consequence_5 > 0
      ? report.info_iso_max_consequence_5
      : (topInfo?.iso_consequence_5 ?? 0);
  const infoRisk25 =
    report.info_iso_risk_score_25 && report.info_iso_risk_score_25 > 0
      ? report.info_iso_risk_score_25
      : topInfo
        ? (topInfo.iso_risk_score_25 ?? infoMaxL * infoMaxC)
        : 0;
  const infoMatrixLevel =
    report.info_iso_risk_score_25 &&
    report.info_iso_risk_score_25 > 0 &&
    report.info_iso_matrix_level
      ? report.info_iso_matrix_level
      : topInfo
        ? resolveIsoLevel(topInfo)
        : "Çok Düşük";
  const infoPct = Math.min(100, Math.round((infoRisk25 / 25) * 100));

  const blocks: HTMLDivElement[] = [];

  // 1. Kurumsal Üst Başlık ve ISO Bağlam Künyesi
  blocks.push(
    createBlock(`
      <div style="border-left:5px solid #0f172a;padding:2px 0 2px 12px;display:flex;justify-content:space-between;align-items:flex-start;gap:12px;">
        <div style="min-width:0;flex:1;">
          <div style="font-size:8.8px;font-weight:800;letter-spacing:1.3px;color:#0284c7;text-transform:uppercase;">
            BERSEZ · ISO/IEC 27001 · 27002 · 27005:2022 GÜVENLİK DENETİM RAPORU
          </div>
          <div style="font-size:17.5px;font-weight:800;color:#0f172a;margin-top:2px;word-break:break-all;">
            ${esc(report.target_url)}
          </div>
          <div style="font-size:9.5px;color:#475569;margin-top:2px;font-family:ui-monospace,Consolas,monospace;">
            ${esc(formattedDate)}${report.checked_ip ? ` · IP ${esc(report.checked_ip)}` : ""}${report.http_status ? ` · HTTP ${esc(report.http_status)}` : ""} · TLS: ${report.tls.valid ? "Geçerli" : "Hatalı"}
          </div>
        </div>
        <div style="text-align:right;flex-shrink:0;font-family:ui-monospace,Consolas,monospace;font-size:9.3px;color:#64748b;">
          Rapor ID<br/><strong style="color:#0f172a;font-size:10.5px;">${esc(report.scan_id.slice(0, 12))}</strong>
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:7px;padding:6px 9px;border-radius:6px;background:#f8fafc;border:1px solid #cbd5e1;font-size:9.2px;color:#334155;">
        <span><strong>Profil:</strong> ${esc(report.sector_profile_label ?? "Genel")}</span>
        <span>·</span>
        <span><strong>Risk Sahibi (ISO 27001 6.1.2):</strong> ${esc(report.risk_owner ?? "Sistem Yöneticisi")}</span>
        <span>·</span>
        <span><strong>Varlık Kritikliği:</strong> ${esc(report.asset_criticality_label ?? "Standart İş Varlığı")}</span>
        ${
          report.pii_role && report.pii_role !== "none"
            ? `<span>·</span><span><strong>ISO 27701 Rolü:</strong> ${esc(report.pii_role_label ?? report.pii_role)}</span>`
            : ""
        }
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;padding-bottom:7px;border-bottom:1.5px solid #cbd5e1;">
        ${standards
          .map(
            (st) =>
              `<span style="padding:2px 6px;border-radius:4px;background:#f1f5f9;border:1px solid #cbd5e1;color:#334155;font-size:8.4px;font-weight:700;">${esc(st)}</span>`,
          )
          .join("")}
      </div>
    `),
  );

  // 2. ISO/IEC 27005:2022 5×5 Risk Matrisi + Mevcut / Artık Risk + Ayrı 2. ISO 0–25 Bilgi Puanı
  blocks.push(
    createBlock(`
      <div style="display:flex;gap:12px;align-items:stretch;">
        <div style="flex:1.1;border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;padding:9px 11px;">
          <div style="font-size:10.3px;font-weight:800;color:#0f172a;margin-bottom:6px;">
            ISO/IEC 27005:2022 — 5×5 Risk Matrisi (Tablo A.3)
          </div>
          ${buildIsoMatrixTableHtml(grid)}
        </div>

        <div style="flex:1.05;display:flex;flex-direction:column;gap:7px;">
          <div style="border:1px solid ${acc.border};border-radius:8px;background:${acc.bg};padding:8px 11px;">
            <div style="font-size:8.2px;font-weight:800;letter-spacing:0.7px;color:${acc.text};">
              MEVCUT RİSK DÜZEYİ (OLASILIK × SONUÇ / ETKİ)
            </div>
            <div style="display:flex;align-items:baseline;justify-content:space-between;margin-top:3px;">
              <span style="font-size:18px;font-weight:800;color:#0f172a;">${risk25} / 25</span>
              <span style="font-size:10.5px;font-weight:700;color:${acc.text};">
                ${esc(matrixLevel)}${maxL > 0 ? ` (O${maxL}×E${maxC})` : ""}
              </span>
            </div>
            <div style="font-size:9.5px;font-weight:700;color:${acc.text};margin-top:3px;">
              Kabul Kararı (Tablo A.6): ${esc(report.iso_acceptance_decision ?? acc.label)}
            </div>
          </div>

          <div style="border:1px solid ${resAcc.border};border-radius:8px;background:#ffffff;padding:7px 11px;">
            <div style="font-size:8.1px;font-weight:800;letter-spacing:0.7px;color:#475569;">
              KONTROL / YAMA SONRASI ARTIK RİSK (ISO 27005 MD. 8.6.3)
            </div>
            <div style="display:flex;align-items:baseline;justify-content:space-between;margin-top:2px;">
              <span style="font-size:13.5px;font-weight:800;color:#0f172a;">${risk25}/25 → ${res25}/25 (${esc(resLevel)})</span>
              <span style="padding:1.5px 6px;border-radius:4px;background:${resAcc.bg};color:${resAcc.text};font-size:8.4px;font-weight:700;">
                ${esc(resAcc.label)}
              </span>
            </div>
          </div>

          <div style="border:1px solid #bae6fd;border-radius:8px;background:#f0f9ff;padding:8px 11px;flex:1;">
            <div style="font-size:8.2px;font-weight:800;letter-spacing:0.7px;color:#0369a1;">
              BİLGİ &amp; MARUZİYET (2. ISO 0–25 ÖLÇEĞİ)
            </div>
            <div style="display:flex;align-items:baseline;justify-content:space-between;margin-top:2px;">
              <span style="font-size:16px;font-weight:800;color:#0f172a;">${infoRisk25} / 25</span>
              <span style="font-size:10.1px;font-weight:700;color:#0369a1;">
                ${esc(infoMatrixLevel)}${infoMaxL > 0 ? ` (O${infoMaxL}×E${infoMaxC})` : ""} · ${infoFindings.length} kayıt
              </span>
            </div>
            <div style="height:7px;background:#e2e8f0;border-radius:4px;overflow:hidden;margin-top:5px;">
              <div style="height:100%;width:${infoPct}%;background:#0284c7;"></div>
            </div>
          </div>
        </div>
      </div>
    `),
  );

  // 3. Yönetici Özeti + Mevcut Kontroller + Metodoloji
  const existingNotesHtml =
    report.existing_controls_notes && report.existing_controls_notes.length > 0
      ? `<div style="margin-top:5px;font-size:9px;color:#334155;">
           <strong>Mevcut Kontrol Kalibrasyonu (ISO 27005 Md. 7.3.2–7.3.3):</strong> ${esc(report.existing_controls_notes.join(" · "))}
         </div>`
      : "";

  if (report.executive_summary || report.risk_assessment_methodology) {
    blocks.push(
      createBlock(`
        <div style="border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;padding:9px 12px;">
          ${
            report.executive_summary
              ? `<div style="font-size:8.8px;font-weight:800;letter-spacing:0.8px;color:#475569;margin-bottom:3px;">YÖNETİCİ ÖZETİ</div>
                 <div style="font-size:10.2px;line-height:1.5;color:#1e293b;margin-bottom:6px;">${esc(report.executive_summary)}</div>`
              : ""
          }
          ${
            report.risk_assessment_methodology
              ? `<div style="border-top:1px solid #e2e8f0;padding-top:5px;font-size:9.1px;line-height:1.42;color:#475569;">
                   <strong style="color:#0f172a;">ISO/IEC 27005:2022 Metodolojisi:</strong> ${esc(report.risk_assessment_methodology)}
                 </div>`
              : ""
          }
          ${existingNotesHtml}
        </div>
      `),
    );
  }

  // 4. Saf ISO/IEC 27005 Risk Düzeyi & OWASP Dağılımı
  const maxIsoCount = Math.max(1, ...ISO_RISK_LEVELS.map((lvl) => isoDist[lvl] ?? 0));
  const isoBars = ISO_RISK_LEVELS.map((lvl) => {
    const val = isoDist[lvl] ?? 0;
    const pct = val > 0 ? Math.max(10, Math.round((val / maxIsoCount) * 100)) : 0;
    return `
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:5px;font-size:9.5px;">
        <span style="width:68px;color:#334155;font-weight:600;">${esc(lvl)}</span>
        <div style="flex:1;height:6.5px;background:#e2e8f0;border-radius:4px;overflow:hidden;">
          <div style="height:100%;width:${pct}%;background:${ISO_LEVEL_META[lvl].color};"></div>
        </div>
        <strong style="width:18px;text-align:right;color:#0f172a;">${val}</strong>
      </div>`;
  }).join("");

  const owaspBars =
    owaspEntries.length > 0
      ? owaspEntries
          .slice(0, 5)
          .map(
            ([cat, count]) => `
            <div style="margin-bottom:5px;">
              <div style="display:flex;justify-content:space-between;font-size:9.2px;color:#1e293b;margin-bottom:2px;gap:6px;">
                <span style="word-break:break-word;">${esc(cat)}</span>
                <strong style="flex-shrink:0;">${count}</strong>
              </div>
              <div style="height:5.5px;background:#e2e8f0;border-radius:4px;overflow:hidden;">
                <div style="height:100%;width:${Math.max(10, Math.round((count / maxOwasp) * 100))}%;background:#0284c7;"></div>
              </div>
            </div>`,
          )
          .join("")
      : `<div style="font-size:9.5px;color:#64748b;">Aktif zafiyetlerde OWASP dağılım verisi yok.</div>`;

  blocks.push(
    createBlock(`
      <div style="display:flex;gap:12px;align-items:stretch;">
        <div style="flex:1;border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;padding:9px 11px;">
          <div style="font-size:10px;font-weight:800;color:#0f172a;margin-bottom:6px;">ISO/IEC 27005 Risk Düzeyi Dağılımı (${actionableFindings.length})</div>
          ${isoBars}
        </div>
        <div style="flex:1;border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;padding:9px 11px;">
          <div style="font-size:10px;font-weight:800;color:#0f172a;margin-bottom:6px;">OWASP Top 10 (2021) Dağılımı</div>
          ${owaspBars}
        </div>
      </div>
    `),
  );

  // 5. Bölüm 1: Zafiyet Bulguları (keepWithNext = true -> başlık sayfa sonunda yalnız kalmaz)
  blocks.push(
    createBlock(
      `
      <div style="border-bottom:2px solid #0f172a;padding-bottom:4px;margin-top:4px;">
        <div style="font-size:12.5px;font-weight:800;color:#0f172a;">
          1. Zafiyet Bulguları — ISO/IEC 27005 Risk Değerlendirmesi (${actionableFindings.length})
        </div>
        ${
          report.finding_locations_summary
            ? `<div style="font-size:9.5px;color:#475569;margin-top:2px;">${esc(report.finding_locations_summary)}</div>`
            : ""
        }
      </div>
    `,
      true,
    ),
  );

  if (actionableFindings.length === 0) {
    blocks.push(
      createBlock(`
        <div style="border:1px solid #86efac;border-radius:8px;background:#f0fdf4;padding:9px 12px;font-size:10px;color:#166534;">
          Bu taramada eylem gerektiren aktif zafiyet tespit edilmemiştir.
        </div>
      `),
    );
  } else {
    actionableFindings.forEach((f, idx) => {
      blocks.push(createBlock(renderActionableCardHtml(f, idx)));
    });
  }

  // 6. Bölüm 2: Bilgilendirme & Saldırı Yüzeyi Sıralaması (keepWithNext = true -> tablosundan kopmaz)
  blocks.push(
    createBlock(
      `
      <div style="border-bottom:2px solid #0284c7;padding-bottom:4px;margin-top:4px;">
        <div style="font-size:12.5px;font-weight:800;color:#0369a1;">
          2. Bilgilendirme &amp; Saldırı Yüzeyi Sıralaması (${infoFindings.length}) — En Yüksek: ${infoRisk25}/25 (${esc(infoMatrixLevel)})
        </div>
      </div>
    `,
      true,
    ),
  );

  if (infoFindings.length === 0) {
    blocks.push(
      createBlock(`
        <div style="border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;padding:9px 12px;font-size:10px;color:#475569;">
          Bilgilendirme veya maruziyet kaydı bulunmamaktadır.
        </div>
      `),
    );
  } else {
    const infoRows = infoFindings
      .map((f, idx) => {
        const l5 = f.iso_likelihood_5 ?? 1;
        const c5 = f.iso_consequence_5 ?? 1;
        const score25 = f.iso_risk_score_25 ?? l5 * c5;
        const lvl = resolveIsoLevel(f);
        const lm = ISO_LEVEL_META[lvl];
        const controls =
          [...(f.iso_controls ?? []), ...(f.sector_controls ?? [])].join(", ") || "ISO 27002 A.8.9";
        const action = f.short_term_actions?.[0] || f.description;
        return `
          <tr style="background:${idx % 2 === 1 ? "#f8fafc" : "#ffffff"};">
            <td style="padding:5px 6px;border:1px solid #e2e8f0;font-size:9px;font-weight:700;color:#0f172a;vertical-align:top;">
              #${idx + 1} ${esc(f.title)}
              <div style="font-size:8.2px;font-weight:400;color:#64748b;margin-top:1px;font-family:ui-monospace,Consolas,monospace;">${esc(f.location)}</div>
            </td>
            <td style="padding:5px 6px;border:1px solid #e2e8f0;text-align:center;vertical-align:top;width:96px;">
              <span style="display:inline-block;padding:1.5px 5px;border-radius:4px;background:${lm.bg};color:${lm.text};font-size:8.2px;font-weight:800;">
                ${score25}/25 · ${esc(lvl)}
              </span>
              <div style="font-size:7.8px;color:#64748b;margin-top:1px;">O${l5}×E${c5}</div>
            </td>
            <td style="padding:5px 6px;border:1px solid #e2e8f0;font-size:8.4px;color:#0369a1;font-weight:600;vertical-align:top;width:110px;">
              ${esc(controls)}
            </td>
            <td style="padding:5px 6px;border:1px solid #e2e8f0;font-size:8.8px;color:#334155;line-height:1.38;vertical-align:top;">
              ${esc(action)}
            </td>
          </tr>`;
      })
      .join("");

    blocks.push(
      createBlock(`
        <table style="width:100%;border-collapse:collapse;">
          <thead>
            <tr style="background:#0f172a;color:#ffffff;">
              <th style="padding:5px 6px;text-align:left;font-size:8.8px;border:1px solid #0f172a;">Bulgu ve Konum</th>
              <th style="padding:5px 6px;text-align:center;font-size:8.8px;border:1px solid #0f172a;width:96px;">ISO Puan (0–25)</th>
              <th style="padding:5px 6px;text-align:left;font-size:8.8px;border:1px solid #0f172a;width:110px;">ISO Kontrolleri</th>
              <th style="padding:5px 6px;text-align:left;font-size:8.8px;border:1px solid #0f172a;">Önerilen Sıkılaştırma</th>
            </tr>
          </thead>
          <tbody>${infoRows}</tbody>
        </table>
      `),
    );
  }

  // 7. Bölüm 3: ISO/IEC 27001:2022 Ek A — Uygulanabilirlik Bildirgesi (SoA)
  if (report.soa_entries && report.soa_entries.length > 0) {
    const soaRows = report.soa_entries
      .map((entry, idx) => {
        const st = SOA_STATUS_META[entry.status] ?? { bg: "#f1f5f9", text: "#334155" };
        return `
          <tr style="background:${idx % 2 === 1 ? "#f8fafc" : "#ffffff"};">
            <td style="padding:4.5px 6px;border:1px solid #e2e8f0;font-size:8.6px;font-weight:700;color:#0f172a;width:118px;vertical-align:top;">${esc(entry.control_id)}</td>
            <td style="padding:4.5px 6px;border:1px solid #e2e8f0;font-size:8.6px;font-weight:600;color:#1e293b;width:145px;vertical-align:top;">${esc(entry.control_name)}</td>
            <td style="padding:4.5px 6px;border:1px solid #e2e8f0;text-align:center;width:68px;vertical-align:top;">
              <span style="display:inline-block;padding:1.5px 5px;border-radius:4px;background:${st.bg};color:${st.text};font-size:8.2px;font-weight:800;">${esc(entry.status)}</span>
            </td>
            <td style="padding:4.5px 6px;border:1px solid #e2e8f0;font-size:8.5px;color:#334155;line-height:1.35;vertical-align:top;">${esc(entry.justification)}</td>
          </tr>`;
      })
      .join("");

    blocks.push(
      createBlock(`
        <div style="border-bottom:2px solid #0f172a;padding-bottom:4px;margin-bottom:7px;font-size:12.5px;font-weight:800;color:#0f172a;">
          3. ISO/IEC 27001:2022 Ek A — Uygulanabilirlik Bildirgesi (SoA)
        </div>
        <table style="width:100%;border-collapse:collapse;">
          <thead>
            <tr style="background:#0f172a;color:#ffffff;">
              <th style="padding:5px 6px;text-align:left;font-size:8.6px;border:1px solid #0f172a;">Kontrol Kodu</th>
              <th style="padding:5px 6px;text-align:left;font-size:8.6px;border:1px solid #0f172a;">Kontrol Başlığı</th>
              <th style="padding:5px 6px;text-align:center;font-size:8.6px;border:1px solid #0f172a;">Durum</th>
              <th style="padding:5px 6px;text-align:left;font-size:8.6px;border:1px solid #0f172a;">Kanıt / Hariç Tutma Gerekçesi</th>
            </tr>
          </thead>
          <tbody>${soaRows}</tbody>
        </table>
      `),
    );
  }

  // 8. Bölüm 4: HTTP Başlıkları ve 8 Analiz Aşaması
  const headerRows = report.security_headers
    .map((h) => {
      const ok = h.present;
      return `
        <tr>
          <td style="padding:4px 6px;border:1px solid #e2e8f0;font-size:8.8px;font-weight:700;color:#0f172a;">${esc(h.name)}</td>
          <td style="padding:4px 6px;border:1px solid #e2e8f0;text-align:center;width:54px;">
            <span style="padding:1.5px 5px;border-radius:4px;font-size:8.2px;font-weight:700;background:${ok ? "#dcfce7" : "#fee2e2"};color:${ok ? "#166534" : "#991b1b"};">
              ${report.http_status === null ? "?" : ok ? "Aktif" : "Eksik"}
            </span>
          </td>
        </tr>`;
    })
    .join("");

  const stageRows = report.engines
    .map((eng) => {
      const st = ENGINE_STATUS_LABEL[eng.status] ?? {
        label: eng.status,
        bg: "#f1f5f9",
        color: "#334155",
      };
      return `
        <tr>
          <td style="padding:4px 6px;border:1px solid #e2e8f0;font-size:8.8px;color:#0f172a;">${esc(STAGE_TITLES[eng.tool_name] ?? "Güvenlik Analizi")}</td>
          <td style="padding:4px 6px;border:1px solid #e2e8f0;text-align:center;width:64px;">
            <span style="padding:1.5px 5px;border-radius:4px;font-size:8.1px;font-weight:700;background:${st.bg};color:${st.color};">${st.label}</span>
          </td>
          <td style="padding:4px 6px;border:1px solid #e2e8f0;text-align:right;font-size:8.8px;font-weight:700;color:#334155;width:32px;">${eng.findings.length}</td>
        </tr>`;
    })
    .join("");

  blocks.push(
    createBlock(`
      <div style="border-bottom:1.5px solid #cbd5e1;padding-bottom:4px;margin-bottom:7px;font-size:12px;font-weight:800;color:#0f172a;">
        4. HTTP Güvenlik Başlıkları ve 8 Analiz Aşaması Özeti
      </div>
      <div style="display:flex;gap:12px;align-items:flex-start;">
        <div style="flex:0.9;">
          <table style="width:100%;border-collapse:collapse;">
            <thead>
              <tr style="background:#f1f5f9;">
                <th style="padding:4.5px 6px;text-align:left;font-size:8.5px;color:#334155;border:1px solid #cbd5e1;">HTTP Başlığı</th>
                <th style="padding:4.5px 6px;text-align:center;font-size:8.5px;color:#334155;border:1px solid #cbd5e1;">Durum</th>
              </tr>
            </thead>
            <tbody>${headerRows}</tbody>
          </table>
        </div>
        <div style="flex:1.25;">
          <table style="width:100%;border-collapse:collapse;">
            <thead>
              <tr style="background:#f1f5f9;">
                <th style="padding:4.5px 6px;text-align:left;font-size:8.5px;color:#334155;border:1px solid #cbd5e1;">Analiz Aşaması</th>
                <th style="padding:4.5px 6px;text-align:center;font-size:8.5px;color:#334155;border:1px solid #cbd5e1;">Durum</th>
                <th style="padding:4.5px 6px;text-align:right;font-size:8.5px;color:#334155;border:1px solid #cbd5e1;">Ham</th>
              </tr>
            </thead>
            <tbody>${stageRows}</tbody>
          </table>
        </div>
      </div>
    `),
  );

  // 9. Gerçek Kapsam Sınırları vs. Mezuniyet Projesi (Faz 2) Yol Haritası
  const boundariesHtml = (report.scope_boundaries ?? [])
    .map((b) => `<li style="margin-bottom:2px;">${esc(b)}</li>`)
    .join("");
  const roadmapHtml = (report.future_roadmap ?? [])
    .map((r) => `<li style="margin-bottom:2px;">${esc(r)}</li>`)
    .join("");

  if (boundariesHtml || roadmapHtml) {
    blocks.push(
      createBlock(`
        <div style="display:flex;gap:10px;align-items:stretch;">
          <div style="flex:1;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;padding:8px 10px;">
            <div style="font-size:8.8px;font-weight:800;color:#0f172a;margin-bottom:4px;">GERÇEK KAPSAM SINIRLARI (MİMARİ / DOĞAL)</div>
            <ul style="margin:0;padding-left:14px;font-size:8.8px;line-height:1.4;color:#334155;">${boundariesHtml}</ul>
          </div>
          <div style="flex:1;border:1px solid #bae6fd;border-radius:8px;background:#f0f9ff;padding:8px 10px;">
            <div style="font-size:8.8px;font-weight:800;color:#0369a1;margin-bottom:4px;">MEZUNİYET PROJESİ (FAZ 2) YOL HARİTASI</div>
            <ul style="margin:0;padding-left:14px;font-size:8.8px;line-height:1.4;color:#1e293b;">${roadmapHtml}</ul>
          </div>
        </div>
      `),
    );
  }

  // 10. Alt Sorumluluk Notu
  blocks.push(
    createBlock(`
      <div style="font-size:8.8px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:6px;line-height:1.42;">
        Bu rapor yalnızca yetki sahibi olunan hedefler için ISO/IEC 27001, 27002 ve 27005:2022 standartları doğrultusunda karar destek amaçlı üretilmiştir.
        Artık risk değerleri önerilen kontrollerin eksiksiz uygulanması varsayımına dayanır; tüm yapılandırma değişiklikleri canlı ortama alınmadan önce test edilmelidir.
      </div>
    `),
  );

  const sandbox = document.createElement("div");
  sandbox.style.cssText =
    "position:fixed;left:-12000px;top:0;background:#ffffff;color:#0f172a;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;z-index:-1;";
  document.body.appendChild(sandbox);

  try {
    const probe = document.createElement("div");
    probe.style.cssText = "width:190mm;height:277mm;visibility:hidden;";
    sandbox.appendChild(probe);
    const probeRect = probe.getBoundingClientRect();
    const pageHeightPx = probeRect.height || 1046;
    const maxBodyHeightPx = pageHeightPx - 36;
    probe.remove();

    const measureHost = document.createElement("div");
    measureHost.style.cssText = "width:190mm;box-sizing:border-box;background:#ffffff;";
    sandbox.appendChild(measureHost);

    const heights: number[] = [];
    for (const block of blocks) {
      measureHost.appendChild(block);
      heights.push(Math.ceil(block.getBoundingClientRect().height) + 10);
    }

    const pages: HTMLDivElement[][] = [[]];
    let currentHeight = 0;

    for (let i = 0; i < blocks.length; i += 1) {
      const block = blocks[i];
      const blockHeight = heights[i];
      const keepNextHeight =
        block.dataset.keepWithNext === "1" && i + 1 < blocks.length
          ? Math.min(heights[i + 1], maxBodyHeightPx - blockHeight)
          : 0;

      if (
        currentHeight > 0 &&
        currentHeight + blockHeight + keepNextHeight > maxBodyHeightPx
      ) {
        pages.push([block]);
        currentHeight = blockHeight;
      } else {
        pages[pages.length - 1].push(block);
        currentHeight += blockHeight;
      }
    }

    measureHost.remove();

    const pdfRoot = document.createElement("div");
    pdfRoot.style.cssText =
      "width:190mm;margin:0;padding:0;background:#ffffff;color:#0f172a;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;";

    const totalPages = pages.length;
    pages.forEach((pageBlocks, idx) => {
      const isLast = idx === totalPages - 1;
      const pageDiv = document.createElement("div");
      pageDiv.style.cssText = `width:190mm;height:${isLast ? "276mm" : "277mm"};box-sizing:border-box;position:relative;overflow:hidden;background:#ffffff;padding:0 0 10mm 0;margin:0;`;

      for (const blk of pageBlocks) {
        pageDiv.appendChild(blk);
      }

      const footer = document.createElement("div");
      footer.style.cssText =
        "position:absolute;left:0;right:0;bottom:0;height:7.5mm;border-top:1px solid #cbd5e1;display:flex;align-items:center;justify-content:space-between;font-size:8.6px;color:#64748b;";
      footer.innerHTML = `
        <span>BERSEZ ISO/IEC 27001·27002·27005 Paneli · ${esc(report.target_url)}</span>
        <span>Sayfa ${idx + 1} / ${totalPages}</span>
      `;
      pageDiv.appendChild(footer);
      pdfRoot.appendChild(pageDiv);
    });

    sandbox.appendChild(pdfRoot);
    await new Promise((resolve) => window.setTimeout(resolve, 120));

    const { default: html2pdf } = await import("html2pdf.js");
    await html2pdf()
      .set({
        margin: [10, 10, 10, 10],
        filename: `bersez-iso-rapor-${report.scan_id.slice(0, 8)}.pdf`,
        image: { type: "jpeg", quality: 0.98 },
        html2canvas: {
          scale: 2,
          useCORS: true,
          backgroundColor: "#ffffff",
          scrollX: 0,
          scrollY: 0,
        },
        jsPDF: { unit: "mm", format: "a4", orientation: "portrait" },
        pagebreak: { mode: [] as string[] },
      })
      .from(pdfRoot)
      .save();
  } finally {
    sandbox.remove();
  }
}