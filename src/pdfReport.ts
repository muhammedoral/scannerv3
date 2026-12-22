type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

export type PdfReportData = {
  scan_id: string;
  target_url: string;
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
  security_score: number | null;
  iso_27005_risk_level?: string | null;
  executive_summary: string | null;
  finding_locations_summary: string | null;
  severity_distribution?: Record<Severity, number> | null;
  findings: {
    title: string;
    severity: Severity;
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
  }[];
  owasp_distribution?: Record<string, number>;
};

const SEVERITY_ORDER: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
];

const SEVERITY_META: Record<
  Severity,
  { label: string; color: string; bg: string; text: string }
> = {
  critical: { label: "Kritik", color: "#e11d48", bg: "#ffe4e6", text: "#9f1239" },
  high: { label: "Yüksek", color: "#ea580c", bg: "#ffedd5", text: "#9a3412" },
  medium: { label: "Orta", color: "#d97706", bg: "#fef3c7", text: "#92400e" },
  low: { label: "Düşük", color: "#059669", bg: "#d1fae5", text: "#065f46" },
  info: { label: "Bilgi", color: "#0284c7", bg: "#e0f2fe", text: "#075985" },
  unknown: { label: "Belirsiz", color: "#64748b", bg: "#f1f5f9", text: "#334155" },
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

const ENGINE_STATUS_META: Record<
  string,
  { label: string; bg: string; color: string; summary: string }
> = {
  completed: {
    label: "Tamamlandı",
    bg: "#dcfce7",
    color: "#166534",
    summary: "Analiz aşaması başarıyla tamamlandı.",
  },
  partial: {
    label: "Kısmi",
    bg: "#fef3c7",
    color: "#92400e",
    summary: "Analiz aşaması kısmi veriyle tamamlandı.",
  },
  failed: {
    label: "Başarısız",
    bg: "#ffe4e6",
    color: "#9f1239",
    summary: "Analiz aşaması tamamlanamadı; sonraki aşamalarla devam edildi.",
  },
  timed_out: {
    label: "Zaman Aşımı",
    bg: "#ffe4e6",
    color: "#9f1239",
    summary: "Analiz aşaması zaman aşımına uğradı; sonraki aşamalarla devam edildi.",
  },
};

function esc(value: string | number | null | undefined): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function computeSeverityDist(report: PdfReportData): Record<Severity, number> {
  if (report.severity_distribution) return report.severity_distribution;
  const dist: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    unknown: 0,
  };
  for (const f of report.findings) {
    dist[f.severity] = (dist[f.severity] ?? 0) + 1;
  }
  return dist;
}

function computeOwaspDist(report: PdfReportData): [string, number][] {
  const source =
    report.owasp_distribution && Object.keys(report.owasp_distribution).length > 0
      ? report.owasp_distribution
      : report.findings.reduce<Record<string, number>>((acc, f) => {
          const k = f.owasp_category || "Diğer";
          acc[k] = (acc[k] ?? 0) + 1;
          return acc;
        }, {});
  return Object.entries(source).sort((a, b) => b[1] - a[1]);
}

function buildScoreGaugeSvg(score: number | null): string {
  const val = score === null ? 0 : Math.max(0, Math.min(100, score));
  const r = 34;
  const c = 2 * Math.PI * r;
  const offset = c - (val / 100) * c;
  const stroke =
    score === null
      ? "#0284c7"
      : score >= 80
        ? "#059669"
        : score >= 50
          ? "#d97706"
          : "#e11d48";

  return `
    <svg width="84" height="84" viewBox="0 0 84 84" style="display:block;flex-shrink:0;">
      <circle cx="42" cy="42" r="${r}" fill="none" stroke="#e2e8f0" stroke-width="7"></circle>
      <circle cx="42" cy="42" r="${r}" fill="none" stroke="${stroke}" stroke-width="7"
        stroke-linecap="round"
        stroke-dasharray="${c.toFixed(2)}"
        stroke-dashoffset="${offset.toFixed(2)}"
        transform="rotate(-90 42 42)"></circle>
      <text x="42" y="42" text-anchor="middle" dominant-baseline="central"
        font-size="20" font-weight="700" fill="#0f172a" font-family="Inter,Segoe UI,sans-serif">${score ?? "—"}</text>
      <text x="42" y="59" text-anchor="middle"
        font-size="8" font-weight="600" letter-spacing="1" fill="#64748b" font-family="Inter,Segoe UI,sans-serif">SKOR</text>
    </svg>
  `;
}

function buildDonutSvg(dist: Record<Severity, number>): string {
  const total = SEVERITY_ORDER.reduce((sum, s) => sum + (dist[s] ?? 0), 0);
  const r = 42;
  const c = 2 * Math.PI * r;
  let offset = 0;

  const arcs =
    total === 0
      ? `<circle cx="56" cy="56" r="${r}" fill="none" stroke="#e2e8f0" stroke-width="14"></circle>`
      : SEVERITY_ORDER.filter((s) => dist[s] > 0)
          .map((s) => {
            const len = (dist[s] / total) * c;
            const dash = `${len.toFixed(2)} ${(c - len).toFixed(2)}`;
            const arc = `<circle cx="56" cy="56" r="${r}" fill="none" stroke="${SEVERITY_META[s].color}" stroke-width="14" stroke-dasharray="${dash}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 56 56)"></circle>`;
            offset += len;
            return arc;
          })
          .join("");

  return `
    <svg width="112" height="112" viewBox="0 0 112 112" style="display:block;flex-shrink:0;">
      ${arcs}
      <text x="56" y="53" text-anchor="middle" dominant-baseline="central"
        font-size="18" font-weight="700" fill="#0f172a" font-family="Inter,Segoe UI,sans-serif">${total}</text>
      <text x="56" y="70" text-anchor="middle"
        font-size="8" font-weight="600" letter-spacing="1" fill="#64748b" font-family="Inter,Segoe UI,sans-serif">BULGU</text>
    </svg>
  `;
}

function createBlock(html: string): HTMLDivElement {
  const div = document.createElement("div");
  div.style.cssText = "width:100%;box-sizing:border-box;margin:0 0 12px 0;";
  div.innerHTML = html;
  return div;
}

export async function exportBersezReportPdf(report: PdfReportData): Promise<void> {
  const dist = computeSeverityDist(report);
  const totalSeverity = SEVERITY_ORDER.reduce((s, k) => s + (dist[k] ?? 0), 0);
  const owaspEntries = computeOwaspDist(report);
  const maxOwasp = Math.max(1, ...owaspEntries.map(([, v]) => v));
  const formattedDate = new Date(report.checked_at).toLocaleString("tr-TR");

  const blocks: HTMLDivElement[] = [];

  // 1. Üst Başlık + Skor & Metrik Şeridi
  const spectrumHtml =
    totalSeverity > 0
      ? `<div style="display:flex;height:6px;border-radius:99px;overflow:hidden;gap:2px;margin-top:10px;">
          ${SEVERITY_ORDER.filter((s) => dist[s] > 0)
            .map(
              (s) =>
                `<span style="display:block;height:100%;width:${((dist[s] / totalSeverity) * 100).toFixed(2)}%;background:${SEVERITY_META[s].color};"></span>`,
            )
            .join("")}
        </div>`
      : "";

  blocks.push(
    createBlock(`
      <div style="border-bottom:2px solid #0f172a;padding-bottom:10px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:flex-end;gap:12px;">
        <div>
          <div style="font-size:10px;font-weight:700;letter-spacing:1.4px;color:#0284c7;text-transform:uppercase;">BERSEZ GÜVENLİK DENETİM RAPORU</div>
          <div style="font-size:20px;font-weight:700;color:#0f172a;margin-top:3px;word-break:break-all;">${esc(report.target_url)}</div>
          <div style="font-size:11px;color:#475569;margin-top:3px;font-family:ui-monospace,Consolas,monospace;">
            ${esc(formattedDate)}${report.checked_ip ? ` · IP ${esc(report.checked_ip)}` : ""}${report.http_status ? ` · HTTP ${esc(report.http_status)}` : ""}
          </div>
        </div>
        <div style="font-size:10px;color:#64748b;font-family:ui-monospace,Consolas,monospace;text-align:right;">
          Rapor ID<br/><strong style="color:#0f172a;">${esc(report.scan_id.slice(0, 12))}</strong>
        </div>
      </div>

      <div style="display:flex;gap:10px;align-items:stretch;">
        <div style="flex:0 0 235px;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:10px 12px;display:flex;align-items:center;gap:12px;">
          ${buildScoreGaugeSvg(report.security_score)}
          <div>
            <div style="font-size:9px;font-weight:700;letter-spacing:1px;color:#64748b;">RİSK SEVİYESİ</div>
            <div style="font-size:16px;font-weight:700;color:#0f172a;margin-top:2px;">${esc(report.iso_27005_risk_level ?? "Değerlendirildi")}</div>
            <div style="font-size:10.5px;color:#475569;margin-top:3px;">TLS: ${report.tls.valid ? "Geçerli Sertifika" : "Yok / Hatalı"}</div>
          </div>
        </div>

        <div style="flex:1;display:flex;gap:7px;">
          ${[
            { label: "Toplam", val: report.findings.length, color: "#0f172a" },
            { label: "Kritik", val: dist.critical, color: "#e11d48" },
            { label: "Yüksek", val: dist.high, color: "#ea580c" },
            { label: "Orta", val: dist.medium, color: "#d97706" },
            { label: "Düşük/Bilgi", val: dist.low + dist.info, color: "#059669" },
          ]
            .map(
              (m) => `
              <div style="flex:1;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:10px 8px;display:flex;flex-direction:column;justify-content:space-between;">
                <div style="font-size:9.5px;color:#475569;font-weight:600;">${m.label}</div>
                <div style="font-size:21px;font-weight:700;color:${m.color};margin-top:8px;">${m.val}</div>
              </div>`,
            )
            .join("")}
        </div>
      </div>
      ${spectrumHtml}
    `),
  );

  // 2. Yönetici Özeti
  if (report.executive_summary) {
    blocks.push(
      createBlock(`
        <div style="border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:12px 14px;">
          <div style="font-size:10px;font-weight:700;letter-spacing:1.2px;color:#475569;margin-bottom:5px;">YÖNETİCİ ÖZETİ</div>
          <div style="font-size:12px;line-height:1.6;color:#1e293b;">${esc(report.executive_summary)}</div>
        </div>
      `),
    );
  }

  // 3. Grafikler (Vektör SVG Ciddiyet + OWASP Dağılımı)
  const legendRows = SEVERITY_ORDER.map(
    (s) => `
      <div style="display:flex;align-items:center;justify-content:space-between;font-size:11px;padding:2px 0;">
        <span style="display:inline-flex;align-items:center;gap:6px;color:#334155;">
          <span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${SEVERITY_META[s].color};"></span>
          ${SEVERITY_META[s].label}
        </span>
        <strong style="color:#0f172a;">${dist[s] ?? 0}</strong>
      </div>`,
  ).join("");

  const owaspRows =
    owaspEntries.length > 0
      ? owaspEntries
          .slice(0, 6)
          .map(
            ([cat, count]) => `
            <div style="margin-bottom:7px;">
              <div style="display:flex;justify-content:space-between;font-size:10.5px;color:#1e293b;margin-bottom:3px;gap:8px;">
                <span style="word-break:break-word;">${esc(cat)}</span>
                <strong style="flex-shrink:0;">${count}</strong>
              </div>
              <div style="height:7px;background:#e2e8f0;border-radius:99px;overflow:hidden;">
                <div style="height:100%;width:${Math.max(6, Math.round((count / maxOwasp) * 100))}%;background:#0284c7;border-radius:99px;"></div>
              </div>
            </div>`,
          )
          .join("")
      : `<div style="font-size:11.5px;color:#64748b;padding-top:12px;">OWASP kategorisinde bulgu bulunmamaktadır.</div>`;

  blocks.push(
    createBlock(`
      <div style="display:flex;gap:12px;align-items:stretch;">
        <div style="flex:1;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:12px 14px;">
          <div style="font-size:12px;font-weight:700;color:#0f172a;margin-bottom:10px;">Ciddiyet Dağılımı</div>
          <div style="display:flex;align-items:center;gap:16px;">
            ${buildDonutSvg(dist)}
            <div style="flex:1;">${legendRows}</div>
          </div>
        </div>
        <div style="flex:1;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:12px 14px;">
          <div style="font-size:12px;font-weight:700;color:#0f172a;margin-bottom:10px;">OWASP Top 10 Dağılımı</div>
          ${owaspRows}
        </div>
      </div>
    `),
  );

  // 4. Tespit Edilen Zafiyetler Başlığı
  blocks.push(
    createBlock(`
      <div style="padding-top:4px;border-bottom:1px solid #cbd5e1;padding-bottom:6px;">
        <div style="font-size:15px;font-weight:700;color:#0f172a;">Tespit Edilen Zafiyetler (${report.findings.length})</div>
        ${
          report.finding_locations_summary
            ? `<div style="font-size:11px;color:#475569;margin-top:3px;line-height:1.45;">${esc(report.finding_locations_summary)}</div>`
            : ""
        }
      </div>
    `),
  );

  // 5. Her Bir Zafiyet Kartı (Ayrı Blok — Asla Bölünmez)
  if (report.findings.length === 0) {
    blocks.push(
      createBlock(`
        <div style="border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;padding:12px 14px;font-size:12px;color:#475569;">
          Bu taramada raporlanan zafiyet bulgusu tespit edilmedi.
        </div>
      `),
    );
  } else {
    for (const f of report.findings) {
      const sm = SEVERITY_META[f.severity] ?? SEVERITY_META.unknown;
      const shortList = (f.short_term_actions ?? [])
        .map((a) => `<li style="margin-bottom:3px;">${esc(a)}</li>`)
        .join("");
      const longList = (f.long_term_actions ?? [])
        .map((a) => `<li style="margin-bottom:3px;">${esc(a)}</li>`)
        .join("");
      const patchCode = (f.remediation_code || "").slice(0, 1200);

      blocks.push(
        createBlock(`
          <div style="border:1px solid #cbd5e1;border-left:4px solid ${sm.color};border-radius:10px;background:#ffffff;padding:11px 13px;">
            <div style="display:flex;align-items:flex-start;gap:9px;">
              <span style="display:inline-block;padding:3px 7px;border-radius:5px;background:${sm.bg};color:${sm.text};font-size:9.5px;font-weight:700;text-transform:uppercase;flex-shrink:0;margin-top:1px;">
                ${sm.label}
              </span>
              <div style="flex:1;min-width:0;">
                <div style="font-size:13px;font-weight:700;color:#0f172a;line-height:1.35;">${esc(f.title)}</div>
                <div style="font-size:10px;color:#475569;margin-top:3px;font-family:ui-monospace,Consolas,monospace;word-break:break-word;">
                  ${esc(f.owasp_category)} · ${esc(f.location)}
                </div>
              </div>
            </div>

            <div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:8px;">
              ${[
                `Olasılık: <strong>${esc(f.risk_likelihood)}</strong>`,
                `İşleme: <strong>${esc(f.risk_treatment)}</strong>`,
                `Gizlilik: <strong>${esc(f.confidentiality_impact)}</strong>`,
                `Bütünlük: <strong>${esc(f.integrity_impact)}</strong>`,
                `Erişilebilirlik: <strong>${esc(f.availability_impact)}</strong>`,
              ]
                .map(
                  (pill) =>
                    `<span style="border:1px solid #e2e8f0;background:#f8fafc;border-radius:6px;padding:2px 7px;font-size:10px;color:#334155;">${pill}</span>`,
                )
                .join("")}
            </div>

            <div style="margin-top:8px;font-size:11.2px;line-height:1.5;color:#1e293b;">
              <div style="margin-bottom:4px;"><strong>Tehdit Senaryosu:</strong> ${esc(f.threat_scenario)}</div>
              <div style="margin-bottom:4px;"><strong>Etki:</strong> ${esc(f.impact)}</div>
              <div>${esc(f.description)}</div>
            </div>

            <div style="display:flex;gap:12px;margin-top:8px;">
              <div style="flex:1;">
                <div style="font-size:9px;font-weight:700;letter-spacing:0.8px;color:#475569;">KISA VADELİ AKSİYONLAR</div>
                <ul style="margin:4px 0 0;padding-left:15px;font-size:10.8px;line-height:1.45;color:#334155;">${shortList}</ul>
              </div>
              <div style="flex:1;">
                <div style="font-size:9px;font-weight:700;letter-spacing:0.8px;color:#475569;">UZUN VADELİ AKSİYONLAR</div>
                <ul style="margin:4px 0 0;padding-left:15px;font-size:10.8px;line-height:1.45;color:#334155;">${longList}</ul>
              </div>
            </div>

            ${
              patchCode
                ? `<div style="margin-top:8px;border-radius:7px;background:#0f172a;padding:8px 10px;">
                    <div style="font-size:8.5px;font-weight:700;letter-spacing:1px;color:#94a3b8;margin-bottom:4px;">REMEDIATION PATCH</div>
                    <pre style="margin:0;font-family:ui-monospace,Consolas,monospace;font-size:10px;line-height:1.45;color:#f8fafc;white-space:pre-wrap;word-break:break-word;">${esc(patchCode)}</pre>
                  </div>`
                : ""
            }
          </div>
        `),
      );
    }
  }

  // 6. HTTP Güvenlik Başlıkları (Kompakt 2 Sütunlu Izgara)
  if (report.security_headers.length > 0) {
    const headerCards = report.security_headers
      .map((h) => {
        const badge =
          report.http_status === null
            ? `<span style="font-size:10px;font-weight:700;color:#64748b;">Bilinmiyor</span>`
            : h.present
              ? `<span style="font-size:10px;font-weight:700;color:#059669;">Aktif</span>`
              : `<span style="font-size:10px;font-weight:700;color:#e11d48;">Eksik</span>`;
        return `
          <div style="border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;padding:8px 10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
              <strong style="font-size:11px;color:#0f172a;">${esc(h.name)}</strong>
              ${badge}
            </div>
            <div style="font-size:10px;color:#475569;margin-top:3px;line-height:1.4;">${esc(h.description)}</div>
          </div>`;
      })
      .join("");

    blocks.push(
      createBlock(`
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:8px;border-bottom:1px solid #cbd5e1;padding-bottom:5px;">
          HTTP Güvenlik Başlıkları
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
          ${headerCards}
        </div>
      `),
    );
  }

  // 7. Analiz Aşamaları Özeti (Araç isimlerinden arındırılmış standart durum özeti)
  if (report.engines.length > 0) {
    const stageRows = report.engines
      .map((eng) => {
        const st = ENGINE_STATUS_META[eng.status] ?? {
          label: eng.status,
          bg: "#f1f5f9",
          color: "#334155",
          summary: `Durum: ${eng.status}`,
        };
        return `
          <div style="border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;padding:8px 10px;margin-bottom:7px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <strong style="font-size:11.5px;color:#0f172a;">${esc(STAGE_TITLES[eng.tool_name] ?? "Güvenlik Analizi")}</strong>
              <span style="padding:2px 8px;border-radius:99px;background:${st.bg};color:${st.color};font-size:9.5px;font-weight:700;">${st.label}</span>
            </div>
            <div style="font-size:10.5px;color:#334155;margin-top:3px;">${esc(st.summary)} · <strong>${eng.findings.length}</strong> ham bulgu</div>
          </div>`;
      })
      .join("");

    blocks.push(
      createBlock(`
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:8px;border-bottom:1px solid #cbd5e1;padding-bottom:5px;">
          Analiz Aşamaları Özeti
        </div>
        ${stageRows}
      `),
    );
  }

  // 8. Yasal Uyarı
  blocks.push(
    createBlock(`
      <div style="font-size:10px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:8px;line-height:1.45;">
        Bu rapor yalnızca yetki sahibi olunan hedefler için karar destek amaçlı üretilmiştir. Önerilen kod yamaları canlı ortama alınmadan önce test edilmelidir.
      </div>
    `),
  );

  // Gizli ölçüm alanı: A4 iç alanının (190mm x 277mm) kesin piksel karşılığını ölç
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
    const footerReservePx = 38;
    const maxBodyHeightPx = pageHeightPx - footerReservePx;
    probe.remove();

    const measureHost = document.createElement("div");
    measureHost.style.cssText = "width:190mm;box-sizing:border-box;background:#ffffff;";
    sandbox.appendChild(measureHost);

    // Blokları yüksekliğine göre sayfalara böl (hiçbir blok iki sayfaya bölünmez)
    const pages: HTMLDivElement[][] = [[]];
    let currentHeight = 0;

    for (const block of blocks) {
      measureHost.appendChild(block);
      const rect = block.getBoundingClientRect();
      const blockHeight = Math.ceil(rect.height) + 12;

      if (currentHeight > 0 && currentHeight + blockHeight > maxBodyHeightPx) {
        pages.push([block]);
        currentHeight = blockHeight;
      } else {
        pages[pages.length - 1].push(block);
        currentHeight += blockHeight;
      }
    }

    measureHost.remove();

    // Kesin boyutlu A4 sayfalarını oluştur
    const pdfRoot = document.createElement("div");
    pdfRoot.style.cssText =
      "width:190mm;margin:0;padding:0;background:#ffffff;color:#0f172a;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;";

    const totalPages = pages.length;
    pages.forEach((pageBlocks, idx) => {
      const isLast = idx === totalPages - 1;
      const pageDiv = document.createElement("div");
      pageDiv.style.cssText = `width:190mm;height:${isLast ? "276mm" : "277mm"};box-sizing:border-box;position:relative;overflow:hidden;background:#ffffff;padding:0 0 11mm 0;margin:0;`;

      for (const blk of pageBlocks) {
        pageDiv.appendChild(blk);
      }

      const footer = document.createElement("div");
      footer.style.cssText =
        "position:absolute;left:0;right:0;bottom:0;height:8mm;border-top:1px solid #e2e8f0;display:flex;align-items:center;justify-content:space-between;font-size:9.5px;color:#64748b;";
      footer.innerHTML = `
        <span>BERSEZ Güvenlik Denetim Platformu · ${esc(report.target_url)}</span>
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
        filename: `bersez-rapor-${report.scan_id.slice(0, 8)}.pdf`,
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