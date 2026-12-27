/**
 * Pure-local vector A4 Bilingual (EN/DE) White-Label PDF Dossier generator for ImpressumDossier Local v1.0.1
 * (DACH/German \u00a7 5 DDG, Reg. (EU) 2024/3228 ODR Repeal, \u00a7\u00a7 3-6 PAngV, \u00a7 27a UStG & \u00a7 36 VSBG).
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Guarantees:
 * - Preserves German WinAnsi chars (\u00e4 \u00f6 \u00fc \u00c4 \u00d6 \u00dc \u00df \u00a7 \u20ac) verbatim.
 * - maxRightX1 <= 545.5pt (0.00pt overflow), minFont >= 7.6pt, 0 overlaps, 0 orphan headers/sections.
 * - Clean 3-tier separation: Free Preview (watermarked) / Solo ($29, ZERO Preview wording) / Agency ($49 White-Label).
 * - Multi-line adaptive bannerSub, strict isStrictSafeContactEmail defense-in-depth, real SHA-256 & #1215 footer.
 */
import { FREE_FINDING_CAP, FREE_PAGE_CAP } from './license-guard.js';
import {
  AUDIT_PROFILES,
  COPYRIGHT_NOTICE,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  SCOPE_DISCLAIMER,
  SCOPE_DISCLAIMER_DE,
  getLocalizedRuleField,
  getRuleById,
  normalizeAuditProfile,
  normalizeLanguage,
} from './impressum-rules.js';
import {
  DEFAULT_BRAND_CONFIG,
  buildImpressumDossier,
  computeDossierSha256,
  isStrictSafeContactEmail,
  sliceDossierForTier,
  validateBrandConfig,
} from './dossier-model.js';
import {
  PDF_LAYOUT,
  SEVERITY_RGB,
  createLayoutContext,
  decodeBase64ToBytes,
  hexToRgbTuple,
  sanitizeWinAnsi,
  wrapTextByWidth,
} from './pdf-layout-util.js';

export { PDF_LAYOUT, sanitizeWinAnsi, wrapTextByWidth };

const PDF_COPY = Object.freeze({
  en: Object.freeze({
    soloTitle: 'ImpressumDossier Local -- \u00a7 5 DDG, EU ODR & PAngV Compliance Dossier',
    soloAgency: 'ImpressumDossier Local (Solo Edition)',
    freeTitle: 'ImpressumDossier Local -- \u00a7 5 DDG, EU ODR & PAngV Preview',
    freeAgency: 'ImpressumDossier Local (Free Preview)',
    bannerSub: '\u00a7 5 DDG, Reg. (EU) 2024/3228 ODR & \u00a7\u00a7 3-6 PAngV | Local DOM Pre-Check (Non-RDG)',
    modeAgency: 'DACH Agency White-Label Full Batch ($49)',
    modeSolo: 'Shop Owner Solo Full Batch Clean PDF ($29)',
    modeFree: `Free Preview (First ${FREE_PAGE_CAP} Pages / Top-${FREE_FINDING_CAP} Findings Watermarked)`,
    preparedBy: 'Prepared By',
    auditor: 'Auditor',
    client: 'Client',
    contact: 'Contact',
    batch: 'Batch',
    profile: 'Audit Profile',
    ruleDb: 'Rule DB',
    primaryUrl: 'Primary URL',
    reportMode: 'Report Mode',
    generated: 'Generated',
    notes: 'Audit Notes',
    execHeading: 'Executive Summary & DACH \u00a7 5 DDG / EU ODR / PAngV Readiness Score',
    kpiScore: 'Readiness Score',
    kpiPages: 'Pages Audited',
    kpiFindings: 'Findings (Crit/High)',
    kpiGaps: 'DDG / ODR / PAngV',
    matrixHeading: 'Audited Storefront, Impressum & PAngV Matrix',
    colPage: 'Page, Role & Price',
    colDdgOdr: '\u00a7 5 DDG & EU ODR',
    colPangv: 'PAngV & USt-IdNr.',
    colStatus: 'Status & Counts',
    stackHeading: 'Detected DACH E-Commerce, Legal & Consent Stack',
    colPlatform: 'Detected Platform / Provider',
    colCat: 'Category',
    colSig: 'Signature ID',
    colPages: 'Pages',
    findingsHeading: 'Prioritized Technical Findings & Remediation Register',
    noFindings: 'All audited pages passed active technical DOM & citation checks with zero violations.',
    refHeading: 'Statutory Reference Snapshot (Technical QA Boundary -- Non-RDG)',
    colCit: 'Statutory Anchor',
    colScope: 'Technical Pre-Check Scope',
    watermark: 'FREE PREVIEW -- IMPRESSUMDOSSIER LOCAL',
    evidenceLbl: 'Evidence',
    remediationLbl: 'Remediation',
    anchorLbl: 'Anchor',
  }),
  de: Object.freeze({
    soloTitle: 'ImpressumDossier Local -- \u00a7 5 DDG, EU-ODR & PAngV Pr\u00fcfdossier',
    soloAgency: 'ImpressumDossier Local (Solo-Ausgabe)',
    freeTitle: 'ImpressumDossier Local -- \u00a7 5 DDG, EU-ODR & PAngV Vorschau',
    freeAgency: 'ImpressumDossier Local (Kostenlose Vorschau)',
    bannerSub: '\u00a7 5 DDG, VO (EU) 2024/3228 ODR & \u00a7\u00a7 3-6 PAngV | Lokale DOM-Vorpr\u00fcfung (Kein RDG)',
    modeAgency: 'DACH-Agentur White-Label Vollbericht ($49)',
    modeSolo: 'Shopbetreiber Solo Vollbericht Sauberes PDF ($29)',
    modeFree: `Kostenlose Vorschau (Erste ${FREE_PAGE_CAP} Seiten / Top-${FREE_FINDING_CAP} Befunde mit Wasserzeichen)`,
    preparedBy: 'Erstellt von',
    auditor: 'Pr\u00fcfer',
    client: 'Mandant / Shop',
    contact: 'Kontakt',
    batch: 'Pr\u00fcflauf',
    profile: 'Pr\u00fcfprofil',
    ruleDb: 'Regelwerk',
    primaryUrl: 'Haupt-URL',
    reportMode: 'Berichtsmodus',
    generated: 'Erstellt am',
    notes: 'Pr\u00fcfhinweise',
    execHeading: 'Zusammenfassung & DACH \u00a7 5 DDG / EU-ODR / PAngV Pr\u00fcfwert',
    kpiScore: 'Pr\u00fcfwert',
    kpiPages: 'Gepr\u00fcfte Seiten',
    kpiFindings: 'Befunde (Krit/Hoch)',
    kpiGaps: 'DDG / ODR / PAngV',
    matrixHeading: 'Gepr\u00fcfte Shop-, Impressum- & PAngV-Matrix',
    colPage: 'Seite, Typ & Preis',
    colDdgOdr: '\u00a7 5 DDG & EU-ODR',
    colPangv: 'PAngV & USt-IdNr.',
    colStatus: 'Status & Befunde',
    stackHeading: 'Erkannter DACH-Shop-, Rechtstext- & Consent-Stack',
    colPlatform: 'Erkannte Plattform / Anbieter',
    colCat: 'Kategorie',
    colSig: 'Signatur-ID',
    colPages: 'Seiten',
    findingsHeading: 'Priorisierte Technische Befunde & Ma\u00dfnahmenregister',
    noFindings: 'Alle gepr\u00fcften Seiten haben die aktiven technischen DOM- und Zitatpr\u00fcfungen ohne Beanstandung bestanden.',
    refHeading: 'Normbez\u00fcge (Technische QA-Vorpr\u00fcfung -- Keine Rechtsberatung nach RDG)',
    colCit: 'Normbezug',
    colScope: 'Technischer Pr\u00fcfumfang',
    watermark: 'FREE PREVIEW -- IMPRESSUMDOSSIER LOCAL',
    evidenceLbl: 'Nachweis',
    remediationLbl: 'Empfehlung',
    anchorLbl: 'Norm',
  }),
});

export function buildContactMetaRow(contactEmail, label = 'Contact') {
  const safeEmail = isStrictSafeContactEmail(contactEmail);
  return {
    text: `${label}: ${contactEmail || 'n/a'}`,
    redact: !safeEmail,
  };
}

function normalizePdfCallArgs(dossierOrOpts, maybeOptions) {
  if (maybeOptions !== undefined) {
    return {
      dossier: dossierOrOpts,
      brand: maybeOptions?.brand,
      capabilities: maybeOptions?.capabilities,
      PDFLib: maybeOptions?.PDFLib,
      auditProfile: maybeOptions?.auditProfile,
      language: maybeOptions?.language,
    };
  }
  if (dossierOrOpts && typeof dossierOrOpts === 'object' && ('dossier' in dossierOrOpts || 'PDFLib' in dossierOrOpts)) {
    return dossierOrOpts;
  }
  return { dossier: dossierOrOpts };
}

export async function generateImpressumDossierPdf(dossierOrOpts, maybeOptions) {
  const {
    dossier,
    brand,
    capabilities,
    PDFLib,
    auditProfile: explicitProfile,
    language: explicitLang,
  } = normalizePdfCallArgs(dossierOrOpts, maybeOptions);
  if (!PDFLib || !PDFLib.PDFDocument) {
    throw new Error('PDFLib instance is required to generate A4 PDF bytes.');
  }

  const caps = {
    tier: 'free',
    watermarkPdf: true,
    maxPdfPages: FREE_PAGE_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    ...(capabilities || {}),
  };

  const brandCheck = validateBrandConfig(brand || dossier?.brand || DEFAULT_BRAND_CONFIG);
  if (!brandCheck.ok) {
    throw new Error(brandCheck.errors.join(' | '));
  }

  const auditProfile = normalizeAuditProfile(
    explicitProfile || brandCheck.normalized.auditProfile || dossier?.auditProfile || 'all_rules'
  );
  const language = normalizeLanguage(
    explicitLang || brandCheck.normalized.language || dossier?.language || 'en'
  );
  const copy = PDF_COPY[language];

  // Clean 3-tier separation: Agency White-Label ($49) / Solo ($29, ZERO Preview) / Free Preview
  const activeBrand = caps.allowWhiteLabel
    ? { ...brandCheck.normalized, auditProfile, language }
    : caps.tier === 'solo'
      ? {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: brandCheck.normalized.contactEmail || DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: copy.soloTitle,
          agencyName: copy.soloAgency,
          logoDataUrl: '',
          auditProfile,
          language,
        }
      : {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: copy.freeTitle,
          agencyName: copy.freeAgency,
          logoDataUrl: '',
          auditProfile,
          language,
        };

  const fullBuilt = buildImpressumDossier(dossier, activeBrand, {
    auditProfile,
    language,
    generatedAt: dossier?.generatedAt || new Date().toISOString(),
  });
  const { includedPages, includedFindings } = sliceDossierForTier(fullBuilt, caps);

  const effectiveDossier = {
    ...fullBuilt,
    auditProfile,
    language,
    pages: includedPages,
    findings: includedFindings,
    pdfProfile: {
      tier: String(caps.tier || 'free'),
      auditProfile,
      language,
      watermarkPdf: Boolean(caps.watermarkPdf),
      allowUnlimitedBatch: Boolean(caps.allowUnlimitedBatch),
      allowFullRegister: Boolean(caps.allowFullRegister),
      allowWhiteLabel: Boolean(caps.allowWhiteLabel),
      pagesIncluded: includedPages.length,
      totalPagesRecorded: fullBuilt.pages.length,
      findingsIncluded: includedFindings.length,
      totalFindingsDetected: fullBuilt.findings.length,
    },
  };
  const effectiveSha256 = await computeDossierSha256(effectiveDossier);

  const { PDFDocument, StandardFonts, rgb, degrees } = PDFLib;
  const { A4_WIDTH, A4_HEIGHT, MARGIN_X, CONTENT_WIDTH } = PDF_LAYOUT;
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle(sanitizeWinAnsi(activeBrand.projectTitle));
  pdfDoc.setAuthor(sanitizeWinAnsi(activeBrand.agencyName));
  pdfDoc.setSubject('DACH \u00a7 5 DDG, Reg. (EU) 2024/3228 ODR & \u00a7\u00a7 3-6 PAngV Technical Pre-Check');
  pdfDoc.setCreator(`${PRODUCT_NAME} v${PRODUCT_VERSION}`);

  const fonts = {
    regular: await pdfDoc.embedFont(StandardFonts.Helvetica),
    bold: await pdfDoc.embedFont(StandardFonts.HelveticaBold),
    mono: await pdfDoc.embedFont(StandardFonts.Courier),
  };

  const [pr, pg, pb] = hexToRgbTuple(activeBrand.primaryColor, [0.06, 0.16, 0.26]);
  const [ar, ag, ab] = hexToRgbTuple(activeBrand.accentColor, [0.05, 0.45, 0.56]);
  const colors = {
    primary: rgb(pr, pg, pb),
    accent: rgb(ar, ag, ab),
    tableHeaderBg: rgb(pr, pg, pb),
    ink: rgb(0.11, 0.14, 0.2),
    muted: rgb(0.36, 0.41, 0.49),
    border: rgb(0.84, 0.87, 0.91),
    zebraBg: rgb(0.97, 0.98, 0.99),
    softBox: rgb(0.95, 0.97, 0.99),
    noticeBg: rgb(0.99, 0.97, 0.92),
    noticeBorder: rgb(0.85, 0.65, 0.2),
    white: rgb(1, 1, 1),
    helpers: { rgb },
  };

  const ctx = createLayoutContext(pdfDoc, fonts, colors, activeBrand.projectTitle, activeBrand.agencyName);

  // --- Cover Banner (Multi-line adaptive bannerSub, zero truncation) ---
  let titleStartX = MARGIN_X;
  let embeddedLogo = null;
  let logoDrawW = 0;
  let logoDrawH = 0;
  if (caps.allowWhiteLabel && activeBrand.logoDataUrl) {
    const m = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/.exec(activeBrand.logoDataUrl);
    if (m) {
      const imgBytes = decodeBase64ToBytes(m[2]);
      embeddedLogo = m[1] === 'image/png' ? await pdfDoc.embedPng(imgBytes) : await pdfDoc.embedJpg(imgBytes);
      const scale = Math.min(52 / embeddedLogo.width, 52 / embeddedLogo.height, 1);
      logoDrawW = embeddedLogo.width * scale;
      logoDrawH = embeddedLogo.height * scale;
      titleStartX = MARGIN_X + logoDrawW + 14;
    }
  }

  const titleMaxW = Math.min(A4_WIDTH - MARGIN_X - titleStartX - 8, 541.5 - titleStartX);
  const titleLines = wrapTextByWidth(activeBrand.projectTitle, fonts.bold, 15.6, titleMaxW);
  const titleLineH = 20.2;
  const subLines = wrapTextByWidth(`${activeBrand.agencyName}  |  ${copy.bannerSub}`, fonts.regular, 8.1, titleMaxW);
  const subLineH = 11.2;
  const bannerH = Math.max(92, 34 + titleLines.length * titleLineH + 6 + subLines.length * subLineH + 12);
  ctx.page.drawRectangle({ x: 0, y: A4_HEIGHT - bannerH, width: A4_WIDTH, height: bannerH, color: colors.primary });

  if (embeddedLogo) {
    ctx.page.drawImage(embeddedLogo, {
      x: MARGIN_X,
      y: A4_HEIGHT - bannerH / 2 - logoDrawH / 2,
      width: logoDrawW,
      height: logoDrawH,
    });
  }

  let titleY = A4_HEIGHT - 32;
  for (const line of titleLines) {
    ctx.page.drawText(line, { x: titleStartX, y: titleY, size: 15.6, font: fonts.bold, color: colors.white });
    titleY -= titleLineH;
  }
  let subY = titleY - 4;
  for (const sLine of subLines) {
    ctx.page.drawText(sLine, { x: titleStartX, y: subY, size: 8.1, font: fonts.regular, color: rgb(0.9, 0.95, 1) });
    subY -= subLineH;
  }
  ctx.y = A4_HEIGHT - bannerH - 14;

  // --- Metadata & Scope Box ---
  const profObj = AUDIT_PROFILES[auditProfile];
  const profileLabel = language === 'de' ? profObj?.shortLabelDe || auditProfile : profObj?.shortLabel || auditProfile;
  const modeLabel = caps.allowWhiteLabel ? copy.modeAgency : caps.tier === 'solo' ? copy.modeSolo : copy.modeFree;
  const rawMetaRows = [
    { text: `${copy.preparedBy}: ${activeBrand.agencyName}   |   ${copy.auditor}: ${activeBrand.auditorName}`, redact: true },
    { text: `${copy.client}: ${activeBrand.clientName}`, redact: true },
    buildContactMetaRow(activeBrand.contactEmail, copy.contact),
    { text: `${copy.batch}: ${fullBuilt.batchName}   |   ${copy.profile}: ${profileLabel}`, redact: true },
    {
      text: `${copy.ruleDb}: ${fullBuilt.dictionaryUpdatedAt} (${fullBuilt.ruleDbMeta.ruleCount} rules / ${fullBuilt.ruleDbMeta.signatureCount} sigs)   |   ${copy.primaryUrl}: ${fullBuilt.targetUrl || 'n/a'}`,
      redact: true,
    },
    { text: `${copy.reportMode}: ${modeLabel}   |   ${copy.generated}: ${fullBuilt.generatedAt}`, redact: true },
  ];
  if (caps.allowWhiteLabel && activeBrand.reportNotes) {
    rawMetaRows.push({ text: `${copy.notes}: ${activeBrand.reportNotes}`, redact: true });
  }
  const wrappedMetaLines = [];
  for (const row of rawMetaRows) {
    wrappedMetaLines.push(...wrapTextByWidth(row.text, fonts.regular, 8.2, CONTENT_WIDTH - 24, { redact: row.redact }));
  }
  const metaBoxH = wrappedMetaLines.length * 11.6 + 14;
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - metaBoxH,
    width: CONTENT_WIDTH,
    height: metaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.8,
  });
  let my = ctx.y - 15;
  for (const line of wrappedMetaLines) {
    ctx.page.drawText(line, { x: MARGIN_X + 10, y: my, size: 8.2, font: fonts.regular, color: colors.ink });
    my -= 11.6;
  }
  ctx.y -= metaBoxH + 14;

  // --- Executive KPI Cards ---
  ctx.drawSectionHeading(copy.execHeading, 96);
  const s = fullBuilt.summary;
  const scoreCol =
    fullBuilt.score >= 85
      ? rgb(0.06, 0.46, 0.34)
      : fullBuilt.score >= 60
        ? rgb(0.76, 0.25, 0.05)
        : rgb(0.72, 0.11, 0.11);
  const kpis = [
    [copy.kpiScore, `${fullBuilt.score}/100 (${fullBuilt.grade})`, scoreCol],
    [copy.kpiPages, `${s.auditedPages}/${s.totalPages} (${s.passingPages} Pass)`, colors.primary],
    [copy.kpiFindings, `${s.totalFindings} (${s.critical}C / ${s.high}H)`, s.critical > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent],
    [
      copy.kpiGaps,
      `${s.ddgGapPages} DDG / ${s.odrGapPages} ODR / ${s.pangvGapPages} PV`,
      s.ddgGapPages + s.odrGapPages + s.pangvGapPages > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent,
    ],
  ];
  const cardGap = 10;
  const cardW = (CONTENT_WIDTH - cardGap * 3) / 4;
  const cardH = 52;
  ctx.ensureSpace(cardH + 20);
  kpis.forEach(([label, val, col], idx) => {
    const cx = MARGIN_X + idx * (cardW + cardGap);
    ctx.page.drawRectangle({ x: cx, y: ctx.y - cardH, width: cardW, height: cardH, color: colors.white, borderColor: colors.border, borderWidth: 1 });
    ctx.page.drawRectangle({ x: cx, y: ctx.y - 4, width: cardW, height: 4, color: col });
    const valLines = wrapTextByWidth(val, fonts.bold, 9.8, cardW - 12);
    ctx.page.drawText(valLines[0], { x: cx + 6, y: ctx.y - 27, size: 9.8, font: fonts.bold, color: col });
    const lblLines = wrapTextByWidth(label, fonts.regular, 7.8, cardW - 12);
    ctx.page.drawText(lblLines[0], { x: cx + 6, y: ctx.y - 43, size: 7.8, font: fonts.regular, color: colors.muted });
  });
  ctx.y -= cardH + 10;

  const summaryLine =
    language === 'de'
      ? `Signale -- DDG-L\u00fccken: ${s.ddgGapPages} | ODR/VSBG: ${s.odrGapPages} | PAngV: ${s.pangvGapPages} | Abruffehler: ${s.failedFetches}`
      : `Signals -- DDG Gaps: ${s.ddgGapPages} | ODR/VSBG: ${s.odrGapPages} | PAngV: ${s.pangvGapPages} | Fetch Errors: ${s.failedFetches}`;
  const sevLine =
    language === 'de'
      ? `Befunde -- Kritisch: ${s.critical} | Hoch: ${s.high} | Mittel: ${s.medium} | Niedrig: ${s.low} (Gesamt: ${s.totalFindings}) | Im PDF: ${includedPages.length} Seiten / ${includedFindings.length} Befunde`
      : `Findings -- Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} (Total: ${s.totalFindings}) | In PDF: ${includedPages.length} Pages / ${includedFindings.length} Findings`;
  for (const rowTxt of [summaryLine, sevLine]) {
    const wrapped = wrapTextByWidth(rowTxt, fonts.bold, 8.1, CONTENT_WIDTH - 6);
    for (const ln of wrapped) {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10, size: 8.1, font: fonts.bold, color: colors.ink });
      ctx.y -= 12.0;
    }
  }
  ctx.y -= 6;

  // --- Mandatory Non-RDG Scope Boundary Box ---
  const disclaimerText = language === 'de' ? SCOPE_DISCLAIMER_DE : SCOPE_DISCLAIMER;
  const noticeLines = wrapTextByWidth(disclaimerText, fonts.bold, 7.8, CONTENT_WIDTH - 24);
  const noticeH = noticeLines.length * 11.0 + 14;
  ctx.ensureSpace(noticeH + 12);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - noticeH,
    width: CONTENT_WIDTH,
    height: noticeH,
    color: colors.noticeBg,
    borderColor: colors.noticeBorder,
    borderWidth: 0.9,
  });
  noticeLines.forEach((line, idx) => {
    ctx.page.drawText(line, {
      x: MARGIN_X + 10,
      y: ctx.y - 14 - idx * 11.0,
      size: 7.8,
      font: idx === 0 ? fonts.bold : fonts.regular,
      color: colors.ink,
    });
  });
  ctx.y -= noticeH + 14;

  // --- Table 1: Audited Storefront Matrix (widths sum = 499.28) ---
  const pageCallout =
    !caps.allowUnlimitedBatch && fullBuilt.pages.length > includedPages.length
      ? language === 'de'
        ? `Kostenlose Vorschau zeigt die ersten ${includedPages.length} von ${fullBuilt.pages.length} gepr\u00fcften Seiten. Solo ($29) oder DACH-Agentur ($49) schaltet alle Seiten & CSV frei.`
        : `Free Preview shows first ${includedPages.length} of ${fullBuilt.pages.length} audited pages. Unlock Solo ($29) or DACH Agency ($49) for full batch & BOM CSV exports.`
      : '';
  ctx.drawTitledTable({
    title: copy.matrixHeading,
    calloutText: pageCallout,
    columns: [
      { label: copy.colPage, width: 144 },
      { label: copy.colDdgOdr, width: 120 },
      { label: copy.colPangv, width: 124 },
      { label: copy.colStatus, width: 111.28 },
    ],
    rows: includedPages.map((p) => {
      const priceStr = typeof p.displayedPriceEur === 'number' ? ` | ${p.displayedPriceEur.toFixed(2)} \u20ac` : '';
      const ddgCell = p.fetchFailed
        ? language === 'de' ? 'Abruffehler' : 'Fetch Failed'
        : `Imp: ${p.hasBadImpressumLink ? 'BROKEN/HID' : p.hasWorkingImpressumLink ? 'OK' : p.pageRole === 'impressum' ? 'SELF' : 'N/A'}\n${p.hasActiveTmgCitation ? 'TMG: OBSOLETE' : 'DDG: OK'} | ${p.hasOdrViolation ? 'ODR: FAIL' : 'ODR: OK'}`;
      const pangvCell = p.fetchFailed
        ? language === 'de' ? '\u00dcbersprungen' : 'Skipped'
        : p.isB2bOnly
          ? 'B2B Exempt\nUSt-Id: ' + (p.hasInvalidVatId ? 'INVALID' : p.hasValidVatId ? 'OK' : 'N/A')
          : `${p.hasDisplayedPrice && (p.pageRole === 'pdp' || p.pageRole === 'checkout') ? (p.hasVatNotice ? 'MwSt: OK' : 'MwSt: MISS') + ' | ' + (p.requiresGrundpreis ? (p.hasOutdated100gGrundpreis ? 'GP: 100g' : p.hasValidGrundpreis ? 'GP: OK' : 'GP: MISS') : 'GP: N/A') : 'PAngV: N/A'}\nUSt-Id: ${p.hasInvalidVatId ? 'INVALID' : p.hasValidVatId ? 'OK' : 'N/A'}`;
      return [
        `#${p.pageNumber}: ${p.title}\n(${p.pageRole}${priceStr})`,
        ddgCell,
        pangvCell,
        `[${String(p.status).toUpperCase()}] ${p.pageScore}/100\n(${p.criticalCount}C/${p.highCount}H/${p.mediumCount}M/${p.lowCount}L)`,
      ];
    }),
    opts: { boldFirstCol: true },
  });

  // --- Table 2: Detected DACH Tech Stack ---
  if (fullBuilt.signals.length > 0) {
    ctx.drawTitledTable({
      title: copy.stackHeading,
      columns: [
        { label: copy.colPlatform, width: 180 },
        { label: copy.colCat, width: 138 },
        { label: copy.colSig, width: 114 },
        { label: copy.colPages, width: 67.28 },
      ],
      rows: fullBuilt.signals.map((sig) => [sig.name, sig.category, sig.id, String(sig.count || 1)]),
      opts: { boldFirstCol: true },
    });
  }

  // --- Prioritized Technical Findings & Remediation Register ---
  const findingsCallout =
    !caps.allowFullRegister && fullBuilt.findings.length > includedFindings.length
      ? language === 'de'
        ? `Kostenlose Vorschau zeigt die Top-${includedFindings.length} von ${fullBuilt.findings.length} Befunden. Solo ($29) oder DACH-Agentur ($49) schaltet das volle Register & CSV frei.`
        : `Free Preview shows top ${includedFindings.length} of ${fullBuilt.findings.length} findings. Unlock Solo ($29) or DACH Agency ($49) for full register & CSV exports.`
      : '';
  const measureFindingCard = (f) => {
    const rule = getRuleById(f.ruleId || f.code);
    const sevKey = String(f.severity || 'medium').toLowerCase();
    const rTitle = getLocalizedRuleField(rule, 'title', language) || f.title || f.ruleId;
    const rRem = getLocalizedRuleField(rule, 'remediation', language) || f.remediation || '';
    const headLines = wrapTextByWidth(`[${sevKey.toUpperCase()}] ${f.ruleId} -- ${rTitle}`, fonts.bold, 8.6, CONTENT_WIDTH - 24);
    const metaLines = wrapTextByWidth(`#${f.pageNumber || 1} ${f.pageTitle || ''} | ${f.pageUrl || ''}`, fonts.regular, 7.8, CONTENT_WIDTH - 24);
    const anchorLines = wrapTextByWidth(`${copy.anchorLbl}: ${f.statutoryAnchor || rule?.statutoryAnchor || ''}`, fonts.regular, 7.8, CONTENT_WIDTH - 24);
    const evLines = wrapTextByWidth(`${copy.evidenceLbl}: ${f.evidence || ''}`, fonts.regular, 7.9, CONTENT_WIDTH - 24);
    const remLines = wrapTextByWidth(`${copy.remediationLbl}: ${rRem}`, fonts.regular, 7.9, CONTENT_WIDTH - 24);
    const cardHeight =
      10 +
      headLines.length * 11.4 +
      metaLines.length * 10.6 +
      anchorLines.length * 10.6 +
      evLines.length * 10.8 +
      remLines.length * 10.8 +
      10;
    return { sevKey, headLines, metaLines, anchorLines, evLines, remLines, cardHeight };
  };

  const cLines = findingsCallout ? wrapTextByWidth(findingsCallout, fonts.bold, 8.2, CONTENT_WIDTH - 6) : [];
  const calloutH = cLines.length > 0 ? cLines.length * 11.8 + 8 : 0;
  const firstCardH = includedFindings.length > 0 ? measureFindingCard(includedFindings[0]).cardHeight + 12 : 48;
  ctx.drawSectionHeading(copy.findingsHeading, calloutH + firstCardH);
  if (cLines.length > 0) {
    cLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10 - i * 11.8, size: 8.2, font: fonts.bold, color: rgb(0.65, 0.2, 0.1) });
    });
    ctx.y -= calloutH;
  }

  if (includedFindings.length === 0) {
    const okLines = wrapTextByWidth(copy.noFindings, fonts.bold, 8.4, CONTENT_WIDTH - 6);
    okLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 12 - i * 11.8, size: 8.4, font: fonts.bold, color: rgb(0.06, 0.46, 0.34) });
    });
    ctx.y -= okLines.length * 11.8 + 14;
  } else {
    for (const f of includedFindings) {
      const { sevKey, headLines, metaLines, anchorLines, evLines, remLines, cardHeight } = measureFindingCard(f);
      const [sr, sg, sb] = SEVERITY_RGB[sevKey] || SEVERITY_RGB.medium;
      const sevCol = rgb(sr, sg, sb);
      ctx.ensureSpace(cardHeight + 8);
      ctx.page.drawRectangle({
        x: MARGIN_X,
        y: ctx.y - cardHeight,
        width: CONTENT_WIDTH,
        height: cardHeight,
        color: colors.white,
        borderColor: colors.border,
        borderWidth: 0.7,
      });
      ctx.page.drawRectangle({ x: MARGIN_X, y: ctx.y - cardHeight, width: 4, height: cardHeight, color: sevCol });

      let fy = ctx.y - 13;
      for (const ln of headLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 8.6, font: fonts.bold, color: sevCol });
        fy -= 11.4;
      }
      for (const ln of metaLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.8, font: fonts.regular, color: colors.muted });
        fy -= 10.6;
      }
      for (const ln of anchorLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.8, font: fonts.regular, color: colors.ink });
        fy -= 10.6;
      }
      for (const ln of evLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.9, font: fonts.regular, color: colors.ink });
        fy -= 10.8;
      }
      for (const ln of remLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.9, font: fonts.regular, color: colors.primary });
        fy -= 10.8;
      }
      ctx.y -= cardHeight + 8;
    }
  }

  // --- Statutory Reference Snapshot Table ---
  ctx.drawTitledTable({
    title: copy.refHeading,
    columns: [
      { label: copy.colCit, width: 175 },
      { label: copy.colScope, width: 324.28 },
    ],
    rows: REGULATORY_REFERENCE_PROFILES.map((ref) => [
      ref.citation,
      language === 'de' ? ref.scopeDe : ref.scope,
    ]),
    opts: { boldFirstCol: true },
  });

  // --- Deterministic SHA-256 Evidence Box ---
  const shaBoxLines = wrapTextByWidth(
    `SHA-256: ${effectiveSha256} | ${PRODUCT_NAME} v${PRODUCT_VERSION} (${language.toUpperCase()})`,
    fonts.mono,
    7.8,
    CONTENT_WIDTH - 20,
    { redact: false }
  );
  const shaBoxH = shaBoxLines.length * 11.0 + 14;
  ctx.ensureSpace(shaBoxH + 10);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - shaBoxH,
    width: CONTENT_WIDTH,
    height: shaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.7,
  });
  shaBoxLines.forEach((ln, idx) => {
    ctx.page.drawText(ln, { x: MARGIN_X + 10, y: ctx.y - 14 - idx * 11.0, size: 7.8, font: fonts.mono, color: colors.ink });
  });
  ctx.y -= shaBoxH + 10;

  // --- Per-Page Footers (#1215 Copyright + Page Counter) & Optional Free Preview Watermark ---
  const allPages = pdfDoc.getPages();
  const totalPgs = allPages.length;
  allPages.forEach((pg, idx) => {
    pg.drawLine({
      start: { x: MARGIN_X, y: 48 },
      end: { x: A4_WIDTH - MARGIN_X, y: 48 },
      thickness: 0.6,
      color: colors.border,
    });
    const leftFooter = wrapTextByWidth(
      `${COPYRIGHT_NOTICE} | Non-RDG Technical QA`,
      fonts.regular,
      7.6,
      CONTENT_WIDTH * 0.68,
      { redact: false }
    )[0];
    pg.drawText(leftFooter, { x: MARGIN_X, y: 34, size: 7.6, font: fonts.regular, color: colors.muted });

    const rightFooter = `SHA:${effectiveSha256.slice(0, 12)} | ${idx + 1}/${totalPgs}`;
    const rfW = fonts.regular.widthOfTextAtSize(rightFooter, 7.6);
    pg.drawText(rightFooter, {
      x: Math.min(A4_WIDTH - MARGIN_X - rfW - 4, 541.5 - rfW),
      y: 34,
      size: 7.6,
      font: fonts.regular,
      color: colors.muted,
    });

    if (caps.watermarkPdf) {
      pg.drawText(copy.watermark, {
        x: 92,
        y: 310,
        size: 24,
        font: fonts.bold,
        color: rgb(0.75, 0.18, 0.18),
        opacity: 0.14,
        rotate: degrees(35),
      });
    }
  });

  const pdfBytes = await pdfDoc.save();
  return {
    bytes: pdfBytes,
    sha256: effectiveSha256,
    pageCount: totalPgs,
    dossier: effectiveDossier,
    language,
    tier: caps.tier,
  };
}

export const generateDossierPdf = generateImpressumDossierPdf;
