/**
 * RFC-4180 compliant Bilingual (EN/DE) CSV Exporters for ImpressumDossier Local v1.0.1.
 * Enforces leading UTF-8 BOM (\uFEFF), leading-whitespace formula neutralization
 * (/^\s*[=+\-@\t\r]/ prefixed with '), PII snippet redaction, #1215 copyright & non-RDG boundary.
 * Pure ES Module (zero DOM, zero network, 100% ASCII source).
 */
import { redactSensitiveSnippets } from './impressum-analyzer.js';
import {
  COPYRIGHT_NOTICE,
  SCOPE_DISCLAIMER,
  SCOPE_DISCLAIMER_DE,
  getLocalizedRuleField,
  getRuleById,
  normalizeLanguage,
} from './impressum-rules.js';

const UTF8_BOM = '\uFEFF';
const FORMULA_TRIGGER_RE = /^\s*[=+\-@\t\r]/;

export function neutralizeCsvFormula(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const scrubbed = redactSensitiveSnippets(raw);
  if (scrubbed.length > 0 && FORMULA_TRIGGER_RE.test(scrubbed)) {
    return `'${scrubbed}`;
  }
  return scrubbed;
}

export function escapeCsvCell(value) {
  const safe = neutralizeCsvFormula(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvRow(cells) {
  return cells.map(escapeCsvCell).join(',');
}

export function exportImpressumPageMatrixCsv(dossier, opts = {}) {
  const lang = normalizeLanguage(opts.language || dossier?.language || 'en');
  const isDe = lang === 'de';
  const headers = isDe
    ? [
        'Seiten-Nr.',
        'Seiten-ID',
        'Seitentitel',
        'Seitentyp',
        'Pr\u00fcfprofil',
        'Seiten-URL',
        'Abrufstatus',
        'Preis (EUR)',
        'Impressum-Link (\u00a7 5 DDG)',
        'TMG / ODR Status',
        'USt-IdNr.',
        'PAngV MwSt. / Versand / Grundpreis',
        'Erkannter Shop-Stack',
        'Kritisch',
        'Hoch',
        'Mittel',
        'Niedrig',
        'Score',
        'Status',
        'Stand / Rechtshinweis (Kein RDG)',
      ]
    : [
        'Page Index',
        'Page ID',
        'Page Title',
        'Page Role',
        'Audit Profile',
        'Page URL',
        'Fetch Status',
        'Price (EUR)',
        'Impressum Link (\u00a7 5 DDG)',
        'TMG / EU ODR Status',
        'VAT ID (USt-IdNr.)',
        'PAngV VAT / Shipping / Grundpreis',
        'Detected DACH Stack',
        'Critical',
        'High',
        'Medium',
        'Low',
        'Page Score',
        'Status',
        'Snapshot & Non-RDG Boundary',
      ];

  const rows = [toCsvRow(headers)];
  const pages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const profile = dossier?.auditProfile || 'all_rules';
  const snapshotDate = dossier?.dictionaryUpdatedAt || '2026-12-27';
  const legalNote = `${snapshotDate} | ${isDe ? SCOPE_DISCLAIMER_DE : SCOPE_DISCLAIMER} | ${COPYRIGHT_NOTICE}`;

  for (const p of pages) {
    const fetchLabel = p.fetchFailed
      ? `FAILED (${p.fetchStatus ?? 'ERR'})`
      : p.fetchStatus !== null && p.fetchStatus !== undefined
        ? String(p.fetchStatus)
        : 'LIVE_DOM';
    const priceLabel = typeof p.displayedPriceEur === 'number' ? `${p.displayedPriceEur.toFixed(2)} EUR` : 'N/A';
    const impLinkLabel = p.fetchFailed
      ? 'Skipped'
      : p.hasBadImpressumLink
        ? 'BROKEN_OR_HIDDEN'
        : p.hasWorkingImpressumLink
          ? 'OK'
          : p.pageRole === 'impressum'
            ? 'SELF_IMPRESSUM'
            : 'N/A';
    const tmgOdrLabel = p.fetchFailed
      ? 'Skipped'
      : [
          p.hasActiveTmgCitation ? 'TMG_OBSOLETE' : 'DDG_OK',
          p.hasOdrViolation ? 'ODR_VIOLATION' : 'ODR_CLEAN',
        ].join(' / ');
    const vatLabel = p.fetchFailed
      ? 'Skipped'
      : p.hasInvalidVatId
        ? 'INVALID_OR_PLACEHOLDER'
        : p.hasValidVatId
          ? (p.validVatIds || []).join(';') || 'VALID'
          : 'N/A';
    const pangvLabel = p.fetchFailed
      ? 'Skipped'
      : p.isB2bOnly
        ? 'B2B_EXEMPT'
        : !p.hasDisplayedPrice || (p.pageRole !== 'pdp' && p.pageRole !== 'checkout')
          ? 'N/A'
          : [
              p.hasVatNotice ? 'MwSt:OK' : 'MwSt:MISS',
              p.hasWorkingShippingDisclosure ? 'Ship:OK' : 'Ship:MISS',
              p.requiresGrundpreis
                ? p.hasOutdated100gGrundpreis
                  ? 'GP:OLD_100G'
                  : p.hasValidGrundpreis
                    ? 'GP:OK'
                    : 'GP:MISS'
                : 'GP:N/A',
            ].join(' | ');

    rows.push(
      toCsvRow([
        p.pageNumber ?? '',
        p.pageId || '',
        p.title || '',
        p.pageRole || 'general',
        profile,
        p.url || '',
        fetchLabel,
        priceLabel,
        impLinkLabel,
        tmgOdrLabel,
        vatLabel,
        pangvLabel,
        Array.isArray(p.detectedPlatforms) && p.detectedPlatforms.length > 0 ? p.detectedPlatforms.join('; ') : 'None',
        p.criticalCount ?? 0,
        p.highCount ?? 0,
        p.mediumCount ?? 0,
        p.lowCount ?? 0,
        p.pageScore ?? 0,
        String(p.status || 'fail').toUpperCase(),
        legalNote,
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

export function exportRemediationRegisterCsv(dossier, opts = {}) {
  const lang = normalizeLanguage(opts.language || dossier?.language || 'en');
  const isDe = lang === 'de';
  const headers = isDe
    ? [
        'Befund-ID',
        'Regel-ID',
        'Regel-Slug',
        'Schweregrad',
        'Kategorie',
        'Pr\u00fcfprofil',
        'Seiten-ID',
        'Seitentitel',
        'Seiten-URL',
        'Titel',
        'Normbezug (\u00a7 5 DDG / EU 2024/3228 / PAngV / VSBG)',
        'Beobachteter Nachweis (PII-bereinigt)',
        'Technische Handlungsempfehlung (Kein RDG)',
      ]
    : [
        'Finding ID',
        'Rule ID',
        'Rule Slug',
        'Severity',
        'Category',
        'Audit Profile',
        'Page ID',
        'Page Title',
        'Page URL',
        'Title',
        'Statutory Anchor (\u00a7 5 DDG / EU 2024/3228 / PAngV / VSBG)',
        'Observed Evidence (PII-Scrubbed)',
        'Recommended Technical Remediation (Non-RDG QA)',
      ];

  const rows = [toCsvRow(headers)];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  const profile = dossier?.auditProfile || 'all_rules';
  for (const f of findings) {
    const rule = getRuleById(f.ruleId || f.code);
    rows.push(
      toCsvRow([
        f.id || '',
        f.ruleId || f.code || '',
        f.ruleSlug || rule?.slug || '',
        String(f.severity || 'medium').toUpperCase(),
        f.category || rule?.category || '',
        profile,
        f.pageId || '',
        f.pageTitle || '',
        f.pageUrl || '',
        getLocalizedRuleField(rule, 'title', lang) || f.title || '',
        rule?.statutoryAnchor || f.statutoryAnchor || '',
        f.evidence || '',
        getLocalizedRuleField(rule, 'remediation', lang) || f.remediation || '',
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}
