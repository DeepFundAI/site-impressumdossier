/**
 * ImpressumDossier Local v1.0.1 -- Core Dossier Model, Strict Brand Validation (zero .slice() truncation),
 * Strict Contact Email PII Guard (#2035 + #2064: blocks +cc, 00<cc>, DE 01[567], UK 07xxx, non-plus delimited
 * country-code phones & letter-adjacent 10-14 digit runs), Batch Snapshot Normalization (full zone pass-through),
 * Tier Slicing, and SHA-256 Fingerprinting.
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source).
 */
import {
  COPYRIGHT_NOTICE,
  COPYRIGHT_NOTICE_FULL,
  DICTIONARY_UPDATED_AT,
  IMPRESSUM_RULE_DB,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  SCOPE_DISCLAIMER,
  SCOPE_DISCLAIMER_DE,
  STATUTORY_NOTICE,
  normalizeAuditProfile,
  normalizeHostname,
  normalizeLanguage,
} from './impressum-rules.js';
import {
  IMPRESSUM_ANALYZER_META,
  analyzeImpressumBatch,
  recalculateDossierForProfile,
  redactSensitiveSnippets,
  redactUrlSensitiveQuery,
} from './impressum-analyzer.js';
import { FREE_FINDING_CAP, FREE_PAGE_CAP } from './license-guard.js';

export const FIELD_LIMITS = Object.freeze({
  agencyName: 80,
  clientName: 80,
  projectTitle: 120,
  auditorName: 60,
  contactEmail: 100,
  reportNotes: 500,
  logoMaxBytes: 250 * 1024,
  logoAllowedMimes: Object.freeze(['image/png', 'image/jpeg']),
});

export const DEFAULT_BRAND_CONFIG = Object.freeze({
  agencyName: 'ImpressumDossier Local Compliance QA Desk',
  clientName: 'DACH E-Commerce Storefront Audit Client',
  projectTitle: 'DACH Storefront \u00a7 5 DDG, EU ODR & \u00a7\u00a7 3-6 PAngV Technical Pre-Check',
  auditorName: 'DACH E-Commerce Technical QA Reviewer',
  contactEmail: 'compliance-qa@example.de',
  primaryColor: '#102A43',
  accentColor: '#0E7490',
  logoDataUrl: '',
  reportNotes: '',
  auditProfile: 'all_rules',
  language: 'en',
});

export const STRICT_SINGLE_EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;
const LOGO_DATA_URL_RE = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/;
const HTTP_URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const EXTRA_WINANSI_CODES = new Set([
  0x0009, 0x000a, 0x000d,
  0x2013, 0x2014, 0x2018, 0x2019, 0x201a, 0x201c, 0x201d, 0x201e,
  0x2022, 0x2026, 0x20ac, 0x2122,
]);

// #2035 P2-2 + #1969 P1-4 + #2064 P2-2: Strict embedded phone/SSN PII blocklist in contactEmail
const LOCAL_PART_EMBEDDED_PHONE_RE = new RegExp(
  [
    '\\+[1-9]\\d{0,2}(?:[._-]?\\d){7,13}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])00[1-9]\\d{0,2}(?:[._-]?\\d){7,13}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])\\d{3}[._-]\\d{3}[._-]\\d{4}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])\\d{3}-\\d{2}-\\d{4}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])01[567]\\d(?:[._-]?\\d){6,9}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])07\\d{3}[._-]?\\d{6}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])0[2-9]\\d{1,3}[._-]\\d(?:[._-]?\\d){3,9}(?:$|[A-Za-z._+-])',
    '(?:^|[A-Za-z._+-])\\d{10,14}(?:$|[A-Za-z._+-])',
  ].join('|')
);

function hasEmbeddedDelimitedPhone(segment) {
  const s = String(segment || '');
  if (/(?<!\d)\d{10,14}(?!\d)/.test(s)) return true;
  const multiSepRe = /\d+(?:[._-]\d+){2,}/g;
  let m;
  while ((m = multiSepRe.exec(s)) !== null) {
    const digits = m[0].replace(/\D/g, '');
    if (digits.length >= 9 && digits.length <= 15) return true;
  }
  const singleSepRe = /\d+[._-]\d+/g;
  while ((m = singleSepRe.exec(s)) !== null) {
    const digits = m[0].replace(/\D/g, '');
    if (digits.length >= 10 && digits.length <= 15) return true;
  }
  return false;
}

export function isStrictSafeContactEmail(email) {
  if (typeof email !== 'string') return false;
  const trimmed = email.trim();
  if (!trimmed || trimmed !== email) return false;
  if (!STRICT_SINGLE_EMAIL_RE.test(trimmed)) return false;
  const atIdx = trimmed.indexOf('@');
  const localPart = atIdx > 0 ? trimmed.slice(0, atIdx) : '';
  const domainPart = atIdx > 0 ? trimmed.slice(atIdx + 1) : '';
  if (!localPart || !domainPart) return false;
  if (LOCAL_PART_EMBEDDED_PHONE_RE.test(localPart)) return false;
  if (LOCAL_PART_EMBEDDED_PHONE_RE.test(domainPart)) return false;
  if (hasEmbeddedDelimitedPhone(localPart)) return false;
  if (hasEmbeddedDelimitedPhone(domainPart)) return false;
  if (redactSensitiveSnippets(localPart) !== localPart) return false;
  if (redactSensitiveSnippets(domainPart) !== domainPart) return false;
  return true;
}

export function isStrictWinAnsi(text) {
  if (typeof text !== 'string') return false;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    const inAscii = code >= 0x20 && code <= 0x7e;
    const inLatin1 = code >= 0xa0 && code <= 0xff;
    if (!inAscii && !inLatin1 && !EXTRA_WINANSI_CODES.has(code)) {
      return false;
    }
  }
  return true;
}

function estimateBase64Bytes(base64Body) {
  const clean = base64Body.replace(/[\r\n]/g, '');
  let padding = 0;
  if (clean.endsWith('==')) padding = 2;
  else if (clean.endsWith('=')) padding = 1;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

export function validateBrandConfig(input) {
  const src = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const strFields = [
    ['agencyName', true],
    ['clientName', false],
    ['projectTitle', false],
    ['auditorName', true],
    ['contactEmail', false],
    ['reportNotes', false],
  ];

  const normalized = {};
  for (const [key, required] of strFields) {
    const raw = src[key] !== undefined && src[key] !== null ? src[key] : DEFAULT_BRAND_CONFIG[key];
    if (typeof raw !== 'string') {
      errors.push(`BLOCKED: ${key} must be a string.`);
      normalized[key] = '';
      continue;
    }
    const trimmed = raw.trim();
    const maxLen = FIELD_LIMITS[key];
    if (required && trimmed.length === 0) {
      errors.push(`BLOCKED: ${key} is required and cannot be empty.`);
    } else if (trimmed.length > maxLen) {
      errors.push(`BLOCKED: ${key} exceeds maximum length of ${maxLen} characters (got ${trimmed.length}).`);
    } else if (!isStrictWinAnsi(trimmed)) {
      errors.push(`BLOCKED: ${key} contains unsupported non-WinAnsi characters (Latin-1/ASCII only).`);
    }
    normalized[key] = trimmed;
  }

  if (normalized.contactEmail && !isStrictSafeContactEmail(normalized.contactEmail)) {
    errors.push(
      'BLOCKED: contactEmail must be a single valid email address without spaces, multiple addresses, or embedded phone/SSN PII.'
    );
  }

  for (const colorKey of ['primaryColor', 'accentColor']) {
    const rawColor =
      src[colorKey] !== undefined && src[colorKey] !== null ? src[colorKey] : DEFAULT_BRAND_CONFIG[colorKey];
    if (typeof rawColor !== 'string') {
      errors.push(`BLOCKED: ${colorKey} must be a 6-digit hex color string (#RRGGBB).`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
      continue;
    }
    const trimmedColor = rawColor.trim();
    if (!HEX_COLOR_RE.test(trimmedColor)) {
      errors.push(`BLOCKED: ${colorKey} must be a strict 6-digit hex color (#RRGGBB), got "${trimmedColor}".`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
    } else {
      normalized[colorKey] = trimmedColor.toUpperCase();
    }
  }

  normalized.auditProfile = normalizeAuditProfile(src.auditProfile || DEFAULT_BRAND_CONFIG.auditProfile);
  normalized.language = normalizeLanguage(src.language || DEFAULT_BRAND_CONFIG.language);

  const rawLogoInput = src.logoDataUrl !== undefined && src.logoDataUrl !== null ? src.logoDataUrl : '';
  if (typeof rawLogoInput !== 'string') {
    errors.push('BLOCKED: logoDataUrl must be a string.');
    normalized.logoDataUrl = '';
  } else {
    const rawLogo = rawLogoInput.trim();
    if (rawLogo.length > 0) {
      const match = LOGO_DATA_URL_RE.exec(rawLogo);
      if (!match) {
        errors.push('BLOCKED: logoDataUrl must be a base64 PNG or JPEG data URL.');
      } else {
        const byteSize = estimateBase64Bytes(match[2]);
        if (byteSize === 0) {
          errors.push('BLOCKED: logoDataUrl contains empty image payload.');
        } else if (byteSize > FIELD_LIMITS.logoMaxBytes) {
          errors.push(
            `BLOCKED: logoDataUrl exceeds 250 KB limit (${byteSize} bytes > ${FIELD_LIMITS.logoMaxBytes} bytes).`
          );
        }
      }
    }
    normalized.logoDataUrl = rawLogo;
  }

  return {
    ok: errors.length === 0,
    status: errors.length === 0 ? 'VALID' : 'BLOCKED',
    errors,
    normalized,
  };
}

export function safeScalarString(value, fallback = '') {
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return fallback;
}

function safeNumberOrNull(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function isValidHttpUrl(val) {
  return typeof val === 'string' && HTTP_URL_RE.test(val.trim());
}

function normalizeLinkRecord(item) {
  if (!item || typeof item !== 'object') return null;
  const rawHref = safeScalarString(item.rawHref !== undefined ? item.rawHref : item.href, '');
  const href = safeScalarString(item.href || rawHref, '');
  const zoneRaw = safeScalarString(item.zone, 'unknown').toLowerCase();
  const zone = ['main', 'header', 'footer', 'nav', 'aside', 'unknown'].includes(zoneRaw) ? zoneRaw : 'unknown';
  return {
    text: redactSensitiveSnippets(safeScalarString(item.text, '').slice(0, 140)),
    href: redactUrlSensitiveQuery(href),
    rawHref: redactUrlSensitiveQuery(rawHref),
    zone,
    contrastRatio: safeNumberOrNull(item.contrastRatio),
    fontSizePx: safeNumberOrNull(item.fontSizePx),
    hasValidHashTarget: typeof item.hasValidHashTarget === 'boolean' ? item.hasValidHashTarget : undefined,
    isHidden: Boolean(item.isHidden),
    isHiddenOrLowContrast: Boolean(item.isHiddenOrLowContrast),
    hiddenReason: safeScalarString(item.hiddenReason, '').slice(0, 80),
  };
}

export function normalizePageSnapshot(raw, index = 0) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const url = redactUrlSensitiveQuery(safeScalarString(src.url, ''));
  const title = redactSensitiveSnippets(safeScalarString(src.title, url || `Page ${index + 1}`)).slice(0, 180);
  const fetchStatus = safeNumberOrNull(src.fetchStatus);
  const fetchFailed =
    Boolean(src.fetchFailed) ||
    Boolean(src.failed) ||
    (fetchStatus !== null && (fetchStatus === 0 || fetchStatus >= 400));

  const mapLinks = (arr) => (Array.isArray(arr) ? arr.map(normalizeLinkRecord).filter(Boolean).slice(0, 80) : []);
  const mapStrArr = (arr, maxLen = 200) =>
    Array.isArray(arr)
      ? arr
          .map((x) => redactSensitiveSnippets(safeScalarString(typeof x === 'object' ? x?.snippet || x?.text : x, '')).slice(0, maxLen))
          .filter(Boolean)
          .slice(0, 60)
      : [];

  const rawPricing = src.pricingSignals && typeof src.pricingSignals === 'object' ? src.pricingSignals : {};
  const rawPriceNum = safeNumberOrNull(rawPricing.displayedPriceEur);
  const pricingSignals = {
    displayedPriceEur: rawPriceNum !== null && rawPriceNum > 0 ? Number(rawPriceNum.toFixed(2)) : null,
    hasDisplayedPrice:
      typeof rawPricing.hasDisplayedPrice === 'boolean' ? rawPricing.hasDisplayedPrice : undefined,
    isB2bOnly: rawPricing.isB2bOnly === true,
    hasVatNotice: rawPricing.hasVatNotice === true,
    hasFreeShipping: rawPricing.hasFreeShipping === true,
    hasShippingMention: rawPricing.hasShippingMention === true,
    requiresGrundpreis:
      typeof rawPricing.requiresGrundpreis === 'boolean' ? rawPricing.requiresGrundpreis : undefined,
    hasValidGrundpreis: rawPricing.hasValidGrundpreis === true,
    hasOutdated100gGrundpreis: rawPricing.hasOutdated100gGrundpreis === true,
    hasAddToCartButton: rawPricing.hasAddToCartButton === true,
    hasCheckoutForm: rawPricing.hasCheckoutForm === true,
  };

  const rawImp = src.impressumSignals && typeof src.impressumSignals === 'object' ? src.impressumSignals : {};
  const impressumSignals = {
    hasDdgCitation: rawImp.hasDdgCitation === true,
    hasPostfach: rawImp.hasPostfach === true,
    hasStreetAddress: rawImp.hasStreetAddress === true,
    hasCorporateForm: rawImp.hasCorporateForm === true,
    hasProviderName: rawImp.hasProviderName === true,
    hasEmail: rawImp.hasEmail === true,
    hasSecondContact: rawImp.hasSecondContact === true,
    hasContactForm: rawImp.hasContactForm === true,
    hasContactPageLink: rawImp.hasContactPageLink === true,
    hasRepresentative: rawImp.hasRepresentative === true,
    hasCommercialRegister: rawImp.hasCommercialRegister === true,
    hasVsbgNotice: rawImp.hasVsbgNotice === true,
    vatIds: Array.isArray(rawImp.vatIds) ? rawImp.vatIds.map((v) => safeScalarString(v, '')).filter(Boolean).slice(0, 20) : [],
  };

  return {
    pageId: safeScalarString(src.pageId, `page-${index + 1}`),
    url,
    title,
    pageRole: safeScalarString(src.pageRole, ''),
    isStorefrontHome: Boolean(src.isStorefrontHome),
    fetchStatus,
    fetchFailed,
    fetchError: redactSensitiveSnippets(safeScalarString(src.fetchError, '')).slice(0, 140),
    visibleText: String(src.visibleText || '').slice(0, 18000),
    impressumLinks: mapLinks(src.impressumLinks),
    shippingLinks: mapLinks(src.shippingLinks),
    odrLinks: mapLinks(src.odrLinks),
    odrTextMentions: mapStrArr(src.odrTextMentions, 180),
    tmgCitations: Array.isArray(src.tmgCitations) ? src.tmgCitations.slice(0, 30) : [],
    ddgCitations: mapStrArr(src.ddgCitations, 160),
    impressumSignals,
    pricingSignals,
    scripts: Array.isArray(src.scripts) ? src.scripts.map((s) => redactUrlSensitiveQuery(safeScalarString(s, ''))).filter(Boolean).slice(0, 120) : [],
    htmlSnippets: mapStrArr(src.htmlSnippets, 240),
    detectedPlatforms: mapStrArr(src.detectedPlatforms, 80),
  };
}

export function validateBatchSnapshot(input) {
  const src = input && typeof input === 'object' ? input : null;
  if (!src) {
    return { ok: false, errors: ['Batch JSON must be an object.'], normalized: null };
  }
  const rawPages = Array.isArray(src.pages) ? src.pages : Array.isArray(src.snapshots) ? src.snapshots : null;
  if (!rawPages || rawPages.length === 0) {
    return { ok: false, errors: ['Batch JSON must contain a non-empty pages array.'], normalized: null };
  }
  const errors = [];
  const normalizedPages = [];
  for (let i = 0; i < rawPages.length; i += 1) {
    const p = rawPages[i];
    if (!p || typeof p !== 'object') {
      errors.push(`Page at index ${i} must be an object.`);
      continue;
    }
    const urlStr = safeScalarString(p.url, '');
    if (urlStr && !isValidHttpUrl(urlStr)) {
      errors.push(`Page at index ${i} has invalid HTTP(S) URL: "${urlStr.slice(0, 60)}".`);
      continue;
    }
    normalizedPages.push(normalizePageSnapshot(p, i));
  }
  if (errors.length > 0) return { ok: false, errors, normalized: null };
  return {
    ok: true,
    errors: [],
    normalized: {
      batchName: redactSensitiveSnippets(safeScalarString(src.batchName, 'Imported DACH Audit Batch')).slice(0, 120),
      auditProfile: normalizeAuditProfile(src.auditProfile || 'all_rules'),
      language: normalizeLanguage(src.language || 'en'),
      generatedAt: safeScalarString(src.generatedAt, new Date().toISOString()),
      pages: normalizedPages,
    },
  };
}

export function buildImpressumDossier(batchOrDossier, brandInput = {}, opts = {}) {
  const brandCheck = validateBrandConfig(brandInput || batchOrDossier?.brand || DEFAULT_BRAND_CONFIG);
  const brand = brandCheck.normalized;
  const auditProfile = normalizeAuditProfile(opts.auditProfile || brand.auditProfile || batchOrDossier?.auditProfile || 'all_rules');
  const language = normalizeLanguage(opts.language || brand.language || batchOrDossier?.language || 'en');

  let base;
  if (batchOrDossier && Array.isArray(batchOrDossier.pages) && batchOrDossier.pages[0] && 'pageScore' in batchOrDossier.pages[0]) {
    base = recalculateDossierForProfile(batchOrDossier, auditProfile, language);
  } else {
    const rawPages = Array.isArray(batchOrDossier?.pages)
      ? batchOrDossier.pages.map((p, i) => normalizePageSnapshot(p, i))
      : Array.isArray(batchOrDossier)
        ? batchOrDossier.map((p, i) => normalizePageSnapshot(p, i))
        : [];
    base = analyzeImpressumBatch(rawPages, {
      auditProfile,
      language,
      batchName: batchOrDossier?.batchName || 'DACH Storefront Compliance Audit Batch',
      targetUrl: batchOrDossier?.targetUrl || rawPages[0]?.url || '',
      generatedAt: opts.generatedAt || batchOrDossier?.generatedAt || new Date().toISOString(),
    });
  }

  return {
    ...base,
    productName: PRODUCT_NAME,
    productVersion: PRODUCT_VERSION,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    copyrightNotice: COPYRIGHT_NOTICE,
    copyrightNoticeFull: COPYRIGHT_NOTICE_FULL,
    scopeDisclaimer: language === 'de' ? SCOPE_DISCLAIMER_DE : SCOPE_DISCLAIMER,
    statutoryNotice: STATUTORY_NOTICE,
    targetHost: normalizeHostname(base.targetUrl),
    ruleDbMeta: {
      ruleCount: IMPRESSUM_RULE_DB.ruleCount,
      signatureCount: IMPRESSUM_RULE_DB.signatureCount,
      analyzerVersion: IMPRESSUM_ANALYZER_META.productVersion,
    },
    brand: { ...brand, auditProfile, language },
  };
}

export function sliceDossierForTier(dossier, capabilities = {}) {
  const allowAllPages = Boolean(capabilities.allowUnlimitedBatch);
  const allowAllFindings = Boolean(capabilities.allowFullRegister);
  const maxPages = allowAllPages ? Number.POSITIVE_INFINITY : Number(capabilities.maxPdfPages || FREE_PAGE_CAP);
  const maxFindings = allowAllFindings ? Number.POSITIVE_INFINITY : Number(capabilities.maxPdfFindings || FREE_FINDING_CAP);
  const pages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  return {
    includedPages: pages.slice(0, maxPages),
    includedFindings: findings.slice(0, maxFindings),
  };
}

export async function computeDossierSha256(dossier) {
  const canonical = JSON.stringify({
    productName: dossier?.productName || PRODUCT_NAME,
    productVersion: dossier?.productVersion || PRODUCT_VERSION,
    auditProfile: dossier?.auditProfile || 'all_rules',
    language: dossier?.language || 'en',
    score: dossier?.score ?? 0,
    pdfProfile: dossier?.pdfProfile || null,
    pages: (dossier?.pages || []).map((p) => ({
      url: p.url,
      pageRole: p.pageRole,
      pageScore: p.pageScore,
      status: p.status,
      fetchFailed: Boolean(p.fetchFailed),
    })),
    findings: (dossier?.findings || []).map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      evidence: f.evidence,
    })),
  });
  const bytes = new TextEncoder().encode(canonical);
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Fallback deterministic 64-hex digest if SubtleCrypto unavailable
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < bytes.length; i += 1) {
    h1 = Math.imul(h1 ^ bytes[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (bytes[i] + i), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`.repeat(4);
}

export function serializeBatchExportJson(dossier) {
  const built = buildImpressumDossier(dossier, dossier?.brand || DEFAULT_BRAND_CONFIG);
  const safeExport = {
    schema: 'impressumdossier-batch-v1',
    productName: built.productName,
    productVersion: built.productVersion,
    copyrightNotice: COPYRIGHT_NOTICE,
    scopeDisclaimer: built.scopeDisclaimer,
    auditProfile: built.auditProfile,
    language: built.language,
    batchName: built.batchName,
    generatedAt: built.generatedAt,
    score: built.score,
    grade: built.grade,
    summary: built.summary,
    pages: built.pages.map((p) => ({
      pageNumber: p.pageNumber,
      pageId: p.pageId,
      url: redactUrlSensitiveQuery(p.url),
      title: redactSensitiveSnippets(p.title),
      pageRole: p.pageRole,
      fetchStatus: p.fetchStatus,
      fetchFailed: Boolean(p.fetchFailed),
      displayedPriceEur: p.displayedPriceEur,
      hasWorkingImpressumLink: Boolean(p.hasWorkingImpressumLink),
      hasActiveTmgCitation: Boolean(p.hasActiveTmgCitation),
      hasOdrViolation: Boolean(p.hasOdrViolation),
      hasValidVatId: Boolean(p.hasValidVatId),
      requiresGrundpreis: Boolean(p.requiresGrundpreis),
      hasValidGrundpreis: Boolean(p.hasValidGrundpreis),
      hasOutdated100gGrundpreis: Boolean(p.hasOutdated100gGrundpreis),
      detectedPlatforms: p.detectedPlatforms,
      pageScore: p.pageScore,
      status: p.status,
    })),
    findings: built.findings.map((f) => ({
      ...f,
      pageUrl: redactUrlSensitiveQuery(f.pageUrl),
      evidence: redactSensitiveSnippets(f.evidence),
    })),
  };
  return JSON.stringify(safeExport, null, 2);
}
