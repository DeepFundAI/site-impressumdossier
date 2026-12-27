/**
 * Pure-local deterministic DACH / German Impressum, EU ODR & PAngV Analyzer (v1.0.1).
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Built-in precision & anti-false-positive defenses (#2064 + #2078 + #2103 + #2118):
 * - Strict transactional route precedence: /checkout/* & /products/* ALWAYS outrank policy keywords
 *   (/products/impressum-book -> pdp, /checkout/versand -> checkout, /datenschutz -> general).
 * - Historical Sec. 5 TMG exemption (Sec. 5 DDG (frueher Sec. 5 TMG) / ersetzt Sec. 5 TMG / formerly Sec. 5 TMG -> 0 IMP-02).
 * - Discontinued EU ODR plain-text exemption (eingestellt / discontinued with ZERO live <a href> -> 0 IMP-03).
 * - Spec-table weight/dimension guard (Abmessungen/Artikelgewicht/Dimensions -> 0 IMP-10),
 *   no-price guard (displayedPriceEur=null), and B2B-only guard (nur fuer Gewerbetreibende -> 0 PAngV).
 * - Zone-aware link contract: main legible working link exempts duplicate footer low-contrast link;
 *   standard footer Impressum link is compliant; visibility:collapse/broken links strictly flagged.
 * - Full-chain PII redaction preserving statutory dates, 64-hex SHA-256, and valid public VAT IDs (DE/ATU/CHE).
 */
import {
  DACH_STACK_SIGNATURES,
  DICTIONARY_UPDATED_AT,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  getAllowedRuleIdsForProfile,
  getRuleById,
  normalizeAuditProfile,
  normalizeLanguage,
} from './impressum-rules.js';

export const IMPRESSUM_ANALYZER_META = Object.freeze({
  productName: PRODUCT_NAME,
  productVersion: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
});

// --- Placeholder & Broken Href Detection ---
export const PLACEHOLDER_HREF_RE =
  /^\s*(?:$|javascript\s*:.*|about:blank|void\s*\(.*\)|data:text\/html.*)\s*$/i;
const FAKE_HASH_RE = /^#(?:top|bottom|start|oben|nach-oben|none|null|void|0)?$/i;

function normalizePathnameForCompare(p) {
  const s = String(p || '/');
  return s.length > 1 && s.endsWith('/') ? s.slice(0, -1) : s;
}

export function isPlaceholderHref(rawHref, pageUrl = '', hasValidHashTarget = undefined) {
  const s = String(rawHref === null || rawHref === undefined ? '' : rawHref).trim();
  if (!s) return true;
  if (PLACEHOLDER_HREF_RE.test(s)) return true;
  if (s.startsWith('#')) {
    if (FAKE_HASH_RE.test(s)) return true;
    return hasValidHashTarget !== true;
  }
  const hashIdx = s.indexOf('#');
  const rawHash = hashIdx >= 0 ? s.slice(hashIdx) : '';
  try {
    const u = pageUrl ? new URL(s, String(pageUrl)) : new URL(s);
    if (u.protocol === 'javascript:' || u.protocol === 'about:' || u.protocol === 'data:') return true;
    if (rawHash) {
      let isSamePage = false;
      if (pageUrl) {
        try {
          const pu = new URL(String(pageUrl));
          isSamePage =
            u.origin === pu.origin &&
            normalizePathnameForCompare(u.pathname) === normalizePathnameForCompare(pu.pathname) &&
            u.search === pu.search;
        } catch {
          isSamePage = false;
        }
      }
      const isRootNoQuery = u.pathname === '/' && !u.search;
      if (FAKE_HASH_RE.test(rawHash) && (isSamePage || isRootNoQuery || rawHash === '#')) {
        return true;
      }
      if (isSamePage) {
        return hasValidHashTarget !== true;
      }
    }
  } catch {
    if (s.startsWith('#') || /^javascript\s*:/i.test(s)) return true;
    if (/^\/?#(?:top|bottom|start|oben|nach-oben|none|null|void|0)?$/i.test(s)) return true;
  }
  return false;
}

// --- Full-Chain PII Redaction (Preserves public VAT IDs DE/ATU/CHE, statutory dates & 64-hex SHA-256) ---
const SHA64_RE = /\b[0-9a-f]{64}\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g;
const PCT_EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}%40[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/gi;
export const IBAN_RE = /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g;
const SSN_HYPHEN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const SSN_SPACE_RE = /\b\d{3}\s\d{2}\s\d{4}\b/g;
const US_PHONE_RE =
  /(?<![A-Za-z0-9])(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?![A-Za-z0-9])/g;
const INTL_PHONE_RE = new RegExp(
  [
    '(?<![A-Za-z0-9])(?:\\+|00)[1-9]\\d{0,2}[\\s./-]?\\(?\\d{1,5}\\)?(?:[\\s./-]?\\d){5,11}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])01[567]\\d[\\s./-]?\\d{3,4}[\\s./-]?\\d{3,5}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])07\\d{3}[\\s.-]?\\d{6}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])0[2-9]\\d{1,4}[\\s./-]\\d{2,4}[\\s./-]?\\d{2,6}(?![A-Za-z0-9])',
  ].join('|'),
  'g'
);
const SENSITIVE_QUERY_KEYS = new Set([
  'email', 'e-mail', 'mail', 'phone', 'tel', 'telefon', 'mobile', 'handy',
  'ssn', 'iban', 'token', 'key', 'auth', 'password', 'pass', 'pwd', 'secret', 'user', 'name',
]);

function isProtectedIdentifier(matchStr, fullStr, offset) {
  const before = fullStr.slice(Math.max(0, offset - 12), offset);
  const after = fullStr.slice(offset + matchStr.length, Math.min(fullStr.length, offset + matchStr.length + 12));
  // Protect 64-hex SHA-256 digests and DACH VAT IDs (DE + 9 digits, ATU + 8 digits, CHE-xxx.xxx.xxx)
  if (/[0-9a-f]{16,}/i.test(before + matchStr + after)) return true;
  if (/(?:DE|ATU|CHE-?)\s*$/i.test(before)) return true;
  // Protect statutory dates like 2024-05-14, 2025-07-20, 2022-05-28, 14.05.2024, 20.07.2025
  if (/^\d{4}-\d{2}-\d{2}$/.test(matchStr) || /^\d{2}\.\d{2}\.\d{4}$/.test(matchStr)) return true;
  // Protect register numbers like HRB 123456
  if (/(?:HRB|HRA|VR|GnR|PR|UST|UID)\s*$/i.test(before)) return true;
  return false;
}

export function redactUrlSensitiveQuery(urlStr) {
  const raw = String(urlStr || '').trim();
  if (!raw) return '';
  try {
    const u = new URL(raw);
    let changed = false;
    for (const [k, v] of u.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (SENSITIVE_QUERY_KEYS.has(kl) || EMAIL_RE.test(v) || PCT_EMAIL_RE.test(v) || SSN_HYPHEN_RE.test(v) || IBAN_RE.test(v)) {
        u.searchParams.set(k, '[REDACTED]');
        changed = true;
      }
      EMAIL_RE.lastIndex = 0;
      PCT_EMAIL_RE.lastIndex = 0;
      SSN_HYPHEN_RE.lastIndex = 0;
      IBAN_RE.lastIndex = 0;
    }
    let out = changed ? u.toString() : raw;
    out = out.replace(PCT_EMAIL_RE, '[REDACTED_EMAIL]').replace(EMAIL_RE, '[REDACTED_EMAIL]');
    return out;
  } catch {
    return raw.replace(PCT_EMAIL_RE, '[REDACTED_EMAIL]').replace(EMAIL_RE, '[REDACTED_EMAIL]');
  }
}

export function redactSensitiveSnippets(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  const preserved = [];
  text = text.replace(SHA64_RE, (m) => {
    const tok = `__PRESERVE_SHA_${preserved.length}__`;
    preserved.push(m);
    return tok;
  });
  text = text.replace(PCT_EMAIL_RE, '[REDACTED_EMAIL]');
  text = text.replace(EMAIL_RE, '[REDACTED_EMAIL]');
  text = text.replace(IBAN_RE, (m) => {
    const compact = m.replace(/[\s-]/g, '');
    if (compact.length < 15 || compact.length > 34) return m;
    return '[REDACTED_IBAN]';
  });
  text = text.replace(SSN_HYPHEN_RE, (m, off, s) => (isProtectedIdentifier(m, s, off) ? m : '[REDACTED_SSN]'));
  text = text.replace(SSN_SPACE_RE, (m, off, s) => (isProtectedIdentifier(m, s, off) ? m : '[REDACTED_SSN]'));
  text = text.replace(US_PHONE_RE, (m, off, s) => (isProtectedIdentifier(m, s, off) ? m : '[REDACTED_PHONE]'));
  text = text.replace(INTL_PHONE_RE, (m, off, s) => {
    if (isProtectedIdentifier(m, s, off)) return m;
    const digits = m.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) return m;
    return '[REDACTED_PHONE]';
  });
  for (let i = 0; i < preserved.length; i += 1) {
    text = text.replace(`__PRESERVE_SHA_${i}__`, preserved[i]);
  }
  return text;
}

// --- Route Classification (#2118 strict transactional precedence over policy keywords) ---
const EXPLICIT_CHECKOUT_PATH_RE =
  /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?(?:checkout|kasse|warenkorb|cart|basket|bag|order-review|order-summary|bestellung|payment|zahlung|pay)(?:\/|\.html?|$)/i;
const EXPLICIT_PDP_PATH_RE =
  /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?(?:products?|produkt(?:e)?|pdp|item|sku|artikel|ware|shop\/[^/]+)\//i;
const STATIC_GENERAL_PATH_RE =
  /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?(?:datenschutz(?:erkl[a-z\u00e4\u00f6\u00fc]+)?|privacy(?:-policy)?|ueber-uns|\u00fcber-uns|uber-uns|about(?:-us)?|blog|news|magazin|karriere|careers|jobs|kontakt|contact|faq|hilfe|help|suche|search|kategorie|category)(?:\/|\.html?|$)/i;
const IMPRESSUM_PATH_RE =
  /(?:^|\/)(?:impressum|imprint|legal-notice|anbieterkennzeichnung|rechtliche-hinweise|site-notice|masthead)(?:\/|\.html?|$)/i;
const POLICY_PATH_RE =
  /(?:^|\/)(?:agb|terms(?:-of-(?:sale|service|use))?|nutzungsbedingungen|widerruf(?:sbelehrung|srecht)?|withdrawal|versand(?:kosten|bedingungen|info)?|lieferbedingungen|shipping(?:-policy)?)(?:\/|\.html?|$)/i;

export function inferPageRole(url, title = '', visibleText = '', hints = {}) {
  let pathname = '/';
  try {
    pathname = new URL(String(url || '')).pathname || '/';
  } catch {
    pathname = String(url || '').startsWith('/') ? String(url) : '/';
  }

  // 1. Transactional checkout ALWAYS wins (e.g., /checkout/versand -> checkout)
  if (EXPLICIT_CHECKOUT_PATH_RE.test(pathname)) return 'checkout';
  // 2. Transactional PDP ALWAYS wins (e.g., /products/impressum-book -> pdp)
  if (EXPLICIT_PDP_PATH_RE.test(pathname)) return 'pdp';
  // 3. Static general / privacy / about / blog pages stay general
  if (STATIC_GENERAL_PATH_RE.test(pathname)) {
    if (hints.hasCheckoutForm) return 'checkout';
    return 'general';
  }
  // 4. Impressum legal notice route
  if (IMPRESSUM_PATH_RE.test(pathname)) return 'impressum';
  // 5. Other legal/shipping policy routes
  if (POLICY_PATH_RE.test(pathname)) return 'policy';

  // 6. Content-based fallback for root or custom slugs
  const titleStr = String(title || '');
  const textStr = String(visibleText || '');
  const hasCheckoutCue =
    Boolean(hints.hasCheckoutForm) ||
    /\b(?:zahlungspflichtig\s+bestellen|jetzt\s+kaufen|zur\s+kasse|place\s+order|complete\s+purchase)\b/i.test(textStr);
  const hasAddToCartCue =
    Boolean(hints.hasAddToCartButton) ||
    /\b(?:in\s+den\s+warenkorb|add\s+to\s+cart|add\s+to\s+bag)\b/i.test(textStr);

  if (/\b(?:impressum|anbieterkennzeichnung|legal\s+notice)\b/i.test(titleStr) && !hasAddToCartCue && !hasCheckoutCue) {
    return 'impressum';
  }
  if (hasCheckoutCue) return 'checkout';
  if (hasAddToCartCue) return 'pdp';
  if (hints.pageRole && ['pdp', 'checkout', 'impressum', 'policy', 'general'].includes(String(hints.pageRole).toLowerCase())) {
    return String(hints.pageRole).toLowerCase();
  }
  return 'general';
}

// --- Shared Statutory & Anti-False-Positive Regexes (aligned with impressum-scanner.js) ---
export const TMG_SECTION5_RE = /(?:\u00a7|section|par\.?|paragraph)\s*5\s*(?:abs\.?\s*\d+\s*)?tmg\b/gi;
export const DDG_SECTION5_RE = /(?:\u00a7|section|par\.?|paragraph)\s*5\s*(?:abs\.?\s*\d+\s*)?ddg\b/gi;
export const HISTORICAL_TMG_EXEMPT_RE = new RegExp(
  [
    '(?:fr\\u00fcher|frueher|vormals|ehemals|zuvor|einst|bisher|ersetzt(?:e)?|abgel\\u00f6st|abgeloest|nachfolger(?:\\s+von)?|statt|anstelle|aufgehoben(?:e|en|es)?|formerly|previously|replaces|replaced|supersedes|superseded|repealed|former)\\s+(?:des\\s+|von\\s+|by\\s+|of\\s+)?(?:\\u00a7|section|par\\.?|paragraph)?\\s*5\\s*(?:abs\\.?\\s*\\d+\\s*)?tmg\\b',
    '(?:\\u00a7|section)\\s*5\\s*ddg\\s*\\([^)]{0,45}5\\s*tmg[^)]{0,20}\\)',
    '(?:\\u00a7|section)\\s*5\\s*tmg\\s*(?:wurde\\s+(?:am\\s+[\\d.]+\\s+)?(?:aufgehoben|ersetzt|abgel\\u00f6st)|ist\\s+(?:aufgehoben|au\\u00dfer\\s+kraft)|was\\s+(?:repealed|replaced))',
  ].join('|'),
  'i'
);

export const ODR_URL_RE = /(?:https?:\/\/)?(?:www\.)?ec\.europa\.eu\/consumers\/odr(?:\/[^\s"'<>]*)?/gi;
export const ODR_DISCONTINUED_RE =
  /\b(?:eingestellt|abgeschaltet|beendet|aufgehoben|nicht\s+mehr\s+verf\u00fcgbar|nicht\s+mehr\s+verfuegbar|nicht\s+mehr\s+aktiv|entfallen|discontinued|shut\s*down|permanently\s+closed|repealed|no\s+longer\s+available|2024\/3228)\b/i;

export const B2B_ONLY_RE =
  /\b(?:nur\s+f\u00fcr\s+gewerbetreibende|nur\s+fuer\s+gewerbetreibende|ausschlie\u00dflich\s+f\u00fcr\s+(?:unternehmer|gewerbetreibende|gesch\u00e4ftskunden|b2b)|ausschliesslich\s+fuer\s+(?:unternehmer|gewerbetreibende|geschaeftskunden|b2b)|b2b\s*[-]?\s*only|exclusively\s+for\s+business\s+customers|nur\s+f\u00fcr\s+unternehmer\s+i\.?\s*s\.?\s*d\.?\s*\u00a7\s*14\s*bgb)\b/i;

const SPEC_WEIGHT_CLAUSE_RE =
  /(?:(?<![a-z\u00e4\u00f6\u00fc\u00df])(?:abmessungen|ma\u00dfe|masse|dimensions?|paketma\u00dfe|artikelgewicht|produktgewicht|versandgewicht|paketgewicht|eigengewicht|bruttogewicht|gesamtgewicht|leergewicht|gewicht|fassungsverm\u00f6gen|fassungsvermoegen|nutzinhalt|volumen|volume|kapazit\u00e4t|kapazitaet|capacity|tragkraft|belastbarkeit|tankvolumen|wassertank|f\u00fcllvolumen|fuellvolumen|shipping\s+weight|item\s+weight|product\s+weight|package\s+weight|package\s+dimensions?|gr\u00f6\u00dfe|groesse)|(?<!\bnet\s)\bweight)(?:\s*[:\-]\s*[^\n;|]{0,70}|\s+\d+(?:[.,]\d+)?\s*(?:kg|g|gramm|ml|l|liter|litre|cm|mm|m)\b)/gi;

export const NON_CONSUMABLE_ITEM_RE =
  /\b(?:wasserkocher|kaffeemaschine|espressomaschine|teekocher|kanne|teekanne|kaffeekanne|thermoskanne|isolierkanne|tasse|kaffeetasse|keramiktasse|becher|thermobecher|topf|kochtopf|pfanne|bratpfanne|koffer|trolley|rucksack|tasche|handtasche|reisetasche|box|aufbewahrungsbox|beh\u00e4lter|behaelter|vorratsdose|mixer|standmixer|stabmixer|fritteuse|hei\u00dfluftfritteuse|heissluftfritteuse|k\u00fchlschrank|kuehlschrank|gefrierschrank|waschmaschine|sp\u00fclmaschine|spuelmaschine|geschirrsp\u00fcler|staubsauger|mikrowelle|backofen|toaster|waage|trinkflasche|isolierflasche|kettle|coffee\s+maker|mug|cup|tumbler|pot|pan|suitcase|backpack|bag|container|blender|fryer|fridge|refrigerator|washing\s+machine|vacuum\s+cleaner|eimer|gie\u00dfkanne|blumentopf|vase|schale|sch\u00fcssel|schuessel|teller|karaffe)\b/i;

export const CONSUMABLE_GOOD_RE =
  /\b(?:kaffee|espresso|bohnen|kaffeebohnen|tee|gr\u00fcntee|gruentee|matcha|kakao|honig|oliven\u00f6l|olivenoel|speise\u00f6l|essig|gew\u00fcrz|gewuerz|salz|zucker|mehl|m\u00fcsli|muesli|protein|pulver|kapseln|sirup|saft|wein|bier|limonade|mineralwasser|shampoo|duschgel|seife|creme|lotion|serum|parfum|parf\u00fcm|zahnpasta|waschmittel|sp\u00fclmittel|reiniger|putzmittel|desinfektionsmittel|wandfarbe|lack|farbe|lasur|kleber|klebstoff|\u00f6l|motor\u00f6l|duenger|d\u00fcnger|blumenerde|futter|hundefutter|katzenfutter|coffee|tea|honey|olive\s+oil|detergent|paint|soap|cosmetic)\b/i;

const EXPLICIT_NET_CONTENT_LABEL_RE =
  /\b(?:inhalt|f\u00fcllmenge|fuellmenge|nettogewicht|nettoinhalt|net\s+weight|net\s+volume|abtropfgewicht)\s*[:\-]?\s*\d+(?:[.,]\d+)?\s*(?:kg|g|gramm|ml|l|liter|litre)\b/i;

const NET_CONTENT_UNIT_RE =
  /(?:(?:inhalt|f\u00fcllmenge|fuellmenge|nettogewicht|nettoinhalt|net\s+weight|net\s+volume|menge|packungsgr\u00f6\u00dfe)\s*[:\-]?\s*)?\b(\d+(?:[.,]\d+)?)\s*(kg|g|gramm|ml|l|liter|litre|m\u00b2|qm|m\u00b3|cbm)\b/gi;

const PRICE_NUM_SRC =
  '(?:\\d{1,3}(?:\\.\\d{3})+(?:,(?:\\d{2}|[-\\u2013\\u2014]))?|\\d{1,5}(?:[.,]\\d{2}|,[-\\u2013\\u2014])|\\d{1,5})';
const GP_NUM_SRC = '\\d{1,4}(?:[.,](?:\\d{1,2}|[-\\u2013\\u2014]))?';
const GP_PRICE_SRC = `(?:(?:\\u20ac\\s*|\\bEUR\\s+)${GP_NUM_SRC}|${GP_NUM_SRC}\\s*(?:\\u20ac|EUR\\b))`;

const VALID_GRUNDPREIS_RE = new RegExp(
  `${GP_PRICE_SRC}\\s*(?:\\/|pro|je|per)\\s*(?:1\\s*)?(?:kg|kilogramm|l|liter|litre|m|meter|m\\u00b2|qm|m\\u00b3)(?![a-z])|grundpreis\\s*[:\\-]?\\s*${GP_PRICE_SRC}\\s*(?:\\/|pro|je)\\s*(?:1\\s*)?(?:kg|l|liter|m|m\\u00b2|m\\u00b3)(?![a-z])`,
  'i'
);

const OUTDATED_GRUNDPREIS_RE = new RegExp(
  `${GP_PRICE_SRC}\\s*(?:\\/|pro|je|per)\\s*100\\s*(?:g|gramm|ml)\\b|grundpreis[^.\\n]{0,30}(?:\\/|pro|je)\\s*100\\s*(?:g|ml)\\b`,
  'i'
);

const GRUNDPREIS_PAREN_STRIP_RE =
  /\(\s*[^()]{0,70}(?:\/|pro|je|per)\s*(?:1\s*|100\s*)?(?:kg|kilogramm|g|gramm|l|liter|litre|ml|m|meter|m\u00b2|qm|m\u00b3|cbm)(?![a-z])[^()]{0,30}\)/gi;
const GRUNDPREIS_LABEL_STRIP_RE = /\bgrundpreis\s*[:\-]?\s*[^\n;|()]{0,50}/gi;
const GRUNDPREIS_INLINE_STRIP_RE = new RegExp(
  `${GP_PRICE_SRC}\\s*(?:\\/|pro|je|per)\\s*(?:1\\s*|100\\s*)?(?:kg|kilogramm|g|gramm|l|liter|litre|ml|m|meter|m\\u00b2|qm|m\\u00b3|cbm)(?![a-z])`,
  'gi'
);

const VAT_INCLUDED_RE =
  /(?:\b(?:inkl\.?\s*(?:\d{1,2}\s*%\s*)?(?:gesetzl\.?\s*)?(?:mwst|ust|mehrwertsteuer|umsatzsteuer)|inklusive\s*(?:\d{1,2}\s*%\s*)?(?:mwst|ust|mehrwertsteuer)|incl\.?\s*(?:\d{1,2}\s*%\s*)?vat|vat\s+included|kleinunternehmer(?:regelung)?|umsatzsteuerbefreit)\b|(?:\u00a7|section|par\.?|paragraph)\s*19\s*(?:abs\.?\s*\d+\s*)?ustg\b)/i;

const FREE_SHIPPING_RE =
  /\b(?:versandkostenfrei|kostenloser\s+versand|gratis\s+versand|inkl\.?\s*versand|free\s+shipping|digitaler\s+download|sofort-?download)\b/i;

const SHIPPING_MENTION_RE =
  /\b(?:zzgl\.?\s*versand(?:kosten)?|versandkosten|lieferkosten|plus\s+shipping|shipping\s+costs?)\b/i;

const VSBG_36_RE =
  /(?:(?:\u00a7|section|par\.?|paragraph)\s*36\s*(?:abs\.?\s*\d+\s*)?vsbg\b|\b(?:verbraucherschlichtungsstelle(?:n)?|streitbeilegungsverfahren|universalschlichtungsstelle|consumer\s+arbitration\s+board|dispute\s+resolution\s+proceedings)\b)/i;

const EUR_PRICE_RE = new RegExp(
  `(?:(?:\\u20ac\\s*|\\bEUR\\s+)(${PRICE_NUM_SRC})(?![A-Za-z0-9.,])|(?<![A-Za-z0-9.,])(${PRICE_NUM_SRC})\\s*(?:\\u20ac|EUR\\b))`,
  'gi'
);

export function stripGrundpreisForPrimaryPrice(text) {
  return String(text || '')
    .replace(GRUNDPREIS_PAREN_STRIP_RE, ' ')
    .replace(GRUNDPREIS_LABEL_STRIP_RE, ' ')
    .replace(GRUNDPREIS_INLINE_STRIP_RE, ' ');
}

export function parseGermanEurNumber(raw) {
  const cleaned = String(raw || '').trim().replace(/,[-\u2013\u2014]$/, '');
  if (!cleaned) return null;
  let norm = cleaned;
  if (/^\d{1,3}(?:\.\d{3})+(?:,\d{1,2})?$/.test(norm)) {
    norm = norm.replace(/\./g, '').replace(',', '.');
  } else {
    norm = norm.replace(',', '.');
  }
  const val = Number.parseFloat(norm);
  return Number.isFinite(val) && val > 0 ? Number(val.toFixed(2)) : null;
}

export function extractPrimaryPriceEur(text) {
  const stripped = stripGrundpreisForPrimaryPrice(text);
  EUR_PRICE_RE.lastIndex = 0;
  let best = null;
  let m;
  while ((m = EUR_PRICE_RE.exec(stripped)) !== null) {
    const val = parseGermanEurNumber(m[1] || m[2] || '');
    if (val !== null && (best === null || val > best)) {
      best = val;
    }
  }
  return best;
}

export function splitClauses(text) {
  const s = String(text || '');
  if (!s.trim()) return [];
  // Avoid splitting on decimal commas/periods inside numbers (e.g. 14.90, 20.07.2025, 2024/3228)
  return s
    .replace(/\r\n/g, '\n')
    .split(/(?:\n+|(?<!\d)[;!?]+|(?<!\d)\.(?=\s+[A-Z\u00c4\u00d6\u00dc\u00a7]))/)
    .map((c) => c.trim())
    .filter(Boolean);
}

export function detectTmgCitations(text, scannerCitations = []) {
  const active = [];
  const historical = [];
  const clauses = splitClauses(text);
  for (const clause of clauses) {
    TMG_SECTION5_RE.lastIndex = 0;
    if (!TMG_SECTION5_RE.test(clause)) continue;
    if (HISTORICAL_TMG_EXEMPT_RE.test(clause)) {
      historical.push(clause.slice(0, 140));
    } else {
      active.push(clause.slice(0, 140));
    }
  }
  if (Array.isArray(scannerCitations)) {
    for (const item of scannerCitations) {
      const txt = typeof item === 'string' ? item : String(item?.snippet || item?.text || '');
      if (!txt) continue;
      const isHist = (typeof item === 'object' && item?.isHistorical === true) || HISTORICAL_TMG_EXEMPT_RE.test(txt);
      if (isHist) {
        if (!historical.includes(txt.slice(0, 140))) historical.push(txt.slice(0, 140));
      } else if (TMG_SECTION5_RE.test(txt)) {
        if (!active.includes(txt.slice(0, 140))) active.push(txt.slice(0, 140));
      }
      TMG_SECTION5_RE.lastIndex = 0;
    }
  }
  return { active, historical };
}

export function detectOdrViolations(visibleText, odrLinks = [], odrTextMentions = []) {
  const liveLinks = [];
  if (Array.isArray(odrLinks)) {
    for (const lnk of odrLinks) {
      const rawHref = String(lnk?.rawHref ?? lnk?.href ?? '').trim();
      const href = String(lnk?.href ?? rawHref).trim();
      if (/ec\.europa\.eu\/consumers\/odr/i.test(rawHref) || /ec\.europa\.eu\/consumers\/odr/i.test(href)) {
        liveLinks.push({
          href: redactUrlSensitiveQuery(href || rawHref),
          text: redactSensitiveSnippets(String(lnk?.text || '').slice(0, 80)),
          zone: String(lnk?.zone || 'unknown').toLowerCase(),
        });
      }
    }
  }

  const activeTextMentions = [];
  const discontinuedNotices = [];
  const clauses = splitClauses(visibleText);
  const scanClauses = [...clauses];
  if (Array.isArray(odrTextMentions)) {
    for (const m of odrTextMentions) {
      const s = typeof m === 'string' ? m : String(m?.snippet || m?.text || '');
      if (s && !scanClauses.includes(s)) scanClauses.push(s);
    }
  }

  for (const clause of scanClauses) {
    ODR_URL_RE.lastIndex = 0;
    const hasOdrUrl = ODR_URL_RE.test(clause);
    const hasOdrTerm = /\b(?:os-plattform|odr-plattform|online-streitbeilegung\s*\(os\)|eu\s+odr\s+platform)\b/i.test(clause);
    if (!hasOdrUrl && !hasOdrTerm) continue;
    if (ODR_DISCONTINUED_RE.test(clause)) {
      discontinuedNotices.push(clause.slice(0, 140));
    } else if (hasOdrUrl || /\b(?:stellt\s+eine\s+plattform|provides\s+a\s+platform|zu\s+finden\s+unter|available\s+at)\b/i.test(clause)) {
      activeTextMentions.push(clause.slice(0, 140));
    }
  }

  return {
    liveLinks,
    activeTextMentions,
    discontinuedNotices,
    hasViolation: liveLinks.length > 0 || activeTextMentions.length > 0,
  };
}

const KNOWN_PLACEHOLDER_VATS = new Set([
  'DE000000000', 'DE111111111', 'DE222222222', 'DE333333333', 'DE444444444',
  'DE555555555', 'DE666666666', 'DE777777777', 'DE888888888', 'DE999999999',
  'DE123456789', 'DE987654321', 'DE012345678',
  'ATU00000000', 'ATU12345678', 'ATU99999999',
  'CHE-000.000.000', 'CHE-123.456.789', 'CHE-999.999.999',
]);

export function validateVatIds(visibleText, explicitVatCandidates = []) {
  const valid = [];
  const invalid = [];
  const text = String(visibleText || '');
  const seen = new Set();

  function classifyCandidate(rawToken) {
    const clean = String(rawToken || '').trim().toUpperCase().replace(/\s+/g, ' ');
    if (!clean) return;
    const compact = clean.replace(/[\s]/g, '');
    if (seen.has(compact)) return;
    seen.add(compact);

    if (/^DE\d+$/.test(compact)) {
      if (compact.length !== 11 || KNOWN_PLACEHOLDER_VATS.has(compact) || /^DE(\d)\1{8}$/.test(compact)) {
        invalid.push(`${compact} (${compact.length !== 11 ? 'wrong digit count' : 'placeholder value'})`);
      } else {
        valid.push(compact);
      }
      return;
    }
    if (/^DE[-]?X{4,}$/i.test(compact)) {
      invalid.push(`${compact} (placeholder value)`);
      return;
    }
    if (/^ATU\d+$/.test(compact)) {
      if (compact.length !== 11 || KNOWN_PLACEHOLDER_VATS.has(compact) || /^ATU(\d)\1{7}$/.test(compact)) {
        invalid.push(`${compact} (${compact.length !== 11 ? 'wrong digit count' : 'placeholder value'})`);
      } else {
        valid.push(compact);
      }
      return;
    }
    if (/^CHE-\d{3}\.\d{3}\.\d{3}(?:\s*(?:MWST|TVA|IVA))?$/.test(clean)) {
      const base = clean.slice(0, 15);
      if (KNOWN_PLACEHOLDER_VATS.has(base)) {
        invalid.push(`${base} (placeholder value)`);
      } else {
        valid.push(base);
      }
      return;
    }
    if (/^CHE-\d/.test(clean)) {
      invalid.push(`${clean} (malformed Swiss UID)`);
    }
  }

  if (Array.isArray(explicitVatCandidates)) {
    for (const c of explicitVatCandidates) classifyCandidate(c);
  }

  // Extract DE / ATU / CHE tokens from text
  const tokenRe = /\b(?:DE\s*\d{5,12}|DE-?X{5,10}|ATU\s*\d{5,11}|CHE-\d{2,4}\.\d{2,4}\.\d{2,4}(?:\s*(?:MWST|TVA|IVA))?)\b/gi;
  let m;
  while ((m = tokenRe.exec(text)) !== null) {
    classifyCandidate(m[0]);
  }

  // Detect VAT label with missing/malformed value on same line
  const labelLineRe = /(?:ust\.?-?\s*id\.?-?\s*nr\.?|umsatzsteuer-?identifikationsnummer|uid-?nr\.?|vat\s*id)\s*[:\-]?\s*([^\n;]{0,40})/gi;
  let lm;
  let hasVatLabel = false;
  while ((lm = labelLineRe.exec(text)) !== null) {
    hasVatLabel = true;
    const after = String(lm[1] || '').trim();
    if (!after || /^(?:tbd|todo|folgt|n\/a|pending|xx+|00+|---)/i.test(after)) {
      invalid.push(`Missing/placeholder VAT ID after label ("${after || 'empty'}")`);
    } else if (/^DE[\s-]?\d+/i.test(after)) {
      classifyCandidate(after.replace(/^DE[\s-]+/i, 'DE').split(/\s/)[0]);
    }
  }

  return { valid, invalid, hasVatLabel };
}

function normalizeLinkItem(lnk, pageUrl = '') {
  const rawHref = String(lnk?.rawHref !== undefined ? lnk.rawHref : lnk?.href || '').trim();
  const href = String(lnk?.href || rawHref).trim();
  const zoneRaw = String(lnk?.zone || 'unknown').trim().toLowerCase();
  const zone = ['main', 'header', 'footer', 'nav', 'aside', 'unknown'].includes(zoneRaw) ? zoneRaw : 'unknown';
  const contrastRatio =
    typeof lnk?.contrastRatio === 'number' && Number.isFinite(lnk.contrastRatio) ? lnk.contrastRatio : null;
  const fontSizePx =
    typeof lnk?.fontSizePx === 'number' && Number.isFinite(lnk.fontSizePx) ? lnk.fontSizePx : null;
  const hasValidHashTarget = typeof lnk?.hasValidHashTarget === 'boolean' ? lnk.hasValidHashTarget : undefined;
  const hiddenReason = String(lnk?.hiddenReason || '').trim();
  const isBrokenHref =
    isPlaceholderHref(rawHref, pageUrl, hasValidHashTarget) ||
    (Boolean(href) && href !== rawHref && isPlaceholderHref(href, pageUrl, hasValidHashTarget));
  const isLowContrast = contrastRatio !== null && contrastRatio < 3.0;
  const isTinyFont = fontSizePx !== null && fontSizePx < 10.0;
  const isHiddenOrLowContrast =
    Boolean(lnk?.isHiddenOrLowContrast) ||
    Boolean(lnk?.isHidden) ||
    Boolean(hiddenReason) ||
    isLowContrast ||
    isTinyFont;
  const isWorking = !isBrokenHref && !isHiddenOrLowContrast;
  return {
    text: String(lnk?.text || '').trim(),
    href,
    rawHref,
    zone,
    contrastRatio,
    fontSizePx,
    hasValidHashTarget,
    hiddenReason,
    isBrokenHref,
    isLowContrast,
    isTinyFont,
    isHiddenOrLowContrast,
    isWorking,
  };
}

function evaluateLinkCollection(rawLinks, pageUrl = '') {
  const links = (Array.isArray(rawLinks) ? rawLinks : []).map((l) => normalizeLinkItem(l, pageUrl));
  const workingMainOrHeader = links.filter((l) => l.isWorking && (l.zone === 'main' || l.zone === 'header' || l.zone === 'nav'));
  const workingAny = links.filter((l) => l.isWorking);

  // #2118 P1-3: If a clear legible working link exists in main/header/nav, exempt routine visible low-contrast footer duplicates
  // while STILL flagging explicit CSS-hidden (display:none, visibility:hidden/collapse, opacity:0) or broken placeholder links.
  const badOrHiddenLinks = links.filter((l) => {
    if (l.isWorking) return false;
    const isHardHidden = Boolean(l.hiddenReason) && /collapse|display|visibility|opacity|zero|hidden|sr-only/i.test(l.hiddenReason);
    if (l.zone === 'footer' && !l.isBrokenHref && !isHardHidden && workingMainOrHeader.length > 0) {
      return false;
    }
    return true;
  });

  return {
    links,
    workingLinks: workingAny,
    workingMainLinks: workingMainOrHeader,
    badOrHiddenLinks,
    hasWorkingLink: workingAny.length > 0,
    hasBadOrHiddenLink: badOrHiddenLinks.length > 0,
  };
}

export function analyzePricingSignals(snapshot, pageRole) {
  const title = String(snapshot?.title || '');
  const visibleText = String(snapshot?.visibleText || '');
  const p = snapshot?.pricingSignals && typeof snapshot.pricingSignals === 'object' ? snapshot.pricingSignals : {};

  // Parse displayed price strictly: strip Grundpreis first; if explicitly no-price -> null
  let displayedPriceEur = null;
  if (typeof p.displayedPriceEur === 'number' && Number.isFinite(p.displayedPriceEur) && p.displayedPriceEur > 0) {
    displayedPriceEur = Number(p.displayedPriceEur.toFixed(2));
  } else if (p.hasDisplayedPrice !== false) {
    displayedPriceEur = extractPrimaryPriceEur(visibleText);
  }

  const hasDisplayedPrice =
    p.hasDisplayedPrice === false
      ? false
      : p.hasDisplayedPrice === true
        ? displayedPriceEur !== null || true
        : displayedPriceEur !== null;

  const isB2bOnly = p.isB2bOnly === true || B2B_ONLY_RE.test(visibleText);
  const isB2cPricedPage = (pageRole === 'pdp' || pageRole === 'checkout') && hasDisplayedPrice && !isB2bOnly;

  const hasVatNotice = p.hasVatNotice === true || VAT_INCLUDED_RE.test(visibleText);
  const hasFreeShipping = p.hasFreeShipping === true || FREE_SHIPPING_RE.test(visibleText);
  const hasShippingMention = p.hasShippingMention === true || SHIPPING_MENTION_RE.test(visibleText);

  // Strip specification-table weight/dimension/capacity lines before evaluating Grundpreis requirement
  const strippedForNetContent = `${title}\n${visibleText}`.replace(SPEC_WEIGHT_CLAUSE_RE, ' ');
  const detectedNetUnits = [];
  if (pageRole === 'pdp') {
    NET_CONTENT_UNIT_RE.lastIndex = 0;
    let um;
    while ((um = NET_CONTENT_UNIT_RE.exec(strippedForNetContent)) !== null) {
      const qty = um[1];
      const unit = um[2].toLowerCase();
      // Ignore pure reference base phrases already part of Grundpreis like "1 kg" when preceded by "/" or "pro"
      const prefix = strippedForNetContent.slice(Math.max(0, um.index - 8), um.index);
      if (/(?:\/|pro|je|per)\s*$/i.test(prefix)) continue;
      detectedNetUnits.push(`${qty} ${unit}`);
    }
  }

  const hasExplicitNetContentLabel = EXPLICIT_NET_CONTENT_LABEL_RE.test(visibleText);
  const isNonConsumablePiece =
    !hasExplicitNetContentLabel &&
    ((NON_CONSUMABLE_ITEM_RE.test(title) && !CONSUMABLE_GOOD_RE.test(title)) ||
      (NON_CONSUMABLE_ITEM_RE.test(visibleText) && !CONSUMABLE_GOOD_RE.test(title) && !CONSUMABLE_GOOD_RE.test(visibleText)));

  const hasOutdated100gGrundpreis =
    p.hasOutdated100gGrundpreis === true || OUTDATED_GRUNDPREIS_RE.test(visibleText);
  const hasValidGrundpreis =
    p.hasValidGrundpreis === true || VALID_GRUNDPREIS_RE.test(visibleText);

  const requiresGrundpreis =
    pageRole === 'pdp' &&
    isB2cPricedPage &&
    (p.requiresGrundpreis === true ||
      (p.requiresGrundpreis !== false &&
        (hasOutdated100gGrundpreis || (detectedNetUnits.length > 0 && !isNonConsumablePiece))));

  return {
    displayedPriceEur,
    hasDisplayedPrice,
    isB2bOnly,
    isB2cPricedPage,
    hasVatNotice,
    hasFreeShipping,
    hasShippingMention,
    detectedNetUnits,
    requiresGrundpreis,
    hasValidGrundpreis,
    hasOutdated100gGrundpreis,
  };
}

const DACH_POSTAL_CITY_RE =
  /\b(?:(?:D|DE|AT|CH)-)?\d{4,5}\s+[A-Z\u00c4\u00d6\u00dc][A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df-]+/;

const SUFFIX_STREET_RE =
  /\b[A-Z\u00c4\u00d6\u00dc][A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df.-]*(?:stra\u00dfe|strasse|str\.|weg|allee|platz|ring|damm|gasse|ufer|chaussee|pfad|stieg|steige|promenade|wall|graben|markt|tor|bogen|hof|park|berg|br\u00fccke|bruecke|street|road|ave\.?|lane|drive|blvd\.?)\s+\d{1,5}[a-z]?(?:\s*[-/]\s*\d{1,5}[a-z]?)?\b/i;

const NON_SUFFIX_STREET_RE =
  /\b(?:Am|Im|An[ \t]+der|An[ \t]+den|In[ \t]+der|Unter[ \t]+den|Auf[ \t]+dem|Auf[ \t]+der|Vor[ \t]+dem|Hinter[ \t]+dem|Beim|Zum|Zur|Alter|Alte|Neuer|Neue|Gro\u00dfe|Grosse|Kleine|Obere|Untere)[ \t]+[A-Z\u00c4\u00d6\u00dc][A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df.-]+(?:[ \t]+[A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df.-]+){0,3}[ \t]+\d{1,5}[a-z]?(?:[ \t]*[-/][ \t]*\d{1,5}[a-z]?)?\b/;

const ADJACENT_POSTAL_STREET_RE =
  /([A-Z\u00c4\u00d6\u00dc][A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df.-]+(?:[ \t]+[A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df.-]+){0,4}[ \t]+\d{1,5}[a-z]?(?:[ \t]*[-/][ \t]*\d{1,5}[a-z]?)?)[ \t]*(?:,[ \t]*|\r?\n[ \t]*)(?:(?:D|DE|AT|CH)-)?\d{4,5}[ \t]+[A-Z\u00c4\u00d6\u00dc][A-Za-z\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df-]+/g;

const NON_STREET_CANDIDATE_RE =
  /\b(?:postfach|p\.?\s*o\.?\s*box|packstation|hrb|hra|vr|gnr|pr|ust-?id|umsatzsteuer|steuernummer|st\.?-?nr|tel\.?|telefon|fax|phone|e-?mail|gmbh|ug|ag|kg|ohg|registergericht|amtsgericht|handelsregister|gesch\u00e4ftsf\u00fchrer|vorstand|inhaber)\b/i;

const REAL_PHONE_OR_TEL_RE = new RegExp(
  [
    '\\[REDACTED_PHONE\\]',
    '\\btel:(?:\\+|00|0)\\d[\\d\\s./()-]{5,18}\\d',
    '(?<![A-Za-z0-9])(?:\\+|00)[1-9]\\d{0,2}[\\s./-]?\\(?\\d{1,5}\\)?(?:[\\s./-]?\\d){5,11}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])\\(0[1-9]\\d{1,4}\\)\\s*\\d{3,}(?:[\\s./-]?\\d{2,6})?(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])0[1-9]\\d{1,4}[\\s./-]\\d{3,}(?:[\\s./-]?\\d{2,6})?(?![A-Za-z0-9])',
  ].join('|'),
  'i'
);

export function hasValidGermanStreetAddress(text) {
  const s = String(text || '');
  if (!DACH_POSTAL_CITY_RE.test(s)) return false;
  if (SUFFIX_STREET_RE.test(s)) return true;
  if (NON_SUFFIX_STREET_RE.test(s)) return true;
  ADJACENT_POSTAL_STREET_RE.lastIndex = 0;
  let m;
  while ((m = ADJACENT_POSTAL_STREET_RE.exec(s)) !== null) {
    const candidate = String(m[1] || '').trim();
    if (candidate && !NON_STREET_CANDIDATE_RE.test(candidate)) {
      return true;
    }
  }
  return false;
}

export function analyzeImpressumFields(snapshot) {
  const text = String(snapshot?.visibleText || '');
  const sig = snapshot?.impressumSignals && typeof snapshot.impressumSignals === 'object' ? snapshot.impressumSignals : {};

  const hasDdgCitation =
    sig.hasDdgCitation === true ||
    (Array.isArray(snapshot?.ddgCitations) && snapshot.ddgCitations.length > 0) ||
    DDG_SECTION5_RE.test(text);
  DDG_SECTION5_RE.lastIndex = 0;

  const hasPostfach =
    sig.hasPostfach === true || /\b(?:postfach|p\.?\s*o\.?\s*box)\s*\d*/i.test(text);
  const hasStreetAddress =
    sig.hasStreetAddress === true || hasValidGermanStreetAddress(text);

  const hasCorporateForm =
    sig.hasCorporateForm === true ||
    /\b(?:gmbh|ug\s*\(haftungsbeschr\u00e4nkt\)|ug\s*\(haftungsbeschraenkt\)|gmbh\s*&\s*co\.?\s*kg|ag|ohg|kg|se|e\.?\s*k\.?|e\.?\s*v\.?|sarl|s\.a\.r\.l\.|ltd\.?)\b/i.test(
      text
    );
  const hasProviderName =
    sig.hasProviderName === true ||
    hasCorporateForm ||
    /\b(?:inhaber|anbieter|betreiber|verantwortlich|unternehmen|firma)\s*[:\-]?\s*[A-Z\u00c4\u00d6\u00dc]/i.test(text);

  const hasEmail =
    sig.hasEmail === true ||
    /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(text) ||
    /\[REDACTED_EMAIL\]/.test(text);
  const hasSecondContact =
    sig.hasSecondContact === true ||
    sig.hasContactForm === true ||
    sig.hasContactPageLink === true ||
    REAL_PHONE_OR_TEL_RE.test(text);

  const hasRepresentative =
    sig.hasRepresentative === true ||
    /\b(?:gesch\u00e4ftsf\u00fchrer(?:in)?|geschaeftsfuehrer(?:in)?|vertreten\s+durch|vorstand|vertretungsberechtigt|managing\s+director|pers\u00f6nlich\s+haftende)\b/i.test(
      text
    );
  const hasCommercialRegister =
    sig.hasCommercialRegister === true ||
    (/\b(?:hrb|hra|vr|gnr|pr)\s*[a-z0-9-]*\d{2,}/i.test(text) &&
      /\b(?:amtsgericht|registergericht|handelsregister|firmenbuch|handelsregisteramt)\b/i.test(text));

  const hasVsbgNotice = sig.hasVsbgNotice === true || VSBG_36_RE.test(text);

  return {
    hasDdgCitation,
    hasPostfach,
    hasStreetAddress,
    hasCorporateForm,
    hasProviderName,
    hasEmail,
    hasSecondContact,
    hasRepresentative,
    hasCommercialRegister,
    hasVsbgNotice,
  };
}

export function detectDachStack(snapshot) {
  const haystack = [
    ...(Array.isArray(snapshot?.scripts) ? snapshot.scripts : []),
    ...(Array.isArray(snapshot?.htmlSnippets) ? snapshot.htmlSnippets : []),
    ...(Array.isArray(snapshot?.detectedPlatforms) ? snapshot.detectedPlatforms : []),
    String(snapshot?.visibleText || ''),
  ]
    .join('\n')
    .toLowerCase();

  const matches = [];
  for (const sig of DACH_STACK_SIGNATURES) {
    if (sig.tokens.some((tok) => haystack.includes(tok))) {
      matches.push({ id: sig.id, name: sig.name, category: sig.category });
    }
  }
  return matches;
}

const SEVERITY_PENALTY = Object.freeze({
  critical: 25,
  high: 15,
  medium: 8,
  low: 4,
});

const SEVERITY_ORDER = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3 });

const EXPLICIT_SHIPPING_FEE_RE =
  /\b(?:versandkosten|versand|lieferkosten|shipping)\s*[:\-]?\s*(?:ab\s+)?(?:(?:\u20ac\s*|eur\s+)\d+(?:[.,](?:\d{2}|[-\u2013\u2014]))?|\d+(?:[.,](?:\d{2}|[-\u2013\u2014]))?\s*(?:\u20ac|eur\b))/i;

function computeScoreFromFindings(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_PENALTY[f.severity] || 8;
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade };
}

export function analyzeImpressumPage(snapshot, opts = {}) {
  const auditProfile = normalizeAuditProfile(opts.auditProfile || 'all_rules');
  const language = normalizeLanguage(opts.language || 'en');
  const allowedRules = getAllowedRuleIdsForProfile(auditProfile);
  const pageNumber = Number(opts.pageNumber || snapshot?.pageNumber || 1);
  const pageId = String(snapshot?.pageId || `page-${pageNumber}`);
  const cleanUrl = redactUrlSensitiveQuery(snapshot?.url || '');
  const cleanTitle = redactSensitiveSnippets(String(snapshot?.title || cleanUrl || `Page ${pageNumber}`));
  const visibleText = String(snapshot?.visibleText || '');

  const fetchStatus =
    snapshot?.fetchStatus !== undefined && snapshot?.fetchStatus !== null ? Number(snapshot.fetchStatus) : null;
  const fetchFailed =
    Boolean(snapshot?.fetchFailed) ||
    Boolean(snapshot?.failed) ||
    (fetchStatus !== null && Number.isFinite(fetchStatus) && (fetchStatus === 0 || fetchStatus >= 400));

  const pageRole = inferPageRole(cleanUrl, cleanTitle, visibleText, {
    pageRole: snapshot?.pageRole,
    hasCheckoutForm: snapshot?.pricingSignals?.hasCheckoutForm,
    hasAddToCartButton: snapshot?.pricingSignals?.hasAddToCartButton,
  });

  const allFindings = [];
  const pushFinding = (ruleId, evidence, extra = {}) => {
    const rule = getRuleById(ruleId);
    if (!rule) return;
    allFindings.push({
      id: `${pageId}-${rule.id}`,
      ruleId: rule.id,
      code: rule.id,
      ruleSlug: rule.slug,
      severity: rule.severity,
      category: rule.category,
      pageId,
      pageNumber,
      pageTitle: cleanTitle,
      pageUrl: cleanUrl,
      title: language === 'de' ? rule.titleDe : rule.title,
      titleEn: rule.title,
      titleDe: rule.titleDe,
      statutoryAnchor: rule.statutoryAnchor,
      evidence: redactSensitiveSnippets(String(evidence || '')),
      remediation: language === 'de' ? rule.remediationDe : rule.remediation,
      remediationEn: rule.remediation,
      remediationDe: rule.remediationDe,
      isFetchFailure: Boolean(extra.isFetchFailure),
    });
  };

  if (fetchFailed) {
    const reason = snapshot?.fetchError || `HTTP ${fetchStatus === null ? 'ERR' : fetchStatus}`;
    pushFinding(
      'IMP-12',
      `Same-origin page fetch failed (${reason}) for ${cleanUrl || pageId}; Impressum/PAngV DOM verification could not complete.`,
      { isFetchFailure: true }
    );
    const activeFindings = allFindings.filter((f) => f.isFetchFailure || allowedRules.has(f.ruleId));
    const { score, grade } = computeScoreFromFindings(activeFindings);
    return {
      pageNumber,
      pageId,
      url: cleanUrl,
      title: cleanTitle,
      pageRole,
      fetchStatus,
      fetchFailed: true,
      displayedPriceEur: null,
      hasDisplayedPrice: false,
      isB2bOnly: false,
      hasWorkingImpressumLink: false,
      hasBadImpressumLink: false,
      hasActiveTmgCitation: false,
      hasOdrViolation: false,
      hasValidVatId: false,
      hasInvalidVatId: false,
      requiresGrundpreis: false,
      hasValidGrundpreis: false,
      hasOutdated100gGrundpreis: false,
      hasVatNotice: false,
      hasWorkingShippingDisclosure: false,
      hasVsbgNotice: false,
      detectedPlatforms: [],
      stackSignals: [],
      allFindings,
      findings: activeFindings,
      criticalCount: activeFindings.filter((f) => f.severity === 'critical').length,
      highCount: activeFindings.filter((f) => f.severity === 'high').length,
      mediumCount: activeFindings.filter((f) => f.severity === 'medium').length,
      lowCount: activeFindings.filter((f) => f.severity === 'low').length,
      pageScore: score,
      grade,
      status: 'fail',
    };
  }

  const impLinkEval = evaluateLinkCollection(snapshot?.impressumLinks, cleanUrl);
  const shipLinkEval = evaluateLinkCollection(snapshot?.shippingLinks, cleanUrl);
  const tmgCheck = detectTmgCitations(visibleText, snapshot?.tmgCitations);
  const odrCheck = detectOdrViolations(visibleText, snapshot?.odrLinks, snapshot?.odrTextMentions);
  const vatCheck = validateVatIds(visibleText, snapshot?.impressumSignals?.vatIds);
  const pricing = analyzePricingSignals(snapshot, pageRole);
  const impFields = analyzeImpressumFields(snapshot);
  const stackSignals = detectDachStack(snapshot);

  // IMP-01: Impressum link reachability & visibility
  const isCommercialOrStorePage =
    pageRole === 'pdp' || pageRole === 'checkout' || Boolean(snapshot?.isStorefrontHome) || pricing.hasDisplayedPrice;
  if (impLinkEval.hasBadOrHiddenLink) {
    const sampleBad = impLinkEval.badOrHiddenLinks[0];
    const reasonParts = [];
    if (sampleBad.isBrokenHref) reasonParts.push(`placeholder/empty href="${sampleBad.rawHref}"`);
    if (sampleBad.hiddenReason) reasonParts.push(`hidden (${sampleBad.hiddenReason})`);
    if (sampleBad.isLowContrast) reasonParts.push(`low contrast ${sampleBad.contrastRatio}:1`);
    if (sampleBad.isTinyFont) reasonParts.push(`tiny font ${sampleBad.fontSizePx}px`);
    pushFinding(
      'IMP-01',
      `Impressum link in zone="${sampleBad.zone}" failed visibility/reachability check: ${reasonParts.join(', ')}.`
    );
  } else if (isCommercialOrStorePage && pageRole !== 'impressum' && !impLinkEval.hasWorkingLink) {
    pushFinding(
      'IMP-01',
      `No working, legible Impressum navigation link detected on ${pageRole} page (${cleanUrl}).`
    );
  }

  // IMP-02: Active obsolete Sec. 5 TMG citation (historical transition clauses exempted)
  if (tmgCheck.active.length > 0) {
    pushFinding(
      'IMP-02',
      `Active obsolete \u00a7 5 TMG citation detected without historical exemption: "${tmgCheck.active[0]}".`
    );
  }

  // IMP-03: Repealed EU ODR platform link or active recommendation
  if (odrCheck.hasViolation) {
    const ev =
      odrCheck.liveLinks.length > 0
        ? `Live clickable <a href> to repealed EU ODR platform (${odrCheck.liveLinks[0].href}) in zone="${odrCheck.liveLinks[0].zone}".`
        : `Active text reference to discontinued EU ODR platform without shutdown notice: "${odrCheck.activeTextMentions[0]}".`;
    pushFinding('IMP-03', ev);
  }

  // IMP-04, IMP-05, IMP-07, IMP-11: Impressum-page statutory fields
  if (pageRole === 'impressum') {
    if (!impFields.hasProviderName || !impFields.hasStreetAddress) {
      const reasons = [];
      if (!impFields.hasProviderName) reasons.push('missing full provider/company name');
      if (!impFields.hasStreetAddress) {
        reasons.push(impFields.hasPostfach ? 'P.O. Box / Postfach only (no summonable street address)' : 'missing physical street address + postal code');
      }
      pushFinding('IMP-04', `Impressum incomplete under \u00a7 5 Abs. 1 Nr. 1 DDG: ${reasons.join('; ')}.`);
    }
    if (!impFields.hasEmail || !impFields.hasSecondContact) {
      const missing = [];
      if (!impFields.hasEmail) missing.push('e-mail address');
      if (!impFields.hasSecondContact) missing.push('second rapid direct channel (phone/contact form)');
      pushFinding('IMP-05', `Impressum missing rapid electronic contact (\u00a7 5 Abs. 1 Nr. 2 DDG): ${missing.join(' & ')}.`);
    }
    if (impFields.hasCorporateForm && (!impFields.hasRepresentative || !impFields.hasCommercialRegister)) {
      const missing = [];
      if (!impFields.hasRepresentative) missing.push('authorized representative (Gesch\u00e4ftsf\u00fchrer/Vorstand)');
      if (!impFields.hasCommercialRegister) missing.push('commercial register court & HRB/HRA number');
      pushFinding('IMP-07', `Corporate legal form detected but missing ${missing.join(' and ')} (\u00a7 5 Abs. 1 Nr. 1/4 DDG).`);
    }
    if (!impFields.hasVsbgNotice) {
      pushFinding(
        'IMP-11',
        'No \u00a7 36 VSBG consumer arbitration participation notice (Verbraucherschlichtungsstelle) found on Impressum page.'
      );
    }
  }

  // IMP-06: Invalid, placeholder, or malformed VAT ID (USt-IdNr.)
  if (vatCheck.invalid.length > 0) {
    pushFinding('IMP-06', `Invalid or placeholder VAT ID detected: ${vatCheck.invalid.slice(0, 3).join('; ')}.`);
  } else if (pageRole === 'impressum' && vatCheck.hasVatLabel && vatCheck.valid.length === 0) {
    pushFinding('IMP-06', 'USt-IdNr. label present on Impressum without a valid DE/ATU/CHE VAT identifier.');
  }

  // IMP-08, IMP-09, IMP-10: B2C PAngV Pricing, VAT, Shipping & Grundpreis
  let hasWorkingShippingDisclosure = false;
  if (pricing.isB2cPricedPage) {
    if (!pricing.hasVatNotice) {
      pushFinding(
        'IMP-08',
        `B2C ${pageRole} displays price (${pricing.displayedPriceEur !== null ? `${pricing.displayedPriceEur.toFixed(2)} EUR` : 'present'}) without "inkl. MwSt." or \u00a7 19 UStG notice.`
      );
    }
    const hasExplicitShipFee = EXPLICIT_SHIPPING_FEE_RE.test(visibleText);
    hasWorkingShippingDisclosure =
      pricing.hasFreeShipping ||
      (shipLinkEval.hasWorkingLink && !shipLinkEval.hasBadOrHiddenLink) ||
      (hasExplicitShipFee && !shipLinkEval.hasBadOrHiddenLink);

    if (!hasWorkingShippingDisclosure) {
      const ev = shipLinkEval.hasBadOrHiddenLink
        ? `Shipping cost link failed reachability check (href="${shipLinkEval.badOrHiddenLinks[0].rawHref}", zone="${shipLinkEval.badOrHiddenLinks[0].zone}").`
        : `B2C ${pageRole} lacks free-shipping notice, explicit shipping fee, or working "zzgl. Versandkosten" link.`;
      pushFinding('IMP-09', ev);
    }

    if (pricing.requiresGrundpreis) {
      if (pricing.hasOutdated100gGrundpreis) {
        pushFinding(
          'IMP-10',
          'Outdated 100 g / 100 ml Grundpreis reference unit detected (abolished by \u00a7 5 Abs. 1 PAngV since 2022-05-28; must use 1 kg / 1 l).'
        );
      } else if (!pricing.hasValidGrundpreis) {
        pushFinding(
          'IMP-10',
          `Weight/volume product (${pricing.detectedNetUnits.slice(0, 2).join(', ') || 'measured unit'}) omits mandatory Grundpreis per 1 kg / 1 l (\u00a7\u00a7 4-5 PAngV).`
        );
      }
    }
  }

  const activeFindings = allFindings
    .filter((f) => f.isFetchFailure || allowedRules.has(f.ruleId))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  const { score, grade } = computeScoreFromFindings(activeFindings);

  return {
    pageNumber,
    pageId,
    url: cleanUrl,
    title: cleanTitle,
    pageRole,
    fetchStatus,
    fetchFailed: false,
    displayedPriceEur: pricing.displayedPriceEur,
    hasDisplayedPrice: pricing.hasDisplayedPrice,
    isB2bOnly: pricing.isB2bOnly,
    hasWorkingImpressumLink: impLinkEval.hasWorkingLink,
    hasBadImpressumLink: impLinkEval.hasBadOrHiddenLink,
    hasActiveTmgCitation: tmgCheck.active.length > 0,
    hasOdrViolation: odrCheck.hasViolation,
    hasValidVatId: vatCheck.valid.length > 0,
    hasInvalidVatId: vatCheck.invalid.length > 0,
    validVatIds: vatCheck.valid,
    requiresGrundpreis: pricing.requiresGrundpreis,
    hasValidGrundpreis: pricing.hasValidGrundpreis,
    hasOutdated100gGrundpreis: pricing.hasOutdated100gGrundpreis,
    hasVatNotice: pricing.hasVatNotice,
    hasWorkingShippingDisclosure,
    hasVsbgNotice: impFields.hasVsbgNotice,
    detectedPlatforms: stackSignals.map((s) => s.name),
    stackSignals,
    allFindings,
    findings: activeFindings,
    criticalCount: activeFindings.filter((f) => f.severity === 'critical').length,
    highCount: activeFindings.filter((f) => f.severity === 'high').length,
    mediumCount: activeFindings.filter((f) => f.severity === 'medium').length,
    lowCount: activeFindings.filter((f) => f.severity === 'low').length,
    pageScore: score,
    grade,
    status: activeFindings.length === 0 ? 'pass' : 'fail',
  };
}

export function analyzeImpressumBatch(snapshots, opts = {}) {
  const auditProfile = normalizeAuditProfile(opts.auditProfile || 'all_rules');
  const language = normalizeLanguage(opts.language || 'en');
  const rawList = Array.isArray(snapshots) ? snapshots : [];

  const pages = rawList.map((snap, idx) =>
    analyzeImpressumPage(snap, {
      auditProfile,
      language,
      pageNumber: idx + 1,
    })
  );

  const findings = [];
  const signalMap = new Map();
  for (const p of pages) {
    for (const f of p.findings) findings.push(f);
    for (const sig of p.stackSignals || []) {
      const existing = signalMap.get(sig.id);
      if (existing) existing.count += 1;
      else signalMap.set(sig.id, { ...sig, count: 1 });
    }
  }

  findings.sort((a, b) => {
    const sDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sDiff !== 0) return sDiff;
    return (a.pageNumber || 0) - (b.pageNumber || 0);
  });

  const totalPages = pages.length;
  const failedFetches = pages.filter((p) => p.fetchFailed).length;
  const auditedPages = totalPages - failedFetches;
  const passingPages = pages.filter((p) => !p.fetchFailed && p.status === 'pass').length;
  const critical = findings.filter((f) => f.severity === 'critical').length;
  const high = findings.filter((f) => f.severity === 'high').length;
  const medium = findings.filter((f) => f.severity === 'medium').length;
  const low = findings.filter((f) => f.severity === 'low').length;

  const avgScore =
    totalPages > 0
      ? Math.round(pages.reduce((acc, p) => acc + (typeof p.pageScore === 'number' ? p.pageScore : 0), 0) / totalPages)
      : 100;
  const grade = avgScore >= 90 ? 'A' : avgScore >= 75 ? 'B' : avgScore >= 60 ? 'C' : avgScore >= 40 ? 'D' : 'F';

  const ddgGapPages = pages.filter((p) =>
    p.findings.some((f) => ['IMP-01', 'IMP-02', 'IMP-04', 'IMP-05', 'IMP-06', 'IMP-07'].includes(f.ruleId))
  ).length;
  const odrGapPages = pages.filter((p) =>
    p.findings.some((f) => ['IMP-03', 'IMP-11'].includes(f.ruleId))
  ).length;
  const pangvGapPages = pages.filter((p) =>
    p.findings.some((f) => ['IMP-08', 'IMP-09', 'IMP-10'].includes(f.ruleId))
  ).length;

  return {
    productName: PRODUCT_NAME,
    productVersion: PRODUCT_VERSION,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    auditProfile,
    language,
    batchName: redactSensitiveSnippets(String(opts.batchName || 'DACH Storefront Compliance Audit Batch')),
    targetUrl: pages[0]?.url || redactUrlSensitiveQuery(opts.targetUrl || ''),
    generatedAt: opts.generatedAt || new Date().toISOString(),
    score: avgScore,
    grade,
    pages,
    findings,
    signals: Array.from(signalMap.values()),
    summary: {
      totalPages,
      auditedPages,
      passingPages,
      failedFetches,
      totalFindings: findings.length,
      critical,
      high,
      medium,
      low,
      ddgGapPages,
      odrGapPages,
      pangvGapPages,
    },
  };
}

export function recalculateDossierForProfile(dossier, newProfile, newLanguage) {
  const auditProfile = normalizeAuditProfile(newProfile || dossier?.auditProfile || 'all_rules');
  const language = normalizeLanguage(newLanguage || dossier?.language || 'en');
  const allowedRules = getAllowedRuleIdsForProfile(auditProfile);
  const srcPages = Array.isArray(dossier?.pages) ? dossier.pages : [];

  const updatedPages = srcPages.map((p) => {
    const baseFindings = Array.isArray(p.allFindings) ? p.allFindings : Array.isArray(p.findings) ? p.findings : [];
    const active = baseFindings
      .filter((f) => Boolean(f.isFetchFailure) || f.ruleId === 'IMP-12' || allowedRules.has(f.ruleId))
      .map((f) => {
        const rule = getRuleById(f.ruleId || f.code);
        return {
          ...f,
          title: rule ? (language === 'de' ? rule.titleDe : rule.title) : f.title,
          remediation: rule ? (language === 'de' ? rule.remediationDe : rule.remediation) : f.remediation,
        };
      })
      .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));

    const { score, grade } = computeScoreFromFindings(active);
    return {
      ...p,
      findings: active,
      criticalCount: active.filter((f) => f.severity === 'critical').length,
      highCount: active.filter((f) => f.severity === 'high').length,
      mediumCount: active.filter((f) => f.severity === 'medium').length,
      lowCount: active.filter((f) => f.severity === 'low').length,
      pageScore: score,
      grade,
      status: p.fetchFailed || active.length > 0 ? 'fail' : 'pass',
    };
  });

  const findings = [];
  for (const p of updatedPages) {
    for (const f of p.findings) findings.push(f);
  }
  findings.sort((a, b) => {
    const sDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sDiff !== 0) return sDiff;
    return (a.pageNumber || 0) - (b.pageNumber || 0);
  });

  const totalPages = updatedPages.length;
  const failedFetches = updatedPages.filter((p) => p.fetchFailed).length;
  const auditedPages = totalPages - failedFetches;
  const passingPages = updatedPages.filter((p) => !p.fetchFailed && p.status === 'pass').length;
  const avgScore =
    totalPages > 0 ? Math.round(updatedPages.reduce((acc, p) => acc + p.pageScore, 0) / totalPages) : 100;
  const grade = avgScore >= 90 ? 'A' : avgScore >= 75 ? 'B' : avgScore >= 60 ? 'C' : avgScore >= 40 ? 'D' : 'F';

  return {
    ...dossier,
    auditProfile,
    language,
    score: avgScore,
    grade,
    pages: updatedPages,
    findings,
    summary: {
      totalPages,
      auditedPages,
      passingPages,
      failedFetches,
      totalFindings: findings.length,
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length,
      ddgGapPages: updatedPages.filter((p) =>
        p.findings.some((f) => ['IMP-01', 'IMP-02', 'IMP-04', 'IMP-05', 'IMP-06', 'IMP-07'].includes(f.ruleId))
      ).length,
      odrGapPages: updatedPages.filter((p) =>
        p.findings.some((f) => ['IMP-03', 'IMP-11'].includes(f.ruleId))
      ).length,
      pangvGapPages: updatedPages.filter((p) =>
        p.findings.some((f) => ['IMP-08', 'IMP-09', 'IMP-10'].includes(f.ruleId))
      ).length,
    },
  };
}
