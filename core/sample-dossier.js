/**
 * Built-in representative 5-page DACH storefront sample dossier for ImpressumDossier Local v1.0.1.
 * Zero DOM dependencies, zero network calls, 100% ASCII source (German WinAnsi via \uXXXX).
 * Pages:
 *   1. Compliant German PDP with 1 kg Grundpreis, inkl. MwSt. & working Versand link (100/100 PASS)
 *   2. Non-compliant /impressum with obsolete \u00a7 5 TMG, live EU ODR link, DE000000000, Postfach & missing \u00a7 36 VSBG
 *   3. Non-compliant 500 ml PDP missing inkl. MwSt., broken href="#" shipping link & abolished 100 ml Grundpreis
 *   4. Compliant /datenschutz privacy page with working footer Impressum link (100/100 PASS, zero false positives)
 *   5. Non-compliant /checkout/kasse with repealed EU ODR live link & missing inkl. MwSt.
 */
import { buildImpressumDossier, DEFAULT_BRAND_CONFIG } from './dossier-model.js';

export const SAMPLE_SNAPSHOTS = Object.freeze([
  Object.freeze({
    pageId: 'sample-p1-compliant-pdp',
    url: 'https://alpenroesterei.example.de/produkte/bio-arabica-kaffee-500g',
    title: 'Bio Arabica Hochlandkaffee 500 g -- Alpenr\u00f6sterei Shop',
    pageRole: 'pdp',
    fetchStatus: 200,
    visibleText: [
      'Bio Arabica Hochlandkaffee, ganze Bohne, Inhalt: 500 g.',
      '14,90 \u20ac inkl. 7% MwSt., zzgl. Versandkosten.',
      'Grundpreis: 29,80 \u20ac / 1 kg.',
      'In den Warenkorb. Lieferzeit 2-3 Werktage per DHL Paket.',
      'Footer: Impressum | Datenschutz | AGB | Widerrufsbelehrung | Versandkosten.',
    ].join(' '),
    impressumLinks: [
      { text: 'Impressum', href: 'https://alpenroesterei.example.de/impressum', rawHref: '/impressum', zone: 'footer', contrastRatio: 8.4, fontSizePx: 13 },
    ],
    shippingLinks: [
      { text: 'Versandkosten', href: 'https://alpenroesterei.example.de/versandkosten', rawHref: '/versandkosten', zone: 'main', contrastRatio: 7.2, fontSizePx: 13 },
    ],
    odrLinks: [],
    pricingSignals: {
      displayedPriceEur: 14.9,
      hasDisplayedPrice: true,
      hasAddToCartButton: true,
    },
    scripts: [
      'https://alpenroesterei.example.de/bundles/storefront/shopware-theme.js',
      'https://widgets.trustedshops.com/js/trustbadge.js',
    ],
  }),
  Object.freeze({
    pageId: 'sample-p2-violating-impressum',
    url: 'https://alpenroesterei.example.de/impressum',
    title: 'Impressum -- Alpenr\u00f6sterei GmbH',
    pageRole: 'impressum',
    fetchStatus: 200,
    visibleText: [
      'Impressum. Angaben gem\u00e4\u00df \u00a7 5 TMG.',
      'Alpenr\u00f6sterei Handels GmbH, Postfach 10 22 33, 80010 M\u00fcnchen.',
      'E-Mail: service@alpenroesterei.example.de. Kontaktformular verfuegbar.',
      'USt-IdNr. gem\u00e4\u00df \u00a7 27a UStG: DE000000000.',
      'Plattform der EU-Kommission zur Online-Streitbeilegung (OS): https://ec.europa.eu/consumers/odr/',
    ].join(' '),
    impressumLinks: [
      { text: 'Impressum', href: 'https://alpenroesterei.example.de/impressum', rawHref: '/impressum', zone: 'footer', contrastRatio: 8.4, fontSizePx: 13 },
    ],
    odrLinks: [
      { text: 'EU OS-Plattform', href: 'https://ec.europa.eu/consumers/odr/', rawHref: 'https://ec.europa.eu/consumers/odr/', zone: 'main' },
    ],
    scripts: ['https://alpenroesterei.example.de/wp-content/plugins/woocommerce-germanized/assets/main.js'],
  }),
  Object.freeze({
    pageId: 'sample-p3-pangv-violations-pdp',
    url: 'https://alpenroesterei.example.de/produkte/kaltgepresstes-olivenoel-500ml',
    title: 'Kaltgepresstes Oliven\u00f6l 500 ml Flasche -- Alpenr\u00f6sterei Shop',
    pageRole: 'pdp',
    fetchStatus: 200,
    visibleText: [
      'Natives Oliven\u00f6l Extra, F\u00fcllmenge: 500 ml Glasflasche.',
      '18,90 \u20ac. Grundpreis: 3,78 \u20ac / 100 ml. zzgl. Versandkosten.',
      'In den Warenkorb.',
    ].join(' '),
    impressumLinks: [
      { text: 'Impressum', href: 'https://alpenroesterei.example.de/impressum', rawHref: '/impressum', zone: 'footer', contrastRatio: 8.4, fontSizePx: 13 },
    ],
    shippingLinks: [
      { text: 'Versandkosten', href: 'https://alpenroesterei.example.de/produkte/kaltgepresstes-olivenoel-500ml#', rawHref: '#', zone: 'main', contrastRatio: 7.0, fontSizePx: 13 },
    ],
    pricingSignals: {
      displayedPriceEur: 18.9,
      hasDisplayedPrice: true,
      hasAddToCartButton: true,
    },
    scripts: ['https://alpenroesterei.example.de/bundles/storefront/shopware-theme.js'],
  }),
  Object.freeze({
    pageId: 'sample-p4-compliant-datenschutz',
    url: 'https://alpenroesterei.example.de/datenschutz',
    title: 'Datenschutzerkl\u00e4rung -- Alpenr\u00f6sterei Shop',
    pageRole: 'general',
    fetchStatus: 200,
    visibleText: [
      'Datenschutzerkl\u00e4rung gem\u00e4\u00df DSGVO und TDDDG.',
      'Wir verarbeiten personenbezogene Daten streng zweckgebunden nach Art. 6 Abs. 1 DSGVO.',
      'Hinweis zur EU-OS-Plattform: Die Plattform ec.europa.eu/consumers/odr wurde gem\u00e4\u00df Verordnung (EU) 2024/3228 zum 20.07.2025 dauerhaft eingestellt.',
      'Unsere rechtlichen Anbieterangaben nach \u00a7 5 DDG (fr\u00fcher \u00a7 5 TMG) finden Sie im Impressum.',
    ].join(' '),
    impressumLinks: [
      { text: 'Impressum', href: 'https://alpenroesterei.example.de/impressum', rawHref: '/impressum', zone: 'footer', contrastRatio: 8.4, fontSizePx: 13 },
    ],
    odrLinks: [],
    scripts: ['https://cdn.usercentrics.eu/browser-ui/latest/loader.js'],
  }),
  Object.freeze({
    pageId: 'sample-p5-checkout-odr',
    url: 'https://alpenroesterei.example.de/checkout/kasse',
    title: 'Kasse & Bestell\u00fcbersicht -- Alpenr\u00f6sterei Shop',
    pageRole: 'checkout',
    fetchStatus: 200,
    visibleText: [
      'Bestell\u00fcbersicht: Zwischensumme 33,80 \u20ac. Versandkosten: 4,90 \u20ac per DHL Paket.',
      'Gesamtbetrag: 38,70 \u20ac. Zahlungspflichtig bestellen.',
      'Streitbeilegung \u00fcber die EU-OS-Plattform unter ec.europa.eu/consumers/odr.',
    ].join(' '),
    impressumLinks: [
      { text: 'Impressum', href: 'https://alpenroesterei.example.de/impressum', rawHref: '/impressum', zone: 'footer', contrastRatio: 8.4, fontSizePx: 13 },
    ],
    shippingLinks: [
      { text: 'Versandkosten', href: 'https://alpenroesterei.example.de/versandkosten', rawHref: '/versandkosten', zone: 'main', contrastRatio: 7.2, fontSizePx: 13 },
    ],
    odrLinks: [
      { text: 'EU ODR', href: 'https://ec.europa.eu/consumers/odr', rawHref: 'https://ec.europa.eu/consumers/odr', zone: 'footer' },
    ],
    pricingSignals: {
      displayedPriceEur: 38.7,
      hasDisplayedPrice: true,
      hasCheckoutForm: true,
    },
    scripts: ['https://x.klarnacdn.net/kp/lib/v1/api.js'],
  }),
]);

export function createSampleDossier(opts = {}) {
  const language = opts.language || 'en';
  const auditProfile = opts.auditProfile || 'all_rules';
  const batchName =
    language === 'de'
      ? 'Alpenr\u00f6sterei DACH-Shop Stichprobe (5 Seiten)'
      : 'Alpenroesterei DACH Storefront Sample Audit (5 Pages)';
  return buildImpressumDossier(
    {
      batchName,
      generatedAt: opts.generatedAt || '2026-12-27T12:00:00.000Z',
      auditProfile,
      language,
      pages: SAMPLE_SNAPSHOTS,
    },
    {
      ...DEFAULT_BRAND_CONFIG,
      ...(opts.brand || {}),
      auditProfile,
      language,
    },
    { auditProfile, language, generatedAt: opts.generatedAt || '2026-12-27T12:00:00.000Z' }
  );
}
