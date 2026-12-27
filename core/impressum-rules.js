/**
 * Offline DACH / German Storefront Technical Pre-Check Rule Database for ImpressumDossier Local v1.0.1.
 * Anchors:
 * - \u00a7 5 DDG (Digitale-Dienste-Gesetz, effective 2024-05-14; replaced \u00a7 5 TMG)
 * - Regulation (EU) 2024/3228 (EU ODR Platform permanently discontinued 2025-07-20)
 * - \u00a7\u00a7 3, 4, 5, 6 PAngV (Preisangabenverordnung, revised 2022-05-28: 1 kg / 1 l base unit)
 * - \u00a7 27a UStG (USt-IdNr. format DE + 9 digits) & \u00a7 36 VSBG (Consumer Dispute Resolution notice)
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source).
 */

export const PRODUCT_NAME = 'ImpressumDossier Local';
export const PRODUCT_VERSION = '1.0.1';
export const DICTIONARY_UPDATED_AT = '2026-12-27';

export const COPYRIGHT_NOTICE = '\u00a9 2026 DeepFundAI \u00b7 Original Work. All Rights Reserved.';
export const COPYRIGHT_NOTICE_FULL =
  'Copyright \u00a9 2026 DeepFundAI. Original Work. All Rights Reserved. ImpressumDossier Local v1.0.1.';

export const SCOPE_DISCLAIMER =
  'Technical DOM & citation pre-check QA only -- does not constitute legal advice under the German Legal Services Act (RDG). Not affiliated with any German ministry, court, or EU authority.';
export const SCOPE_DISCLAIMER_DE =
  'Nur technische DOM- und Zitat-Vorpr\u00fcfung (QA) -- keine Rechtsberatung im Sinne des Rechtsdienstleistungsgesetzes (RDG). Keine amtliche Beh\u00f6rdenpr\u00fcfung.';
export const SCOPE_DISCLAIMER_BILINGUAL = `${SCOPE_DISCLAIMER} / ${SCOPE_DISCLAIMER_DE}`;

export const STATUTORY_NOTICE =
  'Primary references: \u00a7 5 DDG (2024-05-14), Reg. (EU) 2024/3228 (EU ODR discontinued 2025-07-20), \u00a7\u00a7 3-6 PAngV (2022-05-28), \u00a7 27a UStG, and \u00a7 36 VSBG.';
export const STATUTORY_NOTICE_DE =
  'Normbez\u00fcge: \u00a7 5 DDG (seit 14.05.2024), VO (EU) 2024/3228 (EU-OS-Plattform zum 20.07.2025 eingestellt), \u00a7\u00a7 3-6 PAngV (seit 28.05.2022), \u00a7 27a UStG und \u00a7 36 VSBG.';

export const SUPPORTED_LANGUAGES = Object.freeze(['en', 'de']);

export function normalizeLanguage(lang) {
  const raw = String(lang || '').trim().toLowerCase();
  if (raw === 'de' || raw.startsWith('de-') || raw === 'german' || raw === 'deutsch') return 'de';
  return 'en';
}

export const AUDIT_PROFILES = Object.freeze({
  all_rules: Object.freeze({
    id: 'all_rules',
    label: 'Full DACH Storefront Pre-Check (\u00a7 5 DDG + EU ODR + \u00a7\u00a7 3-6 PAngV + \u00a7 36 VSBG)',
    labelDe: 'Vollpr\u00fcfung DACH-Shop (\u00a7 5 DDG + EU-ODR + \u00a7\u00a7 3-6 PAngV + \u00a7 36 VSBG)',
    shortLabel: 'All Rules (IMP-01..IMP-12)',
    shortLabelDe: 'Alle Regeln (IMP-01..IMP-12)',
    ruleIds: Object.freeze([
      'IMP-01', 'IMP-02', 'IMP-03', 'IMP-04', 'IMP-05', 'IMP-06',
      'IMP-07', 'IMP-08', 'IMP-09', 'IMP-10', 'IMP-11', 'IMP-12',
    ]),
  }),
  ddg_impressum: Object.freeze({
    id: 'ddg_impressum',
    label: '\u00a7 5 DDG Impressum, Legal Form, VAT ID & \u00a7 36 VSBG',
    labelDe: '\u00a7 5 DDG Impressum, Pflichtangaben, USt-IdNr. & \u00a7 36 VSBG',
    shortLabel: '\u00a7 5 DDG Impressum Focus',
    shortLabelDe: '\u00a7 5 DDG Impressum-Fokus',
    ruleIds: Object.freeze(['IMP-01', 'IMP-02', 'IMP-04', 'IMP-05', 'IMP-06', 'IMP-07', 'IMP-11', 'IMP-12']),
  }),
  odr_cleanup: Object.freeze({
    id: 'odr_cleanup',
    label: 'Repealed EU ODR (Reg. 2024/3228), \u00a7 5 TMG & \u00a7 36 VSBG Cleanup',
    labelDe: 'Abgeschaltete EU-ODR (VO 2024/3228), \u00a7 5 TMG & \u00a7 36 VSBG',
    shortLabel: 'EU ODR & TMG Cleanup',
    shortLabelDe: 'EU-ODR & TMG Bereinigung',
    ruleIds: Object.freeze(['IMP-02', 'IMP-03', 'IMP-11', 'IMP-12']),
  }),
  pangv_pricing: Object.freeze({
    id: 'pangv_pricing',
    label: '\u00a7\u00a7 3-6 PAngV B2C Total Price, VAT, Shipping Link & Grundpreis',
    labelDe: '\u00a7\u00a7 3-6 PAngV Endpreis, MwSt., Versandlink & Grundpreis',
    shortLabel: '\u00a7\u00a7 3-6 PAngV Pricing Focus',
    shortLabelDe: '\u00a7\u00a7 3-6 PAngV Preisangaben',
    ruleIds: Object.freeze(['IMP-08', 'IMP-09', 'IMP-10', 'IMP-12']),
  }),
});

export const REGULATORY_REFERENCE_PROFILES = Object.freeze([
  Object.freeze({
    id: 'ddg-5',
    citation: '\u00a7 5 DDG (effective 2024-05-14)',
    scope: 'Mandatory provider notice (Impressum), street address, rapid electronic contact, register & USt-IdNr.; replaces \u00a7 5 TMG.',
    scopeDe: 'Allgemeine Informationspflichten (Impressum), ladungsf\u00e4hige Anschrift, elektronischer Kontakt, Register & USt-IdNr.; ersetzt \u00a7 5 TMG.',
  }),
  Object.freeze({
    id: 'eu-odr-2024-3228',
    citation: 'Regulation (EU) 2024/3228 (effective 2025-07-20)',
    scope: 'Repeals Regulation (EU) No 524/2013 and permanently discontinues ec.europa.eu/consumers/odr; live ODR links are obsolete Abmahnung triggers.',
    scopeDe: 'Hebt VO (EU) Nr. 524/2013 auf und stellt ec.europa.eu/consumers/odr zum 20.07.2025 endg\u00fcltig ein; aktive ODR-Links sind veraltet.',
  }),
  Object.freeze({
    id: 'pangv-3-6',
    citation: '\u00a7\u00a7 3, 4, 5 & 6 PAngV (revised 2022-05-28)',
    scope: 'B2C total prices must state VAT inclusion (inkl. MwSt.), shipping costs/link (zzgl. Versandkosten), and unified Grundpreis base units (1 kg / 1 l).',
    scopeDe: 'B2C-Gesamtpreise erfordern MwSt.-Hinweis (inkl. MwSt.), Versandkostenhinweis/-link und einheitliche Grundpreis-Mengeneinheiten (1 kg / 1 l).',
  }),
  Object.freeze({
    id: 'vsbg-36',
    citation: '\u00a7 36 VSBG & \u00a7 27a UStG',
    scope: 'Mandatory consumer dispute resolution willingness notice (\u00a7 36 VSBG) and valid VAT ID format (DE + 9 digits, ATU + 8 digits, CHE-xxx.xxx.xxx).',
    scopeDe: 'Hinweis zur Streitbeilegung vor Verbraucherschlichtungsstellen (\u00a7 36 VSBG) sowie g\u00fcltige USt-IdNr. (DE + 9 Ziffern, ATU + 8 Ziffern, CHE).',
  }),
]);

export const IMPRESSUM_RULES = Object.freeze([
  Object.freeze({
    id: 'IMP-01',
    slug: 'impressum-link-missing-or-hidden',
    severity: 'high',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum']),
    statutoryAnchor: '\u00a7 5 Abs. 1 DDG (easily recognizable, directly reachable, permanently available)',
    title: 'Missing, Broken, or Hidden Impressum Navigation Link',
    titleDe: 'Fehlender, defekter oder versteckter Impressum-Link',
    description:
      'Storefront, product, or checkout page lacks a clear, directly reachable, legible Impressum link (or uses placeholder/hidden/low-contrast styling such as visibility:collapse).',
    descriptionDe:
      'Auf Shop-, Produkt- oder Kasse-Seite fehlt ein leicht erkennbarer, unmittelbar erreichbarer Impressum-Link (oder er ist defekt/versteckt/kontrastarm).',
    remediation:
      'Place a legible, working Impressum link (contrast >= 3:1, >= 10px, non-placeholder href) permanently in the footer or main header so users reach /impressum within 2 clicks.',
    remediationDe:
      'Einen gut lesbaren, funktionierenden Impressum-Link (Kontrast >= 3:1, >= 10px, echte URL) dauerhaft im Footer oder Header platzieren (max. 2 Klicks).',
  }),
  Object.freeze({
    id: 'IMP-02',
    slug: 'obsolete-tmg-section-5-citation',
    severity: 'high',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum', 'odr_cleanup']),
    statutoryAnchor: '\u00a7 5 DDG (effective 2024-05-14; repealed \u00a7 5 TMG)',
    title: 'Obsolete \u00a7 5 TMG Statutory Citation Still Present',
    titleDe: 'Veraltete Gesetzesangabe \u00a7 5 TMG noch vorhanden',
    description:
      'Page cites the repealed German Telemediengesetz (\u00a7 5 TMG) as an active legal basis instead of \u00a7 5 Digitale-Dienste-Gesetz (DDG, in force since 2024-05-14).',
    descriptionDe:
      'Die Seite nennt das aufgehobene Telemediengesetz (\u00a7 5 TMG) als aktive Rechtsgrundlage statt \u00a7 5 Digitale-Dienste-Gesetz (DDG, seit 14.05.2024).',
    remediation:
      'Replace active references to "Angaben gem\u00e4\u00df \u00a7 5 TMG" with "Angaben gem\u00e4\u00df \u00a7 5 DDG" across Impressum, footer templates, and legal notices.',
    remediationDe:
      'Aktive Verweise wie "Angaben gem\u00e4\u00df \u00a7 5 TMG" durch "Angaben gem\u00e4\u00df \u00a7 5 DDG" im Impressum und in allen Rechtstext-Vorlagen ersetzen.',
  }),
  Object.freeze({
    id: 'IMP-03',
    slug: 'repealed-eu-odr-platform-link',
    severity: 'critical',
    category: 'odr_cleanup',
    profiles: Object.freeze(['all_rules', 'odr_cleanup']),
    statutoryAnchor: 'Regulation (EU) 2024/3228 (EU ODR permanently discontinued 2025-07-20)',
    title: 'Repealed EU ODR Platform Link or Active Reference Detected',
    titleDe: 'Abgeschalteter EU-OS/ODR-Plattform-Link oder aktiver Hinweis',
    description:
      'Page still embeds a live link to ec.europa.eu/consumers/odr or presents the discontinued EU ODR platform as active after its permanent shutdown on 2025-07-20.',
    descriptionDe:
      'Die Seite enth\u00e4lt noch einen aktiven Link auf ec.europa.eu/consumers/odr oder verweist nach der Abschaltung zum 20.07.2025 aktiv auf die EU-OS-Plattform.',
    remediation:
      'Remove all clickable links and active references to ec.europa.eu/consumers/odr from Impressum, AGB, checkout, and order confirmation templates.',
    remediationDe:
      'Alle klickbaren Links und aktiven Verweise auf ec.europa.eu/consumers/odr aus Impressum, AGB, Checkout und E-Mail-Vorlagen vollst\u00e4ndig entfernen.',
  }),
  Object.freeze({
    id: 'IMP-04',
    slug: 'missing-provider-identity-or-street-address',
    severity: 'critical',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum']),
    statutoryAnchor: '\u00a7 5 Abs. 1 Nr. 1 DDG (Full name/legal form & summonable street address)',
    title: 'Missing Provider Identity, Legal Form, or Summonable Street Address',
    titleDe: 'Fehlende Anbieterangabe, Rechtsform oder ladungsf\u00e4hige Anschrift',
    description:
      'Impressum page lacks a complete legal provider identity or summonable physical street address (or lists only a P.O. Box / Postfach).',
    descriptionDe:
      'Im Impressum fehlen vollst\u00e4ndige Anbieterbezeichnung oder ladungsf\u00e4hige Stra\u00dfenanschrift (oder es wird nur ein Postfach angegeben).',
    remediation:
      'State full legal entity name (with legal form, e.g., GmbH/UG/AG) or full natural person name plus a physical street, house number, postal code, and city.',
    remediationDe:
      'Vollst\u00e4ndigen Firmennamen inkl. Rechtsform (z.B. GmbH/UG) oder Vor- und Nachnamen sowie echte Stra\u00dfenanschrift mit Hausnummer, PLZ und Ort angeben.',
  }),
  Object.freeze({
    id: 'IMP-05',
    slug: 'missing-rapid-electronic-contact',
    severity: 'high',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum']),
    statutoryAnchor: '\u00a7 5 Abs. 1 Nr. 2 DDG (E-Mail + second rapid direct contact channel)',
    title: 'Missing Rapid Electronic Contact Channels (E-Mail + Direct Channel)',
    titleDe: 'Fehlende schnelle elektronische Kontaktm\u00f6glichkeiten',
    description:
      'Impressum page lacks an e-mail address or a second direct rapid communication channel (telephone number or interactive contact form/chat).',
    descriptionDe:
      'Im Impressum fehlt eine E-Mail-Adresse oder ein zweiter schneller unmittelbarer Kommunikationsweg (Telefon oder interaktives Kontaktformular).',
    remediation:
      'Provide both a working e-mail address and a second direct contact channel (telephone number or fast-response contact form) inside the Impressum.',
    remediationDe:
      'Sowohl eine E-Mail-Adresse als auch einen zweiten direkten Kommunikationsweg (Telefonnummer oder Kontaktformular) im Impressum hinterlegen.',
  }),
  Object.freeze({
    id: 'IMP-06',
    slug: 'invalid-or-placeholder-vat-id',
    severity: 'high',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum']),
    statutoryAnchor: '\u00a7 5 Abs. 1 Nr. 6 DDG & \u00a7 27a UStG (USt-IdNr. format validation)',
    title: 'Invalid, Placeholder, or Malformed VAT ID (USt-IdNr.)',
    titleDe: 'Ung\u00fcltige, fehlerhafte oder Platzhalter-USt-IdNr.',
    description:
      'Declared VAT ID fails DACH format checks (DE + 9 digits, ATU + 8 digits, CHE-xxx.xxx.xxx) or uses a known placeholder such as DE000000000 or DE123456789.',
    descriptionDe:
      'Die angegebene USt-IdNr. verletzt DACH-Formatregeln (DE + 9 Ziffern, ATU + 8 Ziffern, CHE-xxx.xxx.xxx) oder ist ein Platzhalter (z.B. DE000000000).',
    remediation:
      'Verify and enter your valid tax-authority-issued USt-IdNr. (e.g., DE followed by 9 digits) or remove the empty/placeholder field if not assigned.',
    remediationDe:
      'G\u00fcltige, amtlich erteilte USt-IdNr. (z.B. DE + 9 Ziffern) pr\u00fcfen und eintragen oder Platzhalter/Leerfelder entfernen.',
  }),
  Object.freeze({
    id: 'IMP-07',
    slug: 'missing-register-or-representative',
    severity: 'medium',
    category: 'ddg_impressum',
    profiles: Object.freeze(['all_rules', 'ddg_impressum']),
    statutoryAnchor: '\u00a7 5 Abs. 1 Nr. 1 & Nr. 4 DDG (Legal representative & commercial register)',
    title: 'Missing Commercial Register or Legal Representative for Corporate Entity',
    titleDe: 'Fehlende Registerangaben oder Vertretungsberechtigte bei juristischer Person',
    description:
      'Impressum declares a corporate legal form (e.g., GmbH, UG, AG, KG) but omits the authorized representative (Gesch\u00e4ftsf\u00fchrer/Vorstand) or Handelsregister court/number.',
    descriptionDe:
      'Das Impressum nennt eine Kapital-/Personengesellschaft (z.B. GmbH, UG, AG, KG), l\u00e4sst aber Vertretungsberechtigte oder Registergericht/HRB-Nummer vermissen.',
    remediation:
      'State the full name of authorized representatives (e.g., Gesch\u00e4ftsf\u00fchrer) and the Registergericht plus registration number (e.g., Amtsgericht M\u00fcnchen, HRB ...).',
    remediationDe:
      'Vollst\u00e4ndige Namen der Vertretungsberechtigten (z.B. Gesch\u00e4ftsf\u00fchrer) sowie Registergericht und Registernummer (z.B. HRB/HRA) erg\u00e4nzen.',
  }),
  Object.freeze({
    id: 'IMP-08',
    slug: 'missing-pangv-vat-inclusion-notice',
    severity: 'high',
    category: 'pangv_pricing',
    profiles: Object.freeze(['all_rules', 'pangv_pricing']),
    statutoryAnchor: '\u00a7 3 Abs. 1 & \u00a7 6 Abs. 1 Nr. 1 PAngV (B2C total price VAT inclusion)',
    title: 'Missing B2C VAT Inclusion Notice (inkl. MwSt. / \u00a7 19 UStG)',
    titleDe: 'Fehlender B2C-Mehrwertsteuerhinweis (inkl. MwSt. / \u00a7 19 UStG)',
    description:
      'B2C product or checkout page displays a consumer price without stating statutory VAT inclusion ("inkl. MwSt." / "inkl. USt.") or a \u00a7 19 UStG small-business exemption.',
    descriptionDe:
      'B2C-Produkt- oder Kasse-Seite zeigt einen Endpreis ohne Hinweis auf die enthaltene Umsatzsteuer ("inkl. MwSt.") bzw. \u00a7 19 UStG Kleinunternehmerregelung.',
    remediation:
      'Display "inkl. MwSt." (or "inkl. 19% / 7% MwSt." or "\u00a7 19 UStG" exemption) unambiguously near every B2C consumer price.',
    remediationDe:
      'Unmittelbar am Endpreis klar "inkl. MwSt." (bzw. "inkl. gesetzl. USt." oder Hinweis nach \u00a7 19 UStG) angeben.',
  }),
  Object.freeze({
    id: 'IMP-09',
    slug: 'missing-or-broken-shipping-cost-link',
    severity: 'high',
    category: 'pangv_pricing',
    profiles: Object.freeze(['all_rules', 'pangv_pricing']),
    statutoryAnchor: '\u00a7 6 Abs. 1 Nr. 2 PAngV (Shipping cost notice & working link)',
    title: 'Missing or Broken Shipping Cost Disclosure Link (zzgl. Versandkosten)',
    titleDe: 'Fehlender oder defekter Versandkostenhinweis/-link (zzgl. Versandkosten)',
    description:
      'B2C product or checkout page displays a price without free-shipping notice, explicit shipping fee, or a working, legible shipping cost link.',
    descriptionDe:
      'B2C-Produkt- oder Kasse-Seite nennt weder Versandkostenfreiheit noch konkrete Versandkosten oder einen funktionierenden Versandkosten-Link.',
    remediation:
      'State "versandkostenfrei" / exact shipping cost or add a working, legible link ("zzgl. Versandkosten") pointing to your shipping fee table.',
    remediationDe:
      '"versandkostenfrei" / konkrete Versandkosten angeben oder einen funktionierenden, lesbaren Link ("zzgl. Versandkosten") auf die Versandkostentabelle setzen.',
  }),
  Object.freeze({
    id: 'IMP-10',
    slug: 'missing-or-outdated-grundpreis-unit-price',
    severity: 'high',
    category: 'pangv_pricing',
    profiles: Object.freeze(['all_rules', 'pangv_pricing']),
    statutoryAnchor: '\u00a7 4 Abs. 1 & \u00a7 5 Abs. 1 PAngV (2022-05-28: 1 kg / 1 l unified base unit)',
    title: 'Missing or Outdated Grundpreis Unit Price (1 kg / 1 l Required)',
    titleDe: 'Fehlender oder veralteter Grundpreis (1 kg / 1 l Pflicht)',
    description:
      'B2C product sold by weight, volume, length, or area omits the Grundpreis unit price or uses the abolished 100 g / 100 ml reference unit.',
    descriptionDe:
      'B2C-Produkt nach Gewicht, Volumen, L\u00e4nge oder Fl\u00e4che enth\u00e4lt keinen Grundpreis oder nutzt die seit 28.05.2022 abgeschaffte 100 g / 100 ml Einheit.',
    remediation:
      'Display the unambiguous Grundpreis next to the total price using the unified 1 kg, 1 l (Liter), 1 m, 1 m\u00b2, or 1 m\u00b3 base unit.',
    remediationDe:
      'Unmissverst\u00e4ndlichen Grundpreis in der einheitlichen Mengeneinheit 1 kg, 1 l (Liter), 1 m, 1 m\u00b2 oder 1 m\u00b3 direkt am Gesamtpreis ausweisen.',
  }),
  Object.freeze({
    id: 'IMP-11',
    slug: 'missing-vsbg-section-36-notice',
    severity: 'medium',
    category: 'odr_cleanup',
    profiles: Object.freeze(['all_rules', 'ddg_impressum', 'odr_cleanup']),
    statutoryAnchor: '\u00a7 36 VSBG (Verbraucherstreitbeilegungsgesetz notice)',
    title: 'Missing \u00a7 36 VSBG Consumer Dispute Resolution Statement',
    titleDe: 'Fehlender Hinweis zur Verbraucherschlichtung nach \u00a7 36 VSBG',
    description:
      'Impressum omits the statutory \u00a7 36 VSBG statement indicating whether the trader is willing or obliged to participate in consumer arbitration proceedings.',
    descriptionDe:
      'Im Impressum fehlt der Hinweis nach \u00a7 36 VSBG zur Bereitschaft oder Verpflichtung zur Teilnahme an Streitbeilegungsverfahren vor Verbraucherschlichtungsstellen.',
    remediation:
      'Include a concise \u00a7 36 VSBG statement in the Impressum (separate from the repealed EU ODR link) clarifying your participation status.',
    remediationDe:
      'Einen klaren Hinweis nach \u00a7 36 VSBG (unabh\u00e4ngig vom abgeschafften EU-ODR-Link) im Impressum aufnehmen.',
  }),
  Object.freeze({
    id: 'IMP-12',
    slug: 'same-origin-fetch-failure',
    severity: 'high',
    category: 'integrity',
    profiles: Object.freeze(['all_rules', 'ddg_impressum', 'odr_cleanup', 'pangv_pricing']),
    statutoryAnchor: '\u00a7 5 Abs. 1 DDG & \u00a7 6 PAngV (Permanently reachable legal & shipping targets)',
    title: 'Same-Origin Page Fetch Failure or Broken Regulatory Target (HTTP 4xx/5xx)',
    titleDe: 'Seitenabruf fehlgeschlagen oder defektes Rechtstext-Ziel (HTTP 4xx/5xx)',
    description:
      'A linked same-origin Impressum, shipping, or storefront target failed to load (HTTP 4xx/5xx or network error status 0) during local verification.',
    descriptionDe:
      'Eine verlinkte Zielseite (Impressum, Versandkosten oder Shop-Unterseite) konnte lokal nicht abgerufen werden (HTTP 4xx/5xx oder Status 0).',
    remediation:
      'Fix broken same-origin URLs so Impressum, shipping fee tables, and storefront pages return HTTP 200 reliably without login walls.',
    remediationDe:
      'Defekte interne Links beheben, sodass Impressum, Versandkosten- und Shop-Seiten zuverl\u00e4ssig mit HTTP 200 abrufbar sind.',
  }),
]);

export const DACH_STACK_SIGNATURES = Object.freeze([
  ['sig-shopware', 'Shopware 5/6', 'DACH E-Commerce Platform', ['shopware', '/bundles/storefront', 'sw-cms']],
  ['sig-shopify', 'Shopify DE/DACH', 'E-Commerce Platform', ['cdn.shopify.com', 'shopify-section', 'window.shopify']],
  ['sig-woo-germanized', 'WooCommerce Germanized', 'DACH Legal Plugin', ['woocommerce-germanized', 'wc-gzd', 'vendidero']],
  ['sig-woo-german-market', 'WooCommerce German Market', 'DACH Legal Plugin', ['german-market', 'wgm_info', 'marketpress']],
  ['sig-woocommerce', 'WooCommerce', 'E-Commerce Platform', ['woocommerce', 'wc-block', 'wp-content/plugins/woocommerce']],
  ['sig-jtl-shop', 'JTL-Shop', 'DACH E-Commerce Platform', ['jtl-shop', 'jtlshop', 'templates/nova']],
  ['sig-oxid', 'OXID eShop', 'DACH E-Commerce Platform', ['oxid', 'oxwidget', 'oxideshop']],
  ['sig-gambio', 'Gambio', 'DACH E-Commerce Platform', ['gambio', 'gxmodules', 'gx_main']],
  ['sig-plentymarkets', 'plentymarkets / Ceres', 'DACH E-Commerce Platform', ['plentymarkets', 'plentyshop', 'ceres']],
  ['sig-magento', 'Magento / Adobe Commerce', 'E-Commerce Platform', ['mage/cookies', 'magento', 'hyva']],
  ['sig-prestashop', 'PrestaShop', 'E-Commerce Platform', ['prestashop', 'ps_shoppingcart']],
  ['sig-spryker', 'Spryker Commerce', 'Enterprise DACH Platform', ['spryker', 'yves']],
  ['sig-epages', 'ePages / Strato Shop', 'DACH E-Commerce Platform', ['epages', 'ep-page']],
  ['sig-jimdo', 'Jimdo', 'Website Builder', ['jimdo', 'jimstatic']],
  ['sig-wix', 'Wix', 'Website Builder', ['wixstatic', 'wix.com']],
  ['sig-squarespace', 'Squarespace', 'Website Builder', ['squarespace', 'sqsp']],
  ['sig-typo3', 'TYPO3 CMS', 'DACH CMS', ['typo3conf', 'typo3temp', 'tx_news']],
  ['sig-contao', 'Contao CMS', 'DACH CMS', ['contao', 'ce_text']],
  ['sig-wordpress', 'WordPress', 'CMS', ['wp-content', 'wp-includes']],
  ['sig-webflow', 'Webflow', 'Website Builder', ['webflow.js', 'w-commerce']],
  ['sig-trusted-shops', 'Trusted Shops Trustbadge', 'Trust & Legal Seal', ['trustedshops', 'trustbadge']],
  ['sig-haendlerbund', 'H\u00e4ndlerbund Rechtstexte', 'Legal Text Provider', ['haendlerbund', 'h\u00e4ndlerbund']],
  ['sig-it-recht', 'IT-Recht Kanzlei', 'Legal Text Provider', ['it-recht-kanzlei', 'itrk']],
  ['sig-erecht24', 'eRecht24', 'Legal Text Provider', ['erecht24', 'e-recht24']],
  ['sig-protected-shops', 'Protected Shops', 'Legal Text Provider', ['protectedshops', 'protected-shops']],
  ['sig-janolaw', 'janolaw', 'Legal Text Provider', ['janolaw']],
  ['sig-prigge', 'Prigge / Trusted Legal', 'Legal Text Provider', ['legal-text-sync', 'agb-service']],
  ['sig-usercentrics', 'Usercentrics CMP', 'Consent Management', ['usercentrics', 'uc-cmp']],
  ['sig-borlabs', 'Borlabs Cookie', 'Consent Management', ['borlabs-cookie', 'borlabscookie']],
  ['sig-cookiebot', 'Cookiebot', 'Consent Management', ['cookiebot', 'consent.cookiebot']],
  ['sig-consentmanager', 'consentmanager.net', 'Consent Management', ['consentmanager', 'cmp.js']],
  ['sig-real-cookie', 'Real Cookie Banner', 'Consent Management', ['real-cookie-banner', 'devowl']],
  ['sig-onetrust', 'OneTrust CMP', 'Consent Management', ['onetrust', 'optanon']],
  ['sig-didomi', 'Didomi CMP', 'Consent Management', ['didomi']],
  ['sig-klarna', 'Klarna DE Checkout', 'Payment Provider', ['klarna', 'klarnacdn']],
  ['sig-paypal', 'PayPal DE', 'Payment Provider', ['paypal.com/sdk', 'paypalobjects']],
  ['sig-mollie', 'Mollie Payments', 'Payment Provider', ['mollie.com', 'js.mollie']],
  ['sig-stripe', 'Stripe Checkout', 'Payment Provider', ['js.stripe.com', 'stripe-checkout']],
  ['sig-adyen', 'Adyen Payments', 'Payment Provider', ['adyen.com', 'checkoutshopper']],
  ['sig-payone', 'PAYONE / BS Payone', 'DACH Payment Provider', ['payone', 'bspayone']],
  ['sig-unzer', 'Unzer Payments', 'DACH Payment Provider', ['unzer', 'heidelpay']],
  ['sig-novalnet', 'Novalnet', 'DACH Payment Provider', ['novalnet']],
  ['sig-sofort', 'Sofort / Giropay / Wero', 'DACH Payment Provider', ['sofort.com', 'giropay', 'wero-wallet']],
  ['sig-dhl', 'DHL Paket / Packstation', 'DACH Fulfillment', ['dhl.de', 'dhl-paket', 'packstation']],
  ['sig-dpd', 'DPD Deutschland', 'DACH Fulfillment', ['dpd.com', 'dpd-parcel']],
  ['sig-hermes', 'Hermes PaketShop', 'DACH Fulfillment', ['myhermes', 'hermesworld']],
  ['sig-gls', 'GLS Paket', 'DACH Fulfillment', ['gls-group', 'gls-pakete']],
  ['sig-ups', 'UPS Shipping', 'Fulfillment', ['ups.com/track', 'ups-shipping']],
  ['sig-sendcloud', 'Sendcloud', 'Fulfillment Platform', ['sendcloud']],
  ['sig-billbee', 'Billbee', 'DACH ERP / Order Ops', ['billbee']],
  ['sig-pickware', 'Pickware', 'Shopware ERP', ['pickware']],
  ['sig-idealo', 'idealo / Preisvergleich', 'DACH Shopping Channel', ['idealo.de', 'idealo-checkout']],
  ['sig-matomo', 'Matomo Analytics', 'Privacy Analytics', ['matomo.js', 'piwik.js']],
  ['sig-etracker', 'etracker Analytics', 'DACH Privacy Analytics', ['etracker.com', 'code.etracker']],
].map(([id, name, category, tokens]) =>
  Object.freeze({ id, name, category, tokens: Object.freeze(tokens) })
));

export const IMPRESSUM_RULE_DB = Object.freeze({
  productName: PRODUCT_NAME,
  productVersion: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
  ruleCount: IMPRESSUM_RULES.length,
  signatureCount: DACH_STACK_SIGNATURES.length,
  rules: IMPRESSUM_RULES,
  signatures: DACH_STACK_SIGNATURES,
  profiles: AUDIT_PROFILES,
  references: REGULATORY_REFERENCE_PROFILES,
});

const RULE_MAP = new Map(IMPRESSUM_RULES.map((r) => [r.id, r]));

export function getRuleById(ruleId) {
  return RULE_MAP.get(String(ruleId || '').toUpperCase()) || null;
}

export function normalizeAuditProfile(profile) {
  const key = String(profile || '').trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(AUDIT_PROFILES, key) ? key : 'all_rules';
}

export function getAllowedRuleIdsForProfile(profile) {
  const p = AUDIT_PROFILES[normalizeAuditProfile(profile)];
  return new Set(p.ruleIds);
}

export function normalizeHostname(url) {
  try {
    return new URL(String(url || '')).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function getLocalizedRuleField(rule, field, language = 'en') {
  if (!rule) return '';
  const lang = normalizeLanguage(language);
  if (lang === 'de') {
    const deKey = `${field}De`;
    if (typeof rule[deKey] === 'string' && rule[deKey]) return rule[deKey];
  }
  return typeof rule[field] === 'string' ? rule[field] : '';
}
