import { DEFAULT_BRAND_CONFIG, FIELD_LIMITS, buildImpressumDossier, normalizePageSnapshot, validateBatchSnapshot, validateBrandConfig } from './core/dossier-model.js';
import { DACH_STACK_SIGNATURES, IMPRESSUM_RULES, normalizeAuditProfile, normalizeLanguage } from './core/impressum-rules.js';
import { exportImpressumPageMatrixCsv, exportRemediationRegisterCsv } from './core/csv-exporter.js';
import { getTierCapabilities } from './core/license-guard.js';
import { generateImpressumDossierPdf } from './core/pdf-generator.js';
import { SAMPLE_SNAPSHOTS } from './core/sample-dossier.js';

const state = {
  logoDataUrl: '', auditProfile: 'all_rules', language: 'en',
  snapshot: { batchName: 'Alpenroesterei DACH Storefront Sample Audit (5 Pages)', generatedAt: '2026-12-27T12:00:00.000Z', pages: SAMPLE_SNAPSHOTS.map((p, i) => normalizePageSnapshot(p, i)) },
  dossier: null,
};
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function setStatus(msg, isErr = false) {
  const el = document.getElementById('wbStatus');
  el.textContent = String(msg || '');
  el.className = isErr ? 'status err' : 'status';
}
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function currentBrand() {
  return {
    ...DEFAULT_BRAND_CONFIG,
    agencyName: document.getElementById('wbAgencyName').value,
    clientName: document.getElementById('wbClientName').value,
    auditorName: document.getElementById('wbAuditorName').value,
    contactEmail: document.getElementById('wbContactEmail').value,
    primaryColor: document.getElementById('wbPrimaryHex').value,
    logoDataUrl: state.logoDataUrl,
    auditProfile: state.auditProfile,
    language: state.language,
  };
}
const currentCaps = () => getTierCapabilities({ offlineAgencyPreview: document.getElementById('wbAgencyToggle').checked, checkoutEnabled: false });

function validateBrandUi() {
  const check = validateBrandConfig(currentBrand());
  const errEl = document.getElementById('wbBrandErrors');
  const emailEl = document.getElementById('wbContactEmail');
  if (emailEl) {
    const emailBlocked = !check.ok && check.errors.some((e) => e.includes('contactEmail'));
    emailEl.setAttribute('aria-invalid', emailBlocked ? 'true' : 'false');
  }
  errEl.textContent = check.ok ? '' : check.errors.join(' ');
  errEl.classList.toggle('hidden', check.ok);
  return check;
}
function tagFor(val) {
  const v = String(val || 'low').toLowerCase();
  if (v === 'pass' || v === 'ok') return '<span class="tag tag-ok">PASS</span>';
  if (v === 'medium' || v === 'warn') return `<span class="tag tag-medium">${esc(v.toUpperCase())}</span>`;
  if (v === 'high') return '<span class="tag tag-high">HIGH</span>';
  if (v === 'critical' || v === 'fail' || v === 'fetch_failed') return `<span class="tag tag-critical">${esc(v.toUpperCase())}</span>`;
  return `<span class="tag tag-low">${esc(v.toUpperCase())}</span>`;
}

function renderTables() {
  const d = state.dossier, s = d.summary, caps = currentCaps();
  document.getElementById('wbPages').textContent = String(s.totalPages);
  document.getElementById('wbScore').textContent = `${d.score} (${d.grade})`;
  document.getElementById('wbCritical').textContent = String(s.critical);
  document.getElementById('wbFindings').textContent = String(s.totalFindings);
  const pdfShown = caps.allowUnlimitedBatch ? s.totalPages : Math.min(s.totalPages, caps.maxPdfPages);
  document.getElementById('wbTierCap').textContent = `${pdfShown} / ${s.totalPages}`;

  const pageRows = d.pages.map((p) => {
    if (p.fetchFailed) {
      return `<tr>
        <td><strong>#${p.pageNumber} &middot; ${esc(p.title)}</strong><div class="sub">${esc(p.pageRole)} &middot; ${esc(p.url)}</div></td>
        <td><strong>Fetch Failed / Skipped</strong><div class="sub">HTTP ${esc(p.fetchStatus ?? 'ERR')}</div></td>
        <td><strong>Fetch Failed / Skipped</strong><div class="sub">Score: ${p.pageScore}/100</div></td>
        <td><strong>Fetch Failed / Skipped</strong><div class="sub">Unreachable page</div></td>
        <td>${tagFor('fetch_failed')}</td>
      </tr>`;
    }
    const priceTxt = typeof p.displayedPriceEur === 'number' ? `${Number(p.displayedPriceEur).toFixed(2)} EUR` : 'N/A';
    const impTxt = p.hasBadImpressumLink ? 'Broken/Hidden' : p.hasWorkingImpressumLink ? 'Link OK' : p.pageRole === 'impressum' ? 'Impressum' : 'N/A';
    const odrTxt = `${p.hasActiveTmgCitation ? 'TMG Obsolete' : 'DDG OK'} / ${p.hasOdrViolation ? 'ODR Risk' : 'ODR Clean'}`;
    const gpTxt = p.isB2bOnly ? 'B2B Exempt' : !p.requiresGrundpreis ? 'N/A' : p.hasOutdated100gGrundpreis ? 'Old 100g/ml' : p.hasValidGrundpreis ? '1kg/1l OK' : 'Missing';
    const vatTxt = p.hasInvalidVatId ? 'Invalid/Placeholder' : p.hasValidVatId ? (p.validVatIds || []).join(', ') || 'Valid' : 'N/A';
    return `<tr>
      <td><strong>#${p.pageNumber} &middot; ${esc(p.title)}</strong><div class="sub">${esc(p.pageRole)} &middot; ${esc(priceTxt)} &middot; ${esc(p.url)}</div></td>
      <td>Link: <strong>${esc(impTxt)}</strong><div class="sub">${esc(odrTxt)}</div></td>
      <td>USt-IdNr.: <strong>${esc(vatTxt)}</strong><div class="sub">Score: ${p.pageScore}/100</div></td>
      <td>Grundpreis: <strong>${esc(gpTxt)}</strong><div class="sub">Stack: ${esc(p.detectedPlatforms?.length ? p.detectedPlatforms.join(', ') : 'None')}</div></td>
      <td>${tagFor(p.status)}</td>
    </tr>`;
  }).join('');
  document.getElementById('wbPagesTable').innerHTML = `<table><thead><tr><th>Storefront Page</th><th>&sect; 5 DDG &amp; EU ODR</th><th>USt-IdNr. &amp; Score</th><th>&sect;&sect; 3&ndash;6 PAngV &amp; Stack</th><th>Status</th></tr></thead><tbody>${pageRows}</tbody></table>`;

  const allFindings = d.findings || [];
  document.getElementById('wbFindingsMeta').textContent = `(Showing ${allFindings.length} active findings for profile "${state.auditProfile}", lang="${state.language.toUpperCase()}")`;
  const findRows = allFindings.map((f) => `<tr>
    <td><strong>${esc(f.id)}</strong><div class="sub"><code>${esc(f.ruleId || f.code)}</code> &middot; ${esc(f.ruleSlug || '')}</div></td>
    <td>${tagFor(f.severity)}</td>
    <td>${esc(f.pageTitle || f.pageId)}</td>
    <td><strong>${esc(f.title)}</strong><div class="sub">${esc(f.statutoryAnchor)} &middot; ${esc(f.evidence)}</div></td>
    <td>${esc(f.remediation)}</td>
  </tr>`).join('');
  document.getElementById('wbFindingsTable').innerHTML = `<table><thead><tr><th>ID</th><th>Severity</th><th>Page</th><th>Finding &amp; PII-Scrubbed Evidence</th><th>Technical Remediation (Non-RDG)</th></tr></thead><tbody>${findRows}</tbody></table>`;
}

function rebuildAndRender() {
  state.dossier = buildImpressumDossier(state.snapshot, currentBrand(), { auditProfile: state.auditProfile, language: state.language });
  renderTables();
}

function setupWorkbench() {
  document.getElementById('wbAuditProfile').value = state.auditProfile;
  document.getElementById('wbReportLang').value = state.language;
  rebuildAndRender();

  document.getElementById('wbReportLang').addEventListener('change', (e) => {
    state.language = normalizeLanguage(e.target.value);
    rebuildAndRender();
    setStatus(`Switched workbench & PDF/CSV report language to ${state.language.toUpperCase()}.`);
  });
  document.getElementById('wbAuditProfile').addEventListener('change', (e) => {
    state.auditProfile = normalizeAuditProfile(e.target.value);
    rebuildAndRender();
    setStatus(`Re-evaluated batch under "${state.auditProfile}" profile (${state.dossier.summary.totalFindings} active findings, score ${state.dossier.score}).`);
  });
  document.getElementById('wbAgencyToggle').addEventListener('change', () => renderTables());

  const lookupInput = document.getElementById('wbLookupInput'), lookupOut = document.getElementById('wbLookupOutput');
  lookupInput.addEventListener('input', () => {
    const q = lookupInput.value.trim().toLowerCase();
    if (!q) { lookupOut.textContent = 'Type a rule code (IMP-01..IMP-12) or DACH topic to query the offline dictionary.'; lookupOut.className = 'status'; return; }
    const rule = IMPRESSUM_RULES.find((r) => `${r.id} ${r.slug} ${r.title} ${r.titleDe} ${r.statutoryAnchor}`.toLowerCase().includes(q));
    if (rule) { lookupOut.textContent = `${rule.id} (${rule.severity.toUpperCase()}): ${state.language === 'de' ? rule.titleDe : rule.title} -- ${rule.statutoryAnchor}`; lookupOut.className = 'status'; return; }
    const sigs = DACH_STACK_SIGNATURES.filter((s) => `${s.name} ${s.category} ${s.id}`.toLowerCase().includes(q));
    lookupOut.textContent = sigs.length ? sigs.slice(0, 4).map((m) => `Matched ${m.name} (${m.category})`).join(' | ') : `No built-in DACH rule or storefront signature match for "${q}".`;
    lookupOut.className = 'status';
  });

  ['wbAgencyName', 'wbClientName', 'wbAuditorName', 'wbContactEmail', 'wbPrimaryHex'].forEach((id) => document.getElementById(id).addEventListener('input', () => validateBrandUi()));
  const logoInput = document.getElementById('wbLogoFile'), logoName = document.getElementById('wbLogoName'), removeBtn = document.getElementById('wbRemoveLogo');
  const clearBadLogo = (msg) => {
    state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden');
    const errEl = document.getElementById('wbBrandErrors'); errEl.textContent = msg; errEl.classList.remove('hidden'); setStatus(msg, true);
  };
  logoInput.addEventListener('change', () => {
    const file = logoInput.files && logoInput.files[0]; if (!file) return;
    const mime = String(file.type || '').toLowerCase();
    if (!FIELD_LIMITS.logoAllowedMimes.includes(mime) || /\.svg$/i.test(file.name || '')) { clearBadLogo('BLOCKED: Only PNG or JPEG logos are permitted (SVG is rejected).'); return; }
    if (file.size === 0 || file.size > FIELD_LIMITS.logoMaxBytes) { clearBadLogo(`BLOCKED: Logo exceeds 250 KB limit (${file.size} bytes).`); return; }
    const reader = new FileReader();
    reader.onerror = () => clearBadLogo('BLOCKED: Failed to read logo file.');
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const check = validateBrandConfig({ ...currentBrand(), logoDataUrl: dataUrl });
      if (!check.ok) { clearBadLogo(check.errors.join(' ')); return; }
      state.logoDataUrl = dataUrl; logoName.textContent = `Loaded: ${file.name} (${Math.round(file.size / 1024)} KB)`;
      removeBtn.classList.remove('hidden'); validateBrandUi(); setStatus(`Logo ready locally: ${file.name}.`);
    };
    reader.readAsDataURL(file);
  });
  removeBtn.addEventListener('click', () => { state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden'); validateBrandUi(); setStatus('Logo removed.'); });

  const importInput = document.getElementById('wbImportJson');
  importInput.addEventListener('change', () => {
    const f = importInput.files && importInput.files[0]; if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const check = validateBatchSnapshot(JSON.parse(String(reader.result || '')));
        if (!check.ok) { setStatus(check.errors.join(' '), true); return; }
        state.snapshot = { ...check.normalized, auditProfile: state.auditProfile, language: state.language };
        rebuildAndRender(); setStatus(`Imported snapshot (${state.dossier.summary.totalPages} page(s), ${state.dossier.summary.totalFindings} finding(s)).`);
      } catch { setStatus('Invalid JSON file: failed to parse snapshot.', true); } finally { importInput.value = ''; }
    };
    reader.onerror = () => { setStatus('Failed to read JSON file locally.', true); importInput.value = ''; };
    reader.readAsText(f);
  });

  document.getElementById('wbDownloadPdf').addEventListener('click', async () => {
    const btn = document.getElementById('wbDownloadPdf'); btn.disabled = true;
    try {
      const check = validateBrandUi(); if (!check.ok) throw new Error(check.errors.join(' '));
      const caps = currentCaps();
      const res = await generateImpressumDossierPdf(state.dossier, { brand: check.normalized, capabilities: caps, PDFLib: globalThis.PDFLib, auditProfile: state.auditProfile, language: state.language });
      const bytes = res.pdfBytes || res.bytes, sha = res.effectiveSha256 || res.fingerprintSha256 || res.sha256 || '';
      const suffix = caps.allowWhiteLabel ? 'agency-whitelabel' : 'free-preview';
      downloadBlob(new Blob([bytes], { type: 'application/pdf' }), `impressumdossier-${state.language}-${state.auditProfile}-${suffix}.pdf`);
      setStatus(`Downloaded ${state.language.toUpperCase()} ${state.auditProfile} ${suffix} PDF (${bytes.length} bytes, SHA-256: ${sha.slice(0, 12)}...).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  });
  const exportCsv = (kind, btnId) => {
    const btn = document.getElementById(btnId); btn.disabled = true;
    try {
      const caps = currentCaps(); if (!caps.allowCsvExport) throw new Error('Enable Agency White-Label Preview above to unlock CSV exports.');
      const csv = kind === 'pages' ? exportImpressumPageMatrixCsv(state.dossier, { language: state.language }) : exportRemediationRegisterCsv(state.dossier, { language: state.language });
      const name = kind === 'pages' ? `impressumdossier-${state.language}-${state.auditProfile}-page-matrix.csv` : `impressumdossier-${state.language}-${state.auditProfile}-remediation.csv`;
      downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), name);
      setStatus(`Downloaded ${name} (${csv.length} chars, UTF-8 BOM).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  };
  document.getElementById('wbDownloadPageCsv').addEventListener('click', () => exportCsv('pages', 'wbDownloadPageCsv'));
  document.getElementById('wbDownloadRemCsv').addEventListener('click', () => exportCsv('remediation', 'wbDownloadRemCsv'));
  window.__IMPRESSUMDOSSIER_WORKBENCH_READY__ = true;
}
setupWorkbench();
