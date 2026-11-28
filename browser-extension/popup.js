import {
  DEFAULT_API_BASE_URL,
  DEFAULT_WEB_APP_URL,
  EXTENSION_COPY,
  buildReportDeepLink,
  checkWebsiteUrl,
  isInsecureNonLocalHttp,
  isLocalDevEndpoint,
  normalizeEndpointUrl,
} from './src/api.js';

const STORAGE_KEYS = {
  language: 'scam_kavach_ext_language',
  apiBaseUrl: 'scam_kavach_ext_api_url',
  webAppUrl: 'scam_kavach_ext_web_url',
};

let currentLanguage = 'en';
let currentApiBaseUrl = DEFAULT_API_BASE_URL;
let currentWebAppUrl = DEFAULT_WEB_APP_URL;
let lastCheckedUrl = '';

const el = {
  langEn: document.getElementById('lang-en'),
  langHi: document.getElementById('lang-hi'),
  tagline: document.getElementById('tagline-text'),
  privacyNote: document.getElementById('privacy-note'),
  checkBtn: document.getElementById('check-btn'),
  idleHint: document.getElementById('idle-hint'),
  checkedUrlBox: document.getElementById('checked-url-box'),
  checkedUrlValue: document.getElementById('checked-url-value'),
  resultCard: document.getElementById('result-card'),
  severityBadge: document.getElementById('severity-badge'),
  verdictBadge: document.getElementById('verdict-badge'),
  scoreLabel: document.getElementById('score-label'),
  scoreValue: document.getElementById('score-value'),
  categoryLine: document.getElementById('category-line'),
  summaryText: document.getElementById('summary-text'),
  scoreCaveatLine: document.getElementById('score-caveat-line'),
  warningCallout: document.getElementById('warning-callout'),
  openReportBtn: document.getElementById('open-report-btn'),
  errorCard: document.getElementById('error-card'),
  errorTitle: document.getElementById('error-title'),
  errorSeverityBadge: document.getElementById('error-severity-badge'),
  errorBody: document.getElementById('error-body'),
  settingsSummary: document.getElementById('settings-summary'),
  settingsForm: document.getElementById('settings-form'),
  apiUrlLabel: document.getElementById('api-url-label'),
  webUrlLabel: document.getElementById('web-url-label'),
  apiUrlInput: document.getElementById('api-url-input'),
  webUrlInput: document.getElementById('web-url-input'),
  saveSettingsBtn: document.getElementById('save-settings-btn'),
  resetSettingsBtn: document.getElementById('reset-settings-btn'),
  settingsStatus: document.getElementById('settings-status'),
};

function applyLanguageCopy() {
  const copy = EXTENSION_COPY[currentLanguage];
  el.langEn.classList.toggle('active', currentLanguage === 'en');
  el.langHi.classList.toggle('active', currentLanguage === 'hi');
  el.langEn.setAttribute('aria-pressed', String(currentLanguage === 'en'));
  el.langHi.setAttribute('aria-pressed', String(currentLanguage === 'hi'));

  el.tagline.textContent = copy.tagline;
  el.privacyNote.textContent = copy.privacyNote;
  if (!el.checkBtn.disabled) {
    el.checkBtn.textContent = copy.checkBtn;
  }
  el.idleHint.textContent = copy.idleHint;
  el.scoreLabel.textContent = copy.scoreLabel;
  el.openReportBtn.textContent = copy.openReportBtn;
  el.settingsSummary.textContent = copy.settingsSummary;
  el.apiUrlLabel.textContent = copy.apiLabel;
  el.webUrlLabel.textContent = copy.webLabel;
  el.saveSettingsBtn.textContent = copy.saveSettings;
  el.resetSettingsBtn.textContent = copy.resetSettings;
  if (isLocalDevEndpoint(currentApiBaseUrl) || isLocalDevEndpoint(currentWebAppUrl)) {
    el.settingsStatus.textContent = copy.localDevNotice;
  } else if (el.settingsStatus.textContent === EXTENSION_COPY.en.localDevNotice || el.settingsStatus.textContent === EXTENSION_COPY.hi.localDevNotice) {
    el.settingsStatus.textContent = '';
  }
}

async function loadSettings() {
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.language,
      STORAGE_KEYS.apiBaseUrl,
      STORAGE_KEYS.webAppUrl,
    ]);
    currentLanguage = stored[STORAGE_KEYS.language] === 'hi' ? 'hi' : 'en';
    currentApiBaseUrl = normalizeEndpointUrl(stored[STORAGE_KEYS.apiBaseUrl], DEFAULT_API_BASE_URL);
    currentWebAppUrl = normalizeEndpointUrl(stored[STORAGE_KEYS.webAppUrl], DEFAULT_WEB_APP_URL);
  }
  el.apiUrlInput.value = currentApiBaseUrl;
  el.webUrlInput.value = currentWebAppUrl;
  applyLanguageCopy();
}

async function saveLanguage(lang) {
  currentLanguage = lang === 'hi' ? 'hi' : 'en';
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.set({ [STORAGE_KEYS.language]: currentLanguage });
  }
  applyLanguageCopy();
}

async function getActiveTabUrlOnUserClick() {
  if (typeof chrome === 'undefined' || !chrome.tabs || !chrome.tabs.query) {
    return '';
  }
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs && tabs[0] && typeof tabs[0].url === 'string' ? tabs[0].url : '';
}

function renderResult(result) {
  const copy = EXTENSION_COPY[currentLanguage];
  el.errorCard.classList.add('hidden');
  el.resultCard.classList.remove('hidden');

  const sevLevel = result.severityLevel || 'UNKNOWN';
  const sevLabel = result.severityLabel || copy.severityLabels[sevLevel] || sevLevel;
  el.severityBadge.textContent = sevLabel;
  el.severityBadge.className = `severity-badge severity-${sevLevel}`;

  const hideGreenSafeOnMixed = result.isMixedEvidence && result.verdict === 'SAFE';
  el.verdictBadge.textContent = hideGreenSafeOnMixed
    ? currentLanguage === 'hi'
      ? 'मिश्रित संकेत · पुष्टि'
      : 'MIXED EVIDENCE'
    : result.verdict;
  el.verdictBadge.className = `verdict-badge verdict-${
    hideGreenSafeOnMixed ? 'SUSPICIOUS' : result.verdict
  }`;
  el.scoreValue.textContent = String(result.riskScore);
  el.categoryLine.textContent = `${copy.categoryLabel}: ${result.category} · ${copy.rulesLabel}: ${result.ruleCount}`;
  el.summaryText.textContent = result.severityGuidance
    ? `${result.summary} ${result.severityGuidance}`
    : result.summary;
  el.scoreCaveatLine.textContent = result.scoreCaveat || copy.scoreCaveat;

  el.warningCallout.classList.add('hidden');
  el.warningCallout.classList.remove('danger', 'suspicious');
  if (result.verdict === 'DANGEROUS') {
    el.warningCallout.textContent = result.mixedEvidenceNote
      ? `${copy.dangerousWarning} (${result.mixedEvidenceNote})`
      : copy.dangerousWarning;
    el.warningCallout.classList.remove('hidden');
    el.warningCallout.classList.add('danger');
  } else if (result.verdict === 'SUSPICIOUS' || result.isMixedEvidence) {
    el.warningCallout.textContent = result.mixedEvidenceNote || copy.suspiciousWarning;
    el.warningCallout.classList.remove('hidden');
    el.warningCallout.classList.add('suspicious');
  }
}

function renderError(title, message, severityLabel) {
  el.resultCard.classList.add('hidden');
  el.errorCard.classList.remove('hidden');
  el.errorTitle.textContent = title;
  el.errorSeverityBadge.textContent =
    severityLabel || EXTENSION_COPY[currentLanguage].severityLabels.UNAVAILABLE;
  el.errorSeverityBadge.className = 'severity-badge severity-UNAVAILABLE';
  el.errorBody.textContent = message;
}

async function handleCheckClick() {
  const copy = EXTENSION_COPY[currentLanguage];
  el.checkBtn.disabled = true;
  el.checkBtn.textContent = copy.checkingBtn;
  el.errorCard.classList.add('hidden');

  try {
    const tabUrl = await getActiveTabUrlOnUserClick();
    lastCheckedUrl = tabUrl;

    if (tabUrl) {
      el.checkedUrlBox.classList.remove('hidden');
      el.checkedUrlValue.textContent = tabUrl;
    }

    const result = await checkWebsiteUrl({
      tabUrl,
      apiBaseUrl: currentApiBaseUrl,
      language: currentLanguage,
    });

    if (result.ok) {
      renderResult(result);
    } else {
      renderError(result.title, result.message, result.severityLabel);
    }
  } catch {
    renderError(copy.unableTitle, copy.unableBody);
  } finally {
    el.checkBtn.disabled = false;
    el.checkBtn.textContent = EXTENSION_COPY[currentLanguage].checkBtn;
  }
}

function handleOpenFullReport() {
  if (!lastCheckedUrl) return;
  const targetUrl = buildReportDeepLink(currentWebAppUrl, lastCheckedUrl, currentLanguage);
  if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
    chrome.tabs.create({ url: targetUrl });
  }
}

async function handleSaveSettings(event) {
  event.preventDefault();
  const copy = EXTENSION_COPY[currentLanguage];
  const nextApi = normalizeEndpointUrl(el.apiUrlInput.value, '');
  const nextWeb = normalizeEndpointUrl(el.webUrlInput.value, '');

  if (!nextApi || !nextWeb) {
    el.settingsStatus.textContent = copy.settingsInvalid;
    return;
  }

  currentApiBaseUrl = nextApi;
  currentWebAppUrl = nextWeb;
  el.apiUrlInput.value = nextApi;
  el.webUrlInput.value = nextWeb;

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.set({
      [STORAGE_KEYS.apiBaseUrl]: currentApiBaseUrl,
      [STORAGE_KEYS.webAppUrl]: currentWebAppUrl,
    });
  }

  el.settingsStatus.textContent = isInsecureNonLocalHttp(currentApiBaseUrl)
    ? `${copy.settingsSaved} ${copy.httpProdWarning}`
    : copy.settingsSaved;
}

async function handleResetSettings() {
  currentApiBaseUrl = DEFAULT_API_BASE_URL;
  currentWebAppUrl = DEFAULT_WEB_APP_URL;
  el.apiUrlInput.value = currentApiBaseUrl;
  el.webUrlInput.value = currentWebAppUrl;
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.set({
      [STORAGE_KEYS.apiBaseUrl]: currentApiBaseUrl,
      [STORAGE_KEYS.webAppUrl]: currentWebAppUrl,
    });
  }
  el.settingsStatus.textContent = EXTENSION_COPY[currentLanguage].settingsSaved;
}

el.langEn.addEventListener('click', () => void saveLanguage('en'));
el.langHi.addEventListener('click', () => void saveLanguage('hi'));
el.checkBtn.addEventListener('click', () => void handleCheckClick());
el.openReportBtn.addEventListener('click', handleOpenFullReport);
el.settingsForm.addEventListener('submit', (e) => void handleSaveSettings(e));
el.resetSettingsBtn.addEventListener('click', () => void handleResetSettings());

void loadSettings();
