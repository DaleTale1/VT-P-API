/**
 * background.js — VirusTotal Safety Guard Service Worker (Merged)
 *
 * Handles:
 *  - URL navigation interception (webNavigation) + caching
 *  - VirusTotal API calls (URL check, file hash check, key validation)
 *  - Settings & API key storage (unified: vt_api_key + settings object)
 *  - Session bypasses (in-memory map)
 *
 * NOTE: This is a classic (non-module) service worker to ensure reliable
 * registration in all Chrome MV3 builds. All utilities are inlined.
 */

'use strict';

// ─── Constants ────────────────────────────────────────────────────────────────

const VT_BASE = 'https://www.virustotal.com/api/v3';

const CHECKER_PAGE_URL = chrome.runtime.getURL('safety-check/checker.html');
const EXTENSION_PREFIX = chrome.runtime.getURL('');

const DEFAULT_SETTINGS = {
  apiKey: '',
  enabled: true,
  cacheTTLHours: 24,
  whitelist: [
    'localhost',
    '127.0.0.1',
    'chrome.google.com',
    'chromewebstore.google.com',
    'google.com',
    'github.com',
    'wikipedia.org'
  ]
};

// In-memory session bypass map (url → timestamp). Cleared on service worker restart.
const sessionBypassMap = new Map();

// ─── Storage Utilities ────────────────────────────────────────────────────────

/**
 * Loads settings. Bridges legacy vt_api_key (key-manager) into settings.apiKey.
 */
async function getSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['settings', 'vt_api_key'], (result) => {
      const stored = { ...DEFAULT_SETTINGS, ...(result.settings || {}) };
      // Bridge: if legacy key-manager key exists and settings has none, use it
      if (!stored.apiKey && result.vt_api_key) {
        stored.apiKey = result.vt_api_key;
      }
      resolve(stored);
    });
  });
}

async function saveSettings(newSettings) {
  const current = await getSettings();
  const updated = { ...current, ...newSettings };
  return new Promise((resolve, reject) => {
    // Save to settings object AND mirror apiKey to vt_api_key for unified access
    const toWrite = { settings: updated };
    if (newSettings.apiKey !== undefined) {
      toWrite.vt_api_key = newSettings.apiKey;
      toWrite.vt_key_saved_at = Date.now();
    }
    chrome.storage.local.set(toWrite, () => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      resolve(updated);
    });
  });
}

/** Legacy key-manager: save raw key */
async function saveApiKey(apiKey) {
  const trimmed = apiKey.trim();
  // Write to both storage keys so everything stays in sync
  await new Promise((resolve) => {
    chrome.storage.local.set({ vt_api_key: trimmed, vt_key_saved_at: Date.now() }, resolve);
  });
  // Also update inside settings object
  const settings = await getSettings();
  settings.apiKey = trimmed;
  await new Promise((resolve) => {
    chrome.storage.local.set({ settings }, resolve);
  });
  return { ok: true };
}

/** Legacy key-manager: get raw key */
async function getApiKey() {
  const data = await new Promise((resolve) => {
    chrome.storage.local.get(['vt_api_key', 'vt_key_saved_at'], resolve);
  });
  return {
    apiKey: data.vt_api_key ?? null,
    savedAt: data.vt_key_saved_at ?? null
  };
}

/** Legacy key-manager: clear key */
async function clearApiKey() {
  await new Promise((resolve) => {
    chrome.storage.local.remove(['vt_api_key', 'vt_key_saved_at'], resolve);
  });
  const settings = await getSettings();
  settings.apiKey = '';
  await new Promise((resolve) => {
    chrome.storage.local.set({ settings }, resolve);
  });
  return { ok: true };
}

// ─── Cache Utilities ──────────────────────────────────────────────────────────

function normalizeUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.host}${u.pathname}${u.search}`.toLowerCase();
  } catch { return rawUrl.toLowerCase(); }
}

async function getCachedScan(url, cacheTTLHours = 24) {
  const key = `cache_${normalizeUrl(url)}`;
  return new Promise((resolve) => {
    chrome.storage.local.get([key], (result) => {
      const cached = result[key];
      if (!cached) return resolve(null);
      if (Date.now() - cached.timestamp > cacheTTLHours * 3600 * 1000) {
        chrome.storage.local.remove([key]);
        return resolve(null);
      }
      resolve(cached.data);
    });
  });
}

async function setCachedScan(url, scanData) {
  const key = `cache_${normalizeUrl(url)}`;
  return new Promise((resolve) => {
    chrome.storage.local.set({ [key]: { timestamp: Date.now(), data: scanData } }, resolve);
  });
}

async function incrementStat(statKey) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['stats'], (result) => {
      const stats = result.stats || {};
      stats[statKey] = (stats[statKey] || 0) + 1;
      chrome.storage.local.set({ stats }, () => resolve(stats));
    });
  });
}

// ─── Whitelist & Bypass ───────────────────────────────────────────────────────

function isWhitelisted(url, whitelist = []) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    if (['chrome:', 'chrome-extension:', 'about:', 'edge:'].includes(parsed.protocol)) return true;
    return whitelist.some((item) => {
      const clean = item.trim().toLowerCase();
      return clean && (host === clean || host.endsWith('.' + clean));
    });
  } catch { return true; }
}

function addSessionBypass(url) {
  try { sessionBypassMap.set(normalizeUrl(url), Date.now()); } catch { }
}

function isSessionBypassed(url) {
  try {
    const key = normalizeUrl(url);
    const ts = sessionBypassMap.get(key);
    if (!ts) return false;
    if (Date.now() - ts < 3600 * 1000) return true;
    sessionBypassMap.delete(key);
    return false;
  } catch { return false; }
}

// ─── VirusTotal API ───────────────────────────────────────────────────────────

function getUrlId(url) {
  const encoded = btoa(
    encodeURIComponent(url).replace(/%([0-9A-F]{2})/g, (_, p1) => String.fromCharCode(parseInt(p1, 16)))
  );
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function formatAnalysisStats(stats, results = {}, rawAttr = {}) {
  const malicious  = stats.malicious   || 0;
  const suspicious = stats.suspicious  || 0;
  const harmless   = stats.harmless    || 0;
  const undetected = stats.undetected  || 0;
  const totalEngines = malicious + suspicious + harmless + undetected;

  const flaggedEngines = [];
  for (const [engine, details] of Object.entries(results)) {
    if (details.category === 'malicious' || details.category === 'suspicious') {
      flaggedEngines.push({ engine, result: details.result || details.category, category: details.category });
    }
  }
  return {
    success: true,
    threats: malicious + suspicious,
    malicious, suspicious, harmless, undetected, totalEngines, flaggedEngines,
    categories: rawAttr.categories || {},
    reputation: rawAttr.reputation || 0,
    lastAnalysisDate: rawAttr.last_analysis_date
  };
}

async function checkUrlSafety(url, apiKey) {
  if (!apiKey) return { success: false, error: 'NO_API_KEY', message: 'API key missing. Please set it in Settings.' };
  const urlId = getUrlId(url);
  try {
    const res = await fetch(`${VT_BASE}/urls/${urlId}`, {
      method: 'GET',
      headers: { 'x-apikey': apiKey, 'Accept': 'application/json' }
    });
    if (res.status === 200) {
      const json = await res.json();
      const attr = json.data?.attributes || {};
      return formatAnalysisStats(attr.last_analysis_stats || {}, attr.last_analysis_results || {}, attr);
    } else if (res.status === 404) {
      return await submitUrlForScan(url, apiKey);
    } else if (res.status === 401 || res.status === 403) {
      return { success: false, error: 'INVALID_API_KEY', message: 'Invalid VirusTotal API key.' };
    } else if (res.status === 429) {
      return { success: false, error: 'RATE_LIMITED', message: 'VirusTotal rate limit reached (4 req/min for free tier).' };
    }
    return { success: false, error: 'HTTP_ERROR', message: `VirusTotal returned ${res.status}` };
  } catch (err) {
    return { success: false, error: 'NETWORK_ERROR', message: err.message };
  }
}

async function submitUrlForScan(url, apiKey) {
  try {
    const res = await fetch(`${VT_BASE}/urls`, {
      method: 'POST',
      headers: { 'x-apikey': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ url })
    });
    if (res.ok) {
      const json = await res.json();
      const analysisId = json.data?.id;
      if (analysisId) return await pollAnalysis(analysisId, apiKey);
    }
    return { success: false, error: 'SUBMIT_FAILED', message: 'Failed to submit URL for scanning.' };
  } catch (err) {
    return { success: false, error: 'NETWORK_ERROR', message: err.message };
  }
}

async function pollAnalysis(analysisId, apiKey, retries = 5, delayMs = 2500) {
  for (let i = 0; i < retries; i++) {
    await new Promise((r) => setTimeout(r, delayMs));
    try {
      const res = await fetch(`${VT_BASE}/analyses/${analysisId}`, {
        headers: { 'x-apikey': apiKey }
      });
      if (res.ok) {
        const json = await res.json();
        if (json.data?.attributes?.status === 'completed') {
          return formatAnalysisStats(json.data.attributes.stats || {}, json.data.attributes.results || {});
        }
      }
    } catch { /* retry */ }
  }
  return { success: true, threats: 0, malicious: 0, suspicious: 0, totalEngines: 0, status: 'pending', message: 'Analysis pending.' };
}

async function checkFileHash(sha256Hash, apiKey) {
  if (!apiKey) return { success: false, error: 'NO_API_KEY', message: 'API key missing.' };
  try {
    const res = await fetch(`${VT_BASE}/files/${sha256Hash}`, {
      method: 'GET',
      headers: { 'x-apikey': apiKey, 'Accept': 'application/json' }
    });
    if (res.status === 200) {
      const json = await res.json();
      const attr = json.data?.attributes || {};
      const result = formatAnalysisStats(attr.last_analysis_stats || {}, attr.last_analysis_results || {}, attr);
      result.fileName = attr.meaningful_name || attr.type_description || 'Unknown file';
      result.fileSize = attr.size || 0;
      result.sha256 = sha256Hash;
      return result;
    } else if (res.status === 404) {
      return { success: true, notInDatabase: true, sha256: sha256Hash, message: 'File not in VirusTotal database.' };
    }
    return { success: false, error: 'HTTP_ERROR', message: `VirusTotal error ${res.status}` };
  } catch (err) {
    return { success: false, error: 'NETWORK_ERROR', message: err.message };
  }
}

async function uploadFileToVirusTotal(fileData, fileName, apiKey) {
  if (!apiKey) return { success: false, error: 'NO_API_KEY', message: 'API key missing.' };

  try {
    const uint8Arr = new Uint8Array(fileData);
    const blob = new Blob([uint8Arr], { type: 'application/octet-stream' });
    const formData = new FormData();
    formData.append('file', blob, fileName || 'uploaded_file');

    let uploadEndpoint = `${VT_BASE}/files`;

    // If file > 32MB (33,554,432 bytes), fetch custom upload URL
    if (blob.size > 32 * 1024 * 1024) {
      const urlRes = await fetch(`${VT_BASE}/files/upload_url`, {
        method: 'GET',
        headers: { 'x-apikey': apiKey }
      });
      if (urlRes.ok) {
        const urlJson = await urlRes.json();
        if (urlJson.data) uploadEndpoint = urlJson.data;
      }
    }

    const res = await fetch(uploadEndpoint, {
      method: 'POST',
      headers: { 'x-apikey': apiKey },
      body: formData
    });

    if (!res.ok) {
      if (res.status === 413) {
        return { success: false, error: 'FILE_TOO_LARGE', message: 'File is too large for VirusTotal upload.' };
      } else if (res.status === 429) {
        return { success: false, error: 'RATE_LIMITED', message: 'VirusTotal rate limit reached (4 req/min for free tier).' };
      }
      return { success: false, error: 'UPLOAD_FAILED', message: `Upload failed with HTTP ${res.status}` };
    }

    const json = await res.json();
    const analysisId = json.data?.id;
    if (!analysisId) {
      return { success: false, error: 'NO_ANALYSIS_ID', message: 'No analysis ID returned from VirusTotal.' };
    }

    return await pollAnalysis(analysisId, apiKey, 12, 3000);
  } catch (err) {
    return { success: false, error: 'NETWORK_ERROR', message: err.message };
  }
}


/**
 * Validates an API key using the /ip_addresses/8.8.8.8 probe (works on free tier).
 */
async function validateApiKey(apiKey) {
  if (!apiKey || typeof apiKey !== 'string' || !apiKey.trim()) {
    return { ok: false, status: 0, error: 'API key must not be empty.' };
  }
  const trimmedKey = apiKey.trim();
  if (!/^[a-fA-F0-9]{32,}$/.test(trimmedKey)) {
    return { ok: false, status: 0, error: 'Key format looks wrong — expected a long hexadecimal string.' };
  }
  const headers = { 'x-apikey': trimmedKey, 'Accept': 'application/json' };
  const statusMap = {
    401: 'Invalid API key (401) — please double-check it on your VirusTotal profile page.',
    403: 'Access denied (403) — account may be suspended or key lacks API access.',
    429: 'Rate limit (429) — please wait a moment and try again.',
    404: 'Endpoint not found (404) — possible network issue.'
  };
  try {
    const probe = await fetch(`${VT_BASE}/ip_addresses/8.8.8.8`, { method: 'GET', headers });
    if (!probe.ok) {
      return { ok: false, status: probe.status, error: statusMap[probe.status] ?? `VirusTotal returned HTTP ${probe.status}.` };
    }
    // Optional: try to fetch username for a friendlier success message
    let username = null;
    try {
      const userResp = await fetch(`${VT_BASE}/users/current`, { method: 'GET', headers });
      if (userResp.ok) {
        const data = await userResp.json();
        username = data?.data?.attributes?.name ?? null;
      }
    } catch { /* non-critical */ }
    return { ok: true, status: probe.status, username };
  } catch (err) {
    return { ok: false, status: 0, error: `Network error: ${err.message ?? 'check your internet connection.'}` };
  }
}

// ─── Navigation Interceptor ───────────────────────────────────────────────────

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const targetUrl = details.url;
  if (!targetUrl || targetUrl.startsWith(CHECKER_PAGE_URL)) return;
  if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) return;
  if (targetUrl.startsWith(EXTENSION_PREFIX)) return;

  const settings = await getSettings();
  if (!settings.enabled) return;
  if (isWhitelisted(targetUrl, settings.whitelist)) return;
  if (isSessionBypassed(targetUrl)) return;

  const cached = await getCachedScan(targetUrl, settings.cacheTTLHours);
  if (cached) {
    await incrementStat('cachedHits');
    if (cached.threats === 0) return; // clean — allow navigation
    const redirectUrl = `${CHECKER_PAGE_URL}?url=${encodeURIComponent(targetUrl)}&cached=true`;
    chrome.tabs.update(details.tabId, { url: redirectUrl });
    return;
  }

  // Not cached — show live scanning interstitial
  const redirectUrl = `${CHECKER_PAGE_URL}?url=${encodeURIComponent(targetUrl)}`;
  chrome.tabs.update(details.tabId, { url: redirectUrl });
});

// ─── Message Router ───────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  const { action, payload } = message ?? {};

  const handle = async () => {
    switch (action) {
      // ── Key Manager actions ──────────────────────────────────────────────
      case 'VALIDATE_KEY':
        return await validateApiKey(payload?.apiKey);
      case 'SAVE_KEY':
        return await saveApiKey(payload?.apiKey);
      case 'GET_KEY':
        return await getApiKey();
      case 'CLEAR_KEY':
        return await clearApiKey();

      // ── Checker / Settings actions ───────────────────────────────────────
      case 'GET_SETTINGS':
        return { success: true, settings: await getSettings() };
      case 'SAVE_SETTINGS':
        return { success: true, settings: await saveSettings(message.settings ?? {}) };
      case 'CHECK_URL': {
        const settings = await getSettings();
        await incrementStat('totalScanned');
        const scanResult = await checkUrlSafety(message.url, settings.apiKey);
        if (scanResult.success) {
          await setCachedScan(message.url, scanResult);
          if (scanResult.threats > 0) await incrementStat('threatsBlocked');
        }
        return scanResult;
      }
      case 'BYPASS_URL':
        addSessionBypass(message.url);
        return { success: true };
      case 'CHECK_FILE_HASH': {
        const settings = await getSettings();
        return await checkFileHash(message.sha256, settings.apiKey);
      }
      case 'UPLOAD_FILE': {
        const settings = await getSettings();
        return await uploadFileToVirusTotal(message.fileData, message.fileName, settings.apiKey);
      }
      case 'TEST_API_KEY': {
        const result = await validateApiKey(message.apiKey);
        return result.ok
          ? { success: true, message: '✓ API Key is valid and active!' }
          : { success: false, message: result.error };
      }

      default:
        return { ok: false, success: false, error: `Unknown action: ${action}` };
    }
  };

  handle().then(sendResponse).catch((err) => {
    sendResponse({ ok: false, success: false, error: err.message ?? 'Internal error.' });
  });

  return true; // keep channel open for async response
});

// ─── Install Hook ─────────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'install') {
    chrome.runtime.openOptionsPage();
  }
});
