/**
 * popup.js — VirusTotal Safety Guard main popup controller (classic script)
 */
'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  // Elements
  const toggleEnabled  = document.getElementById('toggleEnabled');
  const statusBadge    = document.getElementById('statusBadge');
  const statusText     = document.getElementById('statusText');
  const btnSettings    = document.getElementById('btnSettings');
  const apiKeyNotice   = document.getElementById('apiKeyNotice');
  const linkSetupKey   = document.getElementById('linkSetupKey');

  const statScanned  = document.getElementById('statScanned');
  const statBlocked  = document.getElementById('statBlocked');
  const statCached   = document.getElementById('statCached');

  const fileInput       = document.getElementById('fileInput');
  const dropZone        = document.getElementById('dropZone');
  const fileResult      = document.getElementById('fileResult');
  const fileNameEl      = document.getElementById('fileName');
  const fileSizeEl      = document.getElementById('fileSize');
  const fileStatusBadge = document.getElementById('fileStatusBadge');
  const fileStatusText  = document.getElementById('fileStatusText');
  const fileHashEl      = document.getElementById('fileHash');

  // ── Load Settings ──────────────────────────────────────────────────────────
  try {
    const response = await chrome.runtime.sendMessage({ action: 'GET_SETTINGS' });
    if (response && response.success && response.settings) {
      const settings = response.settings;
      toggleEnabled.checked = !!settings.enabled;
      updateToggleUI(settings.enabled);
      if (!settings.apiKey) {
        apiKeyNotice.classList.remove('hidden');
      }
    }
  } catch (e) {
    console.error('Failed to load settings:', e);
  }

  // ── Load Stats ─────────────────────────────────────────────────────────────
  chrome.storage.local.get(['stats'], (res) => {
    const stats = res.stats || {};
    statScanned.textContent  = stats.totalScanned    || 0;
    statBlocked.textContent  = stats.threatsBlocked  || 0;
    statCached.textContent   = stats.cachedHits      || 0;
  });

  // ── Toggle Handler ─────────────────────────────────────────────────────────
  toggleEnabled.addEventListener('change', async () => {
    const isEnabled = toggleEnabled.checked;
    await chrome.runtime.sendMessage({ action: 'SAVE_SETTINGS', settings: { enabled: isEnabled } });
    updateToggleUI(isEnabled);
  });

  // ── Open Settings ──────────────────────────────────────────────────────────
  btnSettings.addEventListener('click', () => chrome.runtime.openOptionsPage());
  linkSetupKey.addEventListener('click', (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });

  // ── File Scanner ───────────────────────────────────────────────────────────
  fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) processFile(file);
  });

  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = '#6366F1';
  });

  dropZone.addEventListener('dragleave', () => {
    dropZone.style.borderColor = 'rgba(99, 102, 241, 0.3)';
  });

  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'rgba(99, 102, 241, 0.3)';
    const file = e.dataTransfer.files[0];
    if (file) processFile(file);
  });

  // ── Process File ───────────────────────────────────────────────────────────
  async function processFile(file) {
    fileResult.classList.remove('hidden');
    fileNameEl.textContent = file.name;
    fileSizeEl.textContent = formatBytes(file.size);
    fileStatusText.textContent = 'Calculating SHA-256 hash...';
    fileStatusBadge.style.background = 'rgba(99, 102, 241, 0.15)';
    fileStatusBadge.style.color = '#818CF8';
    fileHashEl.textContent = '...';

    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeSha256(buffer);
      fileHashEl.textContent = sha256;
      fileStatusText.textContent = 'Checking VirusTotal...';

      const res = await chrome.runtime.sendMessage({ action: 'CHECK_FILE_HASH', sha256 });

      if (!res || !res.success) {
        fileStatusText.textContent = res?.message || 'API Key missing or error';
        fileStatusBadge.style.background = 'rgba(245, 158, 11, 0.15)';
        fileStatusBadge.style.color = '#F59E0B';
        return;
      }
      if (res.notInDatabase) {
        fileStatusText.textContent = 'File hash not yet in VirusTotal database';
        fileStatusBadge.style.background = 'rgba(255, 255, 255, 0.1)';
        fileStatusBadge.style.color = '#9CA3AF';
      } else if (res.threats === 0) {
        fileStatusText.textContent = `SAFE: 0 Threats Detected (${res.totalEngines} engines)`;
        fileStatusBadge.style.background = 'rgba(16, 185, 129, 0.15)';
        fileStatusBadge.style.color = '#10B981';
      } else {
        fileStatusText.textContent = `ALERT: ${res.threats} / ${res.totalEngines} Threats Flagged!`;
        fileStatusBadge.style.background = 'rgba(239, 68, 68, 0.15)';
        fileStatusBadge.style.color = '#EF4444';
      }
    } catch (err) {
      fileStatusText.textContent = 'Failed to process file: ' + err.message;
    }
  }

  // ── Helpers ────────────────────────────────────────────────────────────────
  function updateToggleUI(enabled) {
    if (enabled) {
      statusBadge.classList.remove('disabled');
      statusText.textContent = 'Protection Active';
    } else {
      statusBadge.classList.add('disabled');
      statusText.textContent = 'Protection Disabled';
    }
  }

  function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  async function computeSha256(arrayBuffer) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
});
