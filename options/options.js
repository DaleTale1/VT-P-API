/**
 * options.js — VirusTotal Safety Guard settings page controller (classic script)
 *
 * Reads/writes settings via the background service worker.
 * API key is saved to both `settings.apiKey` and `vt_api_key` (unified bridge).
 */
'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const optionsForm    = document.getElementById('optionsForm');
  const apiKeyInput    = document.getElementById('apiKeyInput');
  const btnToggleKey   = document.getElementById('btnToggleKey');
  const btnTestKey     = document.getElementById('btnTestKey');
  const testKeyStatus  = document.getElementById('testKeyStatus');
  const cacheTTLInput  = document.getElementById('cacheTTLInput');
  const whitelistInput = document.getElementById('whitelistInput');
  const saveStatus     = document.getElementById('saveStatus');
  const btnSave        = document.getElementById('btnSave');

  // ── Load existing settings ─────────────────────────────────────────────────
  try {
    const response = await chrome.runtime.sendMessage({ action: 'GET_SETTINGS' });
    if (response && response.success && response.settings) {
      const s = response.settings;
      apiKeyInput.value    = s.apiKey || '';
      cacheTTLInput.value  = s.cacheTTLHours || 24;
      whitelistInput.value = (s.whitelist || []).join('\n');
    }
  } catch (err) {
    console.error('Failed to load settings:', err);
  }

  // ── Toggle API Key Visibility ──────────────────────────────────────────────
  btnToggleKey.addEventListener('click', () => {
    apiKeyInput.type = apiKeyInput.type === 'password' ? 'text' : 'password';
  });

  // ── Test API Key ───────────────────────────────────────────────────────────
  btnTestKey.addEventListener('click', async () => {
    const apiKey = sanitizeKey(apiKeyInput.value);
    apiKeyInput.value = apiKey;
    if (!apiKey) {
      showTestStatus('Please enter an API key first.', 'danger');
      return;
    }
    showTestStatus('Testing key against VirusTotal API...', 'info');
    btnTestKey.disabled = true;
    try {
      const response = await chrome.runtime.sendMessage({ action: 'TEST_API_KEY', apiKey });
      if (response && response.success) {
        showTestStatus(response.message, 'safe');
      } else {
        showTestStatus(response?.message || 'Failed to test API key.', 'danger');
      }
    } catch (err) {
      showTestStatus('Communication error: ' + err.message, 'danger');
    } finally {
      btnTestKey.disabled = false;
    }
  });

  // ── Save Settings ──────────────────────────────────────────────────────────
  optionsForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const apiKey       = sanitizeKey(apiKeyInput.value);
    apiKeyInput.value  = apiKey;
    const cacheTTLHours = parseInt(cacheTTLInput.value, 10) || 24;
    const whitelist = whitelistInput.value
      .split('\n')
      .map((d) => d.trim().toLowerCase())
      .filter((d) => d.length > 0);

    const originalHTML = btnSave.innerHTML;
    btnSave.innerHTML  = 'Saving...';
    btnSave.disabled   = true;

    try {
      const response = await chrome.runtime.sendMessage({
        action: 'SAVE_SETTINGS',
        settings: { apiKey, cacheTTLHours, whitelist }
      });
      if (response && response.success) {
        saveStatus.textContent = 'Settings saved successfully!';
        saveStatus.style.color = '#10B981';
        saveStatus.classList.remove('hidden');
        btnSave.innerHTML = '✓ Saved!';
        setTimeout(() => { btnSave.innerHTML = originalHTML; btnSave.disabled = false; }, 1500);
        setTimeout(() => { saveStatus.classList.add('hidden'); }, 4000);
      } else {
        throw new Error(response?.error || 'Failed to save settings.');
      }
    } catch (err) {
      saveStatus.textContent = 'Failed to save: ' + err.message;
      saveStatus.style.color = '#EF4444';
      saveStatus.classList.remove('hidden');
      btnSave.innerHTML = originalHTML;
      btnSave.disabled = false;
    }
  });

  // ── Helpers ────────────────────────────────────────────────────────────────
  function showTestStatus(msg, type) {
    testKeyStatus.textContent = msg;
    testKeyStatus.className   = 'test-status ' + type;
    testKeyStatus.classList.remove('hidden');
  }

  function sanitizeKey(rawKey) {
    return (rawKey || '').trim().replace(/^["']|["']$/g, '');
  }
});
