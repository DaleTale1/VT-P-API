// Client controller for VirusTotal Safety Check Page

document.addEventListener('DOMContentLoaded', async () => {
  const urlParams = new URLSearchParams(window.location.search);
  const targetUrl = urlParams.get('url');
  const isCached = urlParams.get('cached') === 'true';

  // UI State Panels
  const stateScanning = document.getElementById('stateScanning');
  const stateSafe = document.getElementById('stateSafe');
  const stateThreat = document.getElementById('stateThreat');
  const stateNoKey = document.getElementById('stateNoKey');

  // Text Elements
  const targetUrlDisplay = document.getElementById('targetUrlDisplay');
  const dangerUrlDisplay = document.getElementById('dangerUrlDisplay');
  const scanStepText = document.getElementById('scanStepText');
  const flaggedCount = document.getElementById('flaggedCount');
  const totalEnginesCount = document.getElementById('totalEnginesCount');
  const flaggedList = document.getElementById('flaggedList');
  const threatLevelText = document.getElementById('threatLevelText');
  const linkVtReport = document.getElementById('linkVtReport');
  const advancedPanel = document.getElementById('advancedPanel');

  // Buttons
  const btnGoBack = document.getElementById('btnGoBack');
  const btnToggleAdvanced = document.getElementById('btnToggleAdvanced');
  const btnProceedUnsafe = document.getElementById('btnProceedUnsafe');
  const btnOpenOptions = document.getElementById('btnOpenOptions');
  const btnSkipNoKey = document.getElementById('btnSkipNoKey');

  if (!targetUrl) {
    scanStepText.textContent = 'Invalid navigation target.';
    return;
  }

  // Display URL
  targetUrlDisplay.textContent = targetUrl;
  dangerUrlDisplay.textContent = targetUrl;
  linkVtReport.href = `https://www.virustotal.com/gui/search/${encodeURIComponent(targetUrl)}`;

  // Wire Button Actions
  btnGoBack.addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = 'about:blank';
    }
  });

  btnToggleAdvanced.addEventListener('click', () => {
    advancedPanel.classList.toggle('hidden');
  });

  btnProceedUnsafe.addEventListener('click', async () => {
    // Send bypass message to background service worker
    await chrome.runtime.sendMessage({ action: 'BYPASS_URL', url: targetUrl });
    // Navigate tab to destination
    window.location.href = targetUrl;
  });

  btnOpenOptions.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  btnSkipNoKey.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ action: 'BYPASS_URL', url: targetUrl });
    window.location.href = targetUrl;
  });

  // Start Safety Scan
  if (isCached) {
    scanStepText.textContent = 'Retrieving cached scan report...';
  }

  try {
    const response = await chrome.runtime.sendMessage({ action: 'CHECK_URL', url: targetUrl });

    if (!response || !response.success) {
      if (response && (response.error === 'NO_API_KEY' || response.error === 'INVALID_API_KEY')) {
        showState(stateNoKey);
        return;
      }
      // General error fallback
      scanStepText.textContent = response?.message || 'Error communicating with VirusTotal API.';
      return;
    }

    if (response.threats === 0) {
      // CLEAN: 0 Threats Detected
      showState(stateSafe);
      const redirectBar = document.getElementById('redirectBar');
      setTimeout(() => { redirectBar.style.width = '100%'; }, 50);
      setTimeout(() => {
        window.location.href = targetUrl;
      }, 1200);
    } else {
      // DANGEROUS: Threats Detected (>0)
      showState(stateThreat);
      flaggedCount.textContent = response.threats;
      totalEnginesCount.textContent = `/ ${response.totalEngines || 90}`;

      if (response.threats > 5) {
        threatLevelText.textContent = 'CRITICAL MALWARE THREAT';
      } else {
        threatLevelText.textContent = 'SUSPICIOUS / PHISHING RISK';
      }

      // Populate vendor grid
      flaggedList.innerHTML = '';
      if (response.flaggedEngines && response.flaggedEngines.length > 0) {
        response.flaggedEngines.forEach((item) => {
          const div = document.createElement('div');
          div.className = 'vendor-item';
          div.innerHTML = `
            <span class="vendor-name">${escapeHtml(item.engine)}</span>
            <span class="vendor-flag">${escapeHtml(item.result)}</span>
          `;
          flaggedList.appendChild(div);
        });
      } else {
        flaggedList.innerHTML = '<div class="vendor-item"><span class="vendor-name">Flagged</span><span class="vendor-flag">Malicious Content</span></div>';
      }
    }
  } catch (err) {
    scanStepText.textContent = 'Scan failed: ' + err.message;
  }

  function showState(activeState) {
    stateScanning.classList.add('hidden');
    stateSafe.classList.add('hidden');
    stateThreat.classList.add('hidden');
    stateNoKey.classList.add('hidden');
    activeState.classList.remove('hidden');
  }

  function escapeHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
});
