// Malware Check page: File upload, Hash lookup and URL check (results open on /stats).
document.addEventListener("DOMContentLoaded", function () {
  const fileButton = document.getElementById('fileButton');
  const hashButton = document.getElementById('hashButton');
  const urlButton = document.getElementById('urlButton');
  const fileSection = document.getElementById('fileSection');
  const hashSection = document.getElementById('hashSection');
  const urlSection = document.getElementById('urlSection');
  const uploadButton = document.getElementById('uploadButton');
  const fileInput = document.getElementById('fileInput');
  const loader = document.getElementById('loading');
  const hashInput = document.getElementById('hashInput');
  const submitHash = document.getElementById('submitHash');
  const urlInput = document.getElementById('urlInput');
  const submitUrl = document.getElementById('submitUrl');
  const csrf = document.querySelector('meta[name="csrf-token"]').content;

  function switchActiveTab(button, section) {
    document.querySelector('.section.active').classList.remove('active');
    document.querySelector('.section-buttons button.active').classList.remove('active');
    button.classList.add('active');
    section.classList.add('active');
  }
  fileButton.addEventListener('click', () => switchActiveTab(fileButton, fileSection));
  hashButton.addEventListener('click', () => switchActiveTab(hashButton, hashSection));
  urlButton.addEventListener('click', () => switchActiveTab(urlButton, urlSection));

  function busy(button, on, label) {
    button.disabled = on;
    if (on) { button.dataset.label = button.textContent; button.textContent = label; }
    else if (button.dataset.label) { button.textContent = button.dataset.label; }
  }

  function showResult(data) {
    localStorage.setItem("analysisData", JSON.stringify(data));
    location.href = "/stats";
  }

  function localModelText(local) {
    if (!local) return "";
    const verdict = { malicious: "looks MALICIOUS", trusted: "is a well-known site", ok: "shows no warning signs" }[local.verdict] || local.verdict;
    return "\n\nSentinelGuard's own URL model: the address " + verdict + ".";
  }

  async function postJson(url, body) {
    const response = await fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await response.json(); } catch (e) { data = { error: "Unexpected answer from the server (HTTP " + response.status + ")." }; }
    return { response, data };
  }

  // ---- File
  uploadButton.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', (event) => {
    const selectedFile = event.target.files[0];
    if (selectedFile) handleFileSubmit(selectedFile);
  });

  async function handleFileSubmit(selectedFile) {
    loader.classList.remove('hidden');
    uploadButton.classList.add('hidden');
    const formData = new FormData();
    formData.append('file', selectedFile);
    try {
      const response = await fetch('/upload', {
        method: 'POST', body: formData, credentials: 'same-origin', headers: { 'X-CSRFToken': csrf },
      });
      let data = {};
      try { data = await response.json(); } catch (e) {
        data = { error: response.status === 413 ? "File too large (max 32 MB)." : "Scan failed (HTTP " + response.status + ")." };
      }
      if (!response.ok || response.status === 202 || data.error) {
        alert(data.error || ("Scan failed (HTTP " + response.status + ")."));
        return;
      }
      showResult(data);
    } catch (error) {
      console.error("Error uploading file:", error);
      alert("Could not reach the SentinelGuard server.");
    } finally {
      loader.classList.add('hidden');
      uploadButton.classList.remove('hidden');
      fileInput.value = "";
    }
  }

  // ---- Hash
  async function handleHash() {
    const value = hashInput.value.trim();
    if (!/^([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(value)) {
      alert("Enter an MD5 (32), SHA-1 (40) or SHA-256 (64) hexadecimal hash.");
      return;
    }
    busy(submitHash, true, "Checking...");
    try {
      const { response, data } = await postJson('/check_hash', { hash: value });
      if (!response.ok || data.error) { alert(data.error || ("Lookup failed (HTTP " + response.status + ").")); return; }
      showResult(data);
    } catch (e) {
      alert("Could not reach the SentinelGuard server.");
    } finally {
      busy(submitHash, false);
    }
  }
  submitHash.addEventListener('click', handleHash);
  hashInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') handleHash(); });

  // ---- URL
  async function handleUrl() {
    const value = urlInput.value.trim();
    if (!value) { alert("Enter a URL to check."); return; }
    busy(submitUrl, true, "Checking (up to a minute)...");
    try {
      const { response, data } = await postJson('/url_analysis', { url: value });
      if (!response.ok || data.error) {
        alert((data.error || ("Check failed (HTTP " + response.status + ").")) + localModelText(data.local_model));
        return;
      }
      showResult(data);
    } catch (e) {
      alert("Could not reach the SentinelGuard server.");
    } finally {
      busy(submitUrl, false);
    }
  }
  submitUrl.addEventListener('click', handleUrl);
  urlInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') handleUrl(); });
});
