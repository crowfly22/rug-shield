/**
 * Rug Shield — Frontend Logic
 * Smart Contract Risk Analysis UI
 */

const API_BASE = window.location.origin;

// ─── DOM Elements ────────────────────────────────────────

const searchInput = document.getElementById("searchInput");
const searchBtn = document.getElementById("searchBtn");
const loading = document.getElementById("loading");
const results = document.getElementById("results");
const errorBox = document.getElementById("errorBox");
const errorMsg = document.getElementById("errorMsg");

// ─── Event Listeners ─────────────────────────────────────

searchBtn.addEventListener("click", () => analyze());
searchInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") analyze();
});

// Example chips
document.querySelectorAll(".example-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    searchInput.value = chip.dataset.address;
    analyze();
  });
});

// ─── Main Analysis ───────────────────────────────────────

async function analyze() {
  const address = searchInput.value.trim();
  if (!address) {
    showError("Please enter a contract address.");
    return;
  }

  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    showError("Invalid Ethereum address format. Must be 0x + 40 hex characters.");
    return;
  }

  // Reset UI
  hideError();
  results.classList.remove("active");
  loading.classList.add("active");
  searchBtn.disabled = true;
  searchBtn.textContent = "SCANNING…";

  try {
    const resp = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address }),
    });

    const data = await resp.json();

    if (data.error && !data.findings) {
      showError(data.error);
      return;
    }

    renderResults(data);
  } catch (err) {
    showError("Network error. Make sure the server is running.");
    console.error(err);
  } finally {
    loading.classList.remove("active");
    searchBtn.disabled = false;
    searchBtn.textContent = "ANALYZE";
  }
}

// ─── Render Results ──────────────────────────────────────

function renderResults(data) {
  // Set risk color CSS variable
  document.documentElement.style.setProperty("--risk-color", data.risk_color);
  document.documentElement.style.setProperty(
    "--risk-color-dim",
    data.risk_color + "15"
  );

  // Risk gauge animation
  const gaugeFill = document.getElementById("gaugeFill");
  const circumference = 2 * Math.PI * 70; // r=70
  const offset = circumference - (data.risk_score / 100) * circumference;
  gaugeFill.style.strokeDasharray = circumference;
  gaugeFill.style.strokeDashoffset = circumference; // Reset first
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      gaugeFill.style.strokeDashoffset = offset;
    });
  });

  // Risk score number (count up animation)
  animateNumber("riskScoreNumber", 0, data.risk_score, 1200);

  // Labels
  document.getElementById("riskLabel").textContent = data.risk_label;
  document.getElementById("contractName").textContent =
    data.contract_name || "Unknown Contract";
  document.getElementById("riskAddress").textContent = data.address;

  // Stats
  document.getElementById("statFindings").textContent =
    data.findings?.length || 0;
  document.getElementById("statCritical").textContent =
    data.severity_counts?.critical || 0;
  document.getElementById("statVerified").textContent = data.verified
    ? "YES"
    : "NO";
  document.getElementById("statLines").textContent = data.source_lines
    ? formatNumber(data.source_lines)
    : "—";

  // Findings section
  const findingsSection = document.getElementById("findingsSection");
  const findingsList = document.getElementById("findingsList");
  const findingsCount = document.getElementById("findingsCount");

  if (data.findings && data.findings.length > 0) {
    findingsSection.style.display = "block";
    findingsCount.textContent = data.findings.length;
    findingsList.innerHTML = data.findings
      .map(
        (f) => `
      <div class="finding-card">
        <span class="finding-severity ${f.severity}">${f.severity}</span>
        <div class="finding-info">
          <div class="finding-name">${escapeHtml(f.name)}</div>
          <div class="finding-desc">${escapeHtml(f.description)}</div>
        </div>
      </div>
    `
      )
      .join("");
  } else {
    findingsSection.style.display = "block";
    findingsCount.textContent = "0";
    findingsList.innerHTML = `
      <div class="safe-state">
        <div class="safe-icon">🛡️</div>
        <div class="safe-text">No Red Flags Detected</div>
        <div class="safe-subtext">Static analysis found no known rug pull patterns in the source code.</div>
      </div>
    `;
  }

  // Ownership section
  const ownershipSection = document.getElementById("ownershipSection");
  const ownershipTags = document.getElementById("ownershipTags");

  if (data.ownership && data.ownership.length > 0) {
    ownershipSection.style.display = "block";
    ownershipTags.innerHTML = data.ownership
      .map(
        (o) => `
      <span class="ownership-tag ${o.category}">${escapeHtml(o.name)}</span>
    `
      )
      .join("");
  } else {
    ownershipSection.style.display = "none";
  }

  // Show results
  results.classList.add("active");

  // Smooth scroll
  results.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ─── Utilities ───────────────────────────────────────────

function showError(msg) {
  errorMsg.textContent = msg;
  errorBox.classList.add("active");
}

function hideError() {
  errorBox.classList.remove("active");
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function formatNumber(n) {
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return n.toString();
}

function animateNumber(elementId, start, end, duration) {
  const el = document.getElementById(elementId);
  const startTime = performance.now();

  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);

    // Ease out cubic
    const eased = 1 - Math.pow(1 - progress, 3);
    const current = Math.round(start + (end - start) * eased);

    el.textContent = current;

    if (progress < 1) {
      requestAnimationFrame(update);
    }
  }

  requestAnimationFrame(update);
}
