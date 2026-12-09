(() => {
  "use strict";

  function defaultApiBase() {
    if (location.protocol === "file:") {
      return "http://127.0.0.1:8000/api/v1";
    }
    const sameOriginApi = `${location.origin}/api/v1`;
    const isLocalHost = location.hostname === "127.0.0.1" || location.hostname === "localhost";
    const saved = localStorage.getItem("pg_api_base");

    // On cloud/Fly.io or single-port :8000 deployments, always use current origin to avoid CORS / mixed-content Failed to fetch
    if (!isLocalHost || location.port === "8000") {
      if (saved && saved.startsWith(location.origin)) return saved;
      return sameOriginApi;
    }
    return saved || "http://127.0.0.1:8000/api/v1";
  }

  const DEMO_PRESETS = {
    adtech: {
      title: "Acme Cloud Privacy Policy",
      text:
        "ACME CLOUD PRIVACY POLICY\n" +
        "Contact privacy@acmecloud.com or +1 (415) 555-0199 for inquiries.\n" +
        "We collect precise geolocation, device telemetry, and biometric identifiers, and may sell your personal data to third-party data brokers for targeted advertising.\n" +
        "Any dispute is subject to mandatory binding arbitration and a class-action waiver. Subscriptions auto-renew every 30 days with no refunds.\n" +
        "We may modify these terms at any time without prior notice and retain your data indefinitely.",
    },
    saas: {
      title: "NovaSaaS Enterprise Terms of Service",
      text:
        "NOVASAAS TERMS OF SERVICE\n" +
        "Support: legal@novasaas.io. By uploading content, you grant NovaSaaS a worldwide, royalty-free license to process and train AI models on submitted prompts.\n" +
        "Annual plans auto-renew unless cancelled at least 30 days before the renewal date. Customer agrees to indemnify and hold harmless NovaSaaS.",
    },
    gdpr: {
      title: "Clean Open GDPR Privacy Policy",
      text:
        "OPEN PRIVACY NOTICE\n" +
        "We comply with GDPR, CCPA, and SOC 2 standards. We never sell user personal data or share it with ad networks.\n" +
        "Users may export or request permanent account deletion within 15 business days with immediate revocation of all stored records.",
    },
  };

  const state = {
    apiBase: defaultApiBase(),
    accessToken: localStorage.getItem("pg_jwt") || "",
    refreshToken: localStorage.getItem("pg_refresh") || "",
    user: JSON.parse(localStorage.getItem("pg_user") || "null"),
    authMode: "login",
    documents: [],
    activeDocId: null,
    activeDoc: null,
    selectedFile: null,
    flagFilter: "All",
  };

  const $ = (id) => document.getElementById(id);

  // Sync API endpoint field immediately on load (even before authentication)
  if ($("apiUrlInput")) {
    $("apiUrlInput").value = state.apiBase;
  }

  function showToast(message, isError = false) {
    const el = document.createElement("div");
    el.className = `toast ${isError ? "error" : ""}`;
    el.textContent = message;
    $("toastContainer").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function riskClass(score) {
    if (score >= 70) return "high";
    if (score >= 40) return "med";
    return "low";
  }

  // Custom Glassmorphic Confirm Modal
  function confirmAction(title, message, okLabel = "Confirm") {
    return new Promise((resolve) => {
      $("confirmTitle").textContent = title;
      $("confirmMessage").textContent = message;
      $("confirmOkBtn").textContent = okLabel;
      $("confirmModal").classList.remove("hidden");

      const cleanup = (val) => {
        $("confirmModal").classList.add("hidden");
        $("confirmOkBtn").removeEventListener("click", onOk);
        $("confirmCancelBtn").removeEventListener("click", onCancel);
        resolve(val);
      };
      const onOk = () => cleanup(true);
      const onCancel = () => cleanup(false);

      $("confirmOkBtn").addEventListener("click", onOk);
      $("confirmCancelBtn").addEventListener("click", onCancel);
    });
  }

  function openDrawer() {
    $("appSidebar")?.classList.add("open");
    $("drawerBackdrop")?.classList.remove("hidden");
  }

  function closeDrawer() {
    $("appSidebar")?.classList.remove("open");
    $("drawerBackdrop")?.classList.add("hidden");
  }

  $("mobileMenuBtn")?.addEventListener("click", openDrawer);
  $("closeDrawerBtn")?.addEventListener("click", closeDrawer);
  $("drawerBackdrop")?.addEventListener("click", closeDrawer);

  async function apiFetch(path, options = {}, allowRefresh = true) {
    const headers = new Headers(options.headers || {});
    if (state.accessToken && !headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${state.accessToken}`);
    }

    const res = await fetch(`${state.apiBase}${path}`, { ...options, headers });
    if (res.status === 401 && !path.startsWith("/auth/")) {
      if (allowRefresh && state.refreshToken) {
        const refreshed = await tryRefreshToken();
        if (refreshed) {
          return apiFetch(path, options, false);
        }
      }
      signOutLocal();
      throw new Error("Session expired. Please sign in again.");
    }
    return res;
  }

  async function tryRefreshToken() {
    try {
      const res = await fetch(`${state.apiBase}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: state.refreshToken }),
      });
      if (!res.ok) return false;
      const data = await res.json();
      state.accessToken = data.access_token;
      state.refreshToken = data.refresh_token;
      localStorage.setItem("pg_jwt", state.accessToken);
      localStorage.setItem("pg_refresh", state.refreshToken);
      return true;
    } catch {
      return false;
    }
  }

  function signOutLocal() {
    closeDrawer();
    $("accountModal")?.classList.add("hidden");
    $("cmdPalette")?.classList.add("hidden");
    state.accessToken = "";
    state.refreshToken = "";
    state.user = null;
    state.documents = [];
    state.activeDocId = null;
    state.activeDoc = null;
    localStorage.removeItem("pg_jwt");
    localStorage.removeItem("pg_refresh");
    localStorage.removeItem("pg_user");
    $("passwordInput").value = "";
    $("fullNameInput").value = "";
    $("authError").classList.add("hidden");
    $("pwBarFill").style.width = "0%";
    $("pwStrengthText").textContent = "Strength: —";
    $("tabLogin").click();
    $("appShell").classList.add("hidden");
    $("authView").classList.remove("hidden");
  }

  // --- Auth UI ---
  document.querySelectorAll(".auth-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.authMode = btn.dataset.mode;
      document.querySelectorAll(".auth-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const isReg = state.authMode === "register";
      $("fullNameGroup").classList.toggle("hidden", !isReg);
      $("pwStrengthWrap").classList.toggle("hidden", !isReg);
      $("authSubmitBtn").textContent = isReg ? "Create Encrypted Account" : "Sign In to Secure Console";
      $("authError").classList.add("hidden");
    });
  });

  $("passwordInput").addEventListener("input", (e) => {
    if (state.authMode !== "register") return;
    const val = e.target.value;
    let score = 0;
    if (val.length >= 8) score += 25;
    if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 25;
    if (/\d/.test(val)) score += 25;
    if (/[^A-Za-z0-9]/.test(val) || val.length >= 12) score += 25;

    const fill = $("pwBarFill");
    fill.style.width = `${score}%`;
    fill.style.background = score >= 75 ? "#34d399" : score >= 50 ? "#fbbf24" : "#fb7185";
    $("pwStrengthText").textContent = `Strength: ${score >= 75 ? "Strong" : score >= 50 ? "Moderate" : "Weak"}`;
  });

  $("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("authError").classList.add("hidden");
    const rawEndpoint = ($("apiUrlInput").value || "").trim().replace(/\/+$/, "");
    state.apiBase = rawEndpoint || defaultApiBase();
    $("apiUrlInput").value = state.apiBase;
    localStorage.setItem("pg_api_base", state.apiBase);

    const payload = {
      email: $("emailInput").value.trim(),
      password: $("passwordInput").value,
      full_name: $("fullNameInput").value.trim(),
    };

    try {
      const res = await fetch(`${state.apiBase}/auth/${state.authMode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Authentication failed.");

      state.accessToken = data.access_token;
      state.refreshToken = data.refresh_token || "";
      state.user = data.user || { email: payload.email };
      localStorage.setItem("pg_jwt", state.accessToken);
      localStorage.setItem("pg_refresh", state.refreshToken);
      localStorage.setItem("pg_user", JSON.stringify(state.user));

      await enterApp();
    } catch (err) {
      const msg =
        err && err.name === "TypeError" && /fetch/i.test(err.message || "")
          ? `Cannot reach backend at ${state.apiBase}. Ensure the server is running and matches this origin.`
          : err.message;
      $("authError").textContent = msg;
      $("authError").classList.remove("hidden");
    }
  });

  async function enterApp() {
    $("authView").classList.add("hidden");
    $("appShell").classList.remove("hidden");

    try {
      const meRes = await apiFetch("/auth/me");
      if (meRes.ok) {
        const me = await meRes.json();
        state.user = { ...(state.user || {}), email: me.email, full_name: me.full_name, role: me.role };
        localStorage.setItem("pg_user", JSON.stringify(state.user));
      }
    } catch {
      // Auth error handled by apiFetch
    }

    const email = state.user?.email || "Account";
    const role = (state.user?.role || "admin").toLowerCase();
    $("userEmailLabel").textContent = email;
    $("userAvatar").textContent = email.slice(0, 1).toUpperCase();
    $("userRoleBadge").textContent = role.toUpperCase();
    $("topRoleBadge").textContent = `Role: ${role}`;
    $("accountModalEmail").textContent = `${email} (${role})`;

    await Promise.all([
      checkHealth(),
      loadDocuments(),
      loadSecurityOverview(),
      loadWebhooks(),
      loadComplianceOverview(),
      loadCicdAndRbac(),
    ]);
  }

  async function checkHealth() {
    try {
      const res = await fetch(`${state.apiBase}/health`);
      const data = await res.json();
      $("apiStatusText").textContent = `API v${data.version} Online`;
      $("aiModeBadge").textContent =
        data.ai_mode === "gemini" ? "AI Engine: Gemini 2.5 Flash" : "AI Engine: Local Heuristic Mode";
    } catch {
      $("apiStatusText").textContent = "API Offline";
      $("aiModeBadge").textContent = "Check backend server";
    }
  }

  // --- Navigation ---
  function switchView(target) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === target);
    });
    document.querySelectorAll(".view-section").forEach((v) => v.classList.remove("active"));
    $(`view-${target}`).classList.add("active");
    closeDrawer();
    if (target === "security") {
      loadSecurityOverview();
      loadWebhooks();
      loadCicdAndRbac();
    } else if (target === "compliance") {
      loadComplianceOverview();
    } else if (target === "telemetry") {
      renderRiskHeatmap();
      loadSecurityOverview();
    }
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll(".subtab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".subtab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".subtab-pane").forEach((p) => p.classList.remove("active"));
      $(`subtab-${btn.dataset.subtab}`).classList.add("active");
    });
  });

  // --- Intake Mode & Presets ---
  $("modeFileBtn").addEventListener("click", () => {
    $("modeFileBtn").classList.add("active");
    $("modeTextBtn").classList.remove("active");
    $("fileIntakePane").classList.remove("hidden");
    $("textIntakePane").classList.add("hidden");
  });

  $("modeTextBtn").addEventListener("click", () => {
    $("modeTextBtn").classList.add("active");
    $("modeFileBtn").classList.remove("active");
    $("textIntakePane").classList.remove("hidden");
    $("fileIntakePane").classList.add("hidden");
  });

  document.querySelectorAll(".demo-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = DEMO_PRESETS[btn.dataset.preset];
      if (!preset) return;
      $("scanTitleInput").value = preset.title;
      $("scanTextInput").value = preset.text;
      showToast(`Loaded '${preset.title}' preset — click Scan & Encrypt Text.`);
    });
  });

  // --- Theme Switcher (Obsidian Dark <-> Cyber Frost) ---
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("pg_theme", theme);
    const btn = $("themeToggleBtn");
    if (btn) btn.innerHTML = theme === "frost" ? "&#9790; Obsidian" : "&#9788; Frost";
  }

  applyTheme(localStorage.getItem("pg_theme") || "dark");
  $("themeToggleBtn")?.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "frost" : "dark");
  });

  // --- Live Pipeline Stepper Animation ---
  function setPipelineStep(activeIdx) {
    document.querySelectorAll("#pipelineStepper .pipe-step").forEach((el) => {
      const idx = Number(el.dataset.step);
      el.classList.toggle("done", activeIdx > idx || activeIdx === 6);
      el.classList.toggle("active", idx === activeIdx);
    });
  }

  function animateCounter(el, targetValue, suffixHtml = "", durationMs = 460) {
    if (!el) return;
    const target = Number(targetValue) || 0;
    const isFloat = !Number.isInteger(target);
    const startTime = performance.now();
    function tick(now) {
      const progress = Math.min(1, (now - startTime) / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      const val = target * eased;
      const formatted = isFloat ? val.toFixed(1) : Math.round(val);
      el.innerHTML = `${formatted}${suffixHtml}`;
      if (progress < 1) {
        requestAnimationFrame(tick);
      } else {
        el.innerHTML = `${target}${suffixHtml}`;
      }
    }
    requestAnimationFrame(tick);
  }

  async function animatePipelineRun() {
    document.querySelector(".intake-panel")?.classList.add("scanning");
    setPipelineStep(1);
    await new Promise((r) => setTimeout(r, 120));
    setPipelineStep(2);
    await new Promise((r) => setTimeout(r, 120));
    setPipelineStep(3);
  }

  function finishPipelineAnimation(success = true) {
    document.querySelector(".intake-panel")?.classList.remove("scanning");
    setPipelineStep(success ? 6 : 0);
  }

  // --- Drag & Drop File Upload ---
  const dropzone = $("fileIntakePane");
  const fileInput = $("fileInput");

  dropzone.addEventListener("click", (e) => {
    if (e.target.id !== "uploadBtn") fileInput.click();
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length) {
      state.selectedFile = e.dataTransfer.files[0];
      $("selectedFileName").textContent = `Ready: ${state.selectedFile.name} (${(state.selectedFile.size / 1024).toFixed(1)} KB)`;
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) {
      state.selectedFile = fileInput.files[0];
      $("selectedFileName").textContent = `Ready: ${state.selectedFile.name} (${(state.selectedFile.size / 1024).toFixed(1)} KB)`;
    }
  });

  $("uploadBtn").addEventListener("click", async (e) => {
    e.stopPropagation();
    const file = state.selectedFile || fileInput.files[0];
    if (!file) return showToast("Choose or drop a policy file first.", true);
    if (file.size > 15 * 1024 * 1024) return showToast("File exceeds 15 MB limit.", true);

    const btn = $("uploadBtn");
    btn.disabled = true;
    btn.textContent = "Encrypting & Analyzing...";

    try {
      await animatePipelineRun();
      const form = new FormData();
      form.append("file", file);
      setPipelineStep(4);
      const res = await apiFetch("/documents/upload", { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Upload failed.");

      setPipelineStep(6);
      finishPipelineAnimation(true);
      const hookNote = data.webhooks_triggered ? ` + ${data.webhooks_triggered} webhook(s) notified` : "";
      showToast(`Analyzed ${data.filename} (${data.pii_redacted} PII items scrubbed${hookNote})`);
      state.selectedFile = null;
      fileInput.value = "";
      $("selectedFileName").textContent = "Zero-trust pipeline: Magic-byte check -> Parse -> PII Scrub -> AES-256-GCM -> RAG Index";

      await Promise.all([loadDocuments(), loadSecurityOverview()]);
      await selectDocument(data.document_id);
    } catch (err) {
      finishPipelineAnimation(false);
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze Securely";
    }
  });

  $("scanTextBtn").addEventListener("click", async () => {
    const title = $("scanTitleInput").value.trim() || "Pasted Policy Document";
    const text = $("scanTextInput").value.trim();
    if (text.length < 50) return showToast("Paste at least 50 characters to analyze.", true);

    const btn = $("scanTextBtn");
    btn.disabled = true;
    btn.textContent = "Scrubbing & Analyzing...";

    try {
      await animatePipelineRun();
      setPipelineStep(4);
      const res = await apiFetch("/documents/scan-text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, text }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Scan failed.");

      finishPipelineAnimation(true);
      const hookNote = data.webhooks_triggered ? ` + ${data.webhooks_triggered} webhook(s) notified` : "";
      showToast(`Encrypted & analyzed '${data.filename}' (${data.pii_redacted} PII scrubbed${hookNote})`);
      $("scanTitleInput").value = "";
      $("scanTextInput").value = "";
      await Promise.all([loadDocuments(), loadSecurityOverview()]);
      await selectDocument(data.document_id);
    } catch (err) {
      finishPipelineAnimation(false);
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Scan & Encrypt Text";
    }
  });

  // --- Vault Loading & Filtering ---
  async function loadDocuments() {
    const q = encodeURIComponent($("vaultSearch").value.trim());
    const cat = encodeURIComponent($("categoryFilter").value);
    const risk = encodeURIComponent($("riskFilter").value);

    try {
      const res = await apiFetch(`/documents?q=${q}&category=${cat}&risk_level=${risk}`);
      if (!res.ok) return;
      state.documents = await res.json();
      renderVault();
      populateCompareSelects();
      renderRiskHeatmap();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  ["vaultSearch", "categoryFilter", "riskFilter"].forEach((id) => {
    $(id).addEventListener("input", loadDocuments);
    $(id).addEventListener("change", loadDocuments);
  });

  function renderVault() {
    const list = $("vaultList");
    $("vaultCount").textContent = state.documents.length;

    if (!state.documents.length) {
      list.innerHTML = `<div class="vault-empty">No matching encrypted policies found.</div>`;
      return;
    }

    list.innerHTML = state.documents
      .map((d) => {
        const cls = riskClass(d.risk_score);
        const active = d.document_id === state.activeDocId ? "active" : "";
        return `
          <div class="vault-item ${active}" data-id="${escapeHtml(d.document_id)}">
            <div class="vault-item-top">
              <span class="vault-name" title="${escapeHtml(d.filename)}">${escapeHtml(d.filename)}</span>
              <span class="pill pill-${cls}">${d.risk_score}</span>
            </div>
            <div class="vault-meta">
              <span>${escapeHtml(d.category)}</span>
              <span>${escapeHtml(d.file_type.toUpperCase())}</span>
            </div>
          </div>
        `;
      })
      .join("");

    list.querySelectorAll(".vault-item").forEach((el) => {
      el.addEventListener("click", () => {
        closeDrawer();
        selectDocument(el.dataset.id);
      });
    });
  }

  async function selectDocument(docId) {
    state.activeDocId = docId;
    renderVault();

    try {
      const res = await apiFetch(`/documents/${docId}`);
      const doc = await res.json();
      if (!res.ok) throw new Error(doc.detail || "Unable to decrypt document.");
      state.activeDoc = doc;
      state.flagFilter = "All";
      renderDocumentInsights(doc);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderRiskRadar(dimensions) {
    const dims = dimensions || {
      data_monetization: 20,
      legal_waivers: 20,
      billing_traps: 15,
      unilateral_control: 20,
      retention_telemetry: 20,
    };
    const axes = [
      { key: "data_monetization", label: "Data Sharing" },
      { key: "legal_waivers", label: "Legal Waivers" },
      { key: "billing_traps", label: "Billing Traps" },
      { key: "unilateral_control", label: "Unilateral Terms" },
      { key: "retention_telemetry", label: "Telemetry" },
    ];

    const cx = 85;
    const cy = 85;
    const rMax = 62;
    const angleStep = (Math.PI * 2) / axes.length;

    const ringPolys = [0.33, 0.66, 1].map((scale) => {
      const pts = axes
        .map((_, i) => {
          const a = -Math.PI / 2 + i * angleStep;
          return `${(cx + rMax * scale * Math.cos(a)).toFixed(1)},${(cy + rMax * scale * Math.sin(a)).toFixed(1)}`;
        })
        .join(" ");
      return `<polygon points="${pts}" fill="none" stroke="rgba(148,163,184,0.18)" stroke-width="1" />`;
    });

    const axisLines = axes
      .map((_, i) => {
        const a = -Math.PI / 2 + i * angleStep;
        return `<line x1="${cx}" y1="${cy}" x2="${(cx + rMax * Math.cos(a)).toFixed(1)}" y2="${(cy + rMax * Math.sin(a)).toFixed(1)}" stroke="rgba(148,163,184,0.18)" stroke-width="1" />`;
      })
      .join("");

    const valuePts = axes
      .map((ax, i) => {
        const val = Math.max(8, Math.min(100, Number(dims[ax.key] ?? 20))) / 100;
        const a = -Math.PI / 2 + i * angleStep;
        return `${(cx + rMax * val * Math.cos(a)).toFixed(1)},${(cy + rMax * val * Math.sin(a)).toFixed(1)}`;
      })
      .join(" ");

    $("riskRadarSvg").innerHTML = `
      <svg width="170" height="170" viewBox="0 0 170 170" aria-label="5-Axis Risk Radar">
        ${ringPolys.join("")}
        ${axisLines}
        <polygon points="${valuePts}" fill="rgba(56, 189, 248, 0.24)" stroke="#38bdf8" stroke-width="2" />
      </svg>
    `;

    $("riskRadarBars").innerHTML = axes
      .map((ax) => {
        const val = Math.max(0, Math.min(100, Number(dims[ax.key] ?? 15)));
        const col = val >= 70 ? "#fb7185" : val >= 40 ? "#fbbf24" : "#34d399";
        return `
          <div class="bar-row">
            <div class="bar-label"><span>${ax.label}</span><strong>${val}/100</strong></div>
            <div class="bar-track"><div class="bar-fill" data-target="${val}" style="width:0%;background:${col}"></div></div>
          </div>
        `;
      })
      .join("");
    requestAnimationFrame(() => {
      document.querySelectorAll("#riskRadarBars .bar-fill").forEach((bar) => {
        bar.style.width = `${bar.dataset.target}%`;
      });
    });
  }

  function renderRedFlags(flags) {
    document.querySelectorAll(".sev-chip").forEach((c) => {
      c.classList.toggle("active", c.dataset.sev === state.flagFilter);
    });
    const filtered = state.flagFilter === "All" ? flags : flags.filter((f) => f.severity === state.flagFilter);
    $("redFlagsList").innerHTML = filtered.length
      ? filtered
          .map(
            (f) => `
          <div class="flag-card ${escapeHtml(f.severity)}">
            <div class="flag-head">
              <strong>${escapeHtml(f.clause_summary)}</strong>
              <span class="pill pill-${f.severity === "High" ? "high" : f.severity === "Medium" ? "med" : "low"}">${escapeHtml(f.severity)}</span>
            </div>
            <div>${escapeHtml(f.explanation)}</div>
            ${f.quote ? `<div class="flag-quote">"${escapeHtml(f.quote)}"</div>` : ""}
            ${f.recommendation ? `<div class="flag-rec">Action: ${escapeHtml(f.recommendation)}</div>` : ""}
          </div>
        `
          )
          .join("")
      : `<div class="info-box">No ${state.flagFilter === "All" ? "" : state.flagFilter + " "}red flags detected.</div>`;
  }

  document.querySelectorAll(".sev-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.flagFilter = chip.dataset.sev;
      if (state.activeDoc) renderRedFlags(state.activeDoc.analysis.red_flags || []);
    });
  });

  function renderDocumentInsights(doc) {
    const a = doc.analysis;
    $("insightsEmpty").classList.add("hidden");
    $("insightsContent").classList.remove("hidden");
    $("docActionButtons").classList.remove("hidden");

    $("activeDocTitle").textContent = doc.filename;
    $("activeDocMeta").textContent =
      `${doc.file_type.toUpperCase()} • ${doc.word_count || 0} words • ${doc.page_count || 1} page(s) • ${doc.pii_redacted} PII scrubbed`;

    const score = Number(a.risk_score || 0);
    const circumference = 314.16;
    const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
    const gauge = $("gaugeProgress");
    gauge.style.strokeDashoffset = offset;
    gauge.style.stroke = score >= 70 ? "#fb7185" : score >= 40 ? "#fbbf24" : "#34d399";
    animateCounter($("gaugeScore"), score);

    $("docCategoryBadge").textContent = a.category;
    const riskBadge = $("docRiskBadge");
    riskBadge.textContent = `${a.risk_level} Risk`;
    riskBadge.className = `pill pill-${riskClass(score)}`;
    $("docModeBadge").textContent = a.analysis_mode || doc.analysis_mode || "gemini";
    $("docSummary").textContent = a.executive_summary || "";

    const frameworks = a.compliance_frameworks || [];
    $("complianceTags").innerHTML = frameworks.length
      ? frameworks.map((f) => `<span class="fw-tag">${escapeHtml(f)}</span>`).join("")
      : `<span class="muted">No specific compliance framework cited</span>`;

    renderRiskRadar(a.risk_dimensions);
    renderRedFlags(a.red_flags || []);
    loadDocumentRemediation(doc.document_id);

    $("obligationsList").innerHTML = (a.key_obligations || []).map((o) => `<li>${escapeHtml(o)}</li>`).join("");
    $("deadlinesList").innerHTML = (a.important_deadlines || []).map((d) => `<li>${escapeHtml(d)}</li>`).join("");

    $("dataSharingText").textContent = a.data_sharing_practices || "";
    const bd = doc.pii_breakdown || {};
    const bdEntries = Object.entries(bd);
    $("piiBreakdownGrid").innerHTML = bdEntries.length
      ? bdEntries.map(([k, v]) => `<span class="pill pill-info">${escapeHtml(k)}: ${v}</span>`).join("")
      : `<span class="muted">0 PII items found in this document.</span>`;
    $("docSha256").textContent = doc.sha256_hash || "N/A";
    $("maskedTextPreview").textContent = doc.redacted_text_preview || "";

    $("qaInput").disabled = false;
    $("qaSubmitBtn").disabled = false;
    const suggestions = a.suggested_questions || [
      "Can my data be shared with third parties?",
      "What are the cancellation or termination terms?",
      "Are there mandatory arbitration clauses?",
    ];
    const sp = $("suggestedPrompts");
    sp.classList.remove("hidden");
    sp.innerHTML = suggestions.map((q) => `<button type="button" class="prompt-chip">${escapeHtml(q)}</button>`).join("");
    sp.querySelectorAll(".prompt-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("qaInput").value = chip.textContent;
        $("qaForm").dispatchEvent(new Event("submit"));
      });
    });

    const chat = $("chatLog");
    if (doc.qa_history && doc.qa_history.length) {
      chat.innerHTML = "";
      doc.qa_history.forEach((h) => appendChatPair(h.question, h.answer, h.citations, []));
    } else {
      chat.innerHTML = `<div class="chat-placeholder">Ask a question or click a suggested prompt above to query encrypted policy sections.</div>`;
    }
  }

  function appendChatPair(question, answer, citations = [], sources = []) {
    const chat = $("chatLog");
    const placeholder = chat.querySelector(".chat-placeholder");
    if (placeholder) placeholder.remove();

    const u = document.createElement("div");
    u.className = "msg user";
    u.textContent = question;
    chat.appendChild(u);

    const ai = document.createElement("div");
    ai.className = "msg ai";
    const citeHtml = citations.length
      ? `<div class="citation-row">${citations.map((c) => `<span class="cite-pill">${escapeHtml(c)}</span>`).join("")}</div>`
      : "";
    const srcHtml = sources.length
      ? `<details class="source-details"><summary>Inspect retrieved policy excerpts (${sources.length})</summary>${sources
          .map((s) => `<p><b>${escapeHtml(s.section)}:</b> ${escapeHtml(s.excerpt)}</p>`)
          .join("")}</details>`
      : "";
    ai.innerHTML = `<div>${escapeHtml(answer).replace(/\n/g, "<br>")}</div>${citeHtml}${srcHtml}`;
    chat.appendChild(ai);
    chat.scrollTop = chat.scrollHeight;
  }

  $("qaForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeDocId) return;
    const question = $("qaInput").value.trim();
    if (!question) return;

    const chat = $("chatLog");
    chat.querySelector(".chat-placeholder")?.remove();

    const u = document.createElement("div");
    u.className = "msg user";
    u.textContent = question;
    chat.appendChild(u);

    const typingEl = document.createElement("div");
    typingEl.className = "msg ai typing-bubble";
    typingEl.innerHTML = `<span class="muted">Searching encrypted sections</span><span class="typing-dots"><span></span><span></span><span></span></span>`;
    chat.appendChild(typingEl);
    chat.scrollTop = chat.scrollHeight;

    $("qaInput").value = "";
    $("qaSubmitBtn").disabled = true;
    $("qaSubmitBtn").textContent = "Searching...";

    try {
      const res = await apiFetch(`/documents/${state.activeDocId}/qa`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Q&A request failed.");
      typingEl.remove();

      const ai = document.createElement("div");
      ai.className = "msg ai";
      const citations = data.citations || [];
      const sources = data.sources || [];
      const citeHtml = citations.length
        ? `<div class="citation-row">${citations.map((c) => `<span class="cite-pill">${escapeHtml(c)}</span>`).join("")}</div>`
        : "";
      const srcHtml = sources.length
        ? `<details class="source-details"><summary>Inspect retrieved policy excerpts (${sources.length})</summary>${sources
            .map((s) => `<p><b>${escapeHtml(s.section)}:</b> ${escapeHtml(s.excerpt)}</p>`)
            .join("")}</details>`
        : "";
      ai.innerHTML = `<div>${escapeHtml(data.answer).replace(/\n/g, "<br>")}</div>${citeHtml}${srcHtml}`;
      chat.appendChild(ai);
      chat.scrollTop = chat.scrollHeight;
    } catch (err) {
      typingEl.remove();
      showToast(err.message, true);
    } finally {
      $("qaSubmitBtn").disabled = false;
      $("qaSubmitBtn").textContent = "Ask AI";
    }
  });

  // --- Copy Brief, Export & Purge ---
  $("copySummaryBtn").addEventListener("click", async () => {
    if (!state.activeDoc) return;
    const a = state.activeDoc.analysis;
    const brief =
      `${state.activeDoc.filename} — ${a.category} (Risk ${a.risk_score}/100 ${a.risk_level})\n` +
      `Summary: ${a.executive_summary}\n` +
      `Red Flags: ${(a.red_flags || []).map((f) => `[${f.severity}] ${f.clause_summary}`).join("; ") || "None"}`;
    try {
      await navigator.clipboard.writeText(brief);
      showToast("Policy brief copied to clipboard.");
    } catch {
      showToast("Unable to access clipboard.", true);
    }
  });

  $("printPdfBtn")?.addEventListener("click", () => {
    window.print();
  });

  $("exportMdBtn").addEventListener("click", () => exportReport("markdown"));
  $("exportJsonBtn").addEventListener("click", () => exportReport("json"));

  async function exportReport(format) {
    if (!state.activeDocId) return;
    try {
      const res = await apiFetch(`/documents/${state.activeDocId}/export?format=${format}`);
      if (!res.ok) throw new Error("Export failed.");
      const text = await res.text();
      const blob = new Blob([text], { type: format === "json" ? "application/json" : "text/markdown" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `policyguard-report-${state.activeDocId.slice(0, 8)}.${format === "json" ? "json" : "md"}`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported ${format.toUpperCase()} audit report.`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  $("deleteDocBtn").addEventListener("click", async () => {
    if (!state.activeDocId) return;
    const ok = await confirmAction(
      "Purge Policy Permanently",
      "Right-to-be-forgotten: permanently erase this encrypted document, its Q&A history, and its ChromaDB vector embeddings?",
      "Purge Record"
    );
    if (!ok) return;

    try {
      const res = await apiFetch(`/documents/${state.activeDocId}`, { method: "DELETE" });
      if (!res.ok) throw new Error("Delete failed.");
      showToast("Document and vector embeddings permanently purged.");
      state.activeDocId = null;
      state.activeDoc = null;
      $("insightsContent").classList.add("hidden");
      $("docActionButtons").classList.add("hidden");
      $("insightsEmpty").classList.remove("hidden");
      $("suggestedPrompts").classList.add("hidden");
      $("qaInput").disabled = true;
      $("qaSubmitBtn").disabled = true;
      await Promise.all([loadDocuments(), loadSecurityOverview()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // --- Compare ---
  function populateCompareSelects() {
    const opts = state.documents
      .map((d) => `<option value="${escapeHtml(d.document_id)}">${escapeHtml(d.filename)} (${d.risk_score}/100)</option>`)
      .join("");
    $("compareDocA").innerHTML = opts || `<option value="">Upload at least 2 documents</option>`;
    $("compareDocB").innerHTML = opts || `<option value="">Upload at least 2 documents</option>`;
    if (state.documents.length >= 2) {
      $("compareDocB").selectedIndex = 1;
    }
  }

  $("runCompareBtn").addEventListener("click", async () => {
    const doc_id_a = $("compareDocA").value;
    const doc_id_b = $("compareDocB").value;
    if (!doc_id_a || !doc_id_b || doc_id_a === doc_id_b) {
      return showToast("Select two distinct policies to compare.", true);
    }

    const btn = $("runCompareBtn");
    btn.disabled = true;
    btn.textContent = "Comparing...";

    try {
      const res = await apiFetch("/documents/compare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ doc_id_a, doc_id_b }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Comparison failed.");
      const c = data.comparison;
      const a = data.doc_a;
      const b = data.doc_b;
      const out = $("compareResult");
      out.classList.remove("hidden");
      const docAObj = state.documents.find((d) => d.document_id === doc_id_a);
      const docBObj = state.documents.find((d) => d.document_id === doc_id_b);
      const dimsA = docAObj?.analysis?.risk_dimensions || {};
      const dimsB = docBObj?.analysis?.risk_dimensions || {};
      const dimLabels = [
        ["data_monetization", "Data Sharing & Monetization"],
        ["legal_waivers", "Legal Waivers & Arbitration"],
        ["billing_traps", "Billing & Auto-Renewal"],
        ["unilateral_control", "Unilateral Control"],
        ["retention_telemetry", "Retention & Telemetry"],
      ];
      const deltaRows = dimLabels
        .map(([k, label]) => {
          const va = Number(dimsA[k] ?? 15);
          const vb = Number(dimsB[k] ?? 15);
          const diff = va - vb;
          const diffStr = diff === 0 ? "0" : diff > 0 ? `+${diff} (A higher)` : `${diff} (B higher)`;
          return `<tr><td>${label}</td><td><span class="pill pill-${riskClass(va)}">${va}</span></td><td><span class="pill pill-${riskClass(vb)}">${vb}</span></td><td class="mono-code">${diffStr}</td></tr>`;
        })
        .join("");

      out.innerHTML = `
        <div class="compare-scoreboard">
          <div class="info-box">
            <h4>Policy A: ${escapeHtml(a.filename)}</h4>
            <span class="pill pill-${riskClass(a.risk_score)}">Risk Score: ${a.risk_score}/100</span>
          </div>
          <div class="info-box">
            <h4>Policy B: ${escapeHtml(b.filename)}</h4>
            <span class="pill pill-${riskClass(b.risk_score)}">Risk Score: ${b.risk_score}/100</span>
          </div>
        </div>
        <div class="info-box">
          <h4>Safer Policy Determination: ${escapeHtml(c.safer_policy)}</h4>
          <p>${escapeHtml(c.risk_delta_summary)}</p>
        </div>
        <div class="info-box">
          <h4>Inline Risk Dimension Diff</h4>
          <div class="table-wrap">
            <table class="inline-delta-table">
              <thead><tr><th>Dimension</th><th>Policy A</th><th>Policy B</th><th>Delta</th></tr></thead>
              <tbody>${deltaRows}</tbody>
            </table>
          </div>
        </div>
        <div class="compare-grid">
          <div class="info-box"><h4>Data Privacy Differences</h4><p>${escapeHtml(c.data_privacy_diff)}</p></div>
          <div class="info-box"><h4>User Rights Differences</h4><p>${escapeHtml(c.user_rights_diff)}</p></div>
          <div class="info-box"><h4>Liability &amp; Termination</h4><p>${escapeHtml(c.liability_termination_diff)}</p></div>
          <div class="info-box"><h4>Billing &amp; Renewal</h4><p>${escapeHtml(c.billing_renewal_diff)}</p></div>
        </div>
        <div class="info-box">
          <h4>Detailed Analysis (${escapeHtml(c.analysis_mode || "gemini")})</h4>
          <p>${escapeHtml(c.detailed_comparison)}</p>
        </div>
      `;
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Compare Policies";
    }
  });

  // --- Security & Overview ---
  async function loadSecurityOverview() {
    try {
      const res = await apiFetch("/security/overview");
      if (!res.ok) return;
      const data = await res.json();
      const m = data.metrics;

      animateCounter($("kpiTotalDocs"), m.total_documents);
      animateCounter($("kpiAvgRisk"), m.average_risk_score, "<small>/100</small>");
      animateCounter($("kpiHighRisk"), m.high_risk_count);
      animateCounter($("kpiPiiCount"), m.total_pii_redacted);

      $("defenseLayersList").innerHTML = data.defense_layers
        .map(
          (l) => `
          <div class="defense-item">
            <div>
              <strong>${escapeHtml(l.name)}</strong>
              <div class="muted">${escapeHtml(l.detail)}</div>
            </div>
            <span class="pill pill-low">${escapeHtml(l.status)}</span>
          </div>
        `
        )
        .join("");

      const cats = Object.entries(m.category_distribution || {});
      const maxCat = Math.max(1, ...cats.map(([, v]) => v));
      if ($("securityCharts")) {
        $("securityCharts").innerHTML = cats.length
          ? cats
              .map(
                ([k, v]) => `
            <div class="bar-row">
              <div class="bar-label"><span>${escapeHtml(k)}</span><strong>${v}</strong></div>
              <div class="bar-track"><div class="bar-fill" style="width:${(v / maxCat) * 100}%"></div></div>
            </div>
          `
              )
              .join("")
          : `<p class="muted">Upload policies to view category and PII scrubbing telemetry.</p>`;
      }

      if ($("telemetryLiveCharts")) {
        $("telemetryLiveCharts").innerHTML = `
          <div class="bar-row"><div class="bar-label"><span>High Risk (&ge;70)</span><strong>${m.high_risk_count}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${m.total_documents ? (m.high_risk_count / m.total_documents) * 100 : 0}%;background:#fb7185"></div></div></div>
          <div class="bar-row"><div class="bar-label"><span>Medium Risk (40–69)</span><strong>${m.medium_risk_count}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${m.total_documents ? (m.medium_risk_count / m.total_documents) * 100 : 0}%;background:#fbbf24"></div></div></div>
          <div class="bar-row"><div class="bar-label"><span>Low Risk (&lt;40)</span><strong>${m.low_risk_count}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${m.total_documents ? (m.low_risk_count / m.total_documents) * 100 : 0}%;background:#34d399"></div></div></div>
        `;
      }
      if ($("piiTelemetryCharts")) {
        const piiItems = Object.entries(m.pii_breakdown || {});
        const maxPii = Math.max(1, ...piiItems.map(([, v]) => v));
        $("piiTelemetryCharts").innerHTML = piiItems.length
          ? piiItems
              .map(
                ([k, v]) => `
              <div class="bar-row">
                <div class="bar-label"><span>${escapeHtml(k)}</span><strong>${v}</strong></div>
                <div class="bar-track"><div class="bar-fill" style="width:${(v / maxPii) * 100}%"></div></div>
              </div>
            `
              )
              .join("")
          : `<p class="muted">No PII scrubbed yet. Scan documents containing contacts or IDs to populate telemetry.</p>`;
      }

      $("auditTableBody").innerHTML = data.audit_logs
        .map(
          (log) => `
          <tr>
            <td data-label="Event"><strong>${escapeHtml(log.event_type)}</strong></td>
            <td data-label="Status"><span class="pill pill-${log.status === "success" ? "low" : "high"}">${escapeHtml(log.status)}</span></td>
            <td data-label="Detail">${escapeHtml(log.detail)}</td>
            <td data-label="IP" class="mono-code">${escapeHtml(log.ip_address)}</td>
            <td data-label="Timestamp" class="muted">${new Date(log.created_at).toLocaleString()}</td>
          </tr>
        `
        )
        .join("");
    } catch {
      // Non-fatal
    }
  }

  $("refreshSecurityBtn").addEventListener("click", () => {
    loadSecurityOverview();
    loadWebhooks();
  });

  $("exportAuditPdfBtn")?.addEventListener("click", async () => {
    const btn = $("exportAuditPdfBtn");
    btn.disabled = true;
    btn.textContent = "Generating PDF...";
    try {
      const res = await apiFetch("/security/audit-pdf");
      if (!res.ok) throw new Error("Failed to generate Security & Audit PDF.");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "policyguard-security-audit-report.pdf";
      a.click();
      URL.revokeObjectURL(url);
      showToast("Downloaded formatted Security & Audit Trail PDF.");
      loadSecurityOverview();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Export Audit PDF";
    }
  });

  // --- Real-Time High-Risk Webhooks ---
  async function loadWebhooks() {
    try {
      const res = await apiFetch("/webhooks");
      if (!res.ok) return;
      const data = await res.json();
      const hooks = data.webhooks || [];
      const deliveries = data.deliveries || [];

      $("webhooksList").innerHTML = hooks.length
        ? hooks
            .map(
              (h) => `
          <div class="defense-item">
            <div style="min-width:0;">
              <strong>${escapeHtml(h.name)}</strong>
              <div class="mono-code">${escapeHtml(h.target_url)}</div>
              <div class="muted">Threshold &ge; ${h.risk_threshold}/100 • Secret ${escapeHtml(h.secret_hint)}</div>
            </div>
            <div class="webhook-actions">
              <button type="button" class="btn btn-secondary btn-xs wh-toggle" data-id="${escapeHtml(h.id)}" data-active="${h.is_active}">
                ${h.is_active ? "Active" : "Paused"}
              </button>
              <button type="button" class="btn btn-secondary btn-xs wh-test" data-id="${escapeHtml(h.id)}">Test</button>
              <button type="button" class="btn btn-danger btn-xs wh-del" data-id="${escapeHtml(h.id)}">Del</button>
            </div>
          </div>
        `
            )
            .join("")
        : `<div class="muted">No webhooks configured yet. Add an endpoint above for real-time high-risk alerts.</div>`;

      $("webhookDeliveriesList").innerHTML = deliveries.length
        ? deliveries
            .map(
              (d) => `
          <div class="defense-item">
            <div style="min-width:0;">
              <strong>${escapeHtml(d.event_type)}</strong>
              <div class="muted">Risk ${d.risk_score}/100 • HTTP ${d.http_status || "ERR"} • ${new Date(d.created_at).toLocaleTimeString()}</div>
            </div>
            <span class="pill pill-${d.status === "delivered" ? "low" : "high"}">${escapeHtml(d.status)}</span>
          </div>
        `
            )
            .join("")
        : `<div class="muted">No webhook deliveries dispatched yet.</div>`;

      $("webhooksList").querySelectorAll(".wh-toggle").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const nextActive = btn.dataset.active !== "true";
          const r = await apiFetch(`/webhooks/${btn.dataset.id}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ is_active: nextActive }),
          });
          if (r.ok) {
            showToast(`Webhook ${nextActive ? "enabled" : "paused"}.`);
            loadWebhooks();
          }
        });
      });

      $("webhooksList").querySelectorAll(".wh-test").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          btn.textContent = "Sending...";
          try {
            const r = await apiFetch(`/webhooks/${btn.dataset.id}/test`, { method: "POST" });
            const resData = await r.json();
            showToast(
              resData.status === "delivered"
                ? `Test webhook delivered (HTTP ${resData.http_status})`
                : `Test webhook attempt finished (${resData.http_status || "unreachable"})`,
              resData.status !== "delivered"
            );
            loadWebhooks();
            loadSecurityOverview();
          } finally {
            btn.disabled = false;
            btn.textContent = "Test";
          }
        });
      });

      $("webhooksList").querySelectorAll(".wh-del").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const r = await apiFetch(`/webhooks/${btn.dataset.id}`, { method: "DELETE" });
          if (r.ok) {
            showToast("Webhook removed.");
            loadWebhooks();
            loadSecurityOverview();
          }
        });
      });
    } catch {
      // Non-fatal
    }
  }

  $("webhookForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("whNameInput").value.trim();
    const target_url = $("whUrlInput").value.trim();
    const risk_threshold = Number($("whThresholdInput").value || 70);

    try {
      const res = await apiFetch("/webhooks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, target_url, risk_threshold }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to add webhook.");

      $("whNameInput").value = "";
      $("whUrlInput").value = "";
      $("webhookSecretValue").textContent = data.signing_secret;
      $("webhookSecretBanner").classList.remove("hidden");
      showToast(`Webhook '${name}' registered.`);
      loadWebhooks();
      loadSecurityOverview();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("copyWhSecretBtn")?.addEventListener("click", async () => {
    const val = $("webhookSecretValue").textContent;
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      showToast("Webhook HMAC signing secret copied.");
    } catch {
      showToast("Clipboard blocked by browser.", true);
    }
  });

  $("copyTokenBtn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.accessToken);
      showToast("JWT access token copied! Paste it in the Chrome Extension.");
    } catch {
      showToast("Clipboard blocked by browser; copy token from localStorage.", true);
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    try {
      await apiFetch("/auth/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: state.refreshToken || null }),
      });
    } catch {
      // Ignore network errors
    }
    signOutLocal();
    showToast("Signed out and session token revoked.");
  });

  async function handleLogoutAll() {
    const ok = await confirmAction(
      "Revoke All Active Sessions",
      "Invalidate every active JWT across Web, Chrome Extension, and Mobile devices?",
      "Revoke All"
    );
    if (!ok) return;
    try {
      await apiFetch("/auth/logout-all", { method: "POST" });
      signOutLocal();
      showToast("All active sessions revoked.");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  $("logoutAllBtn").addEventListener("click", handleLogoutAll);
  $("modalLogoutAllBtn").addEventListener("click", handleLogoutAll);

  // --- Account & Password Modal ---
  function openAccountModal() {
    closeDrawer();
    $("pwChangeStatus").classList.add("hidden");
    $("currentPwInput").value = "";
    $("newPwInput").value = "";
    $("accountModal").classList.remove("hidden");
  }

  $("openAccountBtn").addEventListener("click", openAccountModal);
  $("accountSettingsTopBtn").addEventListener("click", openAccountModal);
  $("closeAccountModalBtn").addEventListener("click", () => $("accountModal").classList.add("hidden"));

  $("changePwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("pwChangeStatus").classList.add("hidden");
    try {
      const res = await apiFetch("/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: $("currentPwInput").value,
          new_password: $("newPwInput").value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Password change failed.");
      state.accessToken = data.access_token;
      state.refreshToken = data.refresh_token;
      localStorage.setItem("pg_jwt", state.accessToken);
      localStorage.setItem("pg_refresh", state.refreshToken);
      $("accountModal").classList.add("hidden");
      showToast("Password updated and all prior sessions rotated.");
    } catch (err) {
      $("pwChangeStatus").textContent = err.message;
      $("pwChangeStatus").classList.remove("hidden");
    }
  });

  $("exportAllVaultBtn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/security/export-all");
      if (!res.ok) throw new Error("GDPR export failed.");
      const text = await res.text();
      const blob = new Blob([text], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `policyguard-gdpr-vault-backup.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast("Downloaded full GDPR JSON vault backup.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // --- Natural Language Query (NLQ) Across Vault ---
  async function runNlqQuery(queryText) {
    const q = queryText.trim();
    if (q.length < 2) return;
    $("nlqSubmitBtn").disabled = true;
    $("nlqSubmitBtn").textContent = "Querying...";
    const panel = $("nlqResultPanel");
    panel.classList.remove("hidden");
    panel.innerHTML = `<span class="muted">Searching encrypted vault &amp; ChromaDB vectors...</span>`;

    try {
      const res = await apiFetch("/nlq/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: q }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "NLQ search failed.");

      const cards = (data.matched_documents || [])
        .map(
          (m) => `
        <button type="button" class="nlq-match-card" data-doc="${escapeHtml(m.document_id)}">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
            <strong style="font-size:12.5px;">${escapeHtml(m.filename)}</strong>
            <span class="pill pill-${riskClass(m.risk_score)}">${m.risk_score}</span>
          </div>
          <div class="muted" style="font-size:11.5px;margin-top:4px;">${escapeHtml(m.category)} • ${m.red_flags_count} flag(s)</div>
        </button>
      `
        )
        .join("");

      panel.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
          <div>${escapeHtml(data.answer).replace(/\n/g, "<br>")}</div>
          <button type="button" id="closeNlqResultBtn" class="btn btn-ghost btn-xs">Close</button>
        </div>
        ${cards ? `<div class="nlq-match-grid">${cards}</div>` : ""}
      `;
      $("closeNlqResultBtn")?.addEventListener("click", () => panel.classList.add("hidden"));
      panel.querySelectorAll(".nlq-match-card").forEach((c) => {
        c.addEventListener("click", () => {
          switchView("analyzer");
          selectDocument(c.dataset.doc);
        });
      });
    } catch (err) {
      panel.innerHTML = `<span class="danger-text">${escapeHtml(err.message)}</span>`;
    } finally {
      $("nlqSubmitBtn").disabled = false;
      $("nlqSubmitBtn").textContent = "Query Vault";
    }
  }

  $("nlqForm")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runNlqQuery($("nlqInput").value);
  });
  document.querySelectorAll(".nlq-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("nlqInput").value = btn.textContent;
      runNlqQuery(btn.textContent);
    });
  });

  // --- Visual Risk Heatmap ---
  function renderRiskHeatmap() {
    const container = $("riskHeatmapContainer");
    if (!container) return;
    if (!state.documents.length) {
      container.innerHTML = `<div class="muted">Upload or scan policies to populate the cross-portfolio Risk Heatmap.</div>`;
      return;
    }

    const hmClass = (v) => (v >= 70 ? "hm-high" : v >= 40 ? "hm-med" : "hm-low");
    const rows = state.documents
      .map((d) => {
        const dims = d.analysis?.risk_dimensions || {};
        const vals = [
          dims.data_monetization ?? 20,
          dims.legal_waivers ?? 20,
          dims.billing_traps ?? 15,
          dims.unilateral_control ?? 20,
          dims.retention_telemetry ?? 20,
        ];
        return `
          <tr class="heatmap-row" data-doc="${escapeHtml(d.document_id)}">
            <td><strong>${escapeHtml(d.filename)}</strong><div class="muted" style="font-size:11px;">${escapeHtml(d.category)}</div></td>
            ${vals.map((v) => `<td><div class="heatmap-cell ${hmClass(Number(v))}">${v}</div></td>`).join("")}
            <td><div class="heatmap-cell ${hmClass(Number(d.risk_score))}">${d.risk_score}</div></td>
          </tr>
        `;
      })
      .join("");

    container.innerHTML = `
      <table class="heatmap-table">
        <thead>
          <tr>
            <th>Policy Document</th>
            <th>Data Sharing</th>
            <th>Legal Waivers</th>
            <th>Billing Traps</th>
            <th>Unilateral</th>
            <th>Telemetry</th>
            <th>Total Risk</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;
    container.querySelectorAll(".heatmap-row").forEach((r) => {
      r.addEventListener("click", () => {
        switchView("analyzer");
        selectDocument(r.dataset.doc);
      });
    });
  }

  $("refreshTelemetryBtn")?.addEventListener("click", () => {
    loadSecurityOverview();
    renderRiskHeatmap();
    showToast("Telemetry synchronized.");
  });

  // --- Automated Remediation Workflows ---
  let activeRemediation = null;

  async function loadDocumentRemediation(docId) {
    try {
      const res = await apiFetch(`/documents/${docId}/remediation`);
      if (!res.ok) return;
      activeRemediation = await res.json();
      renderRemediationPanel();
    } catch {
      // Non-fatal
    }
  }

  function renderRemediationPanel() {
    if (!activeRemediation) return;
    const { remediation_id, original_risk_score, projected_risk_score, plan } = activeRemediation;
    $("remediationScoreLine").textContent =
      `Original Risk: ${original_risk_score}/100 → Projected After Remediation: ${projected_risk_score}/100`;
    $("remediationSummary").textContent = plan.summary || "";

    const items = plan.items || [];
    $("remediationList").innerHTML = items
      .map(
        (it) => `
      <div class="flag-card ${escapeHtml(it.severity)}">
        <div class="flag-head">
          <strong>${escapeHtml(it.title)}</strong>
          <span class="pill pill-${it.status === "applied" ? "low" : it.status === "dismissed" ? "neutral" : "med"}">${escapeHtml(it.status.toUpperCase())} • -${it.impact_points} pts</span>
        </div>
        <div class="muted" style="margin-bottom:6px;">Framework: <b>${escapeHtml(it.target_framework)}</b> — ${escapeHtml(it.current_gap)}</div>
        <div class="flag-quote">${escapeHtml(it.suggested_clause_rewrite)}</div>
        <div class="webhook-actions" style="margin-top:8px;">
          <button type="button" class="btn btn-secondary btn-xs rem-act" data-rem="${escapeHtml(remediation_id)}" data-item="${escapeHtml(it.id)}" data-status="applied">Mark Applied</button>
          <button type="button" class="btn btn-ghost btn-xs rem-act" data-rem="${escapeHtml(remediation_id)}" data-item="${escapeHtml(it.id)}" data-status="dismissed">Dismiss</button>
        </div>
      </div>
    `
      )
      .join("");

    $("remediationList").querySelectorAll(".rem-act").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res = await apiFetch(`/remediations/${btn.dataset.rem}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ item_id: btn.dataset.item, status: btn.dataset.status }),
        });
        const data = await res.json();
        if (!res.ok) return showToast(data.detail || "Unable to update remediation.", true);
        activeRemediation = data;
        renderRemediationPanel();
        showToast(`Remediation updated (Projected risk: ${data.projected_risk_score}/100)`);
      });
    });
  }

  $("regenRemediationBtn")?.addEventListener("click", async () => {
    if (!state.activeDocId) return;
    const res = await apiFetch(`/documents/${state.activeDocId}/remediate`, { method: "POST" });
    const data = await res.json();
    if (!res.ok) return showToast(data.detail || "Remediation failed.", true);
    activeRemediation = data;
    renderRemediationPanel();
    showToast("Regenerated automated remediation playbook.");
  });

  $("copyAddendumBtn")?.addEventListener("click", async () => {
    const addendum = activeRemediation?.plan?.compliant_addendum;
    if (!addendum) return;
    try {
      await navigator.clipboard.writeText(addendum);
      showToast("Compliant policy addendum copied to clipboard.");
    } catch {
      showToast("Clipboard blocked.", true);
    }
  });

  // --- Dedicated Compliance View (SOC 2, GDPR, CCPA, ISO 27001) ---
  async function loadComplianceOverview() {
    try {
      const res = await apiFetch("/compliance/overview");
      if (!res.ok) return;
      const data = await res.json();

      $("complianceFrameworkCards").innerHTML = (data.frameworks || [])
        .map((fw) => {
          const cls = fw.readiness_pct >= 80 ? "low" : fw.readiness_pct >= 60 ? "med" : "high";
          return `
          <div class="comp-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <strong>${escapeHtml(fw.name)}</strong>
              <span class="pill pill-${cls}">${fw.readiness_pct}%</span>
            </div>
            <div class="bar-track"><div class="bar-fill" style="width:${fw.readiness_pct}%"></div></div>
            <div class="muted" style="font-size:12px;">${escapeHtml(fw.status)} • ${fw.gaps} gap(s)</div>
            <div class="muted" style="font-size:11.5px;">${escapeHtml(fw.notes)}</div>
          </div>
        `;
        })
        .join("");

      $("soc2TableBody").innerHTML = (data.soc2_controls || [])
        .map(
          (c) => `
        <tr>
          <td data-label="Control"><strong class="mono-code">${escapeHtml(c.control_id)}</strong></td>
          <td data-label="Domain">${escapeHtml(c.domain)}</td>
          <td data-label="Requirement">${escapeHtml(c.requirement)}</td>
          <td data-label="Status"><span class="pill pill-${c.status === "Passing" ? "low" : c.status === "Gap Detected" ? "high" : "med"}">${escapeHtml(c.status)}</span></td>
          <td data-label="Evidence" class="muted">${escapeHtml(c.evidence)}</td>
        </tr>
      `
        )
        .join("");
    } catch {
      // Non-fatal
    }
  }

  $("refreshComplianceBtn")?.addEventListener("click", loadComplianceOverview);

  // --- RBAC User Manager & CI/CD Pipeline Hooks ---
  async function loadCicdAndRbac() {
    const role = (state.user?.role || "analyst").toLowerCase();
    if (role !== "admin") {
      if ($("rbacUsersList")) {
        $("rbacUsersList").innerHTML = `<div class="muted">Signed in as <b>${escapeHtml(role)}</b>. Least-privilege RBAC restricts user role management to <b>admin</b> accounts.</div>`;
      }
      if ($("cicdTokensList")) {
        $("cicdTokensList").innerHTML = `<div class="muted">CI/CD token provisioning requires <b>admin</b> role.</div>`;
      }
      return;
    }

    try {
      const [usersRes, ciRes] = await Promise.all([apiFetch("/admin/users"), apiFetch("/cicd/tokens")]);
      if (usersRes.ok) {
        const users = await usersRes.json();
        $("rbacUsersList").innerHTML = users
          .map(
            (u) => `
          <div class="defense-item">
            <div style="min-width:0;">
              <strong>${escapeHtml(u.email)}</strong>
              <div class="muted">${u.is_self ? "Current Session • " : ""}Role: <b>${escapeHtml(u.role)}</b></div>
            </div>
            <select class="rbac-role-select" data-user="${escapeHtml(u.id)}" style="width:auto;padding:5px 8px;font-size:12px;" ${u.is_self ? "disabled title='Cannot change own role'" : ""}>
              <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
              <option value="analyst" ${u.role === "analyst" ? "selected" : ""}>analyst</option>
              <option value="viewer" ${u.role === "viewer" ? "selected" : ""}>viewer</option>
            </select>
          </div>
        `
          )
          .join("");

        $("rbacUsersList").querySelectorAll(".rbac-role-select").forEach((sel) => {
          sel.addEventListener("change", async () => {
            const r = await apiFetch(`/admin/users/${sel.dataset.user}/role`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ role: sel.value }),
            });
            const d = await r.json();
            if (!r.ok) return showToast(d.detail || "Role update failed.", true);
            showToast(`Updated ${d.email} to ${d.role}`);
            loadSecurityOverview();
          });
        });
      }

      if (ciRes.ok) {
        const tokens = await ciRes.json();
        $("cicdTokensList").innerHTML = tokens.length
          ? tokens
              .map(
                (t) => `
            <div class="defense-item">
              <div style="min-width:0;">
                <strong>${escapeHtml(t.name)}</strong>
                <div class="mono-code">${escapeHtml(t.token_prefix)} • Max Risk &lt; ${t.max_risk_threshold}</div>
              </div>
              <button type="button" class="btn btn-danger btn-xs ci-del" data-id="${escapeHtml(t.id)}">Revoke</button>
            </div>
          `
              )
              .join("")
          : `<div class="muted">No CI/CD tokens generated yet.</div>`;

        $("cicdTokensList").querySelectorAll(".ci-del").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const r = await apiFetch(`/cicd/tokens/${btn.dataset.id}`, { method: "DELETE" });
            if (r.ok) {
              showToast("CI/CD token revoked.");
              loadCicdAndRbac();
            }
          });
        });
      }
    } catch {
      // Non-fatal
    }
  }

  $("cicdTokenForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/cicd/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("ciNameInput").value.trim(),
          max_risk_threshold: Number($("ciThresholdInput").value || 70),
          fail_on_high_severity: $("ciFailHighSelect").value === "true",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "CI token creation failed.");
      $("ciNameInput").value = "";
      $("ciTokenValue").textContent = data.ci_token;
      $("ciTokenBanner").classList.remove("hidden");
      showToast("CI/CD pipeline token generated.");
      loadCicdAndRbac();
      loadSecurityOverview();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("copyCiTokenBtn")?.addEventListener("click", async () => {
    const val = $("ciTokenValue").textContent;
    if (val) await navigator.clipboard.writeText(val).catch(() => {});
    showToast("CI/CD token copied.");
  });

  $("runCiSimBtn")?.addEventListener("click", async () => {
    const filename = $("ciSimFileInput").value.trim() || "PRIVACY.md";
    const content = $("ciSimTextInput").value.trim();
    const out = $("ciSimOutput");
    out.classList.remove("hidden");
    out.textContent = "Running real-time CI/CD gate...";
    try {
      const res = await apiFetch("/cicd/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename, content, branch: "main" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "CI/CD validation failed.");
      const pass = data.gate_status === "PASS";
      out.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>Gate Verdict: <span class="pill pill-${pass ? "low" : "high"}">${data.gate_status} (exit ${data.exit_code})</span></strong>
          <span>Risk: ${data.risk_score}/100</span>
        </div>
        <div class="muted" style="margin-top:6px;">Category: ${escapeHtml(data.category)} • Blocking Flags: ${(data.blocking_flags || []).length}</div>
      `;
      loadSecurityOverview();
    } catch (err) {
      out.innerHTML = `<span class="danger-text">${escapeHtml(err.message)}</span>`;
    }
  });

  // --- Command Palette (Ctrl+K) ---
  function openCmdPalette() {
    if (!state.accessToken) return;
    $("cmdSearchInput").value = "";
    renderCmdItems("");
    $("cmdPalette").classList.remove("hidden");
    $("cmdSearchInput").focus();
  }

  function renderCmdItems(filter) {
    const q = filter.trim().toLowerCase();
    const actions = [
      { label: "Go to Policy Analyzer & Remediate", hint: "View", run: () => switchView("analyzer") },
      { label: "Go to Risk Heatmap & Telemetry", hint: "View", run: () => switchView("telemetry") },
      { label: "Go to Inline Policy Compare", hint: "View", run: () => switchView("compare") },
      { label: "Go to Compliance Hub (SOC 2)", hint: "View", run: () => switchView("compliance") },
      { label: "Go to Security, RBAC & CI/CD", hint: "View", run: () => switchView("security") },
      { label: "Open Account & Password Settings", hint: "Security", run: openAccountModal },
      ...state.documents.map((d) => ({
        label: `Open Policy: ${d.filename}`,
        hint: `${d.risk_score}/100`,
        run: () => {
          switchView("analyzer");
          selectDocument(d.document_id);
        },
      })),
    ].filter((item) => !q || item.label.toLowerCase().includes(q));

    const container = $("cmdResults");
    container.innerHTML = actions.length
      ? actions
          .map(
            (a, idx) =>
              `<button type="button" class="cmd-item" data-idx="${idx}"><span>${escapeHtml(a.label)}</span><span class="pill pill-info">${escapeHtml(a.hint)}</span></button>`
          )
          .join("")
      : `<div class="muted" style="padding:10px;">No matching commands or documents.</div>`;

    container.querySelectorAll(".cmd-item").forEach((el) => {
      el.addEventListener("click", () => {
        $("cmdPalette").classList.add("hidden");
        actions[Number(el.dataset.idx)].run();
      });
    });
  }

  $("cmdPaletteBtn")?.addEventListener("click", openCmdPalette);
  $("cmdSearchInput")?.addEventListener("input", (e) => renderCmdItems(e.target.value));
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdPalette();
    } else if (e.key === "Escape") {
      $("cmdPalette")?.classList.add("hidden");
      $("accountModal")?.classList.add("hidden");
    }
  });

  // Auto-restore session
  if (state.accessToken) {
    $("apiUrlInput").value = state.apiBase;
    enterApp();
  }
})();
