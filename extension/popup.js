(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let activeDocId = null;
  let activeTabId = null;
  let activeQuotes = [];
  let activeSummaryBrief = "";

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getApiBase() {
    return ($("apiBaseInput").value.trim() || "http://127.0.0.1:8000/api/v1").replace(/\/+$/, "");
  }

  chrome.storage.local.get(["pg_token", "pg_api_base"], (res) => {
    if (res.pg_api_base) $("apiBaseInput").value = res.pg_api_base;
    if (res.pg_token) {
      $("tokenInput").value = res.pg_token;
    } else {
      $("authPanel").classList.remove("hidden");
    }
  });

  $("toggleAuthBtn").addEventListener("click", () => {
    $("authPanel").classList.toggle("hidden");
  });

  $("tabToken").addEventListener("click", () => {
    $("tabToken").classList.add("active");
    $("tabCreds").classList.remove("active");
    $("tokenPane").classList.remove("hidden");
    $("credsPane").classList.add("hidden");
  });

  $("tabCreds").addEventListener("click", () => {
    $("tabCreds").classList.add("active");
    $("tabToken").classList.remove("active");
    $("credsPane").classList.remove("hidden");
    $("tokenPane").classList.add("hidden");
  });

  $("saveTokenBtn").addEventListener("click", () => {
    const token = $("tokenInput").value.trim();
    const apiBase = getApiBase();
    if (!token) {
      $("authStatus").textContent = "Please paste a valid JWT token.";
      return;
    }
    chrome.storage.local.set({ pg_token: token, pg_api_base: apiBase }, () => {
      $("authStatus").textContent = "Token saved.";
      setTimeout(() => $("authPanel").classList.add("hidden"), 600);
    });
  });

  $("loginBtn").addEventListener("click", async () => {
    const email = $("emailInput").value.trim();
    const password = $("passwordInput").value;
    const apiBase = getApiBase();
    $("authStatus").textContent = "Signing in...";

    try {
      const resp = await fetch(`${apiBase}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Login failed");

      $("tokenInput").value = data.access_token;
      chrome.storage.local.set({ pg_token: data.access_token, pg_api_base: apiBase }, () => {
        $("authStatus").textContent = "Connected!";
        setTimeout(() => $("authPanel").classList.add("hidden"), 600);
      });
    } catch (err) {
      $("authStatus").textContent = err.message;
    }
  });

  async function extractFromTab(tabId) {
    try {
      const resp = await chrome.tabs.sendMessage(tabId, { type: "PG_EXTRACT_PAGE" });
      if (resp && resp.text) return resp;
    } catch {
      // Fallback to scripting injection if content script wasn't attached on existing tab
    }
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => ({
        title: document.title || location.hostname,
        url: location.href,
        text: (document.body.innerText || "").slice(0, 120000),
      }),
    });
    return result;
  }

  $("scanBtn").addEventListener("click", async () => {
    const token = $("tokenInput").value.trim();
    if (!token) {
      $("authPanel").classList.remove("hidden");
      $("authStatus").textContent = "Sign in or paste your JWT token first.";
      return;
    }

    const apiBase = getApiBase();
    chrome.storage.local.set({ pg_token: token, pg_api_base: apiBase });

    $("errorCard").classList.add("hidden");
    $("resultCard").classList.add("hidden");
    $("loadingCard").classList.remove("hidden");

    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      activeTabId = tab.id;
      const pageData = await extractFromTab(tab.id);

      const resp = await fetch(`${apiBase}/documents/scan-text`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          title: pageData.title || tab.title || tab.url,
          text: pageData.text,
          source_url: pageData.url || tab.url,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Scan failed");

      activeDocId = data.document_id;
      const a = data.analysis;

      $("categoryPill").textContent = a.category;
      $("piiNote").textContent = `${data.pii_redacted} PII item(s) redacted pre-LLM`;
      $("riskScore").textContent = a.risk_score;

      const color = a.risk_score >= 70 ? "#fb7185" : a.risk_score >= 40 ? "#fbbf24" : "#34d399";
      $("riskScore").style.color = color;
      $("riskBar").style.width = `${a.risk_score}%`;
      $("riskBar").style.background = color;
      $("summaryText").textContent = a.executive_summary;

      const flags = a.red_flags || [];
      activeQuotes = flags.map((f) => f.quote).filter(Boolean);
      activeSummaryBrief = `${pageData.title || "Web Policy"} — ${a.category} (Risk ${a.risk_score}/100)\n${a.executive_summary}`;
      $("highlightBtn").classList.toggle("hidden", activeQuotes.length === 0);

      const safeLinks = (pageData.policyLinks || []).filter((l) => /^https?:\/\//i.test(l.href || ""));
      const linksEl = $("policyLinksWrap");
      if (safeLinks.length) {
        linksEl.classList.remove("hidden");
        linksEl.innerHTML = safeLinks
          .map(
            (l) =>
              `<a class="policy-link-chip" href="${escapeHtml(l.href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(l.text || "Policy Link")}</a>`
          )
          .join("");
      } else {
        linksEl.classList.add("hidden");
      }

      $("flagsList").innerHTML = flags.length
        ? flags
            .map(
              (f) =>
                `<li><strong class="sev-${escapeHtml(f.severity)}">[${escapeHtml(f.severity)}]</strong> ${escapeHtml(f.clause_summary)}</li>`
            )
            .join("")
        : "<li>No major red flags detected.</li>";

      $("qaAnswer").classList.add("hidden");
      $("resultCard").classList.remove("hidden");
    } catch (err) {
      $("errorCard").textContent = "Error: " + err.message;
      $("errorCard").classList.remove("hidden");
    } finally {
      $("loadingCard").classList.add("hidden");
    }
  });

  $("copyExtBriefBtn").addEventListener("click", async () => {
    if (!activeSummaryBrief) return;
    try {
      await navigator.clipboard.writeText(activeSummaryBrief);
      $("copyExtBriefBtn").textContent = "Copied!";
      setTimeout(() => ($("copyExtBriefBtn").textContent = "Copy Brief"), 1400);
    } catch {
      // Ignore clipboard restriction
    }
  });

  $("highlightBtn").addEventListener("click", async () => {
    if (!activeTabId || !activeQuotes.length) return;
    try {
      await chrome.tabs.sendMessage(activeTabId, {
        type: "PG_HIGHLIGHT_QUOTES",
        quotes: activeQuotes,
      });
    } catch {
      // Ignore if page blocks message
    }
  });

  $("qaBtn").addEventListener("click", async () => {
    const q = $("qaInput").value.trim();
    const token = $("tokenInput").value.trim();
    if (!q || !activeDocId || !token) return;

    $("qaBtn").disabled = true;
    $("qaAnswer").classList.remove("hidden");
    $("qaAnswer").textContent = "Querying encrypted policy sections...";

    try {
      const resp = await fetch(`${getApiBase()}/documents/${activeDocId}/qa`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ question: q }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Q&A failed");
      const cites = (data.citations || []).map(escapeHtml).join(", ");
      $("qaAnswer").innerHTML = `${escapeHtml(data.answer).replace(/\n/g, "<br>")}${
        cites ? `<div class="muted">Sources: ${cites}</div>` : ""
      }`;
      $("qaInput").value = "";
    } catch (err) {
      $("qaAnswer").textContent = "Error: " + err.message;
    } finally {
      $("qaBtn").disabled = false;
    }
  });
})();
