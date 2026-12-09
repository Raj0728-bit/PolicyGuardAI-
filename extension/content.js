(() => {
  "use strict";

  function extractCleanPolicyText() {
    const root =
      document.querySelector("main") ||
      document.querySelector("article") ||
      document.body;
    if (!root) return "";

    const clone = root.cloneNode(true);
    clone
      .querySelectorAll("script, style, noscript, nav, footer, aside, svg, iframe")
      .forEach((el) => el.remove());

    const text = (clone.innerText || clone.textContent || "")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
    return text.slice(0, 120000);
  }

  function detectPolicyLinks() {
    const keywords = ["privacy", "terms", "cookie", "policy", "legal", "gdpr", "ccpa"];
    const links = Array.from(document.querySelectorAll("a[href]"))
      .filter((a) => {
        const label = (a.innerText || "").toLowerCase();
        const href = (a.getAttribute("href") || "").toLowerCase();
        return keywords.some((k) => label.includes(k) || href.includes(k));
      })
      .slice(0, 6)
      .map((a) => ({ text: (a.innerText || a.href).trim().slice(0, 48), href: a.href }));
    return links;
  }

  function highlightQuotes(quotes) {
    if (!Array.isArray(quotes) || !quotes.length) return 0;
    let hits = 0;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const nodes = [];
    let current;
    while ((current = walker.nextNode())) {
      if (current.nodeValue && current.nodeValue.trim().length > 20) {
        nodes.push(current);
      }
    }

    for (const quote of quotes) {
      const needle = quote.slice(0, 60).trim().toLowerCase();
      if (needle.length < 12) continue;
      for (const node of nodes) {
        const idx = node.nodeValue.toLowerCase().indexOf(needle);
        if (idx !== -1 && node.parentElement) {
          node.parentElement.style.outline = "2px solid #fb7185";
          node.parentElement.style.backgroundColor = "rgba(251, 113, 133, 0.16)";
          node.parentElement.style.borderRadius = "4px";
          node.parentElement.scrollIntoView({ behavior: "smooth", block: "center" });
          hits += 1;
          break;
        }
      }
    }
    return hits;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "PG_EXTRACT_PAGE") {
      sendResponse({
        title: document.title || location.hostname,
        url: location.href,
        text: extractCleanPolicyText(),
        policyLinks: detectPolicyLinks(),
      });
      return true;
    }

    if (message?.type === "PG_HIGHLIGHT_QUOTES") {
      const highlighted = highlightQuotes(message.quotes || []);
      sendResponse({ highlighted });
      return true;
    }
  });
})();
