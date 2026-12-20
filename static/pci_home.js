(() => {
  const SNIPPETS = {
    claude: `claude mcp add --transport http edgescope https://edge-compliance-node.org/mcp`,
    cursor: JSON.stringify({
      mcpServers: {
        edgescope: { url: "https://edge-compliance-node.org/mcp" }
      }
    }, null, 2),
    desktop: JSON.stringify({
      mcpServers: {
        edgescope: {
          command: "npx",
          args: ["-y", "mcp-remote", "https://edge-compliance-node.org/mcp"]
        }
      }
    }, null, 2),
    curl: `curl -sS https://edge-compliance-node.org/mcp \\
  -H "Content-Type: application/json" \\
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"esc_pci_audit","arguments":{"demo":true}}}'`
  };

  const mcpCode = document.getElementById("mcp-code");
  let activeMcpTab = "claude";
  function setMcpTab(key) {
    activeMcpTab = key;
    if (mcpCode) mcpCode.textContent = SNIPPETS[key];
    document.querySelectorAll(".mcp-tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === key));
  }
  document.querySelectorAll(".mcp-tab-btn").forEach(b => b.addEventListener("click", () => setMcpTab(b.dataset.tab)));
  setMcpTab("claude");

  const copyMcpBtn = document.getElementById("mcp-copy");
  if (copyMcpBtn) {
    copyMcpBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(SNIPPETS[activeMcpTab]);
        copyMcpBtn.textContent = "Copied";
        setTimeout(() => { copyMcpBtn.textContent = "Copy snippet"; }, 1600);
      } catch (_) {}
    });
  }

  const form = document.getElementById("pci-form");
  const urlInput = document.getElementById("pci-url");
  const submitBtn = document.getElementById("pci-submit");
  const statusEl = document.getElementById("pci-status");
  const resultBox = document.getElementById("pci-result");
  const banner = document.getElementById("pci-banner");
  const verdictEl = document.getElementById("pci-verdict");
  const statsEl = document.getElementById("pci-stats");
  const findingsEl = document.getElementById("pci-findings");
  const verifyStatus = document.getElementById("pci-verify-status");

  let lastData = null;

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  function setOutTab(name) {
    document.querySelectorAll(".out-tab-btn").forEach(b => b.classList.toggle("active", b.dataset.out === name));
    document.querySelectorAll(".out-pane").forEach(p => { p.hidden = p.id !== ("pane-" + name); });
  }
  document.querySelectorAll(".out-tab-btn").forEach(b => b.addEventListener("click", () => setOutTab(b.dataset.out)));

  function renderAudit(data) {
    lastData = data;
    banner.className = "verdict-banner v-" + (data.verdict || "ACTION_REQUIRED");
    const label = data.verdict === "PASS_BASELINE" ? "PASS BASELINE" : data.verdict === "ACTION_REQUIRED" ? "ACTION REQUIRED" : "CRITICAL GAPS";
    verdictEl.textContent = (data.is_synthetic_demo ? "[SYNTHETIC DEMO] " : "") + "PCI 4.0.1 STATUS: " + label;
    statsEl.textContent = `Readiness Score: ${data.pci_readiness_score}/100 · Scripts: ${data.requirement_6_4_3.total_external_scripts} · Ruleset v${data.ruleset_version}`;

    findingsEl.replaceChildren();
    if (data.findings && data.findings.length) {
      for (const f of data.findings) {
        const row = el("div", "", "finding-item");
        row.append(
          el("div", `[Req ${f.requirement}] ${f.detail}`),
          el("span", `${f.code} (-${f.penalty})`, "finding-code sev-" + f.severity)
        );
        findingsEl.append(row);
      }
    } else {
      const row = el("div", "", "finding-item");
      row.append(el("div", "All baseline PCI DSS 4.0.1 static script and HTTP security header checks passed."), el("span", "pass_baseline", "finding-code sev-ok"));
      findingsEl.append(row);
    }

    // Pane 1: 6.4.3 Scripts table
    const tbody = document.getElementById("scripts-tbody");
    tbody.replaceChildren();
    const scripts = data.requirement_6_4_3.scripts || [];
    if (!scripts.length) {
      const tr = el("tr");
      const td = el("td", "No external <script src> tags detected on this page.");
      td.colSpan = 4;
      tr.append(td);
      tbody.append(tr);
    } else {
      for (const s of scripts) {
        const tr = el("tr");
        const statusCls = s.sri_status === "tag_manager_high_risk" ? "tag-block"
          : s.sri_status === "missing_sri_recommended" ? "tag-review"
          : "tag-allow";
        const badge = el("span", s.sri_status.replaceAll("_", " "), "preset-tag " + statusCls);
        const tdStatus = el("td");
        tdStatus.append(badge);
        tr.append(
          el("td", s.url, "mono-cell"),
          el("td", `${s.origin_type.replaceAll("_", " ")} (${s.category.replaceAll("_", " ")})`),
          tdStatus,
          el("td", s.sri_guidance || (s.computed_sha384 ? s.computed_sha384 : "First-party"))
        );
        tbody.append(tr);
      }
    }

    // Pane 2: 11.6.1 Headers + TLS
    const hbody = document.getElementById("headers-tbody");
    hbody.replaceChildren();
    const sec = data.requirement_11_6_1.security_headers || {};
    for (const [k, v] of Object.entries(sec)) {
      const tr = el("tr");
      tr.append(el("td", k, "mono-cell"), el("td", v ? v : "(missing)", v ? "" : "missing-val"));
      hbody.append(tr);
    }
    document.getElementById("header-fp").textContent =
      `Header SHA-256 Fingerprint: ${data.requirement_11_6_1.header_fingerprint_sha256} · TLS: ${data.requirement_11_6_1.tls?.status || "unknown"} (${data.requirement_11_6_1.tls?.tls_version || "n/a"})`;

    // Pane 3: CSP & SRI Fix
    const rem = data.remedies || {};
    document.getElementById("fix-csp").textContent =
      `Content-Security-Policy: ${rem.recommended_csp}\nReporting-Endpoints: ${rem.reporting_endpoints_header}`;
    const sriList = rem.sri_snippets || [];
    document.getElementById("fix-sri").textContent = sriList.length
      ? sriList.map(x => x.html_tag).join("\n")
      : "// No non-rolling third-party scripts require static SRI tags (rolling payment SDKs like js.stripe.com are intentionally excluded so checkouts never break).";

    // Pane 4: Cloudflare Worker
    document.getElementById("fix-worker").textContent = rem.cloudflare_worker_js || "";

    // Pane 5: Signed QSA Receipt
    const rcpt = data.signed_receipt || {};
    document.getElementById("receipt-meta").textContent =
      `Receipt ID: ${rcpt.receipt_id} · Mode: ${rcpt.mode} · Key ID: ${rcpt.kid} · Issued: ${rcpt.issued_at_utc}`;
    document.getElementById("receipt-json").textContent = JSON.stringify(rcpt, null, 2);
    verifyStatus.textContent = "";

    setOutTab("scripts");
    resultBox.hidden = false;
  }

  async function runAudit(payload) {
    submitBtn.disabled = true;
    statusEl.textContent = payload.demo
      ? "Loading synthetic tampered checkout demo..."
      : "Auditing HTML scripts, computing live SHA-384 SRI hashes, and fingerprinting HTTP security headers...";
    try {
      const r = await fetch("/api/public/pci-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : (j.detail?.message || "Audit failed."));
      renderAudit(j.data);
      statusEl.textContent = "Audit complete.";
    } catch (err) {
      statusEl.textContent = err.message || "Request failed.";
    } finally {
      submitBtn.disabled = false;
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const u = urlInput.value.trim();
    if (!u) return;
    runAudit({ url: u });
  });

  document.querySelectorAll(".preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      if (btn.dataset.preset === "clean") {
        urlInput.value = "https://edge-compliance-node.org/";
        runAudit({ url: "https://edge-compliance-node.org/" });
      } else if (btn.dataset.preset === "tampered") {
        urlInput.value = "https://checkout.demo-merchant.example/pay";
        runAudit({ demo: true });
      }
    });
  });

  document.getElementById("pci-verify-sig").addEventListener("click", async () => {
    if (!lastData?.signed_receipt) return;
    verifyStatus.textContent = "Verifying...";
    try {
      const r = await fetch("/v1/receipts/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ receipt: lastData.signed_receipt }),
      });
      const j = await r.json();
      verifyStatus.textContent = j.data?.valid && j.data?.issuer_key_pinned
        ? "Signature Verified (Ed25519 Issuer Key Pinned)"
        : ("Invalid: " + (j.data?.reason || "failed"));
    } catch (_) {
      verifyStatus.textContent = "Verification failed";
    }
  });

  function downloadFile(content, filename, mime) {
    const url = URL.createObjectURL(new Blob([content], { type: mime }));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2500);
  }

  document.getElementById("pci-dl-csv").addEventListener("click", () => {
    if (!lastData?.remedies?.csv_643_inventory) return;
    downloadFile(lastData.remedies.csv_643_inventory, `edgescope-pci-643-${lastData.page_host}.csv`, "text/csv");
  });

  document.getElementById("pci-dl-json").addEventListener("click", () => {
    if (!lastData) return;
    downloadFile(JSON.stringify(lastData, null, 2) + "\n", `edgescope-qsa-pack-${lastData.signed_receipt?.receipt_id || "audit"}.json`, "application/json");
  });

  document.getElementById("pci-print").addEventListener("click", () => { window.print(); });

  const params = new URLSearchParams(window.location.search);
  const preUrl = params.get("url");
  if (preUrl) {
    urlInput.value = preUrl;
    runAudit({ url: preUrl });
  }
})();
