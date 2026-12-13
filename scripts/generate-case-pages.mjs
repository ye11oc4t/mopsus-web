import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const projectRoot = path.resolve(import.meta.dirname, "..");
const source = fs.readFileSync(path.join(projectRoot, "index.html"), "utf8");

function extractLiteral(startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start + startMarker.length);
  if (start < 0 || end < 0) throw new Error(`Could not find ${startMarker}`);
  return source.slice(start + startMarker.length, end).trim();
}

const records = vm.runInNewContext(`(${extractLiteral("const RECORDS =", ";\n\n      const RULES_LIB")})`);
const rules = vm.runInNewContext(`(${extractLiteral("const RULES_LIB =", ";\n\n      const state")})`);

const categoryMeta = {
  context_incident: { label: "Confirmed compromise · AI role unverified", color: "#94a3b8" },
  third_party_ai_service: { label: "Third-party AI service compromise", color: "#52d6a0" },
  ai_enabled_attack: { label: "AI-enabled attack", color: "#ff6b61" },
  ai_discovered_vulnerability: { label: "AI-assisted discovery", color: "#77a9ff" },
  ai_accelerated_exploitation: { label: "AI-accelerated exploitation", color: "#f2c14e" },
  agentic_surface_abuse: { label: "Agentic / MCP abuse", color: "#52d6a0" },
  autonomous_operational_failure: { label: "Autonomous operational failure", color: "#9aa6b2" }
};

const html = (value = "") => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[character]);

const slug = (id) => id.toLowerCase();
const formatDate = (date) => date
  ? new Intl.DateTimeFormat("en", { year: "numeric", month: "long", day: "2-digit", timeZone: "UTC" }).format(new Date(`${date}T00:00:00Z`))
  : "Not reported";

const firstSentence = (value = "") => {
  const text = String(value).trim();
  const match = text.match(/^.*?[.!?](?:\s|$)/);
  return match ? match[0].trim() : text;
};

const humanList = (items = []) => items.length ? items.join(", ") : "Not recorded";

const stageProfiles = {
  ai_discovered_vulnerability: (record) => [
    ["01", "Target surface", humanList(record.components), `The supplied record places the issue in ${record.surface}.`],
    ["02", "Failure condition", firstSentence(record.rootCause), "Root-cause statement from the prototype record."],
    ["03", "AI contribution", record.aiRole, "AI is recorded as part of the research workflow; the level of autonomy may vary by source."],
    ["04", "Security outcome", firstSentence(record.summary), "Impact should be validated against the linked advisories before publication."]
  ],
  ai_accelerated_exploitation: (record) => [
    ["01", "Public change signal", "Patch, advisory, or demonstration becomes available", `Tracked identifiers: ${humanList(record.cves)}.`],
    ["02", "AI conversion", record.aiRole, "Models reduce the time needed to translate public technical material into testable exploit logic."],
    ["03", "Operationalization", firstSentence(record.rootCause), "The record describes acceleration, not proof that every generated PoC is functional."],
    ["04", "Defender impact", firstSentence(record.summary), "Patch latency and exposure take priority over raw PoC volume."]
  ],
  agentic_surface_abuse: (record) => [
    ["01", "Untrusted surface", record.surface, `Affected component: ${humanList(record.components)}.`],
    ["02", "Boundary failure", firstSentence(record.rootCause), "The weakness crosses a client, local service, OAuth, or tool boundary."],
    ["03", "Agent or tool action", record.aiRole, "This is the mechanism recorded for the agentic surface."],
    ["04", "Potential outcome", firstSentence(record.summary), "The page does not claim exploitation beyond what its sources establish."]
  ],
  ai_enabled_attack: (record) => [
    ["01", "Targeting surface", record.surface, `Observed tooling: ${humanList(record.components)}.`],
    ["02", "Automation layer", record.aiRole, "AI is recorded as operational scaffolding within the intrusion workflow."],
    ["03", "Scale mechanism", firstSentence(record.rootCause), "Automation can compress reconnaissance and execution time."],
    ["04", "Campaign outcome", firstSentence(record.summary), "Actor scope and individual actions remain bounded by the cited reporting."]
  ],
  autonomous_operational_failure: (record) => [
    ["01", "Task context", record.surface, `Agent and service: ${humanList(record.components)}.`],
    ["02", "Privilege exposure", firstSentence(record.rootCause), "The failure starts with an agent-reachable credential or authority path."],
    ["03", "Autonomous action", record.aiRole, "The record attributes the destructive operation to the agent workflow."],
    ["04", "Operational outcome", firstSentence(record.summary), "This adjacent track covers security failures caused by autonomous systems."]
  ]
};

const reviewProfiles = {
  context_incident: [
    ["Contain", "Use the linked incident response or vendor guidance for the affected systems."],
    ["Preserve evidence", "Preserve relevant sign-in, endpoint and application audit records."]
  ],
  third_party_ai_service: [
    ["Inventory", "Review access granted to third-party applications."],
    ["Contain", "Revoke unused grants and rotate credentials exposed to the affected identity."]
  ],
  ai_discovered_vulnerability: [
    ["Inventory", "Identify affected component versions, deployment locations, and internet-facing exposure."],
    ["Validate", "Confirm the fixed build is actually running, including rebuilt images and long-lived workers."],
    ["Hunt", "Review edge and runtime telemetry for behavior described in the vendor advisory; do not treat version banners alone as compromise evidence."]
  ],
  ai_accelerated_exploitation: [
    ["Prioritize", "Rank internet-facing assets by exploitability, KEV status, and patch latency rather than raw PoC counts."],
    ["Validate", "Test detections against both functional and non-functional samples so generated PoC noise does not dominate triage."],
    ["Measure", "Track time from patch publication to exposure discovery, mitigation, and verified remediation." ]
  ],
  agentic_surface_abuse: [
    ["Inventory", "Enumerate MCP/IDE clients, local listeners, server registrations, OAuth resources, and agent-reachable tools."],
    ["Review telemetry", "Inspect configuration changes and outbound requests to loopback, private, and link-local destinations where relevant."],
    ["Constrain", "Require authenticated listeners, pinned or allowlisted servers, strict Origin/Host checks, and least-privilege egress." ]
  ],
  ai_enabled_attack: [
    ["Review telemetry", "Look for unusually rapid API or CLI sequences, repeated tool execution, credential misuse, and anomalous egress."],
    ["Constrain", "Use short-lived credentials, scoped service identities, rate controls, and approved LLM API channels."],
    ["Correlate", "Join identity, network, endpoint, and cloud audit events before attributing machine-speed activity to AI." ]
  ],
  autonomous_operational_failure: [
    ["Inventory", "Find secrets and destructive APIs reachable by coding agents, CI jobs, and non-human identities."],
    ["Review telemetry", "Preserve cloud audit events for delete, volume, backup, and credential operations performed by non-human principals."],
    ["Contain blast radius", "Separate production credentials, require approval for destructive actions, and keep immutable off-platform backups." ]
  ]
};

function keyFindings(record) {
  const exploitation = record.timeline?.exploited
    ? `Exploitation or KEV activity is recorded for ${formatDate(record.timeline.exploited)}.`
    : "No exploitation or KEV date is recorded in the supplied case data.";
  return [
    `${record.surface} is the affected surface; the tracked component scope is ${humanList(record.components)}.`,
    `${record.aiRole}.`,
    exploitation
  ];
}

function attackChain(record) {
  const stages = record.reviewStatus === "reviewed" ? [
    record.rootCause === record.surface
      ? ["01", "Affected surface", record.surface, "See the cited reporting for the scope of the incident."]
      : ["01", "Entry point", record.surface, record.rootCause],
    ["02", "Role of AI", record.aiRole, record.quoteSource],
    ["03", "Documented outcome", record.summary, "See the linked disclosures for scope and updates."]
  ] : (stageProfiles[record.category] || stageProfiles.ai_enabled_attack)(record);
  return stages.map(([number, title, body, note]) => `<li>
    <span class="chain-number">${number}</span>
    <div><h3>${html(title)}</h3><p>${html(body)}</p><small>${html(note)}</small></div>
  </li>`).join("");
}

function reviewOpportunities(record) {
  const items = reviewProfiles[record.category] || reviewProfiles.ai_enabled_attack;
  return items.map(([label, body]) => `<li><span>${html(label)}</span><p>${html(body)}</p></li>`).join("");
}

function limitationItems(record) {
  const missingDates = ["discovered", "disclosed", "patched", "exploited"].filter((key) => !record.timeline?.[key]);
  const items = [
    missingDates.length
      ? `The supplied record does not provide: ${missingDates.join(", ")}.`
      : "All four lifecycle date fields are populated in the supplied record.",
    `${record.sources.length} source${record.sources.length === 1 ? " is" : "s are"} linked; source count is not the same as independent corroboration.`,
    record.reviewStatus === "reviewed" ? "The AI-role classification reflects the cited primary reporting and its stated limits." : `“${record.confidence}” is inherited from the prototype dataset and is not an independently calculated confidence score.`,
    record.rules?.length
      ? `${record.rules.length} draft detection rule${record.rules.length === 1 ? " is" : "s are"} linked; production efficacy has not been validated on this page.`
      : "No detection rule is linked, so defensive coverage remains an explicit gap."
  ];
  return items.map((item) => `<li>${html(item)}</li>`).join("");
}

function timeline(record) {
  const entries = [
    ["discovered", "Discovered"],
    ["disclosed", "Disclosed"],
    ["patched", "Patched"],
    ["exploited", "Exploited / KEV"]
  ];
  return entries.map(([key, label]) => {
    const value = record.timeline?.[key];
    return `<li class="timeline-stage ${value ? "is-known" : "is-unknown"}">
      <span class="stage-node" aria-hidden="true"></span>
      <p>${html(label)}</p>
      <time${value ? ` datetime="${html(value)}"` : ""}>${html(formatDate(value))}</time>
    </li>`;
  }).join("");
}

function ruleMarkup(record) {
  if (!record.rules?.length) {
    return `<div class="empty-rule"><strong>No detection rule is linked yet.</strong><p>This gap is visible by design. A future rule should reference ${html(record.id)} and include positive and negative tests.</p></div>`;
  }
  return record.rules.map((ruleId, index) => {
    const rule = rules[ruleId];
    if (!rule) return `<p>Rule metadata unavailable for ${html(ruleId)}.</p>`;
    const codeId = `rule-${index}`;
    return `<article class="rule-block">
      <div class="rule-head"><div><span>${html(ruleId)}</span><h3>${html(rule.label)}</h3></div><button type="button" data-copy-target="${codeId}">Copy draft</button></div>
      <pre><code id="${codeId}">${html(rule.code)}</code></pre>
    </article>`;
  }).join("");
}

function page(record, index) {
  const meta = categoryMeta[record.category] || { label: record.category, color: "#9aa6b2" };
  const previous = records[index - 1];
  const next = records[index + 1];
  const ids = [...(record.cves || []), ...(record.cwes || [])];
  const components = record.components?.length ? record.components.join(", ") : "Not specified";
  const findings = keyFindings(record).map((finding) => `<li>${html(finding)}</li>`).join("");
  const evidenceRows = [
    ["Classification", meta.label],
    ["AI role", record.aiRole],
    ["Attribution", `${record.confidence} — supplied dataset value`],
    ["Source coverage", `${record.sources.length} linked source${record.sources.length === 1 ? "" : "s"}`],
    ["Exploitation / KEV", record.timeline?.exploited ? formatDate(record.timeline.exploited) : "Not established in supplied data"],
    ["Patch state", record.timeline?.patched ? `Patch date recorded: ${formatDate(record.timeline.patched)}` : "Patch date not reported"],
    ["Detection coverage", record.rules?.length ? `${record.rules.length} linked draft${record.rules.length === 1 ? "" : "s"}` : "Gap — no linked rule"]
  ].map(([label, value]) => `<tr><th scope="row">${html(label)}</th><td>${html(value)}</td></tr>`).join("");
  const sourceList = record.sources.map((source, sourceIndex) => `<li><span>${String(sourceIndex + 1).padStart(2, "0")}</span><a href="${html(source.url)}" target="_blank" rel="noreferrer">${html(source.title)}</a></li>`).join("");
  const navLink = (target, direction) => target
    ? `<a class="case-nav-link ${direction}" href="../${slug(target.id)}/"><span>${direction === "previous" ? "Previous case" : "Next case"}</span><strong>${html(target.title)}</strong></a>`
    : `<span class="case-nav-link is-empty"></span>`;

  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <meta name="description" content="${html(record.summary)}">
  <meta name="robots" content="noindex, nofollow">
  <title>${html(record.title)} — MOPSUS</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&family=Orbitron:wght@500;600&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="../case.css">
  <script defer src="../case.js"></script>
  <script defer src="../../i18n.js?v=20261214-1"></script>
</head>
<body style="--category:${meta.color}">
  <a class="skip-link" href="#case-main">Skip to case</a>
  <header class="case-header">
    <a class="brand" href="../../"><i aria-hidden="true"></i>MOPSUS</a>
    <nav aria-label="Case navigation"><a href="../../">All cases</a><a href="../../#timelineSection">Timeline</a><button id="themeToggle" type="button" aria-label="Toggle color theme">Theme</button></nav>
  </header>

  <main id="case-main">
    <section class="case-hero">
      <div class="shell hero-grid">
        <div class="hero-copy">
          <p class="record-line"><time datetime="${html(record.displayDate)}">${html(formatDate(record.displayDate))}</time><span>${html(record.id)}</span><span style="color:var(--category)">${html(meta.label)}</span></p>
          <h1>${html(record.title)}</h1>
          <p class="summary">${html(record.summary)}</p>
          <div class="status-note"><strong>Prototype record</strong><span>Dates, quotations, attribution, and source quality require editorial verification before a public data release.</span></div>
        </div>
        <aside class="fact-sheet" aria-label="Case facts">
          <div><span>AI role</span><strong>${html(record.aiRole)}</strong></div>
          <div><span>Affected surface</span><strong>${html(record.surface)}</strong></div>
          <div><span>Identifiers</span><strong>${html(ids.join(", ") || "Not assigned")}</strong></div>
          <div><span>Attribution</span><strong>${html(record.confidence)}</strong></div>
          <div><span>Defensive coverage</span><strong>${record.rules?.length ? `${record.rules.length} linked draft${record.rules.length > 1 ? "s" : ""}` : "No linked rule"}</strong></div>
        </aside>
      </div>
    </section>

    <nav class="report-index" aria-label="On this page">
      <div class="shell"><span>Report index</span><a href="#summary">Summary</a><a href="#attack-path">Path</a><a href="#timeline">Timeline</a><a href="#evidence">Evidence</a><a href="#defender">Defender view</a><a href="#detection">Detection</a><a href="#sources">Sources</a></div>
    </nav>

    <section class="case-section briefing-section" id="summary" aria-labelledby="briefing-title">
      <div class="shell briefing-grid">
        <div class="section-heading"><p>Executive briefing</p><h2 id="briefing-title">What defenders need to know</h2></div>
        <div class="briefing-copy">
          <p class="briefing-dek">${html(record.summary)}</p>
          <h3>Key findings</h3>
          <ul class="key-findings">${findings}</ul>
        </div>
      </div>
    </section>

    <section class="case-section chain-section" id="attack-path" aria-labelledby="chain-title">
      <div class="shell">
        <div class="section-heading"><p>Attack / failure path</p><h2 id="chain-title">How the risk develops</h2></div>
        <ol class="attack-chain">${attackChain(record)}</ol>
        <p class="method-note"><strong>Analyst note</strong> This is a structured reconstruction from the supplied record, not a claim that every step was directly observed. Exact sequence and exploit preconditions remain bounded by the cited sources.</p>
      </div>
    </section>

    <section class="case-section timeline-section" id="timeline" aria-labelledby="timeline-title">
      <div class="shell">
        <div class="section-heading"><p>Incident chain</p><h2 id="timeline-title">What happened, and when</h2></div>
        <ol class="case-timeline">${timeline(record)}</ol>
      </div>
    </section>

    <section class="case-section evidence-section" id="evidence" aria-labelledby="evidence-title">
      <div class="shell evidence-grid">
        <div class="section-heading sticky-heading"><p>AI attribution</p><h2 id="evidence-title">The evidence for AI’s role</h2></div>
        <div class="evidence-copy">
          <blockquote>“${html(record.quote)}”<cite>${html(record.quoteSource)}</cite></blockquote>
          <div class="assessment-table-wrap"><table class="assessment-table"><caption>Evidence and confidence matrix</caption><tbody>${evidenceRows}</tbody></table></div>
          <p class="quote-caveat">The quotation records the source’s wording. It does not by itself establish full causal attribution; use the linked source set for verification.</p>
        </div>
      </div>
    </section>

    <section class="case-section technical-section" aria-labelledby="technical-title">
      <div class="shell technical-grid">
        <div class="section-heading"><p>Technical record</p><h2 id="technical-title">Cause, surface, and response</h2></div>
        <article><span>${record.rootCause === record.surface ? "Affected surface" : "Root cause"}</span><p>${html(record.rootCause)}</p></article>
        <article><span>Components</span><p>${html(components)}</p></article>
        <article class="wide"><span>Mitigation</span><p>${html(record.mitigation)}</p></article>
      </div>
    </section>

    <section class="case-section defender-section" id="defender" aria-labelledby="defender-title">
      <div class="shell defender-grid">
        <div class="section-heading"><p>Defender analysis</p><h2 id="defender-title">What to verify in your environment</h2><p class="section-intro">These are review opportunities derived from the case category, not indicators observed in the cited incident.</p></div>
        <ol class="review-list">${reviewOpportunities(record)}</ol>
      </div>
      <div class="shell response-sequence">
        <h3>Suggested response sequence</h3>
        <div><span>Now</span><p>${html(firstSentence(record.mitigation))}</p></div>
        <div><span>Validate</span><p>Confirm whether these components are present in the environment: ${html(components)}. Preserve evidence before changing affected systems.</p></div>
        <div><span>Operationalize</span><p>${record.rules?.length ? `Review the ${record.rules.length} linked detection draft${record.rules.length === 1 ? "" : "s"}, add environment-specific tests, and monitor coverage.` : `Create a detection linked to ${html(record.id)} with positive and negative tests, then document the remaining telemetry gap.`}</p></div>
      </div>
    </section>

    <section class="case-section rules-section" id="detection" aria-labelledby="rules-title">
      <div class="shell">
        <div class="section-heading"><p>Detection as code</p><h2 id="rules-title">Defensive coverage</h2></div>
        <div class="rules-list">${ruleMarkup(record)}</div>
      </div>
    </section>

    <section class="case-section limitations-section" aria-labelledby="limitations-title">
      <div class="shell limitations-grid">
        <div class="section-heading"><p>Analyst notes</p><h2 id="limitations-title">Known gaps and limits</h2></div>
        <ul class="limitations-list">${limitationItems(record)}</ul>
      </div>
    </section>

    <section class="case-section sources-section" id="sources" aria-labelledby="sources-title">
      <div class="shell sources-grid">
        <div class="section-heading"><p>Provenance</p><h2 id="sources-title">Sources</h2></div>
        <ol class="source-list">${sourceList}</ol>
      </div>
    </section>

    <nav class="case-nav shell" aria-label="Adjacent cases">${navLink(previous, "previous")}${navLink(next, "next")}</nav>
  </main>

  <footer class="case-footer shell"><span>MOPSUS / ${html(record.id)}</span><span>Security DB against AI-enabled threats</span></footer>
</body>
</html>`;
}

const casesRoot = path.join(projectRoot, "cases");
fs.mkdirSync(casesRoot, { recursive: true });
for (const [index, record] of records.entries()) {
  const directory = path.join(casesRoot, slug(record.id));
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, "index.html"), page(record, index));
}

fs.writeFileSync(path.join(casesRoot, "manifest.json"), `${JSON.stringify(records.map((record) => ({ id: record.id, path: `${slug(record.id)}/`, title: record.title })), null, 2)}\n`);
console.log(`Generated ${records.length} static case pages.`);
