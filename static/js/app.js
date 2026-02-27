/* ═══════════════════════════════════════════════════════════════════
   Digital Identity Intelligence Engine — Frontend Controller
   ═══════════════════════════════════════════════════════════════════ */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

// ── Scan pipeline steps for progress display ────────────────────────
const STEPS = [
    { id: "fetch", label: "🌐 Fetching OSINT data" },
    { id: "extract", label: "🔍 Extracting identifiers" },
    { id: "nlp", label: "🧠 NLP analysis" },
    { id: "correlate", label: "🔗 Correlating identities" },
    { id: "breach", label: "💀 Checking breach databases" },
    { id: "risk", label: "📊 Calculating risk" },
    { id: "graph", label: "🕸️ Building graph" },
];

const PLATFORM_ICONS = {
    GitHub: "🐙", Reddit: "🤖", Pastebin: "📋",
    Instagram: "📷", BreachDB: "💀", Forum: "💬",
};

// ═══════════════════════════════════════════════════════════════════
// Form submission
// ═══════════════════════════════════════════════════════════════════
$("#scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const query = $("#query-input").value.trim();
    const queryType = $("#query-type").value;
    if (!query) return;

    // Disable form
    const btn = $("#scan-btn");
    btn.disabled = true;
    btn.querySelector(".btn__text").textContent = "Scanning...";
    btn.querySelector(".btn__loader").hidden = false;
    $("#results-area").hidden = true;
    $("#progress-area").hidden = false;

    // Start progress animation
    const progress = animateProgress();

    try {
        const res = await fetch("/api/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ query, query_type: queryType }),
        });

        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        progress.finish();
        renderResults(data);
    } catch (err) {
        progress.error(err.message);
    } finally {
        btn.disabled = false;
        btn.querySelector(".btn__text").textContent = "Scan";
        btn.querySelector(".btn__loader").hidden = true;
    }
});

// ═══════════════════════════════════════════════════════════════════
// Progress animation
// ═══════════════════════════════════════════════════════════════════
function animateProgress() {
    const chipsEl = $("#progress-chips");
    const fillEl = $("#progress-fill");
    chipsEl.innerHTML = STEPS.map(
        (s) => `<span class="chip" data-step="${s.id}">${s.label}</span>`
    ).join("");

    let idx = 0;
    const interval = setInterval(() => {
        if (idx >= STEPS.length) return clearInterval(interval);
        const chips = chipsEl.querySelectorAll(".chip");
        if (idx > 0) chips[idx - 1]?.classList.replace("chip--active", "chip--done");
        chips[idx]?.classList.add("chip--active");
        fillEl.style.width = `${((idx + 1) / STEPS.length) * 100}%`;
        idx++;
    }, 600);

    return {
        finish() {
            clearInterval(interval);
            fillEl.style.width = "100%";
            chipsEl.querySelectorAll(".chip").forEach((c) => {
                c.classList.remove("chip--active");
                c.classList.add("chip--done");
            });
        },
        error(msg) {
            clearInterval(interval);
            const last = chipsEl.querySelector(".chip--active");
            if (last) { last.classList.remove("chip--active"); last.classList.add("chip--error"); last.textContent += ` — ${msg}`; }
        },
    };
}

// ═══════════════════════════════════════════════════════════════════
// Render all results
// ═══════════════════════════════════════════════════════════════════
function renderResults(data) {
    $("#results-area").hidden = false;

    renderScore(data.risk);
    renderSummary(data);
    renderPlatforms(data.platforms);
    renderHeatmap(data.risk.breakdown);
    renderBreakdown(data.risk.breakdown);
    renderTimeline(data);
    renderCorrelations(data.correlation);
    renderSensitive(data.sensitive);
    renderRecommendations(data.risk.recommendations);
    renderGraph(data.graph_url);
    renderAudit(data.risk.audit_summary);

    // Scroll to results
    $("#results-area").scrollIntoView({ behavior: "smooth", block: "start" });
}

// ── Score ring ──────────────────────────────────────────────────────
function renderScore(risk) {
    const score = risk.total_score;
    const circumference = 2 * Math.PI * 52; // r=52
    const offset = circumference - (score / 100) * circumference;
    const arc = $("#score-arc");
    arc.style.strokeDashoffset = offset;

    const colors = { LOW: "#66BB6A", MODERATE: "#FFA726", HIGH: "#EF5350", CRITICAL: "#FF1744" };
    arc.style.stroke = colors[risk.level] || "#6C63FF";

    // Animate counter
    let current = 0;
    const target = Math.round(score);
    const step = Math.max(1, Math.floor(target / 40));
    const counter = setInterval(() => {
        current = Math.min(current + step, target);
        $("#score-value").textContent = current;
        if (current >= target) clearInterval(counter);
    }, 30);

    const levelEl = $("#score-level");
    levelEl.textContent = risk.level;
    levelEl.style.color = colors[risk.level] || "#fff";
    $("#score-meta").textContent = `${risk.breakdown.length} risk factors analyzed`;
}

// ── Summary stats ───────────────────────────────────────────────────
function renderSummary(data) {
    const platforms = Object.values(data.platforms).filter((p) => p.ok).length;
    const totalPlatforms = Object.keys(data.platforms).length;
    const ext = data.extraction;

    const stats = [
        { value: platforms + "/" + totalPlatforms, label: "Platforms Found" },
        { value: ext.total_identifiers, label: "Identifiers" },
        { value: ext.emails.length, label: "Emails Exposed" },
        { value: ext.phones.length, label: "Phone Numbers" },
        { value: ext.api_keys.length, label: "API Keys Found" },
        { value: data.correlation.cross_platform, label: "Cross-Platform Links" },
        { value: data.sensitive.total_findings, label: "Sensitive Findings" },
        { value: data.duration_seconds + "s", label: "Scan Duration" },
    ];

    $("#stat-grid").innerHTML = stats
        .map((s) => `<div class="stat-item fade-in"><div class="stat-item__value">${s.value}</div><div class="stat-item__label">${s.label}</div></div>`)
        .join("");
}

// ── Platforms ────────────────────────────────────────────────────────
function renderPlatforms(platforms) {
    const grid = $("#platform-grid");
    grid.innerHTML = Object.entries(platforms)
        .map(([name, p]) => {
            const icon = PLATFORM_ICONS[name] || "🌐";
            const statusClass = p.ok ? "plat-card__status--ok" : "plat-card__status--err";
            const details = [];
            if (p.username) details.push(`@${p.username}`);
            if (p.emails?.length) details.push(`${p.emails.length} emails`);
            if (p.extra?.breaches_found) details.push(`${p.extra.breaches_found} breaches`);
            if (p.extra?.public_repos !== undefined) details.push(`${p.extra.public_repos} repos`);

            return `
        <div class="plat-card fade-in">
          <div class="plat-card__status ${statusClass}"></div>
          <div class="plat-card__head">
            <span class="plat-card__icon">${icon}</span>
            <span class="plat-card__name">${name}</span>
          </div>
          ${details.map((d) => `<div class="plat-card__detail">${d}</div>`).join("")}
          ${p.bio ? `<div class="plat-card__bio">${escapeHtml(p.bio)}</div>` : ""}
          ${p.error ? `<div class="plat-card__detail" style="color:var(--red)">${escapeHtml(p.error)}</div>` : ""}
        </div>`;
        })
        .join("");
}

// ── Risk Heatmap ────────────────────────────────────────────────────
function renderHeatmap(breakdown) {
    const heatmap = $("#heatmap");
    heatmap.innerHTML = breakdown
        .map((b) => {
            const pct = b.weight > 0 ? (b.weighted_score / b.weight) * 100 : 0;
            let level = "low";
            if (pct >= 75) level = "crit";
            else if (pct >= 50) level = "high";
            else if (pct >= 25) level = "med";

            return `
        <div class="heatmap__cell heatmap--${level} fade-in" title="${b.explanation || b.details}">
          <div class="heatmap__cell-label">${b.factor}</div>
          <div class="heatmap__cell-value">${b.weighted_score.toFixed(1)}<span style="font-size:.6rem;opacity:.6">/${b.weight}</span></div>
        </div>`;
        })
        .join("");
}

// ── Risk Breakdown table ────────────────────────────────────────────
function renderBreakdown(breakdown) {
    const colors = { LOW: "var(--green)", MODERATE: "var(--orange)", HIGH: "var(--red)", CRITICAL: "#FF1744" };

    let html = `<table><thead><tr><th>Factor</th><th>Score</th><th>Bar</th><th>Details</th></tr></thead><tbody>`;
    for (const b of breakdown) {
        const pct = b.weight > 0 ? (b.weighted_score / b.weight) * 100 : 0;
        let color = "var(--green)";
        if (pct >= 75) color = "#FF1744";
        else if (pct >= 50) color = "var(--red)";
        else if (pct >= 25) color = "var(--orange)";

        html += `
      <tr>
        <td style="font-weight:600">${b.factor}</td>
        <td>${b.weighted_score.toFixed(1)}/${b.weight}</td>
        <td class="bar-cell"><div class="bar"><div class="bar__fill" style="width:${pct}%;background:${color}"></div></div></td>
        <td style="font-size:.72rem;color:var(--text-dim)">${b.details}</td>
      </tr>`;
    }
    html += `</tbody></table>`;
    $("#breakdown-table").innerHTML = html;
}

// ── Exposure Timeline ───────────────────────────────────────────────
function renderTimeline(data) {
    const items = [];

    // Add breach entries
    const breachPlatform = data.platforms.BreachDB;
    if (breachPlatform?.ok && breachPlatform.extra?.breaches) {
        for (const b of breachPlatform.extra.breaches) {
            items.push({
                date: b.breach_date || "Unknown",
                title: `💀 ${b.breach_name}`,
                desc: `${b.records_exposed} records — ${b.data_types.join(", ")}`,
                type: "breach",
                severity: b.severity,
            });
        }
    }

    // Add platform discovery
    for (const [name, p] of Object.entries(data.platforms)) {
        if (p.ok && name !== "BreachDB") {
            items.push({
                date: "Current",
                title: `${PLATFORM_ICONS[name] || "🌐"} Active on ${name}`,
                desc: p.username ? `@${p.username}` : "Profile found",
                type: "platform",
            });
        }
    }

    // Sort: breaches by date, then platforms
    items.sort((a, b) => {
        if (a.date === "Current" && b.date !== "Current") return 1;
        if (b.date === "Current" && a.date !== "Current") return -1;
        return a.date.localeCompare(b.date);
    });

    const timeline = $("#timeline");
    if (items.length === 0) {
        timeline.innerHTML = `<p style="color:var(--text-dim);font-size:.85rem">No timeline events to display.</p>`;
        return;
    }

    timeline.innerHTML = items
        .map((item) => `
      <div class="timeline__item fade-in">
        <div class="timeline__dot timeline__dot--${item.type}"></div>
        <div class="timeline__date">${item.date}</div>
        <div class="timeline__title">${item.title}</div>
        <div class="timeline__desc">${item.desc}</div>
      </div>`)
        .join("");
}

// ── Correlations ────────────────────────────────────────────────────
function renderCorrelations(correlation) {
    // Stats
    const infoHtml = [
        { val: correlation.total_correlations, lbl: "Total Links" },
        { val: correlation.cross_platform, lbl: "Cross-Platform" },
        { val: (correlation.identity_confidence * 100).toFixed(0) + "%", lbl: "Identity Confidence" },
        { val: (correlation.overlap_score * 100).toFixed(0) + "%", lbl: "Platform Overlap" },
    ]
        .map((s) => `<div class="corr-stat"><div class="corr-stat__val">${s.val}</div><div class="corr-stat__lbl">${s.lbl}</div></div>`)
        .join("");
    $("#correlation-info").innerHTML = infoHtml;

    // List
    const list = $("#correlation-list");
    if (!correlation.correlations?.length) {
        list.innerHTML = `<p style="color:var(--text-dim);font-size:.85rem">No correlations found.</p>`;
        return;
    }

    list.innerHTML = correlation.correlations
        .slice(0, 20)
        .map((c) => `
      <div class="corr-item fade-in">
        <span class="corr-item__method corr-item__method--${c.method}">${c.method}</span>
        <span class="corr-item__value">${escapeHtml(c.value)}</span>
        <span class="corr-item__confidence" style="color:${c.confidence >= 0.7 ? 'var(--green)' : c.confidence >= 0.4 ? 'var(--orange)' : 'var(--red)'}">${(c.confidence * 100).toFixed(0)}%</span>
        <span class="corr-item__platforms">${c.platforms.join(" · ")}</span>
      </div>`)
        .join("");
}

// ── Sensitive data ──────────────────────────────────────────────────
function renderSensitive(sensitive) {
    const el = $("#sensitive-findings");
    if (!sensitive.findings?.length) {
        el.innerHTML = `<p style="color:var(--text-dim);font-size:.85rem">No sensitive data detected. ✅</p>`;
        return;
    }

    el.innerHTML = sensitive.findings
        .slice(0, 15)
        .map((f) => `
      <div class="finding fade-in">
        <span class="finding__sev finding__sev--${f.severity}">${f.severity}</span>
        <span class="finding__type">${f.category}</span>
        <span class="finding__val">${escapeHtml(f.value || f.match || "—")}</span>
      </div>`)
        .join("");
}

// ── Recommendations ─────────────────────────────────────────────────
function renderRecommendations(recs) {
    const list = $("#recs-list");
    list.innerHTML = recs.map((r) => `<li class="fade-in">${r}</li>`).join("");
}

// ── Graph ────────────────────────────────────────────────────────────
function renderGraph(url) {
    if (url) {
        $("#graph-iframe").src = url;
    }
}

// ── Audit report ────────────────────────────────────────────────────
function renderAudit(summary) {
    const el = $("#audit-report");
    el.textContent = summary || "No audit report available.";
}

// ── Utilities ───────────────────────────────────────────────────────
function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
