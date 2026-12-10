// Red Pill knowledge graph: shared helpers for graph.html and entity.html.
// Data: graph.json (STIX 2.1-style nodes and relationships, 30-day victims) built by scripts/fetch.py.
"use strict";
const RP = (() => {
  const LANG = localStorage.getItem("rp_lang") || ((navigator.language || "").toLowerCase().startsWith("it") ? "it" : "en");
  const LOC = LANG === "it" ? "it-IT" : "en-GB";
  const IT = {
    "Knowledge graph": "Grafo delle relazioni", "Dashboard": "Dashboard", "Heatmap": "Mappa di calore", "About & sources": "Info e fonti",
    "Groups": "Gruppi", "Malware & tools": "Malware e tool", "CVEs": "CVE", "Sectors": "Settori", "Countries": "Paesi",
    "Ransomware group": "Gruppo ransomware", "Malware": "Malware", "Tool": "Tool", "Vulnerability": "Vulnerabilità", "Sector": "Settore", "Country": "Paese",
    "uses": "usa", "exploits": "sfrutta", "targets": "colpisce", "used by": "usato da", "exploited by": "sfruttata da", "targeted by": "colpito da",
    "Search a group, CVE, malware, sector or country…": "Cerca un gruppo, CVE, malware, settore o paese…",
    "Top groups": "Gruppi principali", "All groups": "Tutti i gruppi", "Min. victims per link": "Min. vittime per collegamento", "Reset view": "Reimposta vista",
    "Open entity page →": "Apri la scheda →", "Click a node to see its relationships. Double-click to open its page. Drag to move, scroll or use + / − to zoom.": "Clicca un nodo per vederne le relazioni. Doppio clic per aprire la scheda. Trascina per spostare, scorri o usa + / − per lo zoom.",
    "Victims (30d)": "Vittime (30g)", "This week": "Questa settimana", "Previous week": "Settimana precedente", "First seen": "Prima vista", "Last seen": "Ultima vista",
    "Relationships": "Relazioni", "Timeline": "Cronologia", "Victims": "Vittime", "Techniques (MITRE ATT&CK)": "Tecniche (MITRE ATT&CK)", "Techniques (ATT&CK)": "Tecniche (ATT&CK)", "Sources": "Fonti",
    "Techniques from MITRE ATT&CK and from public reports (agency advisories, vendor research) that print the technique ID; click a technique for its sources.": "Tecniche da MITRE ATT&CK e da report pubblici (advisory di agenzie, ricerche dei vendor) che riportano l'ID della tecnica; clicca una tecnica per vederne le fonti.", "IoCs": "IoC",
    "Related reports": "Report correlati", "Exploited CVEs": "CVE sfruttate", "Groups targeting this": "Gruppi che lo colpiscono", "Groups exploiting it": "Gruppi che la sfruttano",
    "Victims per day (30 days)": "Vittime al giorno (30 giorni)", "Events": "Eventi", "Date": "Data", "Victim": "Vittima", "Group": "Gruppo", "Reliability": "Attendibilità", "Seen by": "Visto da",
    "Not found in the current data.": "Non presente nei dati attuali.", "Loading…": "Caricamento…", "Error loading data: ": "Errore nel caricamento dei dati: ",
    "Verified": "Verificata", "Partially verified": "Parzialmente verificata", "Low reliability": "Poco attendibile",
    "Also known as": "Noto anche come", "Sources": "Fonti", "Evidence": "Evidenze", "Nothing in the current window.": "Niente nel periodo attuale.",
    "Claim": "Rivendicazione", "KEV added": "Aggiunta al KEV", "Public exploit or PoC": "Exploit o PoC pubblico", "Report": "Report", "Takedown": "Takedown",
    "Techniques most used against it": "Tecniche più usate contro di esso", "by groups that target it": "dai gruppi che lo colpiscono", "groups": "gruppi",
    "CVEs to patch first here": "CVE da patchare per prime qui", "exploited by groups active against it": "sfruttate dai gruppi attivi contro di esso",
    "Masked names are shown exactly as the source publishes them and are never guessed.": "I nomi mascherati sono mostrati esattamente come li pubblica la fonte e non vengono mai indovinati.",
    "Each link shows the sources that support it. Targets links count victims in the last 30 days.": "Ogni collegamento mostra le fonti che lo supportano. I collegamenti “colpisce” contano le vittime degli ultimi 30 giorni.",
    "Download STIX 2.1 bundle": "Scarica il bundle STIX 2.1", "Show victims": "Mostra vittime", "more": "altri", "Open in graph": "Apri nel grafo",
    "Leak sites up": "Siti di leak attivi", "Takedowns": "Takedown", "Lineage": "Origini", "AI use reported": "Uso di AI segnalato",
    "No matching IoCs in today's feeds.": "Nessun IoC corrispondente nei feed di oggi.", "Exploits & PoCs": "Exploit e PoC", "Product": "Prodotto",
    "Group → uses → malware → exploits → CVE; group → targets → sector / country. Relationship types follow STIX 2.1.": "Gruppo → usa → malware → sfrutta → CVE; gruppo → colpisce → settore / paese. I tipi di relazione seguono STIX 2.1.",
    "Entities": "Entità", "group": "gruppo", "Victims of linked groups (30d)": "Vittime dei gruppi collegati (30g)", "Victims of linked groups per day (30 days)": "Vittime dei gruppi collegati al giorno (30 giorni)",
    "Techniques of the linked groups": "Tecniche dei gruppi collegati", "Claims by groups known to exploit this CVE. The claims do not say how each victim was breached.": "Rivendicazioni dei gruppi noti per sfruttare questa CVE. Le rivendicazioni non dicono come è stata violata ogni vittima.", "Updated ": "Aggiornato ", "Graph": "Grafo", "victims": "vittime", "Overview": "Panoramica",
    "ATT&CK matrix": "Matrice ATT&CK", "Score: number of groups": "Punteggio: numero di gruppi", "Score: victims (30d)": "Punteggio: vittime (30g)",
    "Show all techniques": "Mostra tutte le tecniche", "Filter techniques (ID or name)…": "Filtra tecniche (ID o nome)…", "less": "meno", "more": "di più",
    "All active groups": "Tutti i gruppi attivi", "all active groups": "tutti i gruppi attivi", "techniques": "tecniche", "that hit it in the last 30 days": "che lo hanno colpito negli ultimi 30 giorni",
    "Colour = victims (30d) of the groups that use the technique.": "Colore = vittime (30g) dei gruppi che usano la tecnica.", "Colour = number of groups that use the technique.": "Colore = numero di gruppi che usano la tecnica.",
    "Open in ATT&CK Navigator": "Apri in ATT&CK Navigator", "Download Navigator layer": "Scarica layer per Navigator", "Group page": "Scheda gruppo", "Sector page": "Scheda settore", "Country page": "Scheda paese",
    "Click a technique to see which groups use it and how to mitigate it.": "Clicca una tecnica per vedere quali gruppi la usano e come mitigarla.",
    "Mitigations that cover the most": "Mitigazioni che coprono di più", "Ranked by how much of the selection each mitigation addresses (same score as the matrix colour).": "Ordinate per quanta parte della selezione copre ogni mitigazione (stesso punteggio del colore della matrice).",
    "Coverage": "Copertura", "of": "di", "groups with victims have an ATT&CK profile": "gruppi con vittime hanno un profilo ATT&CK", "groups with victims have ATT&CK techniques (MITRE or public reports)": "gruppi con vittime hanno tecniche ATT&CK (MITRE o report pubblici)", "Without ATT&CK techniques": "Senza tecniche ATT&CK", "from public reports": "da report pubblici", "of the victims": "delle vittime", "Without an ATT&CK profile": "Senza profilo ATT&CK",
    "Techniques come from MITRE ATT&CK (Enterprise) for the ransomware groups and software it documents. Many newer groups have no ATT&CK entry yet: they are listed under Coverage and are not counted.": "Le tecniche vengono da MITRE ATT&CK (Enterprise) per i gruppi ransomware e i software che documenta. Molti gruppi recenti non hanno ancora una voce in ATT&CK: sono elencati sotto Copertura e non vengono contati.",
    "Used by": "Usata da", "No group in the current selection uses it directly.": "Nessun gruppo della selezione la usa direttamente.", "Sub-techniques used": "Sotto-tecniche usate", "Mitigations": "Mitigazioni",
    "sub-technique of": "sotto-tecnica di", "Full matrix": "Matrice completa", "colour = victims here": "colore = vittime qui",
    "Sources": "Fonti", "Every source is a separate connector. This page shows how each one did in the last update and over the last 7 days (28 updates). A source that fails never stops the others: the dashboard shows everything else.": "Ogni fonte è un connettore separato. Questa pagina mostra com'è andato ciascuno nell'ultimo aggiornamento e negli ultimi 7 giorni (28 aggiornamenti). Una fonte che non risponde non blocca le altre: il dashboard mostra tutto il resto.",
    "Filter sources…": "Filtra fonti…", "All statuses": "Tutti gli stati", "OK": "OK", "Error": "Errore", "No API key": "Senza chiave API", "Disabled": "Disattivata",
    "Source": "Fonte", "Status": "Stato", "Items": "Elementi", "Last success": "Ultimo successo", "Last 7 days": "Ultimi 7 giorni",
    "Add or switch off a source: see connectors.json and scripts/connectors/README.md in the repository.": "Per aggiungere o disattivare una fonte: vedi connectors.json e scripts/connectors/README.md nel repository.",
    "Vulnerabilities": "Vulnerabilità", "Exploits & PoCs": "Exploit e PoC", "Agencies & advisories": "Agenzie e advisory", "Phishing": "Phishing", "Data breaches": "Data breach",
    "Certificates": "Certificati", "Threat intel": "Threat intel", "News": "Notizie", "AI threats": "Minacce AI", "Enrichment (profiles)": "Arricchimento (profili)", "Other": "Altro", "Ransomware": "Ransomware",
    "Confidence": "Confidenza", "source": "fonte", "sources": "fonti", "Reliability (A-F)": "Affidabilità (A-F)",
  };
  const t = s => (LANG === "it" && IT[s]) || s;
  if (LANG === "it") document.documentElement.lang = "it";
  const $ = s => document.querySelector(s);
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safe = u => /^https?:\/\//i.test(u || "") ? u : "";
  const escU = u => esc(safe(u) || "#");  // links from feeds: only plain http(s) URLs
  const fmt = d => d ? new Date(d).toLocaleString(LOC, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "";
  const fmtDay = d => d ? new Date(d).toLocaleDateString(LOC, { day: "2-digit", month: "short", year: "numeric" }) : "";
  const slug = s => String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  const TYPES = {
    "intrusion-set": { label: "Ransomware group", plural: "Groups", color: "#e5484d", icon: "◆" },
    "malware": { label: "Malware", plural: "Malware & tools", color: "#a970ff", icon: "✱" },
    "tool": { label: "Tool", plural: "Malware & tools", color: "#c79bff", icon: "✱" },
    "vulnerability": { label: "Vulnerability", plural: "CVEs", color: "#f2933c", icon: "⚠" },
    "identity": { label: "Sector", plural: "Sectors", color: "#2bb5a6", icon: "▣" },
    "location": { label: "Country", plural: "Countries", color: "#4f8cff", icon: "●" },
  };
  const REV = { uses: "used by", exploits: "exploited by", targets: "targeted by" };
  const flagOf = c => c >= 75 ? ["OK", "Verified"] : c >= 50 ? ["MEDIUM", "Partially verified"] : ["CRITICAL", "Low reliability"];
  const flag = v => v.confidence == null ? "" : (() => { const [k, l] = flagOf(v.confidence); return `<span class="tag ${k}" title="${esc(t("Reliability"))} ${v.confidence}%">⚑ ${esc(t(l))}${v.verified ? (v.verified === "cert" ? " · CERT" : " · news") : ""} ${v.confidence}%</span>`; })();
  const conf = it => it.confidence == null ? "" : `<span class="tag ${flagOf(it.confidence)[0]}" title="${esc(t("Confidence"))} ${it.confidence}/100${it.admiralty ? " · Admiralty " + esc(it.admiralty) : ""}${it.sources_n ? " · " + it.sources_n + " " + esc(t(it.sources_n === 1 ? "source" : "sources")) : ""} · TLP:${esc((it.tlp || "clear").toUpperCase())}">${it.confidence}${it.admiralty ? " · " + esc(it.admiralty) : ""}</span>`;
  const entityUrl = id => "entity.html?id=" + encodeURIComponent(id);
  const srcLinks = list => (list || []).map(s => safe(s.url) ? `<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.name)}</a>` : esc(s.name)).join(", ");

  // ---- data ----
  async function load(withData) {
    const get = u => fetch(u, { cache: "no-store" }).then(r => { if (!r.ok) throw new Error(u + " " + r.status); return r.json(); });
    const [G, D] = await Promise.all([get("graph.json"), withData ? get("data.json").catch(() => null) : null]);
    const byId = new Map(G.nodes.map(n => [n.id, n]));
    const adj = new Map(G.nodes.map(n => [n.id, []]));
    for (const e of G.edges) {
      if (!byId.has(e.source) || !byId.has(e.target)) continue;
      adj.get(e.source).push({ e, other: e.target, dir: "out" });
      adj.get(e.target).push({ e, other: e.source, dir: "in" });
    }
    return { G, D, byId, adj };
  }
  // Resolve ?id=… or the legacy ?group=/cve=/sector=/country= forms to a node id.
  function resolve(M, params) {
    const id = params.get("id");
    if (id && M.byId.has(id)) return id;
    const tries = [["group", "intrusion-set"], ["malware", "malware"], ["tool", "tool"], ["sector", "identity"], ["country", "location"]];
    for (const [k, ty] of tries) if (params.get(k)) {
      const c = `${ty}--${slug(params.get(k))}`; if (M.byId.has(c)) return c;
      const n = M.G.nodes.find(n => n.type === ty && (n.key || "").toLowerCase() === params.get(k).toLowerCase()); if (n) return n.id;
    }
    if (params.get("cve")) { const c = "vulnerability--" + params.get("cve").toUpperCase(); if (M.byId.has(c)) return c; }
    return id || null;
  }

  // ---- force-directed graph on a canvas ----
  function Graph(canvas, opts = {}) {
    const ctx = canvas.getContext("2d");
    let nodes = [], links = [], W = 0, H = 0, dpr = 1, scale = 1, ox = 0, oy = 0, alpha = 1, raf = 0;
    let hover = null, selected = null, drag = null, pan = null, moved = false, lastTap = 0;
    const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
    const radius = n => n.type === "intrusion-set" ? 5 + Math.sqrt(n.victims || 1) * 1.8
      : n.type === "identity" || n.type === "location" ? 4 + Math.sqrt(n.victims || 1) * 0.9
      : n.type === "vulnerability" ? 5 + (n.epss || 0) * 6 + (n.kev ? 2 : 0) : 6;
    function resize() {
      const r = canvas.getBoundingClientRect(); dpr = window.devicePixelRatio || 1;
      W = r.width; H = r.height; canvas.width = W * dpr; canvas.height = H * dpr; draw();
    }
    function set(ns, ls, keep) {
      const old = new Map(nodes.map(n => [n.id, n]));
      nodes = ns.map(n => { const o = old.get(n.id); return Object.assign(o || { x: (Math.random() - .5) * 400, y: (Math.random() - .5) * 400, vx: 0, vy: 0 }, n, { r: radius(n) }); });
      const idx = new Map(nodes.map(n => [n.id, n]));
      links = ls.map(e => ({ e, s: idx.get(e.source), t: idx.get(e.target) })).filter(l => l.s && l.t);
      for (const n of nodes) n.deg = 0;
      for (const l of links) { l.s.deg++; l.t.deg++; }
      if (selected && !idx.has(selected.id)) selected = null;
      alpha = 1; for (let i = 0; i < (keep ? 60 : 220); i++) tick(); if (!keep) fit(); kick();
    }
    function tick() {
      const k = alpha, N = nodes.length;
      for (let i = 0; i < N; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < N; j++) {
          const b = nodes[j]; let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy || .01;
          if (d2 > 160000) continue;
          const f = (900 + (a.r + b.r) * 40) / d2 * k; dx *= f; dy *= f; a.vx -= dx; a.vy -= dy; b.vx += dx; b.vy += dy;
        }
      }
      for (const l of links) {
        const len = l.e.type === "targets" ? 120 : l.e.type === "uses" ? 70 : 90;
        let dx = l.t.x - l.s.x, dy = l.t.y - l.s.y; const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const s = l.e.type === "targets" ? .012 + Math.min(l.e.weight, 10) * .003 : .04;
        const f = (d - len) / d * s * k; dx *= f; dy *= f; l.s.vx += dx; l.s.vy += dy; l.t.vx -= dx; l.t.vy -= dy;
      }
      for (const n of nodes) {
        n.vx -= n.x * .004 * k; n.vy -= n.y * .004 * k;
        if (n === drag) { n.vx = n.vy = 0; continue; }
        n.vx *= .6; n.vy *= .6; n.x += n.vx; n.y += n.vy;
      }
      alpha = Math.max(alpha * .985, .001);
    }
    function kick() { if (!raf) loop(); }
    function loop() { raf = 0; if (alpha > .02 || drag) { tick(); raf = requestAnimationFrame(loop); } draw(); }
    function fit() {
      if (!nodes.length) return; let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
      for (const n of nodes) { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); }
      scale = Math.min(2, Math.max(.15, Math.min(W / (x1 - x0 + 80), H / (y1 - y0 + 80))));
      ox = W / 2 - (x0 + x1) / 2 * scale; oy = H / 2 - (y0 + y1) / 2 * scale; draw();
    }
    const neigh = n => { const s = new Set([n]); for (const l of links) { if (l.s === n) s.add(l.t); if (l.t === n) s.add(l.s); } return s; };
    function draw() {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
      ctx.translate(ox, oy); ctx.scale(scale, scale);
      const focus = hover || selected, N = focus ? neigh(focus) : null;
      const text = css("--text") || "#e8eaef", muted = css("--muted") || "#8d96a8", line = css("--line") || "#252a36";
      for (const l of links) {
        const on = !N || (N.has(l.s) && N.has(l.t) && (l.s === focus || l.t === focus));
        ctx.globalAlpha = on ? (l.e.type === "targets" ? .35 + Math.min(l.e.weight, 10) * .05 : .85) : .06;
        ctx.strokeStyle = l.e.type === "exploits" ? "#f2933c" : l.e.type === "uses" ? "#a970ff" : muted;
        ctx.lineWidth = (l.e.type === "targets" ? .6 + Math.min(l.e.weight, 12) * .25 : 1.4) / Math.max(scale, .5);
        ctx.setLineDash(l.e.type === "exploits" ? [5 / scale, 3 / scale] : []);
        ctx.beginPath(); ctx.moveTo(l.s.x, l.s.y); ctx.lineTo(l.t.x, l.t.y); ctx.stroke();
        if (on && N && scale > .6) { // relationship label on the focused node's links
          ctx.setLineDash([]); ctx.globalAlpha = .9; ctx.fillStyle = muted; ctx.font = `${10 / scale}px system-ui,sans-serif`; ctx.textAlign = "center";
          ctx.fillText(t(l.e.type) + (l.e.type === "targets" ? ` (${l.e.weight})` : ""), (l.s.x + l.t.x) / 2, (l.s.y + l.t.y) / 2 - 3 / scale);
        }
      }
      ctx.setLineDash([]);
      for (const n of nodes) {
        const on = !N || N.has(n); ctx.globalAlpha = on ? 1 : .12;
        ctx.fillStyle = TYPES[n.type]?.color || "#888"; ctx.beginPath();
        if (n.type === "vulnerability") { ctx.moveTo(n.x, n.y - n.r); ctx.lineTo(n.x + n.r, n.y + n.r * .8); ctx.lineTo(n.x - n.r, n.y + n.r * .8); ctx.closePath(); }
        else if (n.type === "identity") ctx.rect(n.x - n.r, n.y - n.r, n.r * 2, n.r * 2);
        else if (n.type === "intrusion-set") { ctx.moveTo(n.x, n.y - n.r * 1.2); ctx.lineTo(n.x + n.r * 1.2, n.y); ctx.lineTo(n.x, n.y + n.r * 1.2); ctx.lineTo(n.x - n.r * 1.2, n.y); ctx.closePath(); }
        else ctx.arc(n.x, n.y, n.r, 0, 7);
        ctx.fill();
        if (n === selected || n === hover) { ctx.lineWidth = 2 / scale; ctx.strokeStyle = text; ctx.stroke(); }
        const showLabel = (N && N.has(n)) || n.type === "intrusion-set" && (n.victims || 0) >= 3 || ((n.type === "identity" || n.type === "location") && (n.victims || 0) >= 15) || scale > 1.3 || (n.type === "vulnerability" && scale > .8);
        if (showLabel && on) {
          ctx.fillStyle = text; ctx.font = `${(n === focus ? 13 : 11) / scale}px system-ui,sans-serif`; ctx.textAlign = "center";
          ctx.fillText(n.name, n.x, n.y + n.r + 12 / scale);
        }
      }
      ctx.globalAlpha = 1;
    }
    const toWorld = (cx, cy) => [(cx - ox) / scale, (cy - oy) / scale];
    function pick(cx, cy) {
      const [x, y] = toWorld(cx, cy); let best = null, bd = 1e9;
      for (const n of nodes) { const d = (n.x - x) ** 2 + (n.y - y) ** 2, r = Math.max(n.r + 3, 10 / scale); if (d < r * r && d < bd) { bd = d; best = n; } }
      return best;
    }
    const pos = e => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    canvas.addEventListener("pointerdown", e => {
      canvas.setPointerCapture(e.pointerId); const [x, y] = pos(e); const n = pick(x, y); moved = false;
      if (n) { drag = n; alpha = Math.max(alpha, .3); kick(); } else pan = { x, y, ox, oy };
    });
    canvas.addEventListener("pointermove", e => {
      const [x, y] = pos(e);
      if (drag) { const [wx, wy] = toWorld(x, y); if (Math.abs(wx - drag.x) + Math.abs(wy - drag.y) > 2) moved = true; drag.x = wx; drag.y = wy; alpha = Math.max(alpha, .3); kick(); return; }
      if (pan) { if (Math.abs(x - pan.x) + Math.abs(y - pan.y) > 3) moved = true; ox = pan.ox + x - pan.x; oy = pan.oy + y - pan.y; draw(); return; }
      const n = pick(x, y); if (n !== hover) { hover = n; canvas.style.cursor = n ? "pointer" : "grab"; draw(); opts.onHover && opts.onHover(n, x, y); }
      else if (n && opts.onHover) opts.onHover(n, x, y);
    });
    canvas.addEventListener("pointerup", e => {
      const [x, y] = pos(e), n = drag;
      drag = null; pan = null;
      if (moved) return;
      const now = Date.now(), dbl = n && n === selected && now - lastTap < 350; lastTap = now;
      if (dbl && opts.onOpen) return opts.onOpen(n);
      selected = pick(x, y); draw(); opts.onSelect && opts.onSelect(selected);
    });
    canvas.addEventListener("pointerleave", () => { hover = null; draw(); opts.onHover && opts.onHover(null); });
    canvas.addEventListener("wheel", e => { e.preventDefault(); const [x, y] = pos(e); zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, x, y); }, { passive: false });
    function zoom(f, cx = W / 2, cy = H / 2) { const ns = Math.min(6, Math.max(.1, scale * f)); ox = cx - (cx - ox) * ns / scale; oy = cy - (cy - oy) * ns / scale; scale = ns; draw(); }
    function select(id, center = true) { selected = nodes.find(n => n.id === id) || null; if (selected && center) { ox = W / 2 - selected.x * scale; oy = H / 2 - selected.y * scale; } draw(); opts.onSelect && opts.onSelect(selected); }
    new ResizeObserver(resize).observe(canvas); resize();
    return { set, fit, zoom, select, redraw: draw };
  }

  // Neighbourhood of a node, `depth` hops, optionally limited per hop.
  function hood(M, id, depth = 1, minW = 1) {
    const keep = new Set([id]); let frontier = [id];
    for (let d = 0; d < depth; d++) {
      const next = [];
      for (const x of frontier) for (const { e, other } of M.adj.get(x) || []) {
        if (e.type === "targets" && e.weight < minW) continue;
        if (d > 0 && M.byId.get(other).type !== "intrusion-set" && M.byId.get(x).type !== "intrusion-set" && M.byId.get(x).type !== "malware") continue;
        if (!keep.has(other)) { keep.add(other); next.push(other); }
      }
      frontier = next;
    }
    const edges = M.G.edges.filter(e => keep.has(e.source) && keep.has(e.target) && (e.type !== "targets" || e.weight >= minW));
    return { nodes: M.G.nodes.filter(n => keep.has(n.id)), edges };
  }

  return { LANG, LOC, t, $, esc, safe, escU, fmt, fmtDay, slug, TYPES, REV, flag, flagOf, conf, entityUrl, srcLinks, load, resolve, Graph, hood };
})();
