// Red Pill ATT&CK matrix: shared renderer for matrix.html and entity.html.
// Data: attack.json (MITRE ATT&CK Enterprise matrix + techniques of each active group) built by scripts/fetch.py.
"use strict";
const RA = (() => {
  const { t, esc, escU } = RP;
  let cache = null;
  const load = () => cache || (cache = fetch("attack.json", { cache: "no-store" }).then(r => { if (!r.ok) throw new Error("attack.json " + r.status); return r.json(); }));
  const parentOf = id => id.split(".")[0];
  const NAV = "https://mitre-attack.github.io/attack-navigator/#layerURL=";
  const BASE = new URL(".", location.href).href;

  // Score techniques for a set of groups. weights: {groupKey: weight}. Returns Map id -> {w, groups:[key]}.
  function score(A, weights) {
    const S = new Map();
    for (const [g, w] of Object.entries(weights)) {
      const G = A.groups[g]; if (!G || !w) continue;
      for (const id of G.techniques) { const s = S.get(id) || { w: 0, groups: [] }; s.w += w; s.groups.push(g); S.set(id, s); }
    }
    return S;
  }

  // Render the matrix. opts: {all: show unused techniques too, q: text filter, onPick(id), selected}
  function render(el, A, S, opts = {}) {
    const max = Math.max(1, ...[...S.values()].map(s => s.w));
    const q = (opts.q || "").trim().toLowerCase();
    const match = id => !q || id.toLowerCase().includes(q) || (A.techniques[id]?.name || "").toLowerCase().includes(q);
    const subs = {};
    for (const id of Object.keys(A.techniques)) if (id.includes(".")) (subs[parentOf(id)] = subs[parentOf(id)] || []).push(id);
    const heat = w => w ? `background:rgba(229,72,77,${(.18 + .72 * w / max).toFixed(2)})` : "";
    const cols = A.tactics.map(tc => {
      const parents = Object.keys(A.techniques).filter(id => !id.includes(".") && (A.techniques[id].tactics || []).includes(tc.short));
      const rows = [];
      for (const p of parents) {
        const usedSubs = (subs[p] || []).filter(s => S.has(s) && (A.techniques[s].tactics || []).includes(tc.short));
        const ps = S.get(p), used = ps || usedSubs.length;
        if (!used && !opts.all) continue;
        if (!(match(p) || usedSubs.some(match))) continue;
        const w = Math.max(ps?.w || 0, ...usedSubs.map(s => S.get(s).w));
        rows.push({ p, ps, usedSubs, w });
      }
      rows.sort((a, b) => b.w - a.w || A.techniques[a.p].name.localeCompare(A.techniques[b.p].name));
      const usedN = rows.filter(r => r.w).length;
      if (!rows.length && !opts.all) return "";  // compact view: only tactics with something in them
      return `<div class="acol"><div class="ahead" title="${esc(tc.id)}"><a href="${escU(tc.url)}" target="_blank" rel="noopener">${esc(tc.name)}</a><span>${usedN}${opts.all ? "/" + parents.length : ""}</span></div>` +
        (rows.map(({ p, ps, usedSubs, w }) => `<div class="acell${w ? " on" : ""}${opts.selected === p ? " sel" : ""}" data-tid="${p}" style="${ps ? heat(ps.w) : ""}" title="${esc(p)} ${esc(A.techniques[p].name)}${ps ? " · " + ps.w : ""}">
          <span class="aid">${p}</span> ${esc(A.techniques[p].name)}${ps && max > 1 ? ` <b>${fmtW(ps.w)}</b>` : ""}
          ${usedSubs.length ? `<div class="asubs">${usedSubs.map(s => `<div class="asub${opts.selected === s ? " sel" : ""}" data-tid="${s}" style="${heat(S.get(s).w)}" title="${esc(s)} ${esc(A.techniques[s].name)} · ${S.get(s).w}"><span class="aid">.${s.split(".")[1]}</span> ${esc(A.techniques[s].name)}${max > 1 ? ` <b>${fmtW(S.get(s).w)}</b>` : ""}</div>`).join("")}</div>` : ""}</div>`).join("") ||
          `<div class="aempty">–</div>`) + `</div>`;
    });
    const shown = cols.filter(Boolean);
    el.innerHTML = shown.length ? `<div class="amx" style="grid-template-columns:repeat(${shown.length},minmax(150px,1fr))">${shown.join("")}</div>`
      : `<p class="muted small">${esc(t("Nothing in the current window."))}</p>`;
    el.onclick = e => { const c = e.target.closest("[data-tid]"); if (c && !e.target.closest("a")) { e.stopPropagation(); opts.onPick && opts.onPick(c.dataset.tid); } };
  }
  const fmtW = w => Number.isInteger(w) ? w : w.toFixed(1);

  // Mitigations that cover the most (weighted) techniques in S.
  function mitigations(A, S, n = 12) {
    const M = new Map();
    for (const [id, s] of S) for (const m of A.techniques[id]?.m || []) { const x = M.get(m) || { id: m, w: 0, techs: [] }; x.w += s.w; x.techs.push(id); M.set(m, x); }
    return [...M.values()].sort((a, b) => b.w - a.w || b.techs.length - a.techs.length).slice(0, n).map(x => ({ ...x, ...A.mitigations[x.id] }));
  }

  // ATT&CK Navigator layer (v4.5) for the current selection.
  function layer(A, S, name, desc) {
    const max = Math.max(1, ...[...S.values()].map(s => s.w));
    return {
      name, versions: { attack: String(A.version || "").split(".")[0], navigator: "5.1.0", layer: "4.5" }, domain: "enterprise-attack", description: desc,
      techniques: [...S].map(([id, s]) => ({ techniqueID: id, score: +s.w.toFixed(2), comment: s.groups.map(g => A.groups[g]?.name || g).join(", "), enabled: true, showSubtechniques: !id.includes(".") })),
      gradient: { colors: ["#fde2e2", "#e5484d"], minValue: 0, maxValue: +max.toFixed(2) }, sorting: 3, selectTechniquesAcrossTactics: true,
      metadata: [{ name: "generated", value: A.generated }, { name: "source", value: "Red Pill (MITRE ATT&CK data)" }],
    };
  }
  function download(obj, file) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: "application/json" }));
    a.download = file; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  // Navigator can open a layer by URL only for the layers published with the site.
  const navUrl = path => NAV + encodeURIComponent(BASE + path);
  const navGroup = key => navUrl("api/attack/" + RP.slug(key) + ".json");

  // Detail of one technique for a side panel.
  function detail(A, S, id) {
    const T = A.techniques[id]; if (!T) return "";
    const s = S.get(id), p = id.includes(".") ? parentOf(id) : null;
    const gs = (s?.groups || []).map(g => ({ g, G: A.groups[g] })).sort((a, b) => (b.G?.victims || 0) - (a.G?.victims || 0));
    const subsUsed = Object.keys(A.techniques).filter(x => x.startsWith(id + ".") && S.has(x));
    return `<div class="small muted">${esc(id)}${p ? ` · ${esc(t("sub-technique of"))} <a href="#" data-pick="${p}">${esc(p)} ${esc(A.techniques[p]?.name || "")}</a>` : ""}</div>
      <h2>${esc(T.name)}</h2>
      <div class="small">${(T.tactics || []).map(x => esc((A.tactics.find(tc => tc.short === x) || {}).name || x)).join(" · ")} · <a href="${escU(T.url)}" target="_blank" rel="noopener">attack.mitre.org</a></div>
      <h4>${esc(t("Used by"))} · ${gs.length}</h4>
      ${gs.length ? gs.map(({ g, G }) => `<a class="ent" href="${RP.entityUrl("intrusion-set--" + RP.slug(g))}"><i style="color:${RP.TYPES["intrusion-set"].color}">◆</i>${esc(G?.name || g)} <b>${G?.victims ?? ""}</b></a>${(G?.src?.[id] || []).length ? `<span class="small muted"> ${(G.src[id]).map(i => G.refs[i]).filter(Boolean).map(r => `<a href="${escU(r.url)}" target="_blank" rel="noopener">${esc(r.name)}</a>`).join(", ")}</span>` : ""}`).join("") : `<p class="muted small">${esc(t("No group in the current selection uses it directly."))}</p>`}
      ${subsUsed.length ? `<h4>${esc(t("Sub-techniques used"))}</h4>${subsUsed.map(x => `<div><a href="#" data-pick="${x}">${esc(x)}</a> ${esc(A.techniques[x].name)} <span class="muted small">${S.get(x).groups.length}</span></div>`).join("")}` : ""}
      ${T.m?.length ? `<h4>${esc(t("Mitigations"))}</h4>${T.m.map(m => `<div class="small"><a href="${escU(A.mitigations[m]?.url)}" target="_blank" rel="noopener">${esc(m)}</a> ${esc(A.mitigations[m]?.name || "")}</div>`).join("")}` : ""}`;
  }

  return { load, score, render, mitigations, layer, download, navUrl, navGroup, detail, parentOf };
})();
