import { STR } from "./i18n.js";

// ---------- tiny helpers (all rendering uses textContent: scan data is untrusted) ----------
let lang = localStorage.getItem("nx_lang") || "ar";
const t = (k) => (STR[lang] && STR[lang][k]) || k;
const SEV = ["critical", "high", "medium", "low", "info"];
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(2)) if (c !== null && c !== undefined && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const svgn = (tag, attrs, ...kids) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const c of kids) if (c != null) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
};
const ICON = {
  dashboard: "M4 4h6v7H4zM14 4h6v4h-6zM14 12h6v8h-6zM4 15h6v5H4z", projects: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  scopes: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4", assets: "M4 5h16v5H4zM4 14h16v5H4zM8 7.5h.01M8 16.5h.01", scans: "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 12l6-6M12 12h.01",
  "scan/new": "M12 5v14M5 12h14", vulns: "M12 3l10 18H2zM12 10v5M12 18h.01", topology: "M5 6h.01M19 6h.01M12 18h.01M5 6l7 12M19 6l-7 12M5 6h14",
  changes: "M7 4v16M7 4L3 8M7 4l4 4M17 20V4M17 20l-4-4M17 20l4-4", reports: "M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h7",
  users: "M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM3 20c0-3.5 3-5 6-5s6 1.5 6 5M17 11a2.5 2.5 0 1 0 0-5M21 19c0-2.5-1.5-4-4-4.5", audit: "M5 4h14v16H5zM9 9h6M9 13h6M9 17h3",
  settings: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2", lock: "M6 11h12v9H6zM8 11V8a4 4 0 0 1 8 0v3", ptools: "M14 6l4 4-9 9H5v-4zM13 7l4 4", pmodules: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z", pruns: "M5 4h14v16H5zM9 9l2 2 4-4M9 15h6", pprivilege: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 9v4M12 16h.01",
};
const icon = (k, cls) => svgn("svg", { viewBox: "0 0 24 24", class: cls || "" }, svgn("path", { d: ICON[k] || ICON.dashboard }));
const logo = () => svgn("svg", { viewBox: "0 0 40 40", class: "logo" },
  svgn("defs", {}, (() => { const g = svgn("linearGradient", { id: "lg", x1: "0", y1: "0", x2: "1", y2: "1" }); g.append(svgn("stop", { offset: "0", "stop-color": "#f7dc8d" }), svgn("stop", { offset: "1", "stop-color": "#b8862b" })); return g; })()),
  svgn("path", { d: "M20 3l15 6v10c0 9-6.5 15-15 18C11.500 34 5 28 5 19V9z", fill: "rgba(232,184,74,.08)", stroke: "url(#lg)", "stroke-width": "1.8" }),
  svgn("path", { d: "M13 26V14l14 12V14", fill: "none", stroke: "url(#lg)", "stroke-width": "2.6", "stroke-linecap": "round", "stroke-linejoin": "round" }),
  svgn("circle", { cx: "27", cy: "14", r: "2", fill: "#ff4560" }));
const brandBlock = () => h("div", { class: "brand" }, logo(), h("span", { class: "bt" }, h("b", {}, "NEXUS"), " RECON", h("small", {}, t("tagline"))));
const badge = (txt, cls) => h("span", { class: "badge b-" + (cls || txt) }, t(txt) === txt ? txt : t(txt));
const sev = (s) => badge(s, s);
const when = (s) => (s ? String(s).replace("T", " ").slice(0, 19) : "");

// ---------- API ----------
let token = sessionStorage.getItem("nx_token") || "";
let me = null;
async function api(method, path, body, raw) {
  const r = await fetch("/api/v1" + path, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401 && token && path !== "/auth/login") { logout(); throw new Error("session ended"); }
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (_) {}
    throw new Error(msg);
  }
  return raw ? r : r.json();
}
const GET = (p) => api("GET", p), POST = (p, b) => api("POST", p, b || {}), PATCH = (p, b) => api("PATCH", p, b), DEL = (p) => api("DELETE", p);

function logout() { token = ""; sessionStorage.removeItem("nx_token"); me = null; location.hash = "#/login"; render(); }
const can = (p) => me && me.permissions.includes(p);
let project = localStorage.getItem("nx_project") || "";
let projects = [];

// ---------- layout ----------
const NAV = [["dashboard", "dashboard"], ["projects", "projects"], ["scopes", "scopes"], ["assets", "assets"], ["scans", "scans"], ["newscan", "scan/new"],
  ["vulns", "vulns"], ["topology", "topology"], ["changes", "changes"], ["reports", "reports"], ["users", "users"], ["audit", "audit"], ["settings", "settings"],
  ["ptools", "ptools"], ["pmodules", "pmodules"], ["pruns", "pruns"], ["pprivilege", "pprivilege"]];
const root = document.getElementById("app");
function shell(route, content) {
  document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  const psel = h("select", { onchange: (e) => { project = e.target.value; localStorage.setItem("nx_project", project); render(); } },
    h("option", { value: "" }, "— " + t("project") + " —"), projects.map((p) => h("option", { value: p.id, selected: p.id === project }, p.name)));
  const active = (r) => (r === "scan/new" ? route === r : r === "scans" ? route === "scans" || (route.startsWith("scan/") && route !== "scan/new") : route.startsWith(r));
  return h("div", { class: "layout" },
    h("aside", { class: "side" }, brandBlock(),
      h("nav", { class: "nav" }, NAV.map(([k, r]) => h("a", { href: "#/" + r, class: active(r) ? "on" : "" }, icon(r), t(k)))),
      h("div", { class: "sidefoot" }, h("span", { class: "pulse" }), t("live"))),
    h("div", { class: "main" }, h("div", { class: "warnbanner" }, t("legal")),
      h("div", { class: "top" }, psel, h("span", { class: "sp" }), h("span", { class: "chip" }, me ? me.username + " · " + me.roles.join(",") : ""),
        h("button", { class: "lang", onclick: () => { lang = lang === "ar" ? "en" : "ar"; localStorage.setItem("nx_lang", lang); render(); } }, t("lang")),
        h("button", { class: "alt", onclick: async () => { try { await POST("/auth/logout"); } catch (_) {} logout(); } }, t("logout"))),
      h("div", { class: "page", id: "page" }, content)));
}
const head = (title, sub) => [h("h1", {}, title), sub ? h("div", { class: "sub" }, sub) : null];
const err = (e) => h("div", { class: "err" }, t("error") + ": " + (e.message || e));
function table(cols, rows, onclick) {
  if (!rows.length) return h("div", { class: "sub" }, t("none"));
  return h("table", {}, h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c.label)))),
    h("tbody", {}, rows.map((r) => h("tr", { class: onclick ? "click" : "", onclick: onclick ? () => onclick(r) : null }, cols.map((c) => h("td", {}, c.cell ? c.cell(r) : r[c.key] ?? ""))))));
}
const needProject = () => h("div", { class: "warn" }, t("noproject"));
function saveBlob(name, blob) {
  const a = h("a", { href: URL.createObjectURL(blob), download: name }); document.body.append(a); a.click(); a.remove();
}
const mono = (txt) => h("code", {}, txt);
function riskbar(n) {
  const i = h("i", {}); i.style.width = n + "%"; i.style.background = n >= 70 ? "var(--critical)" : n >= 40 ? "var(--medium)" : "var(--low)";
  return h("div", { class: "row" }, h("div", { class: "bar riskw" }, i), n);
}

// ---------- pages ----------
const pages = {};
const vulnCols = () => [{ label: t("severity"), cell: (r) => sev(r.severity) }, { label: t("asset"), cell: (r) => r.asset + (r.port ? ":" + r.port : "") }, { label: t("title"), key: "title" },
  { label: t("confidence"), key: "confidence" }, { label: t("verification"), cell: (r) => t(r.verification) }, { label: t("risk"), key: "risk_score" }, { label: t("status"), cell: (r) => badge(r.status, r.status) }];
const scanCols = () => [{ label: "ID", cell: (r) => mono(r.id.slice(0, 8)) }, { label: t("targets"), cell: (r) => r.targets.join(", ") }, { label: t("policy"), key: "policy" },
  { label: t("status"), cell: (r) => badge(r.status, r.status) }, { label: t("at"), cell: (r) => when(r.created_at) }, { label: t("findings"), cell: (r) => r.summary.findings ?? "" }];

pages.login = async () => {
  const box = h("div", { class: "card login" }); const msg = h("div", {});
  const u = h("input", { id: "u", autocomplete: "username" }), p = h("input", { id: "p", type: "password", autocomplete: "current-password" }), o = h("input", { id: "o", inputmode: "numeric" });
  const go = async () => {
    try {
      const r = await api("POST", "/auth/login", { username: u.value, password: p.value, totp: o.value || null });
      token = r.access_token; sessionStorage.setItem("nx_token", token); location.hash = "#/dashboard"; render();
    } catch (e) { msg.replaceChildren(err(e)); }
  };
  [u, p, o].forEach((i) => i.addEventListener("keydown", (e) => e.key === "Enter" && go()));
  box.append(h("h1", {}, t("login")), h("div", { class: "sub" }, t("tagline")), msg, h("label", {}, t("username")), u, h("label", {}, t("password")), p,
    h("label", {}, t("totp")), o, h("p", { class: "row" }, h("button", { onclick: go }, t("login")),
      h("button", { class: "lang", onclick: () => { lang = lang === "ar" ? "en" : "ar"; localStorage.setItem("nx_lang", lang); render(); } }, t("lang"))),
    h("div", { class: "sub" }, t("legal")));
  document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  const radar = h("div", { class: "radar" }, [[30, 38], [62, 22], [48, 66], [75, 58]].map(([x, y], n) => { const b = h("i", { class: "blip" }); b.style.left = x + "%"; b.style.top = y + "%"; b.style.animationDelay = n * 0.5 + "s"; return b; }));
  const hero = h("section", { class: "hero" }, brandBlock(), h("h2", {}, t("hero1"), h("br", {}), h("em", {}, t("hero2"))), h("p", {}, t("herosub")),
    h("div", { class: "tags" }, ["t1", "t2", "t3"].map((k) => h("span", { class: "chip" }, t(k)))), radar);
  return h("div", { class: "auth" }, hero, h("div", { class: "formside" }, box));
};

const SEVC = { critical: "#ff4560", high: "#ff8a3d", medium: "#f2c14e", low: "#37d69a", info: "#7b88a8" };
function donut(sv) {
  const tot = SEV.reduce((n, s) => n + (sv[s] || 0), 0); let acc = 0; const stops = [];
  for (const s of SEV) { const v = sv[s] || 0; if (!v) continue; const a0 = (acc / tot) * 360; acc += v; stops.push(`${SEVC[s]} ${a0}deg ${(acc / tot) * 360}deg`); }
  const e = h("div", { class: "donut" }, h("b", {}, tot, h("small", {}, t("openfindings"))));
  e.style.background = tot ? `conic-gradient(${stops.join(",")})` : "rgba(255,255,255,.08)";
  return e;
}
pages.dashboard = async () => {
  if (!project) return [head(t("dashboard")), needProject()];
  const d = await GET(`/projects/${project}/dashboard`); const max = Math.max(1, ...Object.values(d.severity));
  return [head(t("dashboard")),
    h("div", { class: "grid g4" }, [[t("totalassets"), d.assets_total], [t("activeassets"), d.assets_active], [t("gone2"), d.assets_disappeared], [t("openfindings"), d.open_findings]]
      .map(([l, n], k) => h("div", { class: "card" + (k === 3 ? " k-red" : "") }, icon(["assets", "scans", "changes", "vulns"][k], "ki"), h("div", { class: "stat" }, n, h("small", {}, l))))),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, t("severity")), h("div", { class: "sevwrap" }, donut(d.severity), h("div", { class: "list" }, SEV.map((s) => h("div", { class: "sevrow" }, h("span", { class: "lab" }, sev(s)),
        h("div", { class: "bar" }, (() => { const i = h("i", {}); i.style.width = (d.severity[s] / max) * 100 + "%"; i.style.background = `var(--${s})`; return i; })()), h("span", { class: "n" }, d.severity[s])))))),
      h("div", { class: "card" }, h("h2", {}, t("topassets")), table([{ label: t("address"), key: "address" }, { label: t("risk"), cell: (r) => riskbar(r.risk_score) }], d.top_assets, (r) => (location.hash = "#/asset/" + r.id)))),
    h("div", { class: "card" }, h("h2", {}, t("newest")), table(vulnCols(), d.newest_findings, (r) => (location.hash = "#/vuln/" + r.id))),
    h("div", { class: "card" }, h("h2", {}, t("recent")), table(scanCols(), d.recent_scans, (r) => (location.hash = "#/scan/" + r.id)))];
};

pages.projects = async () => {
  const list = await GET("/projects"); projects = list;
  const n = h("input", { id: "pn" }), d = h("input", { id: "pd" }), m = h("div", {});
  return [head(t("projects")), h("div", { class: "card" }, table([{ label: t("name"), key: "name" }, { label: t("description"), key: "description" }, { label: t("tenant"), key: "tenant" }],
    list, (r) => { project = r.id; localStorage.setItem("nx_project", project); location.hash = "#/dashboard"; })),
  can("scan.run") ? h("div", { class: "card" }, h("h2", {}, t("create")), m, h("label", {}, t("name")), n, h("label", {}, t("description")), d,
    h("p", {}, h("button", { onclick: async () => { try { const p = await POST("/projects", { name: n.value, description: d.value }); project = p.id; localStorage.setItem("nx_project", project); render(); } catch (e) { m.replaceChildren(err(e)); } } }, t("create")))) : null];
};

pages.scopes = async () => {
  if (!project) return [head(t("scopes")), needProject()];
  const list = await GET(`/projects/${project}/scopes`); const m = h("div", {});
  const inc = h("textarea", { id: "inc" }), exc = h("textarea", { id: "exc" }), nm = h("input", { id: "sn" }), ap = h("input", { type: "checkbox", id: "ap" }), jus = h("input", { id: "jus" });
  const act = (path) => async () => { try { await POST(path); render(); } catch (e) { m.replaceChildren(err(e)); } };
  const lines = (v) => v.split("\n").map((x) => x.trim()).filter(Boolean);
  return [head(t("scopes"), t("legal")), m, h("div", { class: "card" }, table([{ label: t("name"), key: "name" }, { label: t("include"), cell: (r) => r.include.join(", ") }, { label: t("exclude"), cell: (r) => r.exclude.join(", ") },
    { label: t("status"), cell: (r) => badge(r.status, r.status) }, { label: "", cell: (r) => h("span", { class: "row" },
      can("scope.approve") && r.status === "pending" ? h("button", { onclick: act(`/scopes/${r.id}/approve`) }, t("approve")) : null,
      can("scope.approve") && r.status === "approved" ? h("button", { class: "danger", onclick: act(`/scopes/${r.id}/revoke`) }, t("revoke")) : null) }], list)),
  can("scan.run") ? h("div", { class: "card" }, h("h2", {}, t("propose")), h("label", {}, t("name")), nm, h("label", {}, t("include")), inc, h("label", {}, t("exclude")), exc,
    h("label", {}, t("justification")), jus, h("label", {}, ap, " " + t("allowpublic")),
    h("p", {}, h("button", { onclick: async () => { try { await POST(`/projects/${project}/scopes`, { name: nm.value, include: lines(inc.value), exclude: lines(exc.value), allow_public: ap.checked, justification: jus.value }); render(); } catch (e) { m.replaceChildren(err(e)); } } }, t("propose")))) : null];
};

pages.assets = async () => {
  if (!project) return [head(t("assets")), needProject()];
  const list = await GET(`/projects/${project}/assets`);
  return [head(t("assets")), h("div", { class: "card" }, table([{ label: t("address"), key: "address" }, { label: t("hostnames"), cell: (r) => r.hostnames.join(", ") }, { label: t("vendor"), key: "vendor" },
    { label: t("status"), cell: (r) => badge(r.status === "active" ? "ok" : "stopped", r.status) }, { label: t("risk"), cell: (r) => riskbar(r.risk_score) }, { label: t("openfindings"), key: "open_findings" }, { label: t("lastseen"), cell: (r) => when(r.last_seen) }],
    list, (r) => (location.hash = "#/asset/" + r.id)))];
};

pages.asset = async (id) => {
  const [a, hist] = await Promise.all([GET(`/assets/${id}`), GET(`/assets/${id}/history`)]);
  return [head(a.address, a.hostnames.join(", ")), h("div", { class: "grid g4" }, [[t("risk"), a.risk_score], [t("services"), a.services.length], [t("findings"), a.findings.filter((f) => f.status === "open").length]]
    .map(([l, n]) => h("div", { class: "card" }, h("div", { class: "stat" }, n, h("small", {}, l))))),
  h("div", { class: "card" }, h("dl", { class: "kv" }, h("dt", {}, "MAC"), h("dd", {}, a.mac || "-"), h("dt", {}, t("vendor")), h("dd", {}, a.vendor || "-"), h("dt", {}, t("firstseen")), h("dd", {}, when(a.first_seen)), h("dt", {}, t("lastseen")), h("dd", {}, when(a.last_seen)))),
  h("div", { class: "card" }, h("h2", {}, t("services")), table([{ label: t("port"), key: "port" }, { label: t("service"), cell: (r) => r.name + (r.tls ? " (TLS)" : "") }, { label: t("product"), cell: (r) => (r.product + " " + r.version).trim() }, { label: t("confidence"), key: "confidence" }, { label: t("method"), key: "method" }], a.services)),
  a.certificates.length ? h("div", { class: "card" }, h("h2", {}, t("certs")), table([{ label: t("port"), key: "port" }, { label: "Subject", key: "subject" }, { label: "Issuer", key: "issuer" }, { label: "Expires", cell: (r) => when(r.not_after) + " (" + r.days_left + "d)" },
    { label: "TLS", cell: (r) => Object.entries(r.protocols).map(([k, v]) => k + ":" + v).join(" ") }], a.certificates)) : null,
  h("div", { class: "card" }, h("h2", {}, t("findings")), table(vulnCols(), a.findings, (r) => (location.hash = "#/vuln/" + r.id))),
  h("div", { class: "card" }, h("h2", {}, t("history")), table([{ label: t("at"), cell: (r) => when(r.at) }, { label: "Scan", cell: (r) => mono(r.scan_id.slice(0, 8)) }, { label: t("ports"), cell: (r) => r.open_ports.join(", ") }], hist))];
};

pages.scans = async () => {
  if (!project) return [head(t("scans")), needProject()];
  const list = await GET(`/scans?project_id=${project}`);
  return [head(t("scans")), can("scan.run") ? h("p", {}, h("a", { class: "btn", href: "#/scan/new" }, t("newscan"))) : null, h("div", { class: "card" }, table(scanCols(), list, (r) => (location.hash = "#/scan/" + r.id)))];
};

pages["scan/new"] = async () => {
  if (!project) return [head(t("newscan")), needProject()];
  const scopes = (await GET(`/projects/${project}/scopes`)).filter((s) => s.status === "approved"); const m = h("div", {});
  const sc = h("select", { id: "sc" }, scopes.map((s) => h("option", { value: s.id }, s.name + " [" + s.include.join(", ") + "]")));
  const tg = h("input", { id: "tg", placeholder: "192.168.1.0/24 lab.example.com" }), pol = h("select", { id: "pol" }, ["quick", "standard", "full", "stealth"].map((x) => h("option", { value: x, selected: x === "standard" }, x)));
  const pt = h("input", { id: "pt", placeholder: "22,80,8000-8100" }), ac = h("input", { type: "checkbox", id: "ac" }), cf = h("input", { type: "checkbox", id: "cf" });
  return [head(t("newscan"), t("legal")), scopes.length ? null : h("div", { class: "warn" }, t("scopes") + ": " + t("none")), m, h("div", { class: "card" },
    h("label", {}, t("scope")), sc, h("label", {}, t("targets")), tg, h("label", {}, t("policy")), pol, h("label", {}, t("ports")), pt,
    h("label", {}, ac, " " + t("active")), h("label", {}, cf, " " + t("confirm")),
    h("p", {}, h("button", { onclick: async () => {
      if (!cf.checked) return m.replaceChildren(err(t("confirm")));
      try { const s = await POST("/scans", { project_id: project, scope_id: sc.value, targets: tg.value.split(/[\s,]+/).filter(Boolean), policy: pol.value, ports: pt.value || null, active: ac.checked }); location.hash = "#/scan/" + s.id; }
      catch (e) { m.replaceChildren(err(e)); } } }, t("start"))))];
};

let poll = null;
pages.scan = async (id) => {
  const s = await GET(`/scans/${id}`);
  const body = [head("Scan " + id.slice(0, 8), s.targets.join(", ")),
    h("div", { class: "card" }, h("dl", { class: "kv" }, h("dt", {}, t("status")), h("dd", {}, badge(s.status, s.status)), h("dt", {}, t("policy")), h("dd", {}, s.policy),
      h("dt", {}, t("progress")), h("dd", {}, s.progress.hosts ? `${s.progress.done || 0}/${s.progress.alive || 0} alive of ${s.progress.hosts}` : "-",
        ["queued", "running"].includes(s.status) ? h("div", { class: "progress" }, (() => { const i = h("i", {}); i.style.width = s.progress.alive ? Math.min(100, ((s.progress.done || 0) / s.progress.alive) * 100) + "%" : "35%"; return i; })()) : null), h("dt", {}, t("digest")), h("dd", {}, mono(s.digest || "-")),
      s.error ? [h("dt", {}, t("error")), h("dd", {}, s.error)] : null,
      h("dt", {}, t("findings")), h("dd", {}, SEV.map((x) => (s.summary.findings_by_severity ? h("span", {}, sev(x), " " + s.summary.findings_by_severity[x] + "  ") : null)))),
      can("scan.run") && ["queued", "running"].includes(s.status) ? h("button", { class: "danger", onclick: async () => { await POST(`/scans/${id}/stop`); } }, t("stop")) : null),
    h("div", { class: "card" }, h("h2", {}, t("jobs")), table([{ label: t("address"), key: "address" }, { label: t("status"), key: "status" }, { label: "", key: "detail" }], s.jobs))];
  if (s.status === "completed") {
    const r = await GET(`/scans/${id}/results`);
    body.push(...r.assets.map((a) => h("div", { class: "card" }, h("h2", {}, h("a", { href: "#/asset/" + a.id }, a.address), " ", riskbar(a.risk_score)),
      table([{ label: t("port"), key: "port" }, { label: t("service"), cell: (x) => x.name + (x.tls ? " (TLS)" : "") }, { label: t("product"), cell: (x) => (x.product + " " + x.version).trim() }, { label: t("confidence"), key: "confidence" }], a.services))));
  }
  clearTimeout(poll);
  if (["queued", "running"].includes(s.status)) poll = setTimeout(() => location.hash === "#/scan/" + id && render(), 1500);
  return body;
};

pages.vulns = async () => {
  if (!project) return [head(t("vulns")), needProject()];
  const q = new URLSearchParams(location.hash.split("?")[1] || ""); const st = q.get("status") || "open", sv = q.get("severity") || "";
  const list = await GET(`/projects/${project}/vulnerabilities?status=${st}` + (sv ? `&severity=${sv}` : ""));
  const go = (k, v) => { if (v) q.set(k, v); else q.delete(k); location.hash = "#/vulns?" + q.toString(); };
  return [head(t("vulns")), h("div", { class: "row card" },
    h("select", { onchange: (e) => go("status", e.target.value) }, ["open", "resolved", "false_positive", "accepted", "all"].map((x) => h("option", { value: x, selected: x === st }, t(x)))),
    h("select", { onchange: (e) => go("severity", e.target.value) }, h("option", { value: "" }, t("all")), SEV.map((x) => h("option", { value: x, selected: x === sv }, t(x)))), h("span", { class: "chip" }, list.length)),
  h("div", { class: "card" }, table(vulnCols(), list, (r) => (location.hash = "#/vuln/" + r.id)))];
};

pages.vuln = async (id) => {
  const v = await GET(`/vulnerabilities/${id}`); const m = h("div", {}); const note = h("input", { value: v.review_note });
  const set = (status) => async () => { try { await PATCH(`/vulnerabilities/${id}`, { status, note: note.value }); render(); } catch (e) { m.replaceChildren(err(e)); } };
  return [head(v.title, v.asset + (v.port ? ":" + v.port : "")), m, h("div", { class: "card" }, h("div", { class: "row" }, sev(v.severity), badge(v.status, v.status), h("span", { class: "chip" }, t("confidence") + ": " + v.confidence),
    h("span", { class: "chip" }, t(v.verification)), h("span", { class: "chip" }, t("risk") + ": " + v.risk_score), h("span", { class: "chip" }, v.rule_id)), h("p", {}, v.description),
    h("h2", {}, t("remediation")), h("p", {}, v.remediation), v.retest ? [h("h2", {}, t("retest")), h("pre", {}, v.retest)] : null,
    v.refs.length ? [h("h2", {}, t("refs")), h("ul", {}, v.refs.map((r) => h("li", {}, /^https?:\/\//.test(r) ? h("a", { href: r, rel: "noopener noreferrer", target: "_blank" }, r) : r)))] : null),
  h("div", { class: "card" }, h("h2", {}, t("evidence")), v.evidence.length ? v.evidence.map((e) => h("div", {}, h("div", { class: "sub" }, `${e.kind} · ${e.source} · ${when(e.collected_at)} · scan ${e.scan_id.slice(0, 8)}`), h("pre", {}, e.data))) : t("none")),
  can("findings.review") ? h("div", { class: "card" }, h("h2", {}, t("review")), h("label", {}, t("note")), note,
    h("p", { class: "row" }, ["open", "false_positive", "accepted"].map((x) => h("button", { class: x === v.status ? "" : "alt", onclick: set(x) }, t(x))))) : null];
};

pages.topology = async () => {
  if (!project) return [head(t("topology")), needProject()];
  const g = await GET(`/projects/${project}/graph`);
  const cols = { domain: 0, asset: 1, service: 2, certificate: 3, finding: 3 }; const W = 980, colW = 235, rowH = 30;
  const byCol = {}; g.nodes.forEach((n) => (byCol[cols[n.type]] = byCol[cols[n.type]] || []).push(n));
  const pos = {}; let H = 120;
  Object.entries(byCol).forEach(([c, ns]) => { ns.sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label)); ns.forEach((n, i) => (pos[n.id] = { x: 30 + c * colW, y: 30 + i * rowH })); H = Math.max(H, 60 + ns.length * rowH); });
  const colr = { domain: "#a98bff", asset: "#e8b84a", service: "#36d6c4", certificate: "#f7dc8d", finding: "#ff4560" };
  const svg = svgn("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H, direction: "ltr" });
  g.edges.forEach((e) => { const a = pos[e.from], b = pos[e.to]; if (a && b) svg.append(svgn("line", { x1: a.x + 150, y1: a.y, x2: b.x, y2: b.y, class: "e" })); });
  g.nodes.forEach((n) => { const p = pos[n.id]; svg.append(svgn("circle", { cx: p.x + 6, cy: p.y, r: 6, fill: colr[n.type], class: "nd", color: colr[n.type] }), svgn("text", { x: p.x + 18, y: p.y + 4, "text-anchor": "start" }, (n.label || "").slice(0, 26) + (n.detail ? " " + n.detail.slice(0, 14) : ""))); });
  return [head(t("topology"), t("legendtxt")), h("div", { class: "card legend" }, Object.entries(colr).map(([k, c]) => { const s = h("span", {}, "◆ " + t(k === "asset" ? "asset_" : k === "service" ? "service_" : k)); s.style.color = c; return s; })), h("div", { class: "card svgbox" }, g.nodes.length ? svg : t("none"))];
};

pages.changes = async () => {
  if (!project) return [head(t("changes")), needProject()];
  const c = await GET(`/projects/${project}/changes`);
  if (!c.available) return [head(t("changes")), h("div", { class: "warn" }, t("needtwo"))];
  const d = c.diff;
  const list = (title, arr) => h("div", { class: "card" }, h("h2", {}, title + " (" + arr.length + ")"), arr.length ? h("ul", {}, arr.map((x) => h("li", {}, typeof x === "string" ? x : `${x.severity ? x.severity + " · " : ""}${x.asset || ""}${x.port ? ":" + x.port : ""} ${x.title || ""}`))) : t("none"));
  return [head(t("changes"), `${c.old.slice(0, 8)} → ${c.new.slice(0, 8)}`), h("div", { class: "grid g2" }, list(t("newassets"), d.new_assets), list(t("gone"), d.disappeared_assets),
    list(t("newf"), d.new_findings), list(t("resf"), d.resolved_findings)),
  h("div", { class: "card" }, h("h2", {}, t("opened") + " / " + t("closed")), table([{ label: t("address"), key: "a" }, { label: t("opened"), key: "o" }, { label: t("closed"), key: "c" }],
    Object.entries(d.assets).map(([a, v]) => ({ a, o: v.opened.join(", "), c: v.closed.join(", ") })))),
  list(t("certchg"), d.changed_certificates.map((x) => `${x.asset}:${x.port} ${x.old} → ${x.new}`))];
};

pages.reports = async () => {
  if (!project) return [head(t("reports")), needProject()];
  const m = h("div", {});
  const dl = (fmt, ext) => async () => {
    try { const r = await api("GET", `/projects/${project}/export?fmt=${fmt}`, null, true); saveBlob(`nexus-${project.slice(0, 8)}.${ext}`, await r.blob()); }
    catch (e) { m.replaceChildren(err(e)); }
  };
  const dlrep = (kind, fmt) => async () => {
    try { const r = await api("GET", `/projects/${project}/report?kind=${kind}&fmt=${fmt}`, null, true); saveBlob(`nexus-${kind}.${fmt}`, await r.blob()); }
    catch (e) { m.replaceChildren(err(e)); }
  };
  return [head(t("reports")), m, h("div", { class: "card row" }, h("button", { onclick: dl("json", "json") }, t("exportjson")), h("button", { onclick: dl("csv", "csv") }, t("exportcsv")),
    h("button", { onclick: dlrep("technical", "html") }, "HTML (technical)"), h("button", { onclick: dlrep("executive", "html") }, "HTML (executive)"),
    h("button", { onclick: dlrep("technical", "pdf") }, "PDF (technical)"), h("button", { onclick: dlrep("executive", "pdf") }, "PDF (executive)"))];
};

pages.users = async () => {
  if (!can("users.manage")) return [head(t("users")), h("div", { class: "warn" }, t("denied"))];
  const list = await GET("/users"); const m = h("div", {});
  const un = h("input", { id: "nu" }), pw = h("input", { type: "password", id: "npw" }), rl = h("select", { id: "nr" }, ["viewer", "analyst", "auditor", "admin"].map((x) => h("option", { value: x }, x)));
  const act = (fn) => async () => { try { await fn(); render(); } catch (e) { m.replaceChildren(err(e)); } };
  return [head(t("users")), m, h("div", { class: "card" }, table([{ label: t("username"), key: "username" }, { label: t("role"), cell: (r) => r.roles.join(",") }, { label: t("active_"), cell: (r) => (r.active ? "✓" : "✗") },
    { label: t("mfa"), cell: (r) => (r.mfa_enabled ? "✓" : "-") }, { label: t("lastseen"), cell: (r) => when(r.last_login_at) }, { label: "", cell: (r) => h("span", { class: "row" },
      r.locked ? h("button", { onclick: act(() => POST(`/users/${r.id}/unlock`)) }, t("unlock")) : null,
      h("button", { class: "alt", onclick: act(() => PATCH(`/users/${r.id}`, { active: !r.active })) }, r.active ? t("disable") : t("enable"))) }], list)),
  h("div", { class: "card" }, h("h2", {}, t("create")), h("label", {}, t("username")), un, h("label", {}, t("password")), pw, h("label", {}, t("role")), rl,
    h("p", {}, h("button", { onclick: act(() => POST("/users", { username: un.value, password: pw.value, role: rl.value })) }, t("create"))))];
};

pages.audit = async () => {
  if (!can("audit.view")) return [head(t("audit")), h("div", { class: "warn" }, t("denied"))];
  const list = await GET("/audit?limit=200"); const v = h("div", {});
  return [head(t("audit")), h("p", {}, h("button", { onclick: async () => { const r = await GET("/audit/verify"); v.replaceChildren(h("div", { class: r.valid ? "okmsg" : "err" }, (r.valid ? t("chainok") : t("chainbad")) + ` (${r.checked})`)); } }, t("verify"))), v,
    h("div", { class: "card" }, table([{ label: "#", key: "seq" }, { label: t("at"), cell: (r) => when(r.at) }, { label: t("actor"), key: "actor" }, { label: t("action"), key: "action" }, { label: t("target"), key: "target" },
      { label: t("outcome"), cell: (r) => badge(r.outcome === "ok" ? "ok" : "failed", r.outcome) }, { label: "IP", key: "ip" }], list))];
};

pages.settings = async () => {
  const keys = await GET("/api-keys"); const m = h("div", {}); const shown = h("div", {});
  const cur = h("input", { type: "password", id: "cur" }), np = h("input", { type: "password", id: "np" }), kn = h("input", { id: "kn" }), code = h("input", { id: "mc" }), sec = h("div", {});
  const ok = (msg) => m.replaceChildren(h("div", { class: "okmsg" }, msg));
  return [head(t("settings"), me.username + " · " + me.roles.join(",")), m,
    h("div", { class: "card" }, h("h2", {}, t("mfa") + ": " + (me.mfa_enabled ? "✓" : "-")), h("button", { onclick: async () => { try { const r = await POST("/auth/mfa/enroll"); sec.replaceChildren(h("p", {}, t("scansecret")), h("pre", {}, r.secret), h("pre", {}, r.otpauth_uri)); } catch (e) { m.replaceChildren(err(e)); } } }, t("enroll")), sec,
      h("label", {}, t("code")), code, h("p", {}, h("button", { onclick: async () => { try { await POST("/auth/mfa/confirm", { code: code.value }); me.mfa_enabled = true; ok("MFA ✓"); } catch (e) { m.replaceChildren(err(e)); } } }, t("save")))),
    h("div", { class: "card" }, h("h2", {}, t("apikeys")), shown, table([{ label: t("name"), key: "name" }, { label: "Prefix", key: "prefix" }, { label: t("status"), cell: (r) => (r.revoked ? "revoked" : "active") }, { label: "", cell: (r) => h("span", { class: "row" },
      h("button", { class: "alt", onclick: async () => { const x = await POST(`/api-keys/${r.id}/rotate`); shown.replaceChildren(h("div", { class: "warn" }, t("keyshown")), h("pre", {}, x.key)); } }, t("rotate")),
      h("button", { class: "danger", onclick: async () => { await DEL(`/api-keys/${r.id}`); render(); } }, t("revoke"))) }], keys),
      h("label", {}, t("name")), kn, h("p", {}, h("button", { onclick: async () => { try { const x = await POST("/api-keys", { name: kn.value || "key" }); shown.replaceChildren(h("div", { class: "warn" }, t("keyshown")), h("pre", {}, x.key)); } catch (e) { m.replaceChildren(err(e)); } } }, t("create")))),
    h("div", { class: "card" }, h("h2", {}, t("changepw")), h("label", {}, t("current")), cur, h("label", {}, t("newpw")), np,
      h("p", {}, h("button", { onclick: async () => { try { await POST("/auth/password", { current: cur.value, new: np.value }); logout(); } catch (e) { m.replaceChildren(err(e)); } } }, t("save"))))];
};


// ---------- platform: tools / modules / runs / privilege ----------
const P = "/platform";
const trs = (s) => (STR[lang] && STR[lang][s]) || s;
const PST = { available: "ok", not_installed: "failed", old_version: "pending", missing_dependency: "pending", selftest_failed: "failed", awaiting_approval: "pending", cancelled: "stopped", timeout: "failed", refused: "failed", denied: "failed", used: "ok", expired: "stopped" };
const pbadge = (s) => h("span", { class: "badge b-" + (PST[s] || s) }, trs("st_" + s) === "st_" + s ? trs(s) : trs("st_" + s));
const fmtTs = (x) => (x ? new Date(x * 1000).toISOString().replace("T", " ").slice(0, 19) : "-");
const msg = () => h("div", {});

pages.ptools = async () => {
  const m = msg();
  const [tl, sys] = await Promise.all([GET(P + "/tools"), GET(P + "/system")]);
  const plan = (n) => async () => {
    try { const p = await GET(`${P}/tools/${n}/install-plan`);
      m.replaceChildren(h("div", { class: "card" }, h("h2", {}, t("installplan") + ": " + n), h("p", { class: "sub" }, p.note || ""), p.argv && p.argv.length ? h("pre", { class: "code" }, p.argv.join(" ")) : null)); }
    catch (e) { m.replaceChildren(err(e)); }
  };
  const cards = tl.tools.map((x) => h("div", { class: "card tool" },
    h("div", { class: "row" }, h("h2", {}, x.name), pbadge(x.state), x.optional ? h("span", { class: "chip" }, "optional") : null),
    h("p", { class: "sub" }, lang === "ar" ? x.purpose_ar || x.purpose : x.purpose),
    h("dl", { class: "kv" }, h("dt", {}, t("version")), h("dd", {}, mono(x.version || "-")), h("dt", {}, t("path")), h("dd", {}, mono(x.path || "-")),
      h("dt", {}, t("selftest")), h("dd", {}, x.available ? mono(x.selftest_ms + " ms") : x.detail || "-")),
    !x.available && can("policy.edit") ? h("div", { class: "row" }, h("button", { class: "alt", onclick: plan(x.name) }, t("installplan")), h("button", { onclick: async () => {
      try { const r = await POST(`${P}/tools/${x.name}/install-request`); m.replaceChildren(h("div", { class: "okmsg" }, t("approvalid") + ": " + r.approval.id)); } catch (e) { m.replaceChildren(err(e)); } } }, t("requestinstall"))) : null));
  return [head(t("ptools"), t("realtools")), m, h("div", { class: "row" }, h("button", { class: "alt", onclick: async () => { await GET(P + "/tools?refresh=true"); render(); } }, t("refresh"))), h("div", { class: "grid g2" }, cards)];
};

pages.pmodules = async () => {
  const m = msg();
  const mods = (await GET(P + "/modules")).modules;
  const scopes = project ? (await GET(`/projects/${project}/scopes`)).filter((s) => s.status === "approved") : [];
  const modSel = h("select", {}, mods.map((x) => h("option", { value: x.id }, (lang === "ar" ? x.name_ar : x.name) + " [" + x.kind + "]")));
  const scSel = h("select", {}, h("option", { value: "" }, "—"), scopes.map((s) => h("option", { value: s.id }, s.name + " [" + s.include.join(", ") + "]")));
  const tg = h("input", { placeholder: "127.0.0.1  |  /data/auth.log" }), op = h("input", { placeholder: '{"ports":"22,80"}' });
  const start = async () => {
    try {
      let options = {}; if (op.value.trim()) options = JSON.parse(op.value);
      const r = await POST(P + "/runs", { module: modSel.value, project_id: project, scope_id: scSel.value || null, targets: tg.value.split(/[\s,]+/).filter(Boolean), options });
      location.hash = "#/pruns/" + r.id;
    } catch (e) { m.replaceChildren(err(e)); }
  };
  const form = project && can("scan.run") ? h("div", { class: "card" }, h("h2", {}, t("runmodule")), h("p", { class: "sub" }, t("scopeneeded") + " · " + t("filetarget")),
    h("label", {}, t("module")), modSel, h("label", {}, t("scope")), scSel, h("label", {}, t("targets")), tg, h("label", {}, t("options")), op, h("p", {}, h("button", { onclick: start }, t("start")))) : (project ? null : needProject());
  return [head(t("pmodules"), mods.length + " " + t("pmodules")), m, form, h("div", { class: "grid g2" }, mods.map((x) => h("div", { class: "card" },
    h("div", { class: "row" }, h("h2", {}, lang === "ar" ? x.name_ar : x.name), h("span", { class: "chip" }, x.kind)), h("p", { class: "sub" }, x.description),
    x.tools && x.tools.length ? h("div", { class: "row" }, x.tools.map((n) => h("span", { class: "chip" }, n))) : null,
    h("p", {}, h("button", { class: "alt", onclick: () => { modSel.value = x.id; window.scrollTo(0, 0); } }, t("runmodule"))))))];
};

pages.pruns = async () => {
  const list = (await GET(P + "/runs" + (project ? `?project_id=${project}` : ""))).runs;
  const live = list.some((r) => ["queued", "running", "awaiting_approval"].includes(r.status));
  clearTimeout(poll); if (live) poll = setTimeout(() => location.hash === "#/pruns" && render(), 2000);
  return [head(t("pruns")), h("div", { class: "card" }, table([{ label: "ID", cell: (r) => mono(r.id.slice(0, 8)) }, { label: t("module"), key: "module" },
    { label: t("targets"), cell: (r) => mono((r.targets || []).join(", ") || "-") }, { label: t("status"), cell: (r) => pbadge(r.status) }, { label: t("at"), cell: (r) => when(r.created_at) }], list, (r) => (location.hash = "#/pruns/" + r.id)))];
};

pages.prun = async (id) => {
  const r = await GET(`${P}/runs/${id}`); const res = r.result; const m = msg();
  const live = ["queued", "running", "awaiting_approval"].includes(r.status);
  clearTimeout(poll); if (live) poll = setTimeout(() => location.hash === "#/pruns/" + id && render(), 1500);
  const dl = (fmt) => async () => { try { const x = await api("GET", `${P}/runs/${id}/report?fmt=${fmt}&lang=${lang}`, null, true); saveBlob(`nexus-${r.module}-${id.slice(0, 8)}.${fmt}`, await x.blob()); } catch (e) { m.replaceChildren(err(e)); } };
  const body = [head(t("pruns") + " " + id.slice(0, 8), r.module), m, h("div", { class: "card" }, h("dl", { class: "kv" },
    h("dt", {}, t("status")), h("dd", {}, pbadge(r.status)), h("dt", {}, t("targets")), h("dd", {}, mono((r.targets || []).join(", ") || "-")), h("dt", {}, t("at")), h("dd", {}, when(r.created_at)),
    r.error ? [h("dt", {}, t("error")), h("dd", {}, r.error)] : null, r.digest ? [h("dt", {}, t("digest")), h("dd", {}, mono(r.digest))] : null),
    live && can("scan.run") ? h("button", { class: "danger", onclick: async () => { await POST(`${P}/runs/${id}/cancel`); render(); } }, t("stop")) : null)];
  if (r.status === "awaiting_approval") body.push(h("div", { class: "warn" }, t("awaiting_approval") + " → ", h("a", { href: "#/pprivilege" }, t("pprivilege"))));
  if (res) {
    if (can("report.export")) body.push(h("div", { class: "card row" }, h("span", { class: "sub" }, t("download") + ":"), ["json", "html", "pdf"].map((f) => h("button", { onclick: dl(f) }, f.toUpperCase()))));
    body.push(h("div", { class: "card" }, h("dl", { class: "kv" }, h("dt", {}, t("duration")), h("dd", {}, mono((res.duration_s ?? "-") + " s")),
      h("dt", {}, t("backend")), h("dd", {}, (res.tools_actually_used || []).join(", ") || "-"), res.backend ? [h("dt", {}, "backend"), h("dd", {}, res.backend)] : null)));
    body.push(h("div", { class: "card" }, h("h2", {}, t("toolsused")), table([{ label: t("name"), key: "name" }, { label: t("version"), cell: (x) => mono(x.version || "-") }, { label: t("status"), cell: (x) => pbadge(x.state) }], res.tools || [])));
    body.push(h("div", { class: "card" }, h("h2", {}, t("findings") + " (" + (res.findings || []).length + ")"), table([{ label: t("severity"), cell: (f) => sev(f.severity) }, { label: t("asset"), cell: (f) => f.asset + (f.port ? ":" + f.port : "") },
      { label: t("title"), key: "title" }, { label: t("verification"), cell: (f) => t(f.verification) }], res.findings || [], null)));
    for (const f of (res.findings || []).slice(0, 25)) body.push(h("details", { class: "card" }, h("summary", {}, sev(f.severity), " ", f.title), h("p", {}, f.description),
      (f.reasons || []).length ? h("p", { class: "sub" }, h("b", {}, t("why") + ": "), (f.reasons || []).join(" | ")) : null,
      (f.evidence || []).map((e) => h("pre", { class: "code" }, e.kind + ": " + e.data)), h("p", {}, h("b", {}, t("remediation") + ": "), f.remediation)));
    if ((res.suppressed || []).length) body.push(h("div", { class: "card" }, h("h2", {}, t("suppressed") + " (" + res.suppressed.length + ")"), table([{ label: t("title"), cell: (x) => x.title + " · " + x.asset },
      { label: t("why"), key: "reason" }], res.suppressed, null)));
    if ((res.errors || []).length) body.push(h("div", { class: "err" }, h("b", {}, t("errors") + ": "), res.errors.join(" | ")));
    if ((res.warnings || []).length) body.push(h("div", { class: "warn" }, h("b", {}, t("warnings") + ": "), res.warnings.join(" | ")));
  }
  return body;
};

pages.pprivilege = async () => {
  const m = msg();
  const sys = await GET(P + "/system"); const pv = sys.privilege;
  const admin = can("privilege.approve");
  const appr = admin ? (await GET(P + "/privilege/approvals")).approvals : [];
  const act = (aid, what) => async () => { try { await POST(`${P}/privilege/approvals/${aid}/${what}`); render(); } catch (e) { m.replaceChildren(err(e)); } };
  const setMode = (mode) => async () => { try { await POST(P + "/privilege/mode", { mode }); render(); } catch (e) { m.replaceChildren(err(e)); } };
  const yn = (b) => (b ? t("yes") : t("no"));
  const out = [head(t("pprivilege"), t("notroot")), m, h("div", { class: "warn" }, t("rootexp")),
    h("div", { class: "card" }, h("h2", {}, t("sysinfo")), h("dl", { class: "kv" }, h("dt", {}, "OS"), h("dd", {}, (pv.os && (pv.os.distro || pv.os.system)) || "-"),
      h("dt", {}, t("user")), h("dd", {}, mono(String((pv.user && pv.user.name) || pv.user || "-"))), h("dt", {}, t("isroot")), h("dd", {}, yn(pv.is_root)),
      h("dt", {}, t("container")), h("dd", {}, yn(pv.container && (pv.container.in_container ?? pv.container))), h("dt", {}, t("sudo")), h("dd", {}, typeof pv.sudo === "object" && pv.sudo ? [yn(pv.sudo.installed) + " / passwordless: " + yn(pv.sudo.passwordless), h("div", { class: "sub" }, String(pv.sudo.detail || "").slice(0, 160))] : String(pv.sudo ?? "-")),
      h("dt", {}, t("mode")), h("dd", {}, h("span", { class: "badge b-" + (pv.mode === "admin" ? "pending" : "ok") }, trs(pv.mode)))),
      admin ? h("div", { class: "row" }, ["normal", "admin"].map((x) => h("button", { class: pv.mode === x ? "" : "alt", onclick: setMode(x) }, trs(x)))) : null),
    h("div", { class: "card" }, h("p", { class: "sub" }, t("tested")))];
  if (admin) out.push(h("div", { class: "card" }, h("h2", {}, t("pendingappr")), table([{ label: "ID", cell: (a) => mono(a.id.slice(0, 8)) }, { label: t("name"), key: "tool" }, { label: t("cmd"), cell: (a) => mono((a.argv || []).join(" ")) },
    { label: t("reason"), key: "reason" }, { label: t("requester"), key: "requested_by" }, { label: t("expires"), cell: (a) => fmtTs(a.expires_at) }, { label: t("status"), cell: (a) => pbadge(a.expired && a.status === "pending" ? "expired" : a.status) },
    { label: "", cell: (a) => (a.status === "pending" && !a.expired ? h("span", { class: "row" }, h("button", { onclick: act(a.id, "approve") }, t("approveop")), h("button", { class: "danger", onclick: act(a.id, "deny") }, t("deny"))) : "") }], appr)));
  else out.push(h("div", { class: "warn" }, t("denied") + " (privilege.approve)"));
  return out;
};

// ---------- router ----------
async function render() {
  const hash = (location.hash || "#/dashboard").slice(2); const [path] = hash.split("?");
  if (!token) { root.replaceChildren(await pages.login()); return; }
  try {
    if (!me) me = await GET("/auth/me");
    try { projects = await GET("/projects"); } catch (_) { projects = []; }
    if (!project && projects.length) { project = projects[0].id; localStorage.setItem("nx_project", project); }
    let key = path, arg = null;
    if (path.startsWith("asset/")) { key = "asset"; arg = path.slice(6); } else if (path === "scan/new") key = "scan/new";
    else if (path.startsWith("scan/")) { key = "scan"; arg = path.slice(5); } else if (path.startsWith("pruns/")) { key = "prun"; arg = path.slice(6); } else if (path.startsWith("vuln/")) { key = "vuln"; arg = path.slice(5); }
    const fn = pages[key] || pages.dashboard;
    const content = await fn(arg);
    root.replaceChildren(shell(path, content));
  } catch (e) {
    if (token) root.replaceChildren(shell(path, err(e)));
  }
}
window.addEventListener("hashchange", render);
render();
