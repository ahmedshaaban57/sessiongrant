"use strict";
// The console: plain JavaScript, no framework and no build step, so the single
// binary works offline. All data comes from the JSON API in server.go. The one
// rule of this page: what the control plane recorded and what the gateway
// confirmed are never shown as the same thing.

const $ = (id) => document.getElementById(id);
const BRAND = document.body.dataset.brand;
const S = {
  me: null, session: null, sso: false, info: null, dir: null, grants: null, requests: [], events: [],
  offset: 0, lastOK: 0, view: "access", filter: "now", src: "controller", evMax: 100, recent: 300, total: 0, drawer: null, history: [],
};
const isAdmin = () => !!S.me && S.me.role === "admin";

/* ---------- small helpers ---------- */

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const PATHS = {
  open: '<path d="M4 6v12M20 6v12M2.5 12h9M8 9v3"/>',
  shut: '<path d="M4 6v12M20 6v12M3 12h18M9 9v3"/>',
  wait: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  bad: '<circle cx="12" cy="12" r="8.5"/><path d="M9 9l6 6M15 9l-6 6"/>',
  ask: '<path d="M4 5h16v11H9l-5 4z"/><path d="M8.5 10.5h7"/>',
  net: '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h.01M8 17h.01"/>',
  log: '<path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/>',
  book: '<path d="M12 6.5C10 5 7 4.5 4 5v13c3-.5 6 0 8 1.500 2-1.500 5-2 8-1.500V5c-3-.5-6 0-8 1.500zM12 6.500V19"/>',
  laptop: '<rect x="5" y="5" width="14" height="10" rx="1.500"/><path d="M2.500 19h19"/>',
  plus: '<path d="M12 5v14M5 12h14"/>', x: '<path d="M6 6l12 12M18 6L6 18"/>', check: '<path d="M5 12.500l4.500 4.500L19 7.500"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.500v2.500M12 19v2.500M2.500 12H5M19 12h2.500M5.300 5.300L7 7M17 17l1.700 1.700M18.700 5.300L17 7M7 17l-1.700 1.700"/>',
  moon: '<path d="M19.500 14.500A8 8 0 019.500 4.500a8 8 0 1010 10z"/>',
  out: '<path d="M14 4h5v16h-5M4 12h10M10.500 8.500L14 12l-3.500 3.500"/>', arrow: '<path d="M4 12h16M14 6l6 6-6 6"/>',
  person: '<circle cx="12" cy="8" r="3.500"/><path d="M5 20c.5-4 3.500-6 7-6s6.500 2 7 6"/>',
};
const ico = (n, cls = "") => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[n]}</svg>`;

// setHTML writes only when something changed, so polling does not reset
// scrolling, animations or the keyboard focus.
const written = new WeakMap();
function setHTML(el, html) {
  if (written.get(el) === html) return false;
  const a = document.activeElement, key = a && el.contains(a) ? a.dataset.k : null;
  el.innerHTML = html;
  written.set(el, html);
  if (key) { const back = el.querySelector(`[data-k="${CSS.escape(key)}"]`); if (back) back.focus(); }
  return true;
}

function hue(s) { let h = 0; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h % 8; }
const initials = (n) => String(n || "?").split(/[\s.@]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("");
const avatar = (name) => `<span class="av h${hue(name)}" aria-hidden="true">${esc(initials(name))}</span>`;
const svcIcon = (name) => `<span class="av sq h${hue(name)}">${ico("net")}</span>`;

/* ---------- time: shown in the viewer's own time zone ---------- */

const now = () => Date.now() + S.offset; // the controller's clock, not this computer's
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
function clock(v, sec) {
  const d = new Date(v), n = new Date(now());
  const hm = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", ...(sec ? { second: "2-digit" } : {}) });
  return d.toDateString() === n.toDateString() ? hm : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + ", " + hm;
}
const when = (v, sec) => v ? `<time datetime="${esc(v)}" title="${esc(new Date(v).toISOString().replace(/\.\d+Z/, "Z"))} (UTC)">${clock(v, sec)}</time>` : "not yet";
function left(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  return m >= 10 ? `${m}m` : m ? `${m}m ${String(s % 60).padStart(2, "0")}s` : `${s}s`;
}
const dur = (s) => (String(s).match(/\d+(\.\d+)?[hms]/g) || [s]).filter((p) => parseFloat(p)).join(" ");
const durMs = (s) => (String(s).match(/\d+(\.\d+)?[hms]/g) || []).reduce((t, p) => t + parseFloat(p) * { h: 3600e3, m: 60e3, s: 1e3 }[p.at(-1)], 0);
// Server texts carry UTC timestamps; show them in local time too.
const localize = (s) => esc(s).replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, (m) => when(m, true));

function tick() {
  const n = now();
  document.querySelectorAll("[data-left]").forEach((el) => {
    const ms = new Date(el.dataset.left) - n;
    el.textContent = ms > 0 ? left(ms) + (el.dataset.suffix || "") : "Time is up";
  });
  document.querySelectorAll("[data-to]").forEach((el) => {
    const a = +new Date(el.dataset.from), b = +new Date(el.dataset.to), f = Math.min(1, Math.max(0, (b - n) / (b - a)));
    if (el.tagName === "circle") el.setAttribute("stroke-dashoffset", String(157 * (1 - f))); else el.style.width = f * 100 + "%";
  });
}

/* ---------- API ---------- */

const creds = () => ({ tok: localStorage.getItem("pacp.tok") || "", actor: localStorage.getItem("pacp.actor") || "" });
// With an SSO session the browser sends the HttpOnly cookie by itself and
// changes carry the session's CSRF value. Otherwise the token headers are used.
function authHeaders() {
  if (S.session) return { "X-PACP-CSRF": S.session.csrf };
  const c = creds();
  return { Authorization: "Bearer " + c.tok, "X-PACP-Actor": c.actor };
}
async function api(path, body) {
  const opts = { credentials: "same-origin", headers: { ...authHeaders(), "Content-Type": "application/json" } };
  if (body) { opts.method = "POST"; opts.body = JSON.stringify(body); }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && data.error === "reauth_required") {
    location.href = "/auth/login"; // admin actions need a recent sign-in
    throw new Error("Please sign in again to confirm this action.");
  }
  if (!res.ok) {
    const e = new Error(String(data.error || res.statusText).replace(/^(controller|bad request|store): /, ""));
    e.status = res.status;
    throw e;
  }
  return data;
}

/* ---------- state of a grant, in plain words ---------- */

const STATES = {
  active: { label: "Active", cls: "t-ok", icon: "open", help: "The gateway confirmed that it lets this one device reach this one service. Nothing else is opened." },
  pending: { label: "Pending: waiting for the gateway", short: "Opening", cls: "t-warn", icon: "wait", help: "The grant is saved here, but the gateway has not said yet that it let the device in. Until it does, do not assume the person can connect." },
  revoking: { label: "Revoke pending", short: "Closing", cls: "t-warn", icon: "wait", help: "You took the access away here, but the gateway has not confirmed it yet, so the person may still be connected. The details show the latest time it must stop by itself." },
  revoked: { label: "Revoked and confirmed", short: "Closed", cls: "t-done", icon: "shut", help: "The gateway reported that the access is gone after it was revoked." },
  expired: { label: "Expired and confirmed", short: "Closed", cls: "t-done", icon: "shut", help: "The time ran out and the gateway confirmed that it closed the access, even if it could not reach this server at that moment." },
  unconfirmed: { label: "Ended, not yet confirmed", short: "Unconfirmed", cls: "t-warn", icon: "wait", help: "By the clocks the access should be over, but the gateway has not reported back. This is an estimate, not a proof." },
  refused: { label: "Refused by the gateway", short: "Refused", cls: "t-bad", icon: "bad", help: "The gateway did not accept the grant, for example because of a bad signature. The device has no access." },
};
function stateOf(g) {
  const s = g.status;
  if (s.startsWith("ACTIVE")) return "active";
  if (s.startsWith("PENDING")) return "pending";
  if (s.startsWith("REVOCATION PENDING")) return "revoking";
  if (s.startsWith("REJECTED")) return "refused";
  if (/inferred|not yet confirmed/.test(s)) return "unconfirmed";
  if (s.startsWith("REVOKED")) return "revoked";
  if (s.startsWith("EXPIRED")) return "expired";
  return "unconfirmed"; // an unknown status must never look like a confirmed one
}
const ENDED = ["revoked", "expired", "refused"];
const WAITING = ["pending", "revoking", "unconfirmed"];
const chip = (k, label) => `<span class="chip ${STATES[k].cls}">${ico(STATES[k].icon)}${esc(label || STATES[k].label)}</span>`;
// What the gateway itself last reported wins over how it was registered; until
// it reports, anything not registered as WireGuard counts as simulated.
const agentSim = (a) => a.last_report_simulated ?? !/^wireguard/i.test(a.Backend || "");
const agentOf = (g) => S.dir && S.dir.agents.find((a) => a.Name === g.agent);
function simulated(g) {
  const c = g.agent_confirmed, last = c.revocation_ack || c.local_expiry || c.rejected || c.installed;
  if (last) return last.simulated;
  const a = agentOf(g);
  return !a || agentSim(a);
}
const simTag = (g) => simulated(g) ? `<span class="tag">Simulated</span>` : `<span class="tag real">Real</span>`;
const endedAt = (g) => new Date(g.recorded.revoked_at || g.recorded.expires_at).getTime();
const canRevoke = (g) => isAdmin() && g.recorded.state === "active" && stateOf(g) !== "refused";
// Giving the same access again starts from the same person, device and service.
const againBtn = (g) => S.dir.devices.some((d) => d.Name === g.device && !d.RetiredAt && personById(d.UserID).Email === g.user_email) && (isAdmin() ? g.user_email !== S.me.email : true)
  ? `<button class="btn sm" data-act="new" data-user="${esc(g.user_email)}" data-device="${esc(g.device)}" data-service="${esc(g.service)}" data-k="again-${esc(g.id)}">${isAdmin() ? "Give again" : "Ask again"}</button>` : "";
const contactLost = (g) => g.agent_confirmed.agent_health !== "in-contact";

/* ---------- pages ---------- */

function renderNav() {
  const waiting = S.requests.filter((r) => r.status === "pending").length;
  const items = [["access", "open", isAdmin() ? "Access" : "My access"], ["requests", "ask", isAdmin() ? "Requests" : "My requests"], ["network", "net", isAdmin() ? "Setup" : "Network"]];
  if (isAdmin()) items.push(["activity", "log", "Activity"]);
  items.push(["guide", "book", "Guide"]);
  setHTML($("nav"), items.map(([v, i, l]) => `<a href="#/${v}" data-k="nav-${v}" ${v === S.view ? 'aria-current="page"' : ""}>${ico(i)}${l}${v === "requests" && isAdmin() && waiting ? `<span class="n" aria-label="${waiting} waiting">${waiting}</span>` : ""}</a>`).join(""));
  const dark = document.documentElement.dataset.theme === "dark";
  setHTML($("me"), `${avatar(S.me.name)}<div><b>${esc(S.me.name)}</b><span class="role">${isAdmin() ? "Administrator" : "Engineer"}</span></div>
    <div class="mebtns"><button class="iconbtn" data-act="theme" data-k="theme" title="${dark ? "Light" : "Dark"} colours" aria-label="Switch to ${dark ? "light" : "dark"} colours">${ico(dark ? "sun" : "moon")}</button>
    <button class="iconbtn" data-act="signout" title="Sign out" aria-label="Sign out">${ico("out")}</button></div>`);
}

function renderAccess() {
  const gs = S.grants, count = (ks) => gs.filter((g) => ks.includes(stateOf(g))).length;
  const pendingReq = S.requests.filter((r) => r.status === "pending").length;
  const recent = gs.filter((g) => ENDED.includes(stateOf(g)) && now() - endedAt(g) < 86400e3).length;
  $("h-access").textContent = isAdmin() ? "Who can reach what right now" : "What I can reach right now";
  setHTML($("accessSub"), `Times are in your time zone (${esc(zone)}).`);
  setHTML($("newAccess"), ico("plus") + (isAdmin() ? "Give access" : "Ask for access"));
  const tile = (cls, icon, n, text, act) => `<button class="tile ${cls}" data-k="tile-${act}" data-act="${act}"><span class="ic">${ico(icon)}</span><strong>${n}</strong><span>${text}</span></button>`;
  setHTML($("tiles"), tile("t-ok", "open", count(["active"]), "Active, confirmed by the gateway", "f-active") + tile("t-warn", "wait", count(WAITING), "Waiting for the gateway", "f-waiting") +
    tile("t-info", "ask", pendingReq, isAdmin() ? "Requests to decide" : "My requests waiting", "requests") + tile("t-done", "shut", recent, "Ended in the last 24 hours", "f-ended"));
  renderMap();
  renderList();
}

// The live map draws one gate per grant between a device and a service. The
// wire is solid up to the gate; past it, only a confirmed grant is connected.
function mapGrants() {
  return S.grants.filter((g) => !ENDED.includes(stateOf(g)) || (stateOf(g) !== "refused" && now() - endedAt(g) < 120e3)).slice(0, 8);
}
function renderMap() {
  const box = $("map"), gs = mapGrants(), d = S.dir;
  const people = Object.fromEntries(d.users.map((u) => [u.ID, u]));
  const used = (n, e) => gs.some((g) => g.device === n && g.user_email === e);
  let devs = d.devices.filter((x) => !x.RetiredAt && people[x.UserID]).map((x) => ({ name: x.Name, user: people[x.UserID] }));
  devs.sort((a, b) => used(b.name, b.user.Email) - used(a.name, a.user.Email));
  const extraD = Math.max(0, devs.length - 7); devs = devs.slice(0, 7);
  let svcs = [...d.services].sort((a, b) => gs.some((g) => g.service === b.Name) - gs.some((g) => g.service === a.Name));
  const extraS = Math.max(0, svcs.length - 7); svcs = svcs.slice(0, 7);
  const verb = isAdmin() ? "Give access" : "Ask for access";
  const more = (n, w) => n ? `<small class="muted">and ${n} more ${w}</small>` : "";
  const html = `<svg class="wires" aria-hidden="true"></svg>
    <div class="col"><span class="colname">Devices</span>${devs.map((x) => `<button class="node" data-act="new" data-k="d-${esc(x.user.Email + x.name)}" data-user="${esc(x.user.Email)}" data-device="${esc(x.name)}" data-node="d:${esc(x.user.Email)}:${esc(x.name)}" title="${verb} from this device">${avatar(x.user.Name)}<span><b>${esc(x.name)}</b><small>${esc(x.user.Name)}</small></span></button>`).join("")}${more(extraD, "devices")}</div>
    ${gs.map((g) => { const k = stateOf(g), st = STATES[k], end = ENDED.includes(k);
      return `<button class="gate ${st.cls}" data-act="details" data-k="gate-${esc(g.id)}" data-id="${esc(g.id)}" aria-label="${esc(`${g.user}, ${g.device} to ${g.service}: ${st.label}. Open details`)}">
      <span class="disc"><svg class="ring" viewBox="0 0 54 54"><circle cx="27" cy="27" r="25"/>${end ? "" : `<circle cx="27" cy="27" r="25" stroke-dasharray="157" data-from="${esc(g.recorded.issued_at)}" data-to="${esc(g.recorded.expires_at)}"/>`}</svg>${ico(st.icon)}</span>
      <span class="lbl">${k === "active" ? `<span data-left="${esc(g.recorded.expires_at)}" data-suffix=" left"></span>` : st.short}</span></button>`; }).join("")}
    ${gs.length ? "" : isAdmin() && !(devs.length && svcs.length) ? `<div class="maphint">${ico("plus")}<br>Add your people, their devices and your services first.<br><button class="btn primary" data-act="setup">Open Setup</button></div>` : `<div class="maphint">${ico("shut")}<br>Every gate is closed. Click a device or a service to ${isAdmin() ? "give" : "ask for"} access.</div>`}
    <div class="col"><span class="colname">Services</span>${svcs.map((s) => `<button class="node" data-act="new" data-k="s-${esc(s.Name)}" data-service="${esc(s.Name)}" data-node="s:${esc(s.Name)}" title="${verb} to this service">${svcIcon(s.Name)}<span><b>${esc(s.Name)}</b><small>${esc(s.Address)}</small></span></button>`).join("")}${more(extraS, "services")}</div>`;
  setHTML(box, html);
  setHTML($("mapKey"), [["active", "Open, confirmed"], ["pending", "Waiting for the gateway"], ["revoked", "Closed, confirmed"]].map(([k, l]) => `<span class="${STATES[k].cls}">${ico(STATES[k].icon)}${l}</span>`).join(""));
  drawWires();
}
function drawWires() {
  const box = $("map"), svg = box.querySelector(".wires");
  if (!svg || !box.offsetWidth) return;
  const at = (key) => { const el = [...box.querySelectorAll("[data-node]")].find((n) => n.dataset.node === key); if (!el) return null;
    const r = el.getBoundingClientRect(), b = box.getBoundingClientRect(); return { l: r.left - b.left, r: r.right - b.left, y: r.top - b.top + r.height / 2 }; };
  const gs = mapGrants().map((g) => ({ g, a: at(`d:${g.user_email}:${g.device}`), b: at(`s:${g.service}`), el: box.querySelector(`.gate[data-id="${CSS.escape(g.id)}"]`) })).filter((x) => x.el);
  box.style.minHeight = Math.max(210, gs.length * 88 + 60) + "px";
  const mid = box.offsetHeight / 2, x = box.offsetWidth / 2;
  gs.sort((p, q) => ((p.a?.y ?? mid) + (p.b?.y ?? mid)) - ((q.a?.y ?? mid) + (q.b?.y ?? mid)) || (p.a?.y ?? 0) - (q.a?.y ?? 0));
  const bend = (x1, y1, x2, y2) => `M${x1} ${y1} C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}`;
  let out = "";
  gs.forEach((p, i) => {
    const y = mid + 6 + (i - (gs.length - 1) / 2) * 88, k = stateOf(p.g), c = STATES[k].cls;
    p.el.style.left = x + "px"; p.el.style.top = y + "px";
    const inn = ENDED.includes(k) ? "cut" : k === "active" ? "live" : "", out2 = k === "active" ? "live" : ENDED.includes(k) ? "cut" : "half";
    if (p.a) out += `<path class="wire ${c} ${inn}" d="${bend(p.a.r + 6, p.a.y, x - 32, y)}"/>`;
    if (p.b) out += `<path class="wire ${c} ${out2}" d="${bend(x + 32, y, p.b.l - 6, p.b.y)}"/>`;
  });
  if (written.get(svg) !== out) { svg.innerHTML = out; written.set(svg, out); }
}

const FILTERS = { now: ["Now", (k) => !ENDED.includes(k)], active: ["Active", (k) => k === "active"], waiting: ["Waiting", (k) => WAITING.includes(k)], ended: ["Ended", (k) => ENDED.includes(k)], all: ["All", () => true] };
function renderList() {
  setHTML($("seg"), Object.entries(FILTERS).map(([k, [l, f]]) => `<button data-act="f-${k}" data-k="f-${k}" aria-pressed="${k === S.filter}">${l} ${S.grants.filter((g) => f(stateOf(g))).length}</button>`).join(""));
  const q = $("q").value.trim().toLowerCase();
  const rows = S.grants.filter((g) => FILTERS[S.filter][1](stateOf(g)) && (!q || [g.user, g.user_email, g.device, g.service, g.service_addr, g.recorded.reason, g.id].join(" ").toLowerCase().includes(q)));
  if (!rows.length) {
    setHTML($("list"), q ? `<div class="empty"><b>Nothing matches your search</b>Try another word, or another filter.</div>`
      : S.filter === "now" ? `<div class="empty"><b>${isAdmin() ? "Nobody has access right now" : "You have no access right now"}</b>${isAdmin() ? "Access you give shows up here with the time it has left." : "Ask for access and an administrator will decide."}<br><button class="btn primary" data-act="new">${ico("plus")}${isAdmin() ? "Give access" : "Ask for access"}</button></div>`
      : `<div class="empty">Nothing here.</div>`);
    return;
  }
  setHTML($("list"), rows.slice(0, 200).map((g) => {
    const k = stateOf(g), r = g.recorded, live = !ENDED.includes(k);
    const time = k === "active" || k === "pending" ? `<span class="num" data-left="${esc(r.expires_at)}" data-suffix=" left"></span><small>until ${when(r.expires_at)}</small><div class="bar"><i data-from="${esc(r.issued_at)}" data-to="${esc(r.expires_at)}"></i></div>`
      : k === "revoking" && g.worst_case_enforced_by ? `<span class="num">Stops by ${when(g.worst_case_enforced_by)}</span><small>at the latest</small>`
      : `<span>${r.revoked_at ? "Revoked" : "Ended"} ${when(r.revoked_at || r.expires_at)}</span>`;
    return `<div class="row ${STATES[k].cls}"><div class="who">${avatar(g.user)}<div><b>${esc(g.user)}</b><small>${esc(g.device)}</small></div></div>
      <div><b>${esc(g.service)}</b><small>${esc(g.service_addr)}</small></div>
      <div>${chip(k)}<br>${simTag(g)}${live && contactLost(g) ? ` <span class="tag">Gateway out of contact</span>` : ""}</div>
      <div>${time}</div>
      <div class="acts"><button class="btn sm" data-act="details" data-id="${esc(g.id)}" data-k="det-${esc(g.id)}">Details</button>${canRevoke(g) ? `<button class="btn sm danger" data-act="revoke" data-id="${esc(g.id)}" data-k="rev-${esc(g.id)}">Revoke</button>` : ENDED.includes(k) ? againBtn(g) : ""}</div></div>`;
  }).join("") + (rows.length > 200 ? `<div class="empty">Showing the newest 200 of ${rows.length}. Search to find older ones.</div>` : "") + (S.total > S.grants.length ? `<div class="more"><span class="muted small">Older access is not loaded: ${S.grants.length} of ${S.total}.</span> <button class="btn sm" data-act="allgrants">Load everything</button></div>` : ""));
}

const nameOf = (email) => (S.dir && S.dir.users.find((u) => u.Email === email) || {}).Name || email;
function renderRequests() {
  $("h-requests").textContent = isAdmin() ? "Requests" : "My requests";
  $("reqSub").textContent = isAdmin() ? "Someone needs access and is waiting for your decision. Nobody can approve their own request." : "An administrator approves or refuses. Approved access opens only from the device you chose.";
  $("newRequest").hidden = isAdmin() && !myDevices().length;
  const text = (r) => `<h3><b>${esc(nameOf(r.requester))}</b> wants <b>${esc(r.service)}</b> for <b>${esc(dur(r.duration))}</b></h3><div class="muted small">from ${esc(r.device)}, asked ${when(r.created_at)}</div><q>${esc(r.reason)}</q>`;
  const wait = S.requests.filter((r) => r.status === "pending"), done = S.requests.filter((r) => r.status !== "pending");
  setHTML($("reqWaiting"), wait.length ? wait.map((r) => `<div class="card req">${avatar(nameOf(r.requester))}<div>${text(r)}</div><div class="acts">${!isAdmin() ? `<span class="chip t-warn">${ico("wait")}Waiting for an administrator</span>`
    : r.requester === S.me.email ? `<span class="muted small">This is your own request. Another administrator has to decide.</span>`
    : `<button class="btn" data-act="deny" data-id="${esc(r.id)}">Refuse</button><button class="btn primary" data-act="approve" data-id="${esc(r.id)}">${ico("check")}Approve</button>`}</div></div>`).join("")
    : `<div class="card empty"><b>${isAdmin() ? "No requests waiting" : "Nothing waiting"}</b>${isAdmin() ? "New requests appear here by themselves." : "Need to reach something? Ask for access."}</div>`);
  $("reqDoneCard").hidden = !done.length;
  setHTML($("reqDone"), done.slice(0, 50).map((r) => `<div class="req">${avatar(nameOf(r.requester))}<div>${text(r)}</div><div>${r.status === "expired" ? `<span class="chip t-done">${ico("wait")}Expired</span><div class="muted small">Nobody decided in time. If it is still needed, ask again.</div>` : `<span class="chip ${r.status === "approved" ? "t-ok" : "t-bad"}">${ico(r.status === "approved" ? "check" : "x")}${r.status === "approved" ? "Approved" : "Refused"}</span>
    <div class="muted small">by ${esc(nameOf(r.decided_by))}, ${when(r.decided_at)}${r.decision_reason ? `<br>${esc(r.decision_reason)}` : ""}</div>`}${r.grant_id && S.grants.some((g) => g.id === r.grant_id) ? `<button class="btn sm" data-act="details" data-id="${esc(r.grant_id)}">See the access</button>` : ""}</div></div>`).join(""));
}

function renderNetwork() {
  const d = S.dir, health = { "in-contact": ["t-ok", "check", "In contact"], stale: ["t-warn", "wait", "Out of contact"], "never-synced": ["t-warn", "wait", "Never connected"] };
  $("h-network").textContent = isAdmin() ? "Setup" : "Network";
  const title = (text, what, add) => `<div class="netname"><h2>${text}</h2>${isAdmin() ? `<button class="btn sm" data-act="add-${what}" data-k="add-${what}">${ico("plus")}${add}</button>` : ""}</div>`;
  // A gateway also lists the services that were removed from it.
  const protects = (a) => (a.ServiceIDs || []).map((id) => (d.services.find((s) => s.ID === id) || {}).Name).filter(Boolean).join(", ");
  setHTML($("network"), `${title("Gateways", "gateway", "Add a gateway")}<div class="grid3">${d.agents.map((a) => { const h = health[a.health] || ["t-warn", "wait", a.health];
    return `<div class="card"><div class="who"><span class="av sq h5">${ico("shut")}</span><div><b>${esc(a.Name)}</b><br><span class="chip ${h[0]}">${ico(h[1])}${esc(h[2])}</span></div></div>${a.problem ? `<div class="alert bad gwbad"><b>Problem reported ${when(a.problem.at, true)}</b><br>${esc(a.problem.detail)}</div>` : ""}
    <dl class="facts"><dt>Blocking</dt><dd>${a.health === "never-synced" ? "not known yet" : agentSim(a) ? `<span class="tag">Simulated</span> nothing is really blocked` : `<span class="tag real">Real</span> by the Linux kernel`}</dd><dt>Protects</dt><dd>${esc(protects(a) || "nothing yet")}</dd><dt>Last seen</dt><dd>${when(a.LastSeenAt, true)}</dd><dt>WireGuard</dt><dd>${a.WGEndpoint ? esc(a.WGEndpoint) : "address not set yet"}</dd></dl>${isAdmin() ? `<div class="cardacts"><button class="link" data-act="gateway" data-id="${esc(a.ID)}">${a.WGEndpoint ? "Change" : "Set"} the WireGuard address</button><button class="link" data-act="gwfile" data-id="${esc(a.ID)}">New gateway file</button>${(a.ServiceIDs || []).some((id) => d.services.some((s) => s.ID === id)) ? "" : `<button class="link bad" data-act="rm-gateway" data-id="${esc(a.ID)}">Remove</button>`}</div>` : ""}</div>`; }).join("") || `<div class="card empty">No gateway is registered, so no access can open.</div>`}</div>
    ${title("Services", "service", "Add a service")}<div class="grid3">${d.services.map((s) => `<div class="card"><div class="who">${svcIcon(s.Name)}<div><b>${esc(s.Name)}</b><br><span class="muted small">${esc(s.Address)}</span></div></div>
    <dl class="facts"><dt>If the gateway goes offline</dt><dd>${s.MaxOffline ? `<b>Strict:</b> closes after ${left(s.MaxOffline / 1e6)}` : "<b>Best effort:</b> open access runs until its time is up"}</dd></dl>${isAdmin() ? `<div class="cardacts"><button class="link" data-act="mode" data-id="${esc(s.ID)}">Change the offline rule</button><button class="link bad" data-act="rm-service" data-id="${esc(s.ID)}">Remove</button></div>` : ""}</div>`).join("") || `<div class="card empty">No services yet.</div>`}</div>
    ${isAdmin() ? title("People", "person", "Add a person") + `<div class="grid3">${d.users.map((u) => `<div class="card"><div class="who">${avatar(u.Name)}<div><b>${esc(u.Name)}</b><br><span class="muted small">${esc(u.Email)}</span></div></div>
    <dl class="facts"><dt>Role</dt><dd>${u.Role === "admin" ? "Administrator" : "Engineer"}${u.offboarded ? ", offboarded" : ""}</dd><dt>Personal token</dt><dd>${u.has_token ? "Yes" : "None"}</dd><dt>Devices</dt><dd>${esc(devicesOf(u.ID).map((x) => x.Name).join(", ") || "None")}</dd></dl>
    ${u.Role === "engineer" ? `<div class="cardacts"><button class="link" data-act="token" data-id="${esc(u.ID)}">New token</button>${!u.offboarded || devicesOf(u.ID).length ? `<button class="link bad" data-act="offboard" data-id="${esc(u.ID)}">Offboard</button>` : ""}</div>` : ""}</div>`).join("")}</div>` : ""}
    ${title(isAdmin() ? "Devices" : "My devices", "device", "Add a device")}<div class="grid3">${d.devices.map((x) => `<div class="card"><div class="who">${avatar(personById(x.UserID).Name)}<div><b>${esc(x.Name)}</b><br><span class="muted small">${esc(personById(x.UserID).Name)}</span></div></div>
    <dl class="facts"><dt>Tunnel address</dt><dd>${esc(x.TunnelIP)}</dd>${x.RetiredAt ? `<dt>Retired</dt><dd>${when(x.RetiredAt)}. ${esc(x.RetireReason)}</dd>` : ""}</dl>${x.RetiredAt ? "" : `<div class="cardacts"><button class="link" data-act="wgfile" data-id="${esc(x.ID)}">WireGuard file</button>${isAdmin() ? `<button class="link bad" data-act="retire" data-id="${esc(x.ID)}">Retire</button>` : ""}</div>`}</div>`).join("") || `<div class="card empty">No devices are registered.</div>`}</div>`);
}
const personById = (id) => S.dir.users.find((u) => u.ID === id) || { Name: "Unknown", Email: "" };

// The control-plane log never uses the confirmed (green) or closed look: an
// entry there is a decision, not proof that the gateway acted.
function evLook(kind, agent) {
  if (/reject|denied|refus/.test(kind)) return ["t-bad", "bad"];
  if (!agent) return ["t-info", /request/.test(kind) ? "ask" : /user_created|login|identity|role|logout|token/.test(kind) ? "person" : /revo|retire|offboard|removed/.test(kind) ? "shut" : /grant/.test(kind) ? "open" : "net"];
  if (/revo|retire|logout|remov|expired|end_verified|not_present/.test(kind)) return ["t-done", "shut"];
  if (/grant|install|approved/.test(kind)) return ["t-ok", "open"];
  return ["t-info", "net"];
}
const words = (k) => { const s = String(k).replace(/_/g, " "); return s[0].toUpperCase() + s.slice(1); };
function renderActivity() {
  const agent = S.src === "agent", q = $("aq").value.trim().toLowerCase();
  $("actSub").textContent = agent ? "What the gateways reported back, with the time on their own clock." : "Every decision and sign-in this server recorded. An entry here does not prove that the gateway acted on it.";
  document.querySelectorAll("#srcSeg button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.src === S.src)));
  const all = [...S.events].reverse(); // the server did the searching
  setHTML($("activity"), all.length ? all.slice(0, S.evMax).map((e) => { const [c, i] = evLook(e.Kind, agent);
    return `<div class="ev"><span class="dot ${c}">${ico(i)}</span><div class="num">${when(agent ? e.AgentTime || e.RecordedAt : e.RecordedAt, true)}</div><div><b>${esc(words(e.Kind))}</b><small>${esc(nameOf(e.Actor))}</small>${agent ? `<span class="tag ${e.Simulated ? "" : "real"}">${e.Simulated ? "Simulated" : "Real"}</span>` : ""}</div>
      <div><p>${localize(e.Message)}</p>${S.grants.some((g) => g.id === e.GrantID) ? `<button class="link" data-act="details" data-id="${esc(e.GrantID)}">See the access</button>` : ""}</div></div>`; }).join("") + (all.length >= S.evMax ? `<div class="more"><button class="btn" data-act="more">Show older entries</button></div>` : "")
    : `<div class="empty"><b>${q ? "Nothing matches your search" : agent ? "No gateway reports yet" : "Nothing recorded yet"}</b></div>`);
}

function renderStates() {
  setHTML($("states"), Object.keys(STATES).map((k) => `<dt>${chip(k)}</dt><dd>${esc(STATES[k].help)}</dd>`).join(""));
}

/* ---------- details drawer ---------- */

function renderDrawer() {
  const g = S.grants && S.grants.find((x) => x.id === S.drawer);
  if (!g) { if ($("drawer").open) $("drawer").close(); return; }
  const r = g.recorded, c = g.agent_confirmed, k = stateOf(g), st = STATES[k];
  const kindTxt = (a) => a && a.simulated ? "SIMULATED" : "REAL (kernel data plane)";
  const step = (done, by, title, sub, wait) => `<li class="${done ? "" : "todo"}"><span class="mk ${done ? (by === "gw" ? "t-ok" : "t-info") : ""}">${ico(done ? "check" : "wait")}</span><b>${title}</b><span class="by ${by === "gw" ? "t-ok" : "t-info"}">${by === "gw" ? "Gateway confirmed" : "Control plane recorded"}</span><small>${done ? sub : wait}</small></li>`;
  // "Gateway confirmed" may only label a step the gateway has really reported.
  const todo = (title, wait) => `<li class="todo"><span class="mk">${ico("wait")}</span><b>${title}</b><small>${wait}</small></li>`;
  const gw = (a, title) => step(true, "gw", title, `${when(a.agent_time, true)} on the gateway's clock, received ${when(a.received_at, true)}. ${kindTxt(a)}`);
  let tl = step(true, "cp", "Access granted", `${when(r.issued_at, true)} by ${esc(nameOf(r.granted_by))}. Reason: ${esc(r.reason)}`);
  tl += r.grant_sent_at ? step(true, "cp", "Sent to the gateway", when(r.grant_sent_at, true)) : todo("Send to the gateway", r.revoked_at ? "It was revoked before it was sent." : "The gateway has not checked in yet.");
  if (c.rejected) tl += `<li><span class="mk t-bad">${ico("bad")}</span><b>Gateway refused it</b><small>${when(c.rejected.agent_time, true)}. ${esc(c.rejected.detail)}</small></li>`;
  else if (c.installed) tl += gw(c.installed, "Gate opened");
  else if (k === "pending") tl += todo("Gate opened", "Waiting for the gateway to confirm.");
  if (r.revoked_at) {
    tl += step(true, "cp", "Access revoked", `${when(r.revoked_at, true)} by ${esc(nameOf(r.revoked_by))}. Reason: ${esc(r.revoke_reason)}`);
    tl += r.revocation_sent_at ? step(true, "cp", "Revocation sent to the gateway", when(r.revocation_sent_at, true)) : "";
  }
  const closed = c.revocation_ack || c.local_expiry;
  if (closed) tl += gw(closed, "Gate closed");
  else if (k === "revoked" || k === "expired") tl += step(true, "gw", "Gate closed", "The gateway checked after a restart, or before opening anything, that the access is not there.");
  else if (k !== "refused") tl += todo(r.revoked_at || k === "unconfirmed" ? "Gate closed" : "Gate closes by itself", r.revoked_at || k === "unconfirmed" ? "Not confirmed by the gateway yet." : `At ${when(r.expires_at)}, even if this server is offline.`);
  const a = agentOf(g);
  setHTML($("drawerBody"), `<div class="dhead"><h2>Access details</h2><button class="iconbtn" data-act="close" aria-label="Close">${ico("x")}</button></div><div class="dbody">
    <div class="path"><div class="who">${avatar(g.user)}<div><b>${esc(g.user)}</b><small>${esc(g.device)}</small></div></div>${ico("arrow", "arr")}<div class="who">${svcIcon(g.service)}<div><b>${esc(g.service)}</b><small>${esc(g.service_addr)}</small></div></div></div>
    <div class="verdict ${st.cls}">${chip(k)} ${simTag(g)}${k === "active" ? `<div class="num" data-left="${esc(r.expires_at)}" data-suffix=" left"></div>` : ""}<p>${esc(st.help)}</p>
      ${g.worst_case_enforced_by ? `<p><b>Worst case, it stops by ${when(g.worst_case_enforced_by, true)}</b> even if the gateway never hears about the revocation.</p>` : ""}
      ${!ENDED.includes(k) && contactLost(g) ? `<p><b>The gateway is out of contact.</b> It was last seen ${when(c.agent_last_seen, true)}, so this may be out of date.</p>` : ""}</div>
    ${canRevoke(g) ? `<button class="btn danger wide" data-act="revoke" data-id="${esc(g.id)}" data-k="drev">Revoke this access</button><br><br>` : ""}
    <h3>What happened, step by step</h3><ol class="tl">${tl}</ol>
    <details><summary>Technical details</summary><dl class="facts"><dt>Exact status</dt><dd>${esc(g.status)}</dd><dt>Explanation</dt><dd>${localize(g.explanation)}</dd><dt>Grant ID</dt><dd><code>${esc(g.id)}</code></dd><dt>Gateway</dt><dd>${esc(g.agent)}${a ? ` (${esc(a.Backend)})` : ""}, last seen ${when(c.agent_last_seen, true)}</dd>
      <dt>Expires</dt><dd>${when(r.expires_at, true)}</dd><dt>If offline</dt><dd>${g.max_offline ? `Strict: closes after ${esc(dur(g.max_offline))} without contact` : "Best effort: runs until its time is up"}</dd>${c.last_decision ? `<dt>Last attempt</dt><dd>${esc(c.last_decision.kind)} at ${when(c.last_decision.agent_time, true)}</dd>` : ""}</dl></details>
    <details><summary>Full history of this access</summary><div class="hist">${S.history.map((e) => `<p><b>${esc(words(e.Kind))}</b> <span class="muted">${when(e.RecordedAt, true)}, ${e.Source === "agent" ? "gateway" : esc(nameOf(e.Actor))}</span><br>${localize(e.Message)}</p>`).join("")}</div></details></div>`);
}
async function loadHistory() {
  const id = S.drawer;
  try { const h = await api("/api/audit?grant=" + encodeURIComponent(id)); if (S.drawer === id) S.history = h.events; } catch (e) { /* the drawer still shows the steps */ }
}
async function openDrawer(id) {
  S.drawer = id; S.history = [];
  renderDrawer(); tick();
  if (!$("drawer").open) $("drawer").showModal();
  await loadHistory();
  renderDrawer(); tick();
}

/* ---------- dialogs ---------- */

let onSubmit = null;
function dialog(title, body, button, cls, submit) {
  onSubmit = submit;
  delete $("dlg").dataset.keep;
  $("dlg").innerHTML = `<form method="dialog"><div class="dhead"><h2 id="dlgTitle">${title}</h2><button type="button" class="iconbtn" data-act="closedlg" aria-label="Close">${ico("x")}</button></div>
    <div class="dbody">${body}<div class="alert bad" id="dlgErr" role="alert" hidden></div></div>
    <div class="dfoot"><button type="button" class="btn" data-act="closedlg">Cancel</button><button class="btn ${cls}" id="dlgOK">${button}</button></div></form>`;
  $("dlg").showModal();
}
$("dlg").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("dlgOK").disabled = true; $("dlgErr").hidden = true;
  try { const next = await onSubmit(new FormData(ev.target)); $("dlg").close(); if (typeof next === "function") next(); await refresh(); }
  catch (e) { $("dlgErr").textContent = e.message; $("dlgErr").hidden = false; $("dlgErr").scrollIntoView({ block: "nearest" }); }
  finally { if ($("dlgOK")) $("dlgOK").disabled = false; }
});
$("dlg").addEventListener("input", () => { if ($("dlgErr")) $("dlgErr").hidden = true; }); // the message was about the old text
$("dlg").addEventListener("cancel", (ev) => { if ($("dlg").dataset.keep) ev.preventDefault(); }); // Escape must not lose a token

const REASONS = ["Work finished early", "Given by mistake", "Device lost or stolen"];
function askReason(title, text, button, cls, quick, required, submit) {
  dialog(title, `<p>${text}</p>${quick ? `<fieldset><legend>Quick reasons</legend><div class="opts chips">${quick.map((q) => `<button type="button" class="btn sm" data-reason="${esc(q)}">${esc(q)}</button>`).join("")}</div></fieldset>` : ""}
    <label class="field">${required ? "Reason (saved in the activity log)" : "Note (optional)"}<input name="reason" ${required ? "required" : ""} maxlength="400" autocomplete="off"></label>`, button, cls, (f) => submit(String(f.get("reason")).trim()));
}
function revokeDialog(id) {
  const g = S.grants.find((x) => x.id === id);
  if (!g) return;
  askReason("Revoke this access?", `<b>${esc(g.user)}</b> will lose <b>${esc(g.service)}</b> on ${esc(g.device)}. It is confirmed only when the gateway reports that the gate is closed.`, "Revoke", "danger solid", REASONS, true, async (reason) => {
    await api(`/api/grants/${encodeURIComponent(id)}/revoke`, { reason });
    toast("t-warn", "wait", "Revocation recorded. Waiting for the gateway to confirm.");
  });
}
function decideDialog(id, yes) {
  const r = S.requests.find((x) => x.id === id);
  if (!r) return;
  const what = `<b>${esc(nameOf(r.requester))}</b> asked for <b>${esc(r.service)}</b> from ${esc(r.device)} for <b>${esc(dur(r.duration))}</b>.`;
  askReason(yes ? "Approve this request?" : "Refuse this request?", what + (yes ? " The time starts when you approve." : ""), yes ? "Approve" : "Refuse", yes ? "primary" : "danger solid", yes ? null : ["Not needed for this work", "Ask again with a work order"], !yes, async (reason) => {
    await api(`/api/requests/${encodeURIComponent(id)}/${yes ? "approve" : "deny"}`, { reason });
    toast(yes ? "t-warn" : "t-done", yes ? "wait" : "check", yes ? "Approved. Waiting for the gateway to open it." : "Request refused.");
  });
}

/* ---------- setup: people, devices, services ---------- */

function addPerson() {
  dialog("Add a person", `<p>They join as an engineer: they can ask for access, but not give it. Administrators are added on the server with <code>pacp add-admin</code>.</p>
    <label class="field">Name<input name="name" required maxlength="100" autocomplete="off"></label>
    <label class="field">Email<input name="email" type="email" required maxlength="254" autocomplete="off"></label>`, "Add", "primary", async (f) => {
    const r = await api("/api/users", { name: f.get("name"), email: f.get("email") });
    await refresh();
    return () => showSecret(`${esc(r.user.Name)} was added`, `Give this personal token to ${esc(r.user.Name)} privately. They sign in with ${esc(r.user.Email)} and the token. Next, add their device.`, [["Personal token", r.token]]);
  });
}
function newToken(id) {
  const u = personById(id);
  dialog("Make a new token?", `<p>The old token of <b>${esc(u.Name)}</b> stops working at once.</p>`, "Make a new token", "primary", async () => {
    const r = await api(`/api/users/${encodeURIComponent(id)}/token`, {});
    return () => showSecret("New token", `Give it to ${esc(u.Name)} privately.`, [["Personal token", r.token]]);
  });
}
// showSecret shows values that cannot be shown again. Only the button closes it.
function showSecret(title, text, values) {
  dialog(title, `<p>${text}</p><div class="alert info">Copy ${values.length > 1 ? "these" : "it"} now. It is not stored and cannot be shown again.</div>
    ${values.map(([l, v]) => `<label class="field">${esc(l)}<span class="secret"><input readonly value="${esc(v)}" spellcheck="false"><button type="button" class="btn" data-copy>Copy</button></span></label>`).join("")}`, "I have saved it", "primary", async () => {});
  $("dlg").querySelectorAll("[data-act=closedlg]").forEach((b) => b.remove());
  $("dlg").dataset.keep = "1";
}

// The file is put together in the browser, so the private key never leaves it.
function downloadButton(file, text) {
  const b = document.createElement("button");
  b.type = "button"; b.className = "btn wide"; b.id = "wgDownload"; b.textContent = "Download " + file.filename;
  b.onclick = () => save(file.filename, new Blob([text], { type: "application/octet-stream" }));
  $("dlgErr").before(b);
}
function save(name, blob) {
  const a = document.createElement("a"), url = URL.createObjectURL(blob);
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function wgFile(id) {
  try {
    const f = await api(`/api/devices/${encodeURIComponent(id)}/wireguard`);
    dialog(`WireGuard file for ${esc(f.device)}`, `<p>Everything is filled in except the private key. This server never has it, so replace <code>${esc(f.private_key_placeholder)}</code> with the key kept on the device.</p>
      <pre class="conf">${esc(f.config)}</pre><p class="muted small">If a service is added later, use a new file. The file opens nothing by itself: the gateway still blocks everything without access.</p>`, "Done", "primary", async () => {});
    downloadButton(f, f.config);
  } catch (e) { toast("t-bad", "bad", /no gateway with services/.test(e.message) ? "No file yet. An administrator must first set the gateway's WireGuard address in Setup." : e.message); }
}
const GW_SETUP = (f, away) => `<p>Put the file on the gateway machine, next to pacp, and run:</p><pre class="conf">pacp agent -gateway ${esc(f)}</pre><p>Or, on Linux with systemd:</p><pre class="conf">sudo packaging/systemd/install.sh --gateway ${esc(f)} --wireguard</pre>${away ? "" : `<p><b>The address in this file works only on this computer.</b> For a gateway on another machine, start the server so that others can reach it (<code>-addr 0.0.0.0:8443</code>), open this page at the server's real address, and make the file again.</p>`}`;
function gatewayFileReady(title, r) {
  dialog(title, `<p>This file is the gateway's identity. Whoever has it can pretend to be this gateway, so move it privately and delete other copies.</p>${GW_SETUP(r.filename, !r.only_this_computer)}
    <div class="alert info">Download it now. It is not stored and cannot be shown again.</div>`, "I have saved it", "primary", async () => {});
  $("dlg").querySelectorAll("[data-act=closedlg]").forEach((b) => b.remove());
  $("dlg").dataset.keep = "1";
  downloadButton(r, JSON.stringify(r.file, null, 2) + "\n");
}
function addGateway() {
  dialog("Add a gateway", `<p>A gateway is a machine that stands in front of your services and opens or closes the way to them. You get one file to put on it.</p>
    <label class="field">Gateway name<input name="name" required maxlength="63" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]*" title="Letters, digits, dots, dashes and underscores, no spaces" placeholder="plant-2" autocomplete="off"></label>`, "Add", "primary", async (f) => {
    const r = await api("/api/agents", { name: f.get("name") });
    await refresh();
    return () => gatewayFileReady(`${esc(r.file.agent_name)} was added`, r);
  });
}
function newGatewayFile(id) {
  const a = S.dir.agents.find((x) => x.ID === id);
  dialog("Make a new gateway file?", `<p>The file that <b>${esc(a.Name)}</b> uses now stops working at once. Until the new file is on it, the gateway cannot reach this server: open access runs until its time is up, and a revocation is not applied.</p>`, "Make a new file", "danger solid", async () => {
    const r = await api(`/api/agents/${encodeURIComponent(id)}/file`, {});
    return () => gatewayFileReady("New gateway file", r);
  });
}
function gatewayAddress(id) {
  const a = S.dir.agents.find((x) => x.ID === id);
  dialog(`WireGuard address of ${esc(a.Name)}`, `<p>These two values go into the WireGuard file of every device.</p>
    <label class="field">Public key of the gateway<input name="key" required value="${esc(a.WGPublicKey)}" placeholder="44 characters ending in =" autocomplete="off" spellcheck="false"></label>
    <p class="muted small">On the gateway, run <code>wg show wg0 public-key</code> (use your interface's name).</p>
    <label class="field">Address devices connect to<input name="endpoint" required value="${esc(a.WGEndpoint)}" placeholder="vpn.example.com:51820" autocomplete="off" spellcheck="false"></label>
    ${a.WGEndpoint ? `<p class="muted">Devices keep using their old file until they get a new one.</p>` : ""}`, "Save", "primary", async (f) => {
    await api(`/api/agents/${encodeURIComponent(id)}/wireguard`, { public_key: f.get("key"), endpoint: f.get("endpoint") });
    toast("t-info", "check", "Saved. Each device now has a WireGuard file.");
  });
}

const b64 = (u) => { const s = u.replace(/-/g, "+").replace(/_/g, "/"); return s + "=".repeat((4 - s.length % 4) % 4); };
function addDevice() {
  const people = S.dir.users.filter((u) => u.Role === "engineer");
  if (!people.length) return toast("t-bad", "bad", "Add a person first. Every device belongs to someone.");
  let priv = "";
  dialog("Add a device", `${picker("user", "Whose device is it?", people.map((u) => ({ value: u.ID, label: u.Name, sub: u.Email, icon: avatar(u.Name) })))}
    <label class="field">Device name<input name="name" required maxlength="63" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]*" title="Letters, digits, dots, dashes and underscores, no spaces" placeholder="nour-laptop" autocomplete="off"></label>
    <label class="field">WireGuard public key<input name="key" required placeholder="44 characters ending in =" autocomplete="off" spellcheck="false"></label>
    <p class="muted small">The key is how the gateway recognises this one device. WireGuard shows it when you add a tunnel. No WireGuard yet? <button type="button" class="link" id="genKey">Make a key pair in this browser</button></p>`, "Add", "primary", async (f) => {
    const d = await api("/api/devices", { user_id: f.get("user"), name: f.get("name"), wg_public_key: f.get("key") });
    await refresh();
    if (!priv) return void toast("t-info", "check", `${d.Name} was added.`);
    const file = await api(`/api/devices/${encodeURIComponent(d.ID)}/wireguard`).catch(() => null);
    return () => {
      showSecret(`${esc(d.Name)} was added`, `The private key was made in this browser and was not sent to the server. ${file ? "Download the WireGuard file, move it to that device and import it in WireGuard. Then delete other copies: whoever has the file can act as this device." : "Put these in WireGuard on that device. Set the gateway's WireGuard address in Setup to get a ready-made file next time."}`, [["Private key", priv], ["Tunnel address", d.TunnelIP + "/32"]]);
      if (file) downloadButton(file, file.config.replace(file.private_key_placeholder, priv));
    };
  });
  const key = $("dlg").querySelector("[name=key]");
  key.addEventListener("input", () => { priv = ""; });
  $("genKey").onclick = async () => {
    try {
      const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
      const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
      key.value = b64(jwk.x); priv = b64(jwk.d); $("dlgErr").hidden = true;
      $("genKey").replaceWith("Key pair ready. The private key is shown after you add the device.");
    } catch (e) { $("dlgErr").textContent = "This browser cannot make the key. Install WireGuard on the device and copy its public key from there."; $("dlgErr").hidden = false; }
  };
}

const RULES = [["0", "Best effort", "Open access runs until its time is up"], ["10m", "Strict, 10 min", "Closes after 10 minutes offline"], ["1h", "Strict, 1 hour", "Closes after 1 hour offline"]];
const rulePicker = (v) => picker("rule", "If the gateway cannot reach this server", RULES.map(([value, label, sub]) => ({ value, label, sub, icon: "" })), v);
function addService() {
  if (!S.dir.agents.length) return toast("t-bad", "bad", "There is no gateway to put the service behind.");
  dialog("Add a service", `<label class="field">Service name<input name="name" required maxlength="63" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]*" title="Letters, digits, dots, dashes and underscores, no spaces" placeholder="wiki" autocomplete="off"></label>
    <label class="field">Address and port<input name="address" required placeholder="10.20.0.40:443" autocomplete="off" spellcheck="false"></label>
    ${picker("proto", "Protocol", [{ value: "", label: "TCP", sub: "web, SSH, remote desktop, databases", icon: "" }, { value: "/udp", label: "UDP", sub: "DNS, SNMP and similar", icon: "" }])}
    <p class="muted small">An IPv6 address goes in brackets: <code>[fd00:20::15]:443</code></p>
    ${picker("agent", "Behind which gateway?", S.dir.agents.map((a) => ({ value: a.ID, label: a.Name, sub: agentSim(a) ? "simulated" : "real blocking", icon: `<span class="av sq h5">${ico("shut")}</span>` })))}${rulePicker("0")}`, "Add", "primary", async (f) => {
    const s = await api("/api/services", { name: f.get("name"), address: f.get("address").trim() + f.get("proto"), agent_id: f.get("agent"), max_offline: f.get("rule") });
    toast("t-info", "check", `${s.Name} was added. Nobody can reach it until you give access.`);
  });
}
function changeRule(id) {
  const s = S.dir.services.find((x) => x.ID === id), cur = RULES.find(([v]) => durMs(v) * 1e6 === s.MaxOffline);
  dialog(`Offline rule for ${esc(s.Name)}`, `${s.MaxOffline && !cur ? `<p>Now: strict, closes after ${left(s.MaxOffline / 1e6)}.</p>` : ""}${rulePicker(cur ? cur[0] : "0")}<p class="muted">The rule applies to access given from now on. Access that is already open keeps its old rule.</p>`, "Save", "primary", async (f) => {
    await api(`/api/services/${encodeURIComponent(id)}/mode`, { max_offline: f.get("rule") });
    toast("t-info", "check", `The offline rule of ${s.Name} was changed.`);
  });
}
const liveOn = (test) => S.grants.filter((g) => g.recorded.state === "active" && !ENDED.includes(stateOf(g)) && test(g)).length;
const revokedNote = (n) => n ? ` ${n} open access ${n > 1 ? "grants" : "grant"} will be revoked, and confirmed once the gateway reports back.` : "";
function retire(id) {
  const d = S.dir.devices.find((x) => x.ID === id), u = personById(d.UserID);
  askReason("Retire this device?", `<b>${esc(d.Name)}</b> of ${esc(u.Name)} can never be used again. This cannot be undone.${revokedNote(liveOn((g) => g.device === d.Name && g.user_email === u.Email))}`, "Retire", "danger solid", ["Lost or stolen", "Replaced by a new device"], true, async (reason) => {
    await api(`/api/devices/${encodeURIComponent(id)}/retire`, { reason });
    toast("t-info", "check", `${d.Name} was retired.`);
  });
}
function removeService(id) {
  const s = S.dir.services.find((x) => x.ID === id);
  askReason("Remove this service?", `<b>${esc(s.Name)}</b> at ${esc(s.Address)} leaves SessionGrant and its gateway stops guarding that address.${revokedNote(liveOn((g) => g.service === s.Name))} The history stays in the log. To change its address or its gateway, remove it and add it again.`, "Remove", "danger solid", ["The address was wrong", "Moves to another gateway", "No longer used"], true, async (reason) => {
    await api(`/api/services/${encodeURIComponent(id)}/remove`, { reason });
    toast("t-info", "check", `${s.Name} was removed.`);
  });
}
function removeGateway(id) {
  const a = S.dir.agents.find((x) => x.ID === id);
  askReason("Remove this gateway?", `The file of <b>${esc(a.Name)}</b> stops working at once. Stop pacp on that machine afterwards.`, "Remove", "danger solid", ["Replaced by another machine", "No longer used"], true, async (reason) => {
    await api(`/api/agents/${encodeURIComponent(id)}/remove`, { reason });
    toast("t-info", "check", `${a.Name} was removed.`);
  });
}
function offboard(id) {
  const u = personById(id);
  askReason(`Offboard ${esc(u.Name)}?`, `Their token and sign-ins stop working and all their devices are retired. Retired devices cannot be brought back.${revokedNote(liveOn((g) => g.user_email === u.Email))} The history stays in the log.`, "Offboard", "danger solid", ["Left the company", "Contract ended"], true, async (reason) => {
    await api(`/api/users/${encodeURIComponent(id)}/offboard`, { reason });
    toast("t-info", "check", `${u.Name} was offboarded.`);
  });
}

const myDevices = () => { const u = S.dir && S.dir.users.find((x) => x.Email === S.me.email); return u ? devicesOf(u.ID) : []; };
const devicesOf = (uid) => S.dir.devices.filter((d) => d.UserID === uid && !d.RetiredAt);
// A few choices are shown as cards; long lists become an ordinary select.
function picker(name, legend, options, value) {
  if (!options.length) return `<fieldset><legend>${legend}</legend><p class="muted">No registered device. An administrator has to register one first.</p></fieldset>`;
  const v = options.some((o) => o.value === value) ? value : options[0].value;
  if (options.length > 6) return `<label class="field">${legend}<select name="${name}">${options.map((o) => `<option value="${esc(o.value)}" ${o.value === v ? "selected" : ""}>${esc(o.label)} (${esc(o.sub)})</option>`).join("")}</select></label>`;
  return `<fieldset><legend>${legend}</legend><div class="opts">${options.map((o) => `<label class="opt"><input type="radio" name="${name}" value="${esc(o.value)}" ${o.value === v ? "checked" : ""}>${o.icon}<span><b>${esc(o.label)}</b><small>${esc(o.sub)}</small></span></label>`).join("")}</div></fieldset>`;
}
function accessDialog(give, pre = {}) {
  const people = S.dir.users.filter((u) => u.Role === "engineer");
  if (give && !people.length) return toast("t-bad", "bad", "There is nobody to give access to yet. Users with the engineer role appear here.");
  const max = S.info ? durMs(S.info.max_grant_duration) : 8 * 3600e3;
  const times = ["30m", "1h", "2h", "4h", "8h"].filter((d) => durMs(d) <= max);
  const devPick = (uid) => picker("device", give ? "From which device?" : "From which of your devices?", devicesOf(uid).map((d) => ({ value: d.Name, label: d.Name, sub: "only this device", icon: `<span class="av sq h7">${ico("laptop")}</span>` })), pre.device);
  const first = give ? people.find((u) => u.Email === pre.user) || people[0] : S.dir.users.find((u) => u.Email === S.me.email);
  const def = times.includes("2h") ? "2h" : times[0] || "other";
  dialog(give ? "Give access" : "Ask for access", `${give ? picker("user", "Who needs access?", people.map((u) => ({ value: u.Email, label: u.Name, sub: u.Email, icon: avatar(u.Name) })), first.Email) : ""}
    <div id="fDev">${devPick(first.ID)}</div>
    ${picker("service", "To which service?", S.dir.services.map((s) => ({ value: s.Name, label: s.Name, sub: s.Address, icon: svcIcon(s.Name) })), pre.service)}
    <fieldset><legend>For how long?</legend><div class="opts chips">${times.map((d) => `<label class="opt"><input type="radio" name="dur" value="${d}" ${d === def ? "checked" : ""}>${d === "1h" ? "1 hour" : d.replace("m", " min").replace("h", " hours")}</label>`).join("")}<label class="opt"><input type="radio" name="dur" value="other" ${def === "other" ? "checked" : ""}>Other</label></div></fieldset>
    <label class="field" id="fOther" ${def === "other" ? "" : "hidden"}>Your own time, up to ${esc(left(max).replace(" 00m", ""))}<input name="other" placeholder="45m or 1h30m" pattern="\\s*(\\d+h)?\\s*(\\d+m)?\\s*" title="For example 45m or 1h30m" autocomplete="off"></label>
    <label class="field">Why? <input name="reason" required maxlength="400" placeholder="Work order or reason, for example WO-4471 calibration" autocomplete="off"></label>
    <div class="preview" id="fPrev" aria-live="polite"></div>`, give ? "Give access" : "Send request", "primary", async (f) => {
    const duration = f.get("dur") === "other" ? String(f.get("other")).replace(/\s/g, "") : f.get("dur");
    if (!durMs(duration)) throw new Error("Write how long, for example 45m or 1h30m.");
    if (!f.get("device")) throw new Error("There is no registered device to use.");
    const body = { device: f.get("device"), service: f.get("service"), duration, reason: String(f.get("reason")).trim() };
    if (give) { await api("/api/grants", { ...body, user_email: f.get("user") }); S.filter = "now"; toast("t-warn", "wait", "Access recorded. Waiting for the gateway to confirm."); }
    else { await api("/api/requests", body); location.hash = "#/requests"; toast("t-info", "ask", "Request sent. An administrator will decide."); }
  });
  const form = $("dlg").querySelector("form");
  const preview = () => {
    const f = new FormData(form), d = f.get("dur") === "other" ? f.get("other") : f.get("dur"), ms = durMs(d || "");
    $("fOther").hidden = f.get("dur") !== "other";
    const who = give ? esc(nameOf(f.get("user"))) : "You";
    $("fPrev").innerHTML = !f.get("device") ? "No device to use." : `<b>${who}</b> ${give ? "can" : "could"} reach <b>${esc(f.get("service"))}</b> from <b>${esc(f.get("device"))}</b> only${ms ? `, for ${esc(left(ms).replace(" 00m", ""))}${give ? ` (until ${clock(now() + ms)})` : " from the moment it is approved"}` : ""}. Then it closes by itself.`;
  };
  form.addEventListener("input", (ev) => {
    if (ev.target.name === "user") $("fDev").innerHTML = devPick(S.dir.users.find((u) => u.Email === ev.target.value).ID);
    preview();
  });
  preview();
}

function toast(cls, icon, text) {
  const el = document.createElement("div");
  el.className = "toast " + cls;
  el.innerHTML = ico(icon) + `<span>${esc(text)}</span>`;
  // A confirmation replaces the "waiting" message it answers.
  if (cls !== "t-warn") $("toasts").querySelectorAll(".t-warn").forEach((w) => w.remove());
  $("toasts").append(el);
  while ($("toasts").children.length > 2) $("toasts").firstChild.remove();
  setTimeout(() => el.remove(), 5500);
}

/* ---------- loading ---------- */

// announce tells the person when the gateway confirms something, which is the
// moment that matters and usually happens a second or two after the click.
function announce(before, after) {
  const old = Object.fromEntries(before.map((g) => [g.id, stateOf(g)]));
  for (const g of after) {
    const k = stateOf(g), sim = simulated(g) ? " (simulated)" : "";
    if (!old[g.id] || old[g.id] === k) continue;
    if (k === "active") toast("t-ok", "open", `The gateway confirmed: ${g.user} can now reach ${g.service}${sim}.`);
    if (k === "revoked" || k === "expired") toast("t-done", "shut", `The gateway confirmed: ${g.user} no longer reaches ${g.service}${sim}.`);
    if (k === "refused") toast("t-bad", "bad", `The gateway refused the access of ${g.user} to ${g.service}.`);
  }
}
function render() {
  if (!S.me || !S.dir || !S.grants) return;
  if (S.view === "activity" && !isAdmin()) S.view = "access";
  document.querySelectorAll(".view").forEach((v) => { v.hidden = v.id !== "v-" + S.view; });
  renderNav();
  $("simBanner").hidden = !(S.dir.agents.some((a) => agentSim(a)) || S.grants.some((g) => !ENDED.includes(stateOf(g)) && simulated(g)));
  ({ access: renderAccess, requests: renderRequests, network: renderNetwork, activity: renderActivity, guide: renderStates })[S.view]();
  if (S.drawer) renderDrawer();
  const n = isAdmin() ? S.requests.filter((r) => r.status === "pending").length : 0;
  document.title = (n ? `(${n}) ` : "") + BRAND;
  tick();
}
const auditURL = (path, limit) => `${path}?source=${S.src}&limit=${limit}&q=${encodeURIComponent($("aq").value.trim())}`;
// The file needs the sign-in headers, so a plain link cannot fetch it.
async function downloadLog() {
  const res = await fetch("/api/audit.csv", { credentials: "same-origin", headers: authHeaders() });
  if (!res.ok) return toast("t-bad", "bad", "The log could not be downloaded.");
  save((res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || "activity.csv", await res.blob());
}
async function refresh() {
  try {
    const [g, r, d, ev] = await Promise.all([api("/api/grants?recent=" + S.recent), api("/api/requests"), api("/api/directory"), S.view === "activity" && isAdmin() ? api(auditURL("/api/audit", S.evMax)) : null, S.drawer ? loadHistory() : null]);
    S.offset = new Date(g.controller_time) - Date.now();
    S.dir = d;
    if (S.grants) {
      announce(S.grants, g.grants);
      if (isAdmin()) r.requests.filter((x) => x.status === "pending" && !S.requests.some((o) => o.id === x.id)).forEach((x) => toast("t-info", "ask", `${nameOf(x.requester)} asks for ${x.service}.`));
    }
    S.total = g.total ?? g.grants.length; S.grants = g.grants; S.requests = r.requests;
    if (ev) S.events = ev.events;
    S.lastOK = Date.now();
    $("lost").hidden = true; document.body.classList.remove("stale");
    render();
  } catch (e) {
    if (e.status === 401) return showSignIn("You are signed out. Sign in again to continue.");
    // Old data must not look like live data.
    $("lost").textContent = `No contact with the server${S.lastOK ? ` since ${clock(S.lastOK + S.offset, true)}. What you see below may be out of date` : ""}. Trying again.`;
    $("lost").hidden = false; document.body.classList.add("stale");
  }
}
let timer = 0;
async function loop() {
  clearTimeout(timer);
  if (S.me && !document.hidden) await refresh();
  if (!S.me) return;
  const waiting = S.grants && S.grants.some((g) => ["pending", "revoking"].includes(stateOf(g)) && !contactLost(g));
  clearTimeout(timer);
  timer = setTimeout(loop, waiting ? 1000 : 3000);
}

/* ---------- sign in ---------- */

function showSignIn(msg) {
  S.me = S.session = S.grants = null; S.drawer = null; clearTimeout(timer);
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  $("app").hidden = true; $("signin").hidden = false; document.body.classList.remove("booting");
  $("sso").hidden = !S.sso;
  $("tokenHint").textContent = S.sso ? "Or use an API token (for scripts and the demo)." : "Use your email and personal token.";
  $("tokenBtn").classList.toggle("primary", !S.sso);
  $("actor").value = creds().actor; $("tok").value = "";
  $("signinErr").textContent = msg || ""; $("signinErr").hidden = !msg;
}
async function start(me) {
  S.me = me;
  S.info = await api("/api/info").catch(() => null);
  $("signin").hidden = true; $("app").hidden = false; document.body.classList.remove("booting");
  route();
  await loop();
}
$("tokenForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  localStorage.setItem("pacp.tok", $("tok").value.trim());
  localStorage.setItem("pacp.actor", $("actor").value.trim());
  $("tokenBtn").disabled = true;
  try { await start(await api("/api/me")); }
  catch (e) { localStorage.removeItem("pacp.tok"); showSignIn(e.status === 401 ? "That email and token do not match." : "Could not sign in: " + e.message); }
  finally { $("tokenBtn").disabled = false; }
});
async function signOut() {
  if (S.session) {
    try { await api("/auth/logout", {}); } catch (e) { return toast("t-bad", "bad", "Could not sign out: " + e.message); }
  }
  localStorage.removeItem("pacp.tok");
  showSignIn();
}

/* ---------- events ---------- */

function route() {
  const v = location.hash.slice(2);
  if (["access", "requests", "network", "activity", "guide"].includes(v)) { if (v !== S.view) { S.view = v; scrollTo(0, 0); } }
  render();
  if (S.view === "activity") refresh();
}
addEventListener("hashchange", () => { if (S.me) { route(); $("main").focus({ preventScroll: true }); } });
document.addEventListener("click", (ev) => {
  const src = ev.target.closest("[data-src]"), rs = ev.target.closest("[data-reason]"), b = ev.target.closest("[data-act]");
  if (src) { S.src = src.dataset.src; S.events = []; S.evMax = 100; refresh(); }
  if (rs) { const i = $("dlg").querySelector("[name=reason]"); i.value = rs.dataset.reason; i.focus(); }
  const cp = ev.target.closest("[data-copy]");
  if (cp) { const i = cp.previousElementSibling; i.select(); navigator.clipboard.writeText(i.value).then(() => { cp.textContent = "Copied"; }, () => { cp.textContent = "Press Ctrl+C"; }); }
  if (ev.target === $("drawer")) $("drawer").close();
  if (!b) return;
  const act = b.dataset.act, id = b.dataset.id;
  if (act.startsWith("f-")) { S.filter = act.slice(2); render(); if (b.classList.contains("tile")) $("list").scrollIntoView({ block: "nearest", behavior: "smooth" }); }
  else if (act === "new") accessDialog(isAdmin(), b.dataset);
  else if (act === "ask") accessDialog(false);
  else if (act === "requests") location.hash = "#/requests";
  else if (act === "details") openDrawer(id);
  else if (act === "revoke") revokeDialog(id);
  else if (act === "approve" || act === "deny") decideDialog(id, act === "approve");
  else if (act === "setup") location.hash = "#/network";
  else if (act === "add-person") addPerson();
  else if (act === "add-device") addDevice();
  else if (act === "add-service") addService();
  else if (act === "token") newToken(id);
  else if (act === "offboard") offboard(id);
  else if (act === "retire") retire(id);
  else if (act === "mode") changeRule(id);
  else if (act === "rm-service") removeService(id);
  else if (act === "rm-gateway") removeGateway(id);
  else if (act === "gateway") gatewayAddress(id);
  else if (act === "wgfile") wgFile(id);
  else if (act === "add-gateway") addGateway();
  else if (act === "gwfile") newGatewayFile(id);
  else if (act === "csv") downloadLog();
  else if (act === "allgrants") { S.recent = 1e9; refresh(); }
  else if (act === "more") { S.evMax += 200; refresh(); }
  else if (act === "close") $("drawer").close();
  else if (act === "closedlg") $("dlg").close();
  else if (act === "signout") signOut();
  else if (act === "theme") { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = t; localStorage.setItem("pacp.theme", t); renderNav(); }
});
$("drawer").addEventListener("close", () => { S.drawer = null; });
$("q").addEventListener("input", () => { renderList(); tick(); });
let typing = 0;
$("aq").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => { S.evMax = 100; refresh(); }, 250); });
document.addEventListener("visibilitychange", () => { if (!document.hidden && S.me) loop(); });
new ResizeObserver(() => { if (S.grants && S.view === "access") drawWires(); }).observe($("map"));
setInterval(tick, 1000);

(async () => {
  // `pacp up` opens the console with #actor=...&tok=... so a first-time user is
  // signed in without copying a token. The fragment never reaches the server,
  // and it is removed from the address bar and history at once.
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get("tok") && h.get("actor")) {
    localStorage.setItem("pacp.tok", h.get("tok")); localStorage.setItem("pacp.actor", h.get("actor"));
    history.replaceState(null, "", location.pathname + location.search);
  }
  S.sso = !!(await fetch("/api/auth/config").then((r) => r.json()).catch(() => ({}))).sso;
  if (S.sso) {
    const me = await fetch("/api/me", { credentials: "same-origin" }).then((r) => r.ok ? r.json() : null).catch(() => null);
    if (me && me.via === "session") { S.session = me; return start(me); }
  }
  if (!creds().tok) return showSignIn();
  try { await start(await api("/api/me")); }
  catch (e) { showSignIn(e.status === 401 ? "Your saved sign-in no longer works. Sign in again." : "Could not reach the server: " + e.message); }
})();
