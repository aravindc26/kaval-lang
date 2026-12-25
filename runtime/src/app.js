"use strict";
// Kaval in the browser. Everything on screen is made with createElement and text, never from HTML text.
const K = (() => {
  const K = {};
  // ---- values, shown the same way the server shows them
  const range = (n) => { if (!Number.isSafeInteger(n)) throw K.fail("A number is out of range"); return n; };
  K.n = range;
  K.div = (a, b) => { if (b === 0) throw K.fail("A number is out of range"); return range(Math.trunc(a / b)); };
  K.rem = (a, b) => { if (b === 0) throw K.fail("A number is out of range"); return range(a % b); };
  K.t = (s) => Date.parse(s);
  K.now = () => new Date().toISOString();
  K.today = () => new Date().toISOString().slice(0, 10);
  K.plain = (n) => { const a = Math.abs(n); return (n < 0 ? "-" : "") + Math.floor(a / 100) + "." + String(a % 100).padStart(2, "0"); };
  K.cash = (n) => { const [w, c] = K.plain(n).split("."); return w.replace(/\B(?=(\d{3})+$)/g, ",") + "." + c; };
  K.nice = (s) => { s = s.replaceAll("_", " "); return s.charAt(0).toUpperCase() + s.slice(1); };
  const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  K.day = (s) => { const [y, m, d] = s.split("-").map(Number); return `${d} ${MONTH[m - 1]} ${y}`; };
  K.when = (s) => { const d = new Date(s); return `${K.day(d.toISOString().slice(0, 10))}, ${d.toISOString().slice(11, 16)} UTC`; };
  K.or = (v, f) => (v == null ? "" : f(v));
  K.id = (v, i) => (v !== null && typeof v === "object" && v.id ? v.id : i);
  K.add = (l, v) => [...l, v];
  K.remove = (l, v) => l.filter((x) => x.id !== v.id);
  K.replace = (l, v) => l.map((x) => (x.id === v.id ? v : x));
  K.c = (...v) => v.filter(Boolean).join(" ");

  // ---- talking to the app: only to its own address, and only to endpoints a component uses
  class Problem extends Error {}
  K.fail = (m) => new Problem(m);
  K.why = (e) => (e instanceof Problem ? e.message : "Something went wrong");
  const check = () => document.querySelector('meta[name="kaval"]')?.content ?? "";
  K.ask = async (n, v) => {
    let r, b;
    try {
      r = await fetch("/_call/" + n, { method: "POST", credentials: "same-origin", redirect: "error", headers: { "content-type": "application/json", "x-kaval-check": check() }, body: JSON.stringify(v) });
      b = await r.json();
    } catch { throw K.fail("Can't reach the app. Check your connection and try again."); }
    if (r.status === 401) { location.reload(); return new Promise(() => {}); }
    if (!r.ok) throw K.fail(typeof b?.error === "string" ? b.error.replaceAll("`", "") : "Something went wrong");
    return b;
  };
  K.url = (path, v) => {
    const q = [], left = { ...v };
    const p = path.split("/").map((s) => { if (s[0] !== ":") return s; const k = s.slice(1), x = left[k]; delete left[k]; return encodeURIComponent(String(x)); }).join("/");
    for (const [k, x] of Object.entries(left)) if (x != null) q.push(k + "=" + encodeURIComponent(String(x)));
    return p + (q.length ? "?" + q.join("&") : "");
  };
  K.go = (u) => { if (u[0] === "/" && u[1] !== "/" && u[1] !== "\\") location.assign(u); return new Promise(() => {}); };

  // ---- the screen
  const TAGS = new Set(["h1", "h2", "p", "div", "a", "button", "label", "input", "textarea", "select", "option", "small"]);
  const PLAIN = new Set(["href", "rel", "id", "for", "type", "inputmode", "min", "max", "step", "minlength", "maxlength", "rows", "autocomplete", "role", "aria-invalid", "aria-disabled"]);
  K.h = (t, k, a, c) => ({ t, k, a, c });
  const set = (el, a, old) => {
    for (const n in { ...old, ...a }) {
      const v = a[n];
      if (n === "value") { if (el.value !== v) el.value = v; }
      else if (n === "checked") el.checked = v;
      else if (n === "disabled") el.disabled = v;
      else if (n === "selected") el.selected = v;
      else if (n === "c") { if (el.className !== v) el.className = v ?? ""; }
      else if (n[0] === "$") el[n] = v; // handlers, read by the listeners below
      else if (PLAIN.has(n) && v !== old[n]) { if (v == null || v === false) el.removeAttribute(n); else el.setAttribute(n, v === true ? "" : String(v)); }
    }
  };
  const make = (v) => {
    if (typeof v === "string") return document.createTextNode(v);
    if (v.comp) { v.x = new Live(v); return v.x.el; }
    if (!TAGS.has(v.t)) throw new Error("unknown element");
    const el = document.createElement(v.t);
    for (const e of ["click", "input", "change"]) el.addEventListener(e, (ev) => el["$" + e]?.(ev));
    set(el, v.a, {});
    kids(el, [], v.c ?? []);
    if (v.t === "select") set(el, { value: v.a.value }, {});
    return el;
  };
  const gone = (v) => { if (typeof v === "string") return; if (v.comp) v.x.stop(); else (v.c ?? []).forEach(gone); };
  const same = (a, b) => (typeof a === "string" || typeof b === "string" ? typeof a === typeof b : a.k === b.k && a.t === b.t && a.comp === b.comp);
  const update = (el, a, b) => {
    if (typeof b === "string") { if (a !== b) el.data = b; }
    else if (b.comp) { b.x = a.x; b.x.next(b); }
    else { set(el, b.a, a.a); kids(el, a.c ?? [], b.c ?? []); if (b.t === "select") set(el, { value: b.a.value }, {}); }
  };
  const name = (v, i) => (typeof v === "string" || v.k == null ? "#" + i : "k" + v.k);
  const kids = (el, was, now) => {
    const els = [...el.childNodes], found = new Map(was.map((v, i) => [name(v, i), [v, els[i]]]));
    let at = 0;
    const out = now.map((v, i) => { const f = found.get(name(v, i)); if (f && same(f[0], v)) { found.delete(name(v, i)); update(f[1], f[0], v); return f[1]; } return make(v); });
    for (const [v, e] of found.values()) { gone(v); e.remove(); }
    for (const e of out) { if (el.childNodes[at] !== e) el.insertBefore(e, el.childNodes[at] ?? null); at++; }
  };
  class Live {
    constructor(v) {
      this.v = v; this.p = v.p; this.s = {}; this.was = []; this.busy = new Set(); this.wait = false; this.dead = false; this.bad = ""; this.timers = [];
      this.el = document.createElement("div");
      this.el.className = "live";
      v.comp.init(this);
      this.paint();
      if (v.comp.start) this.act("start", () => v.comp.start(this));
      for (const [ms, f] of v.comp.every(this)) { let on = false; this.timers.push(setInterval(async () => { if (on || document.hidden) return; on = true; try { await f(); } catch { /* the next round tries again */ } on = false; }, ms)); }
    }
    next(v) { this.v = v; this.p = v.p; this.paint(); }
    draw() { if (this.wait || this.dead) return; this.wait = true; queueMicrotask(() => { this.wait = false; if (!this.dead) this.paint(); }); }
    /** Stops before anything is sent if one of these inputs is marked wrong. */
    good(names) {
      for (const m of this.typed?.values() ?? []) if (m.bad && names.includes(m.name)) throw K.fail(m.raw === "" ? `${m.label} is missing` : m.range ? `${m.label} must be between ${m.range[0]} and ${m.range[1]}` : `${m.label} isn't right`);
      return true;
    }
    paint() {
      let now, failed = false;
      this.turn = (this.turn ?? 0) + 1;
      try { now = this.v.comp.view(this); } catch (e) { failed = true; now = [K.h("p", "!", { c: "note bad", role: "alert" }, [K.why(e)])]; }
      if (!failed) for (const [k, m] of this.typed ?? []) if (m.turn !== this.turn) this.typed.delete(k);
      if (this.bad) now.unshift(K.h("p", "!!", { c: "note bad", role: "alert" }, [this.bad]));
      kids(this.el, this.was, now);
      this.was = now;
    }
    /** One click does one thing: the same button is off until it is finished. */
    async act(k, f) {
      if (this.busy.has(k)) return;
      this.busy.add(k); this.bad = ""; this.draw();
      try { await f(); } catch (e) { this.bad = K.why(e); }
      this.busy.delete(k); this.draw();
    }
    async send(n, v) { await this.v.on[n]?.(v); }
    stop() { this.dead = true; this.timers.forEach(clearInterval); this.was.forEach(gone); }
  }
  K.button = (x, k, c, text, f) => K.h("button", k, { c, type: "button", "aria-disabled": x.busy.has(k) ? "true" : null, $click: () => x.act(k, f) }, [text]);

  // ---- inputs. What is typed is turned into a proper value, or marked as wrong and not kept
  let ids = 0;
  const read = {
    text: (s) => s, long: (s) => s, password: (s) => s, email: (s) => s.trim(), choice: (s) => s, date: (s) => s,
    yesno: (s) => s === "true", "datetime-local": (s) => s + ":00Z",
    number: (s) => (/^-?\d{1,16}$/.test(s) ? Number(s) : undefined),
    money: (s) => { const m = /^(-?)(\d{1,13})(?:\.(\d{1,2}))?$/.exec(s); return m ? (m[1] ? -1 : 1) * (Number(m[2]) * 100 + Number((m[3] ?? "0").padEnd(2, "0"))) : undefined; },
  };
  const write = { money: (v) => K.plain(v), "datetime-local": (v) => new Date(v).toISOString().slice(0, 16) };
  K.input = (x, o, k, i) => {
    const mem = (x.typed ??= new Map());
    let m = mem.get(k);
    if (!m) mem.set(k, (m = { id: "i" + ++ids, raw: null, kept: undefined, timer: 0 }));
    m.turn = x.turn; m.name = i.name; m.label = i.label;
    m.range = i.kind === "number" ? [i.a, i.b] : i.kind === "money" ? [K.cash(i.a), K.cash(i.b)] : null;
    const later = () => { if (i.then) { clearTimeout(m.timer); m.timer = setTimeout(() => x.act(k, i.then), i.kind === "text" ? 200 : 0); } };
    if (i.kind === "tick") {
      o.push(K.h("label", k, { c: K.c("tick", i.c) }, [K.h("input", "i", { type: "checkbox", checked: i.value, $change: (e) => { i.set(e.target.checked); x.draw(); later(); } }), " " + i.label]));
      return;
    }
    // Keep the typed text while it is being typed, unless the program changed the value.
    const shown = m.raw !== null && Object.is(m.kept, i.value) ? m.raw : i.value == null ? "" : String((write[i.kind] ?? String)(i.value));
    const wrong = m.raw !== null && m.bad && Object.is(m.kept, i.value);
    const change = (e) => {
      const s = e.target.value; let v = s === "" && !["text", "long", "password"].includes(i.kind) ? null : read[i.kind](s);
      if (s === "" && !i.need) v = null;
      const n = typeof v === "number", len = typeof v === "string" ? [...v].length : 0;
      m.raw = s;
      m.bad = v === undefined || (v === null && i.need) || (n && (v < i.a || v > i.b)) || (["text", "long", "password"].includes(i.kind) && v !== null && len > i.b);
      if (!m.bad) { i.set(v); m.kept = v; later(); } else { m.kept = i.value; clearTimeout(m.timer); }
      x.draw();
    };
    const a = { id: m.id, c: i.c, value: shown, "aria-invalid": wrong ? "true" : null };
    o.push(K.h("label", k + "l", { for: m.id }, i.need || i.value != null ? [i.label] : [i.label + " ", K.h("small", "s", {}, ["optional"])]));
    if (i.kind === "choice" || i.kind === "yesno") {
      const l = i.kind === "yesno" ? [["true", "Yes"], ["false", "No"]] : i.list;
      if (i.kind === "yesno" && i.value != null) a.value = String(i.value);
      o.push(K.h("select", k, { ...a, $change: change }, [...(i.need && i.value ? [] : [K.h("option", "", { value: "" }, [""])]), ...l.map(([v, t]) => K.h("option", v, { value: v }, [t]))]));
    } else if (i.kind === "long") o.push(K.h("textarea", k, { ...a, rows: 4, maxlength: i.b, $input: change }));
    else {
      const t = { money: { type: "number", inputmode: "decimal", step: "0.01", min: K.plain(i.a), max: K.plain(i.b) }, number: { type: "number", inputmode: "numeric", step: 1, min: i.a, max: i.b }, text: { type: "text", maxlength: i.b }, password: { type: "password", maxlength: i.b, autocomplete: "off" } }[i.kind] ?? { type: i.kind };
      o.push(K.h("input", k, { ...a, ...t, $input: change }));
    }
  };

  K.boot = (C) => {
    const go = () => {
      for (const el of document.querySelectorAll("[data-kaval]")) {
        const comp = Object.hasOwn(C, el.dataset.kaval) ? C[el.dataset.kaval] : null;
        if (comp) el.replaceChildren(new Live({ comp, p: JSON.parse(el.dataset.with), on: {} }).el);
      }
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", go); else go();
  };
  return Object.freeze(K);
})();
