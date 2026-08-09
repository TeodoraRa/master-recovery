// Render-check the simulator frontend against real traces.
//
// The Rust tests cover the protocol and the trace format; nothing in them can
// see whether the browser page actually reads that format correctly. This
// harness loads the real page script into a stub DOM, points it at a running
// `gp serve`, and drives every render function over four scenarios, failing on
// `undefined`/`NaN` leaking into a panel or on a missing section.
//
//     cargo run --release -p gp-cli -- serve --port 8795 &
//     node tools/gui-check.mjs 8795
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync("crates/gp-gui-sim/src/index.html", "utf8");
const js = html.slice(html.indexOf("<script>") + 8, html.lastIndexOf("</script>"));

// --- minimal DOM ---------------------------------------------------------
const made = [];
function el(tag = "div") {
  const e = {
    tag, children: [], attrs: {}, style: {}, dataset: {}, classList: {
      add() {}, remove() {}, toggle() {},
    },
    _html: "", _text: "",
    get innerHTML() { return this._html; },
    set innerHTML(v) { this._html = String(v); },
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); },
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener() {},
    remove() {},
    // A real input element coerces whatever you assign to a string. Mirror that,
    // otherwise the harness reports failures the browser would never see.
    _value: "0",
    get value() { return this._value; },
    set value(v) { this._value = String(v); },
    max: "0", min: "0", disabled: false, scrollTop: 0, scrollHeight: 0,
  };
  made.push(e);
  return e;
}
const store = {};
const document = {
  getElementById(id) { return (store[id] ||= el()); },
  createElementNS(ns, tag) { return el(tag); },
  querySelectorAll() { return []; },
};
globalThis.document = document;
globalThis.requestAnimationFrame = () => 0;
globalThis.alert = (m) => { throw new Error("alert: " + m); };
globalThis.structuredClone = (o) => JSON.parse(JSON.stringify(o));
globalThis.TextEncoder = TextEncoder;
globalThis.TextDecoder = TextDecoder;

const PORT = process.argv[2] || "8795";
const absolute = (url, init) =>
  globalThis.fetch(url.startsWith("/") ? `http://127.0.0.1:${PORT}${url}` : url, init);

const ctx = vm.createContext({
  ...globalThis, document, console,
  fetch: absolute, setTimeout, clearTimeout,
  TextEncoder, TextDecoder, structuredClone: globalThis.structuredClone,
  requestAnimationFrame: () => 0, alert: globalThis.alert, JSON, Math, Object, Array,
});
// `const`/`function` declarations do not land on the context object, so ask the
// script itself to publish the handles this harness drives.
const shim = `
globalThis.__gui = { S, loadTrace, applyConfigToControls, buildConfig, seek,
  drawPackets, renderSummary, renderObserver, renderKnowledge, renderCard,
  renderStates, renderLog, renderCrypto, renderAbout };
`;
vm.runInContext(js + shim, ctx, { filename: "gui.js" });
// Let the page's own boot sequence finish before driving it by hand.
await new Promise((r) => setTimeout(r, 4000));

// --- drive it ------------------------------------------------------------
async function ipc(body) {
  const r = await fetch(`http://127.0.0.1:${PORT}/api`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ipc_version: 1, id: 1, body }),
  });
  return (await r.json()).body;
}

const problems = [];
function check(name, fn) {
  try { fn(); console.log("  ok   " + name); }
  catch (e) { problems.push(name + ": " + e.message); console.log("  FAIL " + name + ": " + e.message); }
}

const info = await ipc({ command: "info" });
const dc = await ipc({ command: "default_config" });
delete dc.response;

for (const scenario of ["happy", "malicious", "cancel", "metadata-off"]) {
  console.log("\n" + scenario);
  const trace = await ipc({ command: "run_scenario", name: scenario, seed: 20260808 });
  if (trace.response !== "trace") { problems.push(scenario + ": not a trace"); continue; }

  const G = ctx.__gui;
  G.S.info = info;
  G.S.defaultConfig = dc;
  check("loadTrace", () => G.loadTrace(trace));
  check("applyConfigToControls", () => G.applyConfigToControls(trace.config));
  check("buildConfig round trip", () => {
    const cfg = G.buildConfig();
    for (const k of Object.keys(dc)) {
      if (!(k in cfg)) throw new Error("buildConfig dropped field " + k);
    }
    if (!Array.isArray(cfg.guardian_behaviors)) throw new Error("guardian_behaviors must be a pair list");
  });
  check("seek to the end", () => G.seek(G.S.duration));
  check("drawPackets", () => { G.S.t = G.S.duration / 2; G.drawPackets(); });
  check("renderSummary", () => {
    G.renderSummary();
    if (!store.summary.innerHTML.includes("seed")) throw new Error("empty summary");
    if (store.summary.innerHTML.includes("undefined")) throw new Error("undefined in summary");
  });
  check("renderObserver", () => {
    G.renderObserver();
    const h = store.observer.innerHTML;
    if (h.includes("undefined") || h.includes("NaN")) throw new Error("undefined/NaN in observer panel");
    if (!h.includes("remaining leakage") && !h.includes("Remaining leakage")) throw new Error("leakage section missing");
  });
  check("renderKnowledge", () => {
    G.renderKnowledge();
    if (store.knows.innerHTML.includes("undefined")) throw new Error("undefined in knowledge matrix");
    if (!store.knows.innerHTML.includes("Individual guardian")) throw new Error("rows missing");
  });
  check("renderCard", () => {
    G.renderCard();
    if (store.card.innerHTML.includes("undefined")) throw new Error("undefined in card panel");
  });
  check("renderStates", () => G.renderStates());
  check("renderLog", () => {
    G.renderLog();
    if (store.log.innerHTML.includes("undefined")) throw new Error("undefined in log");
  });
  check("renderCrypto", () => {
    G.renderCrypto();
    if (!store.crypto.innerHTML.includes("Shamir")) throw new Error("crypto steps missing");
  });
  check("renderAbout", () => {
    G.renderAbout();
    if (!store.about.innerHTML.includes("POST-QUANTUM")) throw new Error("PQ caveat missing");
  });
}

console.log("\n" + (problems.length ? "PROBLEMS:\n" + problems.join("\n") : "ALL GUI CHECKS PASSED"));
process.exit(problems.length ? 1 : 0);
