// Optional UI smoke test (jsdom). Start: SIEM_ADMIN_PASSWORD=demo-pass-123 python -m siem.server --demo --port 8765 --db /tmp/ui.db
// Then: npm i jsdom && node tests/ui_smoke.js
const { JSDOM, VirtualConsole } = require("jsdom");
const base = "http://127.0.0.1:8765";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const login = await (await fetch(base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "demo-pass-123" }) })).json();
  const errors = [], vc = new VirtualConsole();
  vc.on("jsdomError", (e) => errors.push("jsdomError: " + (e.detail || e.message)));
  vc.on("error", (...a) => errors.push("console.error: " + a.join(" ")));
  const html = await (await fetch(base + "/")).text();
  const dom = new JSDOM(html, { url: base + "/", runScripts: "dangerously", resources: "usable", pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(w) {
      w.sessionStorage.setItem("siem_token", login.token); w.sessionStorage.setItem("siem_me", JSON.stringify({ username: login.username, role: login.role }));
      w.ResizeObserver = class { observe(){} unobserve(){} disconnect(){} }; w.fetch = (u, o) => fetch(new URL(u, base), o); w.confirm = () => true;
      w.HTMLCanvasElement.prototype.getContext = function () {
        const cv = this, store = { canvas: cv };
        return new Proxy(store, { get: (t, k) => k in t ? t[k] : k === "measureText" ? () => ({ width: 10 }) : () => ({ addColorStop() {} }), set: (t, k, v) => (t[k] = v, true) });
      };
    } });
  const d = dom.window.document, text = () => d.body.textContent.replace(/\s+/g, " ");
  const click = async (label) => { [...d.querySelectorAll("button.nav")].find((b) => b.textContent === label).click(); await sleep(1500); };
  await sleep(3000);
  if(!d.querySelector("button.nav")){ console.log("ERRORS:", errors.slice(0,6)); console.log("BODY:", text().slice(0,300)); console.log("HTML:", d.documentElement.innerHTML.slice(0,600)); process.exit(2); }
  const checks = [];
  const expect = (name, ok, extra) => { checks.push([ok, name]); if (!ok) console.log("FAIL", name, extra || ""); };
  expect("overview headline lists open alerts", /open alerts?: .*critical/.test(text()), text().slice(0, 300));
  expect("escalating source shown", text().includes("198.51.100.7") && text().includes("Escalating sources"));
  expect("overview open-alert rule listed", text().includes("Successful login after SSH brute force"));
  expect("canvases rendered", d.querySelectorAll("canvas").length >= 3, d.querySelectorAll("canvas").length);
  expect("heatmap has cells", d.querySelectorAll("table.heat td").length > 5);
  expect("geo map points", d.querySelectorAll("svg circle").length === 2, d.querySelectorAll("svg circle").length);
  await click("Events");
  expect("events table rows", d.querySelectorAll("tbody tr.click").length === 50, d.querySelectorAll("tbody tr.click").length);
  d.querySelector("tbody tr.click").click(); await sleep(300);
  expect("event drawer shows raw line", !!d.querySelector(".drawer") && text().includes("Raw log line"));
  await click("Alerts");
  expect("alerts table lists 4", d.querySelectorAll("tbody tr.click").length === 4, d.querySelectorAll("tbody tr.click").length);
  d.querySelector("tbody tr.click").click(); await sleep(1200);
  expect("alert evidence expands", text().includes("Loading evidence") === false && d.querySelectorAll("tbody tbody tr").length > 5);
  await click("Rules");
  expect("rules listed with sliders", d.querySelectorAll("input[type=range]").length === 6, d.querySelectorAll("input[type=range]").length);
  expect("admin sees edit controls", text().includes("New rule") && text().includes("Delete"));
  await click("Overview"); await sleep(500);
  [...d.querySelectorAll("a.ent")].find((a) => a.textContent === "203.0.113.50" || a.textContent === "198.51.100.7").click(); await sleep(1800);
  expect("pivot to Investigate with entity", text().includes("What it did") && text().includes("Accounts it touched"), text().slice(0, 200));
  const bad = errors.filter((e) => !/Not implemented|getContext|ResizeObserver/i.test(e));
  expect("no runtime errors", bad.length === 0, bad.slice(0, 3).join("\n"));
  console.log(checks.map(([ok, n]) => (ok ? "PASS " : "FAIL ") + n).join("\n"));
  process.exit(checks.every(([ok]) => ok) ? 0 : 1);
})();
