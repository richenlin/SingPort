// Deterministic regression checks for races that native manual testing rarely hits.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import vm from "node:vm";
import ts from "typescript";
const require = createRequire(import.meta.url);
const saved = new Map();
const storage = { readStorage: (key) => saved.get(key) ?? null, writeStorage: (key, value) => saved.set(key, value) };
const document = { documentElement: { dataset: {}, style: {} }, addEventListener() {}, removeEventListener() {} };
const window = { location: { hash: "" }, matchMedia: () => ({ matches: false }), setTimeout, clearTimeout };
function load(file, mocks) {
  const exports = {};
  const code = ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  vm.runInNewContext(code, { exports, require: (id) => id in mocks ? mocks[id] : require(id), URL, window, document, console });
  return exports;
}
let resolveSnapshot;
const api = { snapshot: () => new Promise((resolve) => { resolveSnapshot = resolve; }), rules: async () => [] };
function loadStore() {
  return load("../src/store.ts", {
    "./lib/api": { api, isPreview: false, toProblem: (error) => error },
    "./lib/storage": storage,
    "./lib/i18n": { resolveLang: () => "en", translate: (_lang, key) => key },
  }).useStore;
}
const store = loadStore();
const snapshot = (total) => ({ settings: { appearance: { language: "en", theme: "dark" } }, connection: { phase: "connected" }, traffic: { totalDownBytes: total } });
store.getState().adoptSnapshot(snapshot(10));
const refresh = store.getState().refresh();
store.getState().applyTraffic({ totalDownBytes: 20 });
resolveSnapshot({ ...snapshot(10), nodes: ["refreshed"] });
await refresh;
assert.equal(store.getState().snapshot.nodes[0], "refreshed", "traffic ticks cannot starve node refreshes");
assert.equal(store.getState().traffic.totalDownBytes, 20, "late snapshot cannot undo traffic event");
const boot = store.getState().boot();
store.getState().adoptSnapshot(snapshot(30));
store.getState().applyTraffic({ totalDownBytes: 40 });
resolveSnapshot(snapshot(10));
await boot;
assert.equal(store.getState().snapshot.traffic.totalDownBytes, 30);
assert.equal(store.getState().traffic.totalDownBytes, 40, "boot cannot undo pushed state");
store.getState().navigate("nodes");
store.getState().setNodeQuery("example");
store.getState().setNodeScope("favorites");
store.getState().setNodeProtocol("vless");
window.location.hash = ""; // New webview has a fresh URL and JavaScript store.
const reopened = loadStore();
assert.equal(reopened.getState().nodeQuery, "example");
assert.equal(reopened.getState().nodeScope, "favorites");
assert.equal(reopened.getState().nodeProtocol, "vless");
const { pageFromHash } = load("../src/store.ts", {
  "./lib/api": { api, isPreview: false }, "./lib/storage": storage,
  "./lib/i18n": { resolveLang: () => "en", translate: (_lang, key) => key },
});
assert.equal(pageFromHash(), "nodes");
saved.set("singport.page", "speedtest");
assert.equal(pageFromHash(), "nodes", "legacy saved speed test opens nodes");
saved.set("singport.page", "settings");
window.location.hash = "#/speedtest";
assert.equal(pageFromHash(), "nodes", "legacy link takes priority over saved page");
window.location.hash = "";
saved.set("singport.page", "nodes");

const tests = loadStore();
tests.setState({ snapshot: { ...snapshot(10), nodes: [{ id: "a" }, { id: "b" }] }, refresh: async () => {}, toast: () => {} });
let calls = 0;
api.testLatency = async () => {
  calls++;
  return [{ id: "a", latency: { ms: 15 } }, { id: "b", error: { code: "timeout" } }];
};
const pending = tests.getState().testLatency([]);
assert.equal(tests.getState().testProgress.total, 2);
await tests.getState().testLatency([]);
await pending;
assert.equal(calls, 1);
assert.equal(tests.getState().lastResults[1].error.code, "timeout");
assert.equal(tests.getState().testing, false);

let effects = [];
let listeners = [];
let stops = 0;
let adoptions = 0;
let intervals = 0;
let visibilityListeners = 0;
let refreshes = 0;
const appState = { boot() {}, refresh() { refreshes += 1; }, navigate() {}, loading: true,
  adoptSnapshot() { adoptions += 1; }, applyTraffic() { adoptions += 1; }, toast() {} };
const useStore = (select) => select(appState);
useStore.getState = () => appState;
window.addEventListener = () => {};
window.removeEventListener = () => {};
window.setInterval = () => { intervals += 1; return 1; };
window.clearInterval = () => { intervals -= 1; };
document.addEventListener = () => { visibilityListeners += 1; };
document.removeEventListener = () => { visibilityListeners -= 1; };
const mocks = {
  react: { useEffect: (effect) => effects.push(effect) },
  "./lib/api": { isPreview: false },
  "./lib/i18n": { translate: (_lang, key) => key },
  "./store": { useStore, useT: () => (key) => key, pageFromHash: () => "nodes" },
  "@tauri-apps/api/event": { listen: (name, callback) => new Promise((resolve) => listeners.push({ name, callback, resolve })) },
};
for (const [name, file] of [["Rail", "components/Rail"], ["TopBar", "components/TopBar"], ["Toasts", "components/Toasts"],
  ...["Connection", "Nodes", "Settings", "Subscriptions"].map((name) => [`${name}Page`, `pages/${name}`])]) {
  mocks[`./${file}`] = { [name]: () => null };
}
const App = load("../src/App.tsx", mocks).default;
for (let cycle = 0; cycle < 3; cycle += 1) {
  effects = []; listeners = [];
  App();
  const cleanups = effects.map((effect) => effect()).filter(Boolean);
  assert.equal(intervals, 1);
  assert.equal(visibilityListeners, 1);
  // Cleanup before asynchronous registration finishes: React StrictMode's race.
  cleanups.forEach((cleanup) => cleanup());
  for (const entry of listeners) { entry.callback({ payload: {} }); entry.resolve(async () => { stops += 1; throw new Error("already removed"); }); }
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(intervals, 0);
  assert.equal(visibilityListeners, 0);
}
assert.equal(stops, 9, "all three listeners are removed on every unmount");
assert.equal(adoptions, 0, "callbacks cannot mutate an unmounted app");
assert.equal(refreshes, 0, "late registration cannot refresh an unmounted app");
console.log("PASS: boot/refresh races, reopened page and filters, repeated async listener cleanup");
effects = []; listeners = [];
App();
const cleanupMounted = effects.map((effect) => effect()).filter(Boolean);
listeners.forEach((entry) => entry.resolve(async () => { stops += 1; throw new Error("already removed"); }));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(refreshes, 1, "refresh once both state listeners are ready");
listeners.filter((entry) => entry.name !== "app-update-available").forEach((entry) => entry.callback({ payload: {} }));
assert.equal(adoptions, 2);
cleanupMounted.forEach((cleanup) => cleanup());
await new Promise((resolve) => setImmediate(resolve));
assert.equal(stops, 12);
assert.equal(intervals, 0);
let hookValue;
const useStoredState = load("../src/lib/useStoredState.ts", {
  "./storage": storage,
  react: { useState: (initial) => {
    hookValue = typeof initial === "function" ? initial() : initial;
    return [hookValue, (next) => { hookValue = typeof next === "function" ? next(hookValue) : next; }];
  } },
}).useStoredState;
const [, setDraft] = useStoredState("draft-test", {});
setDraft((previous) => ({ ...previous, inbound: { port: 12345 } }));
const [restoredDraft] = useStoredState("draft-test", {});
assert.equal(restoredDraft.inbound.port, 12345);
console.log("PASS: mounted listener delivery and cleanup, settings draft restoration");

// Render the actual connection controls without a WebView or a network change.
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const forwarding = load("../src/lib/forwarding.ts", {});
const settingsModule = load("../src/lib/settings.ts", { "./forwarding": forwarding });
const overlaps = settingsModule.ruleAppsOverlap;
const bundle = { bundle: "/Apps/A.app", path: "/Apps/A.app/Contents/MacOS/Main" };
assert.ok(overlaps(bundle, { path: "/Apps/A.app/Contents/Helpers/Child" }));
assert.ok(!overlaps(bundle, { path: "/Apps/A.app2/Contents/Helpers/Child" }));
assert.ok(overlaps({ name: "Main" }, bundle));
assert.ok(overlaps({ path: "C:\\Apps\\Main.exe" }, { name: "Main.exe" }));
assert.ok(!overlaps({ path: "/a/Main" }, { path: "/b/Main" }));
console.log("PASS: overlapping application conditions and distinct paths");
const { defaultPacUrl, categoryOf, resolveDraft, invalidField, latencyPatch } = settingsModule;
assert.equal(categoryOf("routing"), "rules");
assert.equal(categoryOf("diagnostics"), "core");
assert.equal(categoryOf("appearance"), "general");
assert.equal(categoryOf("common"), "general");
assert.equal(categoryOf("inbound"), "rules");
assert.equal(categoryOf("subscription"), "rules");
assert.equal(categoryOf("startup"), "general");
assert.equal(categoryOf("maintenance"), "core");
assert.equal(categoryOf("logs"), "core");
assert.equal(categoryOf("advanced"), "rules");
const preferences = {
  startup: { launchAtLogin: false, closeToTray: true },
  inbound: { mixedPort: 1080, allowLan: false },
  routing: { policy: "global", dnsServers: "" },
  subscription: { pacUrl: defaultPacUrl, intervalHours: 12, timeoutSecs: 10, concurrency: 8 },
  advanced: { portForwarding: { enabled: false, rules: [] }, muxConcurrency: 8 },
};
const latency = latencyPatch(preferences, 16);
assert.deepEqual(structuredClone(latency), { group: "subscription", values: { ...preferences.subscription, concurrency: 16 } });
assert.equal(preferences.subscription.concurrency, 8);
const merged = resolveDraft({ ...preferences, subscription: latency.values }, {
  subscription: { concurrency: 2, pacUrl: "https://pac.example/list" },
});
assert.equal(merged.count, 1);
assert.equal(merged.patches[0].values.concurrency, 16);
assert.equal(merged.patches[0].values.pacUrl, "https://pac.example/list");
assert.equal(invalidField(merged.values), undefined);
const edited = resolveDraft(preferences, {
  startup: { launchAtLogin: true },
  routing: { dnsServers: "1.1.1.1" },
  inbound: { mixedPort: 1080, dokodemoListenPort: 11888 },
});
assert.equal(edited.count, 2);
assert.equal(edited.patches.length, 2);
assert.equal(edited.values.routing.policy, "global");
assert.equal(edited.values.startup.closeToTray, true);
assert.equal(preferences.startup.launchAtLogin, false);
assert.equal(invalidField(edited.values), undefined);
assert.equal(invalidField({ ...preferences, inbound: { mixedPort: 80 } }), "settings.mixedPort");
assert.equal(invalidField({ ...preferences, inbound: { mixedPort: 0, allowLan: true, lanBind: "0.0.0.0" } }), "settings.lanBind");
assert.equal(invalidField({ ...preferences, inbound: { mixedPort: 0, allowLan: true, lanBind: "192.168.1.2" } }), undefined);
for (const pacUrl of ["", "abc", "file:///x", "https:///a", "https://a b", "http://user:pass@host", "https://host/#fragment"]) {
  assert.equal(invalidField(resolveDraft(preferences, { subscription: { pacUrl } }).values), "settings.pacUrl");
}
for (const n of [8, 9]) {
  const routing = { dnsServers: "# DNS\n\n1.1.1.1\n".repeat(n) };
  assert.equal(invalidField(resolveDraft(preferences, { routing }).values), n === 9 ? "settings.dnsServers" : undefined);
}
const customPac = "http://example.test:8123/rules.pac?key=demo";
const pacEdit = resolveDraft(preferences, { subscription: { pacUrl: customPac } });
assert.equal(invalidField(pacEdit.values), undefined);
assert.equal(pacEdit.patches[0].values.pacUrl, customPac);
assert.equal(pacEdit.patches[0].values.timeoutSecs, 10);
assert.equal(resolveDraft(pacEdit.values, { subscription: { pacUrl: defaultPacUrl } }).count, 1);
console.log("PASS: settings category migration, grouped edits and validation");
// A failed operation after mount must not replace the React tree or reveal a stack.
{
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  const handlers = {};
  const root = { textContent: "mounted", querySelector: () => ({}) };
  const events = [];
  const shell = {
    addEventListener: (name, callback) => { handlers[name] = callback; },
    dispatchEvent: event => events.push(event.type),
  };
  const dom = { documentElement: { dataset: {}, style: {} }, getElementById: () => root };
  vm.runInNewContext(script, { document: dom, window: shell, Event });
  handlers.unhandledrejection({ reason: new Error("rejected") });
  handlers.error({ message: "failed" });
  assert.equal(root.textContent, "mounted");
  assert.deepEqual(events, ["singport:runtime-error", "singport:runtime-error"]);
  console.log("PASS: runtime errors preserve the mounted application");
}
// Tauri replaces these browser calls with privileged plugin requests.
const sourceRoot = fileURLToPath(new URL("../src/", import.meta.url));
for (const file of readdirSync(sourceRoot, { recursive: true })) {
  if (!/\.tsx?$/.test(file)) continue;
  const source = readFileSync(join(sourceRoot, file), "utf8");
  assert.doesNotMatch(source, /\b(?:confirm|alert|prompt)\s*\(|plugin:dialog\|/, file);
}
{
  let shown = 0, dismissed = 0, confirmed = 0;
  const dialog = { showModal() { shown++; }, close() { shown--; } };
  let mount;
  const { ConfirmDialog } = load("../src/components/Modal.tsx", {
    react: { useId: () => "confirm-label", useRef: () => ({ current: dialog }), useEffect: fn => { mount = fn; } },
    "./Icon": {}, "../store": { useT: () => key => key },
  });
  const view = ConfirmDialog({
    message: "Delete test node?", action: "Delete",
    onDismiss: () => dismissed++, onConfirm: () => confirmed++,
  });
  const unmount = mount();
  assert.equal(view.type, "dialog");
  assert.equal(shown, 1);
  const [message, footer] = view.props.children;
  assert.equal(message.props.children, "Delete test node?");
  const [cancel, accept] = footer.props.children;
  assert.equal(cancel.props.children, "common.cancel");
  cancel.props.onClick();
  view.props.onCancel();
  view.props.onClick({ target: dialog, currentTarget: dialog });
  assert.equal(dismissed, 3);
  assert.equal(confirmed, 0);
  accept.props.onClick();
  assert.equal(confirmed, 1);
  unmount();
  assert.equal(shown, 0);
  console.log("PASS: destructive actions require explicit in-app confirmation without dialog plugin ACL");
}
// Keep the shell registration and frontend command names in sync.
{
  const frontend = readFileSync(new URL("../src/lib/api.ts", import.meta.url), "utf8");
  const desktop = readFileSync(new URL("../../apps/desktop/src/lib.rs", import.meta.url), "utf8");
  const handlers = new Set(desktop.split("tauri::generate_handler![")[1].split("]")[0].match(/\w+/g));
  const commands = [...frontend.matchAll(/\binvoke(?:<[^\n]+?>)?\("([^"]+)"/g)];
  assert.ok(commands.length > 0);
  for (const [, command] of commands) assert.ok(handlers.has(command), command);
  console.log("PASS: all " + commands.length + " desktop IPC commands are registered");
}
const editorMocks = { "../components/Icon": { Icon: () => null }, "../store": { useT: () => key => key } };
const { PortForwardEditor } = load("../src/components/PortForwardEditor.tsx", {
  ...editorMocks, "../lib/forwarding": forwarding,
  "./Controls": load("../src/components/Controls.tsx", { ...editorMocks, "./Icon": editorMocks["../components/Icon"] }),
  "./Icon": editorMocks["../components/Icon"],
});
function settingsMarkup(tab, components = {}) {
  const state = {
    rules: [],
    snapshot: {
      settings: { ...preferences, appearance: { theme: "system", language: "system" } },
      connection: { phase: "disconnected" }, version: {}, cores: [], tunDeployable: true, ...components,
    },
  };
  const { SettingsPage } = load("../src/pages/Settings.tsx", {
    ...editorMocks,
    "./NetworkDiagnostics": load("../src/pages/NetworkDiagnostics.tsx", { ...editorMocks, "../lib/api": {}, "../components/Modal": {} }),
    "../components/PortForwardEditor": { PortForwardEditor },
    "../components/Controls": load("../src/components/Controls.tsx", { ...editorMocks, "./Icon": editorMocks["../components/Icon"] }),
    "../components/Modal": {},
    "../lib/settings": settingsModule,
    "../lib/useStoredState": { useStoredState: (key, fallback) => [key.endsWith(".group") ? tab : fallback, () => {}] },
    "../lib/api": { api: {}, isPreview: false },
    "../store": { ...editorMocks["../store"], useLang: () => "en", useStore: select => select(state) },
  });
  return renderToStaticMarkup(React.createElement(SettingsPage));
}
const general = settingsMarkup("general");
assert.match(general, /settings.group.startup.*settings.startMinimized.*settings.group.appearance.*settings.theme/s);
const routing = settingsMarkup("rules");
assert.match(routing, /settings.group.routing.*settings.dnsStrategy.*aria-expanded="false" aria-controls="custom-dns".*settings.group.subscription.*settings.pac.update/s);
assert.doesNotMatch(routing, /settings.concurrency|settings.timeout/);
assert.match(settingsMarkup("core"), /settings.maintenanceTitle.*maintenance.check.*settings.coreStatus.*settings.logs/s);
assert.match(settingsMarkup("core"), /health.title.*health.monitor.*health.auto/s);
const repair = settingsMarkup("core", { tunAvailable: false,
  cores: [{ kind: "sing-box", installed: false, protocols: [] }] });
assert.match(repair, /settings.cores.probe.*sing-box.*settings.cores.missing.*settings.cores.install.*maintenance.tun.*maintenance.tunDeploy.*settings.logs/s);
const damaged = settingsMarkup("core", { tunAvailable: true,
  cores: [{ kind: "sing-box", installed: false, protocols: [], lastError: { code: "broken" } }] });
assert.match(damaged, /sing-box.*settings.cores.unavailable.*settings.cores.reinstall.*maintenance.tun.*settings.cores.installed.*settings.cores.reinstall/s);
assert.doesNotMatch(settingsMarkup("core", { tunDeployable: false }), /maintenance.tunDeploy/);
function buttonDisabled(markup, label) {
  const button = [...markup.matchAll(/<button([^>]*)>([^<]*)<\/button>/g)].find(m => m[2].trim() === label);
  assert.ok(button, "missing " + label);
  return /\bdisabled\b/.test(button[1]);
}
for (const [phase, mode, blocked] of [
  ["connected", "system-proxy", false], ["connected", "manual", false],
  ["connected", "tun", true], ["failed", "tun", false], ["disconnected", "tun", false],
  ["connecting", "manual", true], ["disconnecting", "system-proxy", true],
]) {
  const html = settingsMarkup("core", { connection: { phase, mode }, tunAvailable: false,
    cores: [{ kind: "sing-box", installed: true, protocols: [] }] });
  assert.equal(buttonDisabled(html, "maintenance.tunDeploy"), blocked, phase + "/" + mode);
  assert.equal(buttonDisabled(html, "settings.cores.reinstall"), !["failed", "disconnected"].includes(phase));
  if (mode === "tun" && phase === "connected") assert.match(html, /maintenance.tunInUse/);
}
console.log("PASS: TUN helper repair stays enabled during system proxy and manual connections while the main core stays locked");
console.log("PASS: general, DNS, PAC and app update controls in their primary sections");

const forward = { listenPort: 13306, address: "db.example.com", targetPort: 3306, policy: "proxy" };
const twoRules = [forward, { ...forward, listenPort: 13307, policy: "direct" }];
const renderForwards = enabled => renderToStaticMarkup(React.createElement(PortForwardEditor, {
  value: { enabled, rules: twoRules }, mixedPort: 1080, onChange() {},
}));
assert.ok(!renderForwards(false).includes("db.example.com"));
assert.equal(renderForwards(true).match(/<select/g)?.length, 2);
assert.equal(forwarding.forwardingError({ enabled: true, rules: twoRules }, 1080), undefined);
assert.equal(forwarding.forwardingError({ enabled: true, rules: twoRules }, 13307), "forward.duplicate");
assert.equal(forwarding.forwardingError({ enabled: true, rules: [forward, forward] }, 0), "forward.duplicate");
assert.equal(forwarding.forwardingError({ enabled: false, rules: twoRules }, 13307), undefined);
console.log("PASS: collapsed forwarding settings, independent rules and conflicts");
const nodeState = {
  ...tests.getState(), nodeQuery: "", nodeScope: "all", nodeProtocol: "all",
  snapshot: { settings: { ...preferences, appearance: { compact: false } }, nodes: [1, 15, 8].map((ms, i) => ({
    id: ["b", "a", "c"][i], tags: [], protocol: "vless", latency: { ms, method: "tcp" },
  })) },
};
const { NodesPage, sortByLatency, prepareNodeImport } = load("../src/pages/Nodes.tsx", {
  "../lib/settings": { latencyPatch },
  "../components/Icon": { Icon: () => null },
  "../components/Modal": {},
  "../components/Controls": { SearchInput: () => null },
  "../lib/format": { protocolLabel: () => "", transportLabel: () => "", latencyTone: () => "", relativeTime: () => "now" },
  "../store": { useStore: (select) => select(nodeState), useLang: () => "en", useT: () => (key) => key },
});
const pasted = "https://proxy.example:443\r\n  http://proxy.example:80\nvless://user@host:443";
assert.equal(prepareNodeImport(pasted, false), pasted);
assert.equal(prepareNodeImport(pasted, true), "https-proxy://proxy.example:443\r\n  http-proxy://proxy.example:80\nvless://user@host:443");
for (const config of [
  "proxies:\n  - name: demo\n    type: ss\n    server: example.org",
  "proxy-providers:\n  demo:\n    url: https://example.org/list",
  '{"outbounds":[]}', '{"servers":[]}', "http-proxy://proxy.example:80",
  Buffer.from("https://example.org/sub").toString("base64"),
]) assert.equal(prepareNodeImport(config, true), config);
console.log("PASS: proxy conversion only changes plain HTTP(S) lines");
const nodesHtml = renderToStaticMarkup(React.createElement(NodesPage));
assert.match(nodesHtml, /aria-label="speed.settings"/);
assert.match(nodesHtml, /class="page nodes-page".*class="row row-head nodes-row".*class="table-wrap".*<\/section><\/div><div class="origin-note">/s);
assert.equal(nodesHtml.match(/class="table-wrap"/g)?.length, 1);
const { SubscriptionsPage } = load("../src/pages/Subscriptions.tsx", {
  "../components/Icon": { Icon: () => null },
  "../components/Modal": {},
  "../lib/format": {},
  "../store": {
    useStore: select => select({ snapshot: { nodes: [], subscriptions: [] } }),
    useLang: () => "en", useT: () => key => key,
  },
});
const subsHtml = renderToStaticMarkup(React.createElement(SubscriptionsPage));
assert.match(subsHtml, /subs.emptyHint.*<\/section><\/div><div class="origin-note">.*subs.footnote/s);
console.log("PASS: node table scroll area and persistent node and subscription footers");
assert.ok(nodesHtml.includes("speed.failed") && !nodesHtml.includes(">1 ms"));
assert.ok(nodesHtml.includes("speed.method.tcp · now"));
assert.deepEqual(sortByLatency([...nodeState.snapshot.nodes], new Set(["b"])).map(n => n.id), ["c", "a", "b"]);
console.log("PASS: merged node latency, stale failures, sorting, batch size and legacy links");
const preview = { busy: null };
const { ConnectionPage } = load("../src/pages/Connection.tsx", {
  "../lib/api": { api: { kind: "mock" } },
  "../components/Icon": { Icon: () => null },
  "../components/Modal": {},
  "../components/Sparkline": { Sparkline: () => null },
  "../components/Controls": {},
  "../lib/format": { protocolLabel: () => "", transportLabel: () => "", latencyTone: () => "", rate: () => ({ value: 0, unit: "B/s" }), bytes: () => "0" },
  "../store": {
    useStore: (select) => select(preview),
    useLang: () => "zh-cn",
    useT: () => (key) => key,
  },
});
function renderRouting(mode, policy, options = {}) {
  preview.snapshot = {
    nodes: [], version: {}, cores: [], tunRuleRouting: true,
    connection: { phase: "connected", mode, policy, inboundPort: 10808 },
    ...options,
  };
  return renderToStaticMarkup(React.createElement(ConnectionPage));
}
for (const phase of ["connected", "disconnected", "connecting", "disconnecting", "failed"]) {
  const html = renderRouting("system-proxy", "rule", { connection: { phase, mode: "system-proxy", policy: "rule" } });
  assert.ok(html.includes(`class="connection-indicator" data-phase="${phase}" role="img" aria-label="connection.`));
}
for (const state of ["degraded", "unavailable", "stale", "disabled", "recovering", "offline"]) {
  const html = renderRouting("manual", "global", { connection: {
    phase: "connected", mode: "manual", policy: "global", nodeProbe: { status: "ok" }, health: { state },
  } });
  assert.ok(html.includes("health." + state) && !html.includes("connection.probe.ok"));
}
for (const detail of ["节点证书不受信任", "节点认证失败", "UDP 节点探测超时"]) {
  const failed = renderRouting("manual", "global", {
    connection: { phase: "failed", mode: "manual", policy: "global", error: { code: "network_error", detail } },
  });
  assert.ok(failed.includes('class="status-error">' + detail + '</p>'));
  assert.ok(failed.includes("connection.failedPreflight"));
  const connected = renderRouting("manual", "rule", {
    connection: { phase: "connected", mode: "manual", policy: "rule", nodeProbe: { status: "unavailable", detail } },
  });
  assert.ok(connected.includes('role="status">' + detail + '</p>'), "the error must be visible outside the tooltip");
  const stale = renderRouting("manual", "rule", {
    connection: { phase: "disconnected", mode: "manual", policy: "rule", nodeProbe: { status: "unavailable", detail } },
  });
  assert.ok(!stale.includes(detail));
}
const home = renderRouting("manual", "rule", {
  nodes: [{ id: "first", remark: "Other node" }, { id: "fav", remark: "Preferred node", favorite: true }],
});
assert.ok(home.includes("Preferred node") && home.includes("connection.changeNode"));
assert.ok(!home.includes("Other node") && !home.includes("connection.favorite") && !home.includes("connection.allNodes"));
for (const mode of ["manual", "system-proxy", "tun"]) {
  for (const policy of ["rule", "global", "direct"]) {
    const html = renderRouting(mode, policy);
    assert.ok(html.includes(`value="${mode}" selected=""`));
    assert.match(html, /class="connection-actions".*id="access-label".*id="policy-label".*connection\.traffic/s);
    assert.equal(html.includes("connection.policy.direct"), mode !== "tun");
    if (mode === "tun" && policy === "direct") continue;
    assert.ok(html.includes(`value="${policy}" selected="">connection.policy.${policy}</option>`));
    assert.ok(html.includes("HTTP / SOCKS · 127.0.0.1:10808"));
  }
}
assert.ok(!renderRouting("tun", "global", { tunRuleRouting: false }).includes("connection.policy.rule"));
assert.ok(!renderRouting("manual", "rule", { systemProxyAvailable: false }).includes(">connection.mode.system<"));
const fallback = renderRouting("tun", "global", {
  connection: { phase: "connected", mode: "tun", policy: "global", requestedPolicy: "rule" },
});
assert.ok(fallback.includes("connection.policy.actual"));
assert.ok(fallback.includes('value="global" selected="">connection.policy.global</option>'));
console.log("PASS: connection matrix, platform gates, mixed port and explicit fallback");

for (const mode of ["system-proxy", "manual"]) {
  const page = renderRouting(mode, "global", { tunAvailable: false, tunDeployable: true });
  assert.match(page, /connection.mode.tunDeploy</);
}
assert.doesNotMatch(renderRouting("tun", "global", { tunAvailable: false, tunDeployable: true }), /connection.mode.tunDeploy</);
const repairStore = loadStore();
const originalSession = { phase: "connected", profileId: "existing", mode: "system-proxy", startedAt: "t1" };
repairStore.setState({ toast: () => {} });
repairStore.getState().adoptSnapshot({ ...snapshot(0), connection: originalSession, tunAvailable: false });
let deployments = 0, probes = 0, finishDeployment;
api.cores = async () => { probes++; return []; };
api.snapshot = async () => ({ tunAvailable: probes === 2, tunRuleRouting: probes === 2 });
api.deployTun = () => new Promise((_, reject) => { deployments++; finishDeployment = reject; });
const installing = repairStore.getState().deployTun();
assert.equal(repairStore.getState().deployingTun, true);
assert.equal(await repairStore.getState().deployTun(), false);
assert.equal(deployments, 1);
finishDeployment({ code: "takeover_failed", detail: "cancelled" });
assert.equal(await installing, false);
assert.equal(repairStore.getState().deployingTun, false);
assert.equal(repairStore.getState().snapshot.tunAvailable, false);
api.deployTun = async () => { deployments++; };
assert.equal(await repairStore.getState().deployTun(), true);
assert.equal(probes, 2);
assert.equal(repairStore.getState().snapshot.tunAvailable, true);
assert.equal(repairStore.getState().snapshot.tunRuleRouting, true);
assert.equal(repairStore.getState().snapshot.connection, originalSession);
repairStore.getState().adoptSnapshot({ ...snapshot(0), connection: { ...originalSession, mode: "tun" } });
assert.equal(await repairStore.getState().deployTun(), false);
assert.equal(deployments, 2);
console.log("PASS: TUN cancellation, duplicate prevention, retry, probe refresh and active session preservation");

const live = { ...snapshot(0), connection: { phase: "connected", profileId: "old", startedAt: "t1" } };
const online = loadStore();
online.setState({ toast: () => {} });
online.getState().adoptSnapshot(live);
api.snapshot = async () => live;
api.switchNode = async () => { throw { code: "tun_rules_unsupported", detail: "limit" }; };
await online.getState().switchNode("new");
assert.equal(online.getState().snapshot.connection.profileId, "old");
assert.equal(online.getState().pendingTun.profileId, "new");
assert.equal(online.getState().busy, null);
preview.pendingTun = online.getState().pendingTun;
const pendingMarkup = renderRouting("manual", "global", {
  nodes: [{ id: "new", remark: "candidate" }],
});
assert.ok(pendingMarkup.includes("connection.keepCurrent"));
assert.ok(pendingMarkup.includes("connection.connectGlobalAnyway"));
preview.pendingTun = undefined;
online.getState().dismissTunFallback();
assert.equal(online.getState().pendingTun, undefined);
api.setMode = api.switchNode;
await online.getState().setMode("tun");
assert.equal(online.getState().pendingTun.profileId, "old");
online.getState().adoptSnapshot({ ...live, connection: { ...live.connection, startedAt: "t2" } });
assert.equal(online.getState().pendingTun, undefined);
api.setMode = async () => { throw { code: "config_invalid" }; };
await online.getState().setMode("tun");
assert.equal(online.getState().pendingTun, undefined);
console.log("PASS: rejected live switch preserves the target, cancellation and stale consent cleanup");

const imports = loadStore();
let importMessage;
imports.setState({ toast: (_, title) => { importMessage = title; }, refresh: async () => {} });
for (const [added, subs, expected] of [
  [0, 1, "nodes.import.subscriptions"],
  [1, 0, "nodes.import.result"],
  [1, 1, "nodes.import.result · nodes.import.subscriptions"],
]) {
  api.importText = async () => ({
    report: { added: Array(added), duplicates: 0, failures: [] },
    subscriptionIds: Array(subs),
  });
  await imports.getState().importNodes("fixture");
  assert.equal(importMessage, expected);
}
console.log("PASS: subscription-only and mixed import feedback");
