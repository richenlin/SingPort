import { PortForwardEditor } from "../components/PortForwardEditor";
import { useStoredState } from "../lib/useStoredState";
import { useCallback, useEffect, useRef, useState, Fragment, type ReactNode } from "react";
import { ConfirmDialog, Modal } from "../components/Modal";
import { Icon, type IconName } from "../components/Icon";
import { Field, SearchInput, Select, Toggle } from "../components/Controls";
import { problemTextSafe, useLang, useStore, useT } from "../store";
import type { Language, LogEntry, LogLevel, SettingsGroupId, SettingsView, Theme } from "../lib/types";
import { defaultPacUrl, ruleAppsOverlap, categories, categoryOf, invalidField, resolveDraft, type Category, type SettingsDraft } from "../lib/settings";
import { api, toProblem, type BackupPreview } from "../lib/api";
import { NetworkDiagnostics } from "./NetworkDiagnostics";
import { isPreview } from "../lib/api";
import type { RuleApplication, RuleView } from "../lib/types";

// The retired process rule stays visible in old rows but cannot be added.
const ADVANCED_KINDS = ["ip-cidr", "geo-ip", "geo-site"] as const;
const RULE_ACTIONS = ["proxy", "direct", "block"] as const;

// Same tables as the backend (singport-domain::FIXED_DIRECT_CIDRS / LAN_DIRECT_CIDRS).
const FIXED_EXCEPTIONS = ["127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"];
const LAN_EXCEPTIONS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

interface ParsedCidr {
  v6: boolean;
  value: bigint;
  bits: number;
}

function parseCidr(text: string): ParsedCidr | null {
  const [ip, bitText, extra] = text.trim().split("/");
  if (!ip || !bitText || extra !== undefined) return null;
  const bits = Number(bitText);
  if (!Number.isInteger(bits)) return null;
  if (ip.includes(":")) {
    if (bits < 0 || bits > 128) return null;
    const halves = ip.toLowerCase().split("::");
    if (halves.length > 2) return null;
    const head = halves[0] ? halves[0].split(":") : [];
    const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    if (halves.length === 1 && head.length !== 8) return null;
    if (head.length + tail.length > 7 && halves.length === 2) return null;
    const groups = [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail];
    if (groups.length !== 8) return null;
    let value = 0n;
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      value = (value << 16n) | BigInt(parseInt(group, 16));
    }
    return { v6: true, value, bits };
  }
  if (bits < 0 || bits > 32) return null;
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const byte = Number(part);
    if (byte > 255) return null;
    value = (value << 8n) | BigInt(byte);
  }
  return { v6: false, value, bits };
}

function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.v6 !== b.v6) return false;
  const total = a.v6 ? 128 : 32;
  const prefix = Math.min(a.bits, b.bits);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(total)) - 1n) ^ ((1n << BigInt(total - prefix)) - 1n);
  return (a.value & mask) === (b.value & mask);
}

/** Whether a proxy/block IP rule is hidden behind an infrastructure exception. */
function shadowedException(kind: string, value: string, action: string, bypassLocal: boolean): "fixed" | "lan" | null {
  if (kind !== "ip-cidr" || action === "direct") return null;
  const network = parseCidr(value);
  if (!network) return null;
  const overlapsAny = (list: string[]) =>
    list.some((item) => {
      const other = parseCidr(item);
      return other !== null && cidrsOverlap(network, other);
    });
  if (overlapsAny(FIXED_EXCEPTIONS)) return "fixed";
  if (bypassLocal && overlapsAny(LAN_EXCEPTIONS)) return "lan";
  return null;
}

function PacUpdate({ pending }: { pending: boolean }) {
  const t = useT();
  const lang = useLang();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  async function update() {
    if (isPreview) {
      setResult(t("settings.pac.preview"));
      return;
    }
    setBusy(true);
    setResult("");
    try {
      const count = await api.updatePac();
      setResult(t("settings.pac.updated", { count }));
    } catch (error) {
      setResult(error && typeof error === "object" && "code" in error
        ? problemTextSafe(lang, error as Parameters<typeof problemTextSafe>[1])
        : String(error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Field label={t("settings.pac")} inline hint={<>
      {t(pending ? "settings.pacPending" : "settings.pac.hint")}
      {!pending && result && <span role="status" style={{ display: "block" }}>{result}</span>}
    </>}>
      <button type="button" className="btn btn-outline btn-sm" disabled={busy || pending} onClick={() => void update()}>
        {t("settings.pac.update")}
      </button>
    </Field>
  );
}

function applicationName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}

function appKey(app: RuleApplication) {
  if (app.bundle) return `bundle:${app.bundle}`;
  return app.name !== undefined ? `name:${app.name}` : `path:${app.path ?? ""}`;
}

function appLabel(app: RuleApplication) {
  if (app.bundle) return applicationName(app.bundle);
  return app.name !== undefined ? app.name : applicationName(app.path ?? "");
}

/** Canonical paths may carry the Windows verbatim prefix; hide it from people. */
function displayPath(path: string) {
  return path.replace(/^\\\\\?\\UNC\\/i, "\\\\").replace(/^\\\\\?\\/i, "");
}

const RULE_KIND_LABELS: Record<string, string> = {
  domain: "domain",
  "domain-suffix": "domainSuffix",
  "ip-cidr": "ipCidr",
  process: "process",
  "geo-ip": "geoip",
  "geo-site": "geosite",
  geoip: "geoip",
  geosite: "geosite",
};

function ruleKindLabel(t: ReturnType<typeof useT>, kind: string) {
  return t(`settings.rules.kind.${RULE_KIND_LABELS[kind] ?? kind}`);
}

function RulesEditor() {
  const t = useT();
  const rules = useStore((state) => state.rules);
  const toggleRule = useStore((state) => state.toggleRule);
  const removeRule = useStore((state) => state.removeRule);
  const [editor, setEditor] = useState<RuleView | "new" | null>(null);
  const close = useCallback(() => setEditor(null), []);
  const hasApplicationRules = rules.some((rule) => (rule.applications?.length ?? 0) > 0);
  return (
    <div className="rules-block">
      <div className="rules-head">
        <div>
          <p className="field-label">{t("settings.rules.title")} <span className="badge" data-tone="active">{rules.length}</span></p>
          <p className="field-hint">{t("settings.rules.hint")}</p>
          {hasApplicationRules ? <p className="field-hint">{t("settings.rules.applicationsHint")}</p> : null}
        </div>
        <button type="button" className="btn btn-outline btn-sm" onClick={() => setEditor("new")}>{t("settings.rules.add")}</button>
      </div>
      {rules.length === 0 ? (
        <p className="field-hint">{t("settings.rules.empty")}</p>
      ) : (
        <ul className="rules-list">
          {rules.map((rule: RuleView) => (
            <li key={rule.id} className="rules-row" data-disabled={!rule.enabled || undefined}>
              <Toggle checked={rule.enabled} label={t("settings.rules.enabled")} onChange={(checked) => void toggleRule(rule.id, checked)} />
              <span className="rules-kind">{ruleKindLabel(t, rule.kind)}
                {rule.kind === "process" ? (
                  <>
                    <span className="badge" data-tone="warn">{t("settings.rules.processDeprecated")}</span>
                    <span className="field-hint">{t("settings.rules.processDeprecatedHint")}</span>
                  </>
                ) : null}
                {rule.inactiveReason && rule.kind !== "process" ? (
                  <>
                    <span className="badge" data-tone="warn">{t("settings.rules.inactive")}</span>
                    <span className="field-hint">{rule.inactiveReason}</span>
                  </>
                ) : null}
              </span>
              <span className="mono rules-value">{rule.kind === "domain" && rule.value === "*" ? t("settings.rules.any") : rule.value}</span>
              <span className="mono rules-value" aria-label={t("settings.rules.application")} title={rule.applications?.map((app) => app.bundle ?? app.path ?? app.name ?? "").join("\n")}>
                {rule.applications?.length ? rule.applications.map((app) => (app.name !== undefined ? `name:${app.name}` : appLabel(app))).join(", ") : t("settings.rules.allApps")}
              </span>
              <span className="badge" data-tone={rule.action === "block" ? "danger" : rule.action === "direct" ? "ok" : "active"}>
                {t(`settings.rules.action.${rule.action}`)}
              </span>
              <button type="button" className="btn btn-quiet btn-sm rules-edit" onClick={() => setEditor(rule)}>
                {t("settings.rules.edit")}
              </button>
              <button
                type="button"
                className="btn btn-quiet btn-sm rules-remove"
                aria-label={t("settings.rules.remove")}
                onClick={() => void removeRule(rule.id)}
              >
                <Icon name="trash" size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
      {editor ? <RuleModal rule={editor === "new" ? undefined : editor} onClose={close} /> : null}
    </div>
  );
}

function parseDomains(input: string, suffix: boolean) {
  const unique = new Set<string>();
  let invalid = 0;
  input.split(/\r?\n/).forEach((line, index) => {
    const host = line.trim().toLowerCase();
    if (!host) return;
    const domain = suffix ? host.replace(/^\.+|\.+$/g, "") : host.replace(/\.+$/, "");
    if (domain.length > 253 || domain.split(".").some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) {
      invalid ||= index + 1;
    } else {
      unique.add(domain);
    }
  });
  return { values: [...unique], invalid };
}

function RuleModal({ rule, candidate, onClose }: { rule?: RuleView; candidate?: string; onClose: () => void }) {
  const t = useT();
  const saveRule = useStore(state => state.saveRule);
  const [saving, setSaving] = useState(false);
  const bypassLocal = useStore(state => state.snapshot?.settings.inbound.bypassLocal ?? true);
  const legacy = rule?.kind === "process";
  const [specific, setSpecific] = useState(legacy || Boolean(rule?.applications?.length));
  const wildcard = rule?.kind === "domain" && rule.value === "*";
  const advanced = rule && !["domain", "domain-suffix", "process"].includes(rule.kind);
  const [target, setTarget] = useState(wildcard ? "any" : advanced ? "advanced" : "domains");
  const [domainKind, setDomainKind] = useState(rule?.kind === "domain-suffix" ? "domain-suffix" : "domain");
  const [advancedKind, setAdvancedKind] = useState(advanced ? ({ geoip: "geo-ip", geosite: "geo-site" }[rule.kind] ?? rule.kind) : "ip-cidr");
  const [domains, setDomains] = useState(advanced || wildcard || rule?.kind === "process" ? "" : rule?.value ?? candidate ?? "");
  const [advancedValue, setAdvancedValue] = useState(advanced ? rule.value : "");
  const [action, setAction] = useState(rule?.action ?? "proxy");
  const kind = target === "any" ? "domain" : target === "advanced" ? advancedKind : domainKind;
  const { values, invalid } = target === "domains" ? parseDomains(domains, kind === "domain-suffix")
    : { values: [target === "any" ? "*" : advancedValue.trim()], invalid: 0 };
  const shadow = shadowedException(kind, values[0] ?? "", action, bypassLocal);

  const [candidates, setCandidates] = useState<RuleApplication[]>(rule?.applications ?? []);
  const [selected, setSelected] = useState<RuleApplication[]>(rule?.applications ?? []);
  const [picking, setPicking] = useState(false);
  const [pickerError, setPickerError] = useState("");
  const [nameInput, setNameInput] = useState(legacy ? applicationName(rule.value) : "");
  // A name still in the input must never silently widen the saved rule to all apps.
  const pending = nameInput.trim();
  const applications = !specific ? [] : pending && !selected.some((item) => item.name === pending)
    ? [...selected, { name: pending }] : selected;
  const rules = useStore(state => state.rules);
  const current = rule ? rules.findIndex(r => r.id === rule.id) : rules.length;
  const matchesScope = (r: RuleView) => r.id !== rule?.id && r.enabled && !r.inactiveReason &&
    (!specific || !r.applications?.length || r.applications.some(a => applications.some(b => ruleAppsOverlap(a, b))));
  const applicable = rules.filter(matchesScope);
  const conflict = applicable.find(r => r.action !== action && r.kind === kind && values.includes(r.value));
  const prior = rules.find((r, index) => index < current && matchesScope(r) && (
    (r.kind === kind && values.includes(r.value)) ||
    (target === "domains" && r.kind === "domain-suffix" && values.some(v => v === r.value || v.endsWith("." + r.value)))));
  const warning = conflict ?? prior;
  const warningText = conflict
    ? (rules.indexOf(conflict) < current ? "settings.rules.conflictEarlier" : "settings.rules.conflictLater")
    : "health.conflict";
  const missingApp = specific && !applications.length;
  const invalidName = applications.some(({name}) => name && (
    name === "." || name === ".." || /[\/\\\x00-\x1f\x7f]/.test(name) || new TextEncoder().encode(name).length > 255));
  const cannotSave = invalidName || saving || picking || !values[0] || invalid > 0 || missingApp ||
    (target === "any" && !specific) || applications.length > 32;
  const label = (key: string) => t("settings.rules." + key);
  const preview = target === "any" ? label("any") : target === "advanced"
    ? ruleKindLabel(t, kind) + " · " + values[0]
    : values.join(", ") + (kind === "domain-suffix" ? " (" + label("suffix") + ")" : "");

  const pick = async () => {
    setPicking(true);
    setPickerError("");
    try {
      const found = await api.pickRuleApplications();
      if (found.length === 0) return;
      setCandidates((current) => [...new Map([...current, ...found].map((app) => [appKey(app), app])).values()]);
      const defaults = found[0].bundle ? [found[0]] : found;
      setSelected((current) => [...new Map([...current, ...defaults].map((app) => [appKey(app), app])).values()]);
    } catch (error) {
      setPickerError(problemTextSafe(useStore.getState().lang, toProblem(error)));
    } finally {
      setPicking(false);
    }
  };

  const addProcessName = () => {
    const name = nameInput.trim();
    if (!name) return;
    const app: RuleApplication = { name };
    const key = appKey(app);
    setCandidates((current) => (current.some((item) => appKey(item) === key) ? current : [...current, app]));
    setSelected((current) => (current.some((item) => appKey(item) === key) ? current : [...current, app]));
    setNameInput("");
  };

  const submit = async () => {
    if (cannotSave) return;
    setSaving(true);
    try {
      const ok = await saveRule(rule?.id, kind, values, action, applications);
      if (ok) onClose();
    } finally {
      setSaving(false);
    }
  };
  const close = useCallback(() => {
    if (!saving && !picking) onClose();
  }, [onClose, saving, picking]);

  return (
    <Modal title={t(rule ? "settings.rules.edit" : "settings.rules.add")} onClose={close}
      footer={<>
        <button type="button" className="btn btn-outline" onClick={close} disabled={saving || picking}>{t("common.cancel")}</button>
        <button type="submit" form="custom-rule-form" className="btn btn-primary" disabled={cannotSave}>{values.length > 1 ? t("settings.rules.batch", { count: values.length }) : label("save")}</button>
      </>}
    >
      <form id="custom-rule-form" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
        <fieldset disabled={saving || picking}>
          <legend>{label("scope")}</legend>
          <div className="segmented">
            <button type="button" aria-pressed={!specific} onClick={() => {
              setSpecific(false);
              if (target === "any") setTarget("domains");
            }}>{label("allApps")}</button>
            <button type="button" aria-pressed={specific} onClick={() => setSpecific(true)}>{label("specific")}</button>
          </div>
          {specific && <div className="rule-app-picker">
            <button type="button" className="btn btn-outline btn-sm" disabled={picking || api.kind === "mock"} onClick={() => void pick()}>
              {t("settings.rules.pickApplication")}
            </button>
            <input
              className="control control-mono"
              style={{ maxWidth: 220 }}
              aria-label={t("settings.rules.namePlaceholder")}
              placeholder={t("settings.rules.namePlaceholder")}
              value={nameInput}
              onChange={(event) => setNameInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  addProcessName();
                }
              }}
            />
            <button type="button" className="btn btn-outline btn-sm" disabled={!nameInput.trim()} onClick={addProcessName}>
              {t("settings.rules.addName")}
            </button>
            {selected.some(a => a.bundle) && <p className="field-hint">{t("settings.rules.bundleHint")}</p>}
            {candidates.length > 0 ? (
              <div className="rule-app-candidates">
                {candidates.map((app) => (
                  <label key={appKey(app)} title={app.name !== undefined ? app.name : displayPath(app.bundle ?? app.path ?? "")}>
                    <input
                      type="checkbox"
                      checked={selected.some((item) => appKey(item) === appKey(app))}
                      onChange={(event) => {
                        const checked = event.target.checked;
                        setSelected((current) => checked ? [...current.filter(item =>
                          !(app.bundle && item.path?.startsWith(app.bundle + "/"))
                          && !(item.bundle && app.path?.startsWith(item.bundle + "/"))), app]
                          : current.filter((item) => appKey(item) !== appKey(app)));
                      }}
                    />
                    <span>
                      <span className="badge" data-tone={app.name !== undefined ? "active" : "ok"} style={{ marginRight: 6 }}>
                        {t(app.bundle ? "settings.rules.bundle" : app.name !== undefined ? "settings.rules.matchName" : "settings.rules.matchPath")}
                      </span>
                      {appLabel(app)}
                      {app.name === undefined && <small className="mono">{displayPath(app.bundle ?? app.path ?? "")}</small>}
                    </span>
                  </label>
                ))}
              </div>
            ) : null}
            {pickerError ? <p className="field-hint" role="alert">{pickerError}</p> : null}
            <p className="field-hint">{label(missingApp ? "needApp" : "applicationPending")}</p>
            {invalidName && <p className="rule-warning" role="alert">{label("invalidName")}</p>}
            {applications.length > 32 && <p className="field-hint" role="alert">{t("health.tooMany")}</p>}
          </div>}
        </fieldset>
        <fieldset disabled={saving || picking}>
          <legend>{label("target")}</legend>
          <div className="segmented">
            {["domains", "any", "advanced"].map(item => (
              <button key={item} type="button" aria-pressed={target === item} disabled={item === "any" && !specific}
                title={item === "any" && !specific ? label("onlyApp") : undefined}
                onClick={() => setTarget(item)}>{label(item)}</button>
            ))}
          </div>
          {!specific && <p className="field-hint">{label("onlyApp")}</p>}
          {target === "domains" && <>
            <Select label={label("kind")} value={domainKind} onChange={setDomainKind}
              options={[{ value: "domain", label: label("exact") }, { value: "domain-suffix", label: label("suffix") }]} />
            <textarea className="control control-mono" aria-label={label("value")} rows={2}
              placeholder="example.com" value={domains} onChange={e => setDomains(e.target.value)} />
            <p className="field-hint">{label("many")} {rule && values.length > 1 && label("editMany")}</p>
            {invalid > 0 && <p className="rule-warning" role="alert">{t("settings.rules.invalid", {line: invalid})}</p>}
          </>}
          {target === "any" && <p className="field-hint">{label("allHint")}</p>}
          {target === "advanced" && <>
            <Select label={label("kind")} value={advancedKind} onChange={setAdvancedKind}
              options={ADVANCED_KINDS.map(item => ({value: item, label: ruleKindLabel(t, item)}))} />
            <input className="control control-mono" aria-label={label("value")}
              placeholder={kind === "ip-cidr" ? "10.0.0.0/8" : "cn"} value={advancedValue}
              onChange={e => setAdvancedValue(e.target.value)} />
          </>}
          {specific && <p className="field-hint">{label("priority")}</p>}
          {legacy && <p className="rule-warning">{label("processDeprecatedHint")}</p>}
          {candidate && <p className="field-hint">{t("health.candidateHint")}</p>}
        </fieldset>
        <fieldset disabled={saving || picking}>
          <legend>{label("via")}</legend>
          <div className="segmented">
            {RULE_ACTIONS.map(item => <button key={item} type="button" aria-pressed={action === item}
              onClick={() => setAction(item)}>{label("action." + item)}</button>)}
          </div>
          {values[0] && !missingApp && !invalid && <output>{t("settings.rules.preview", {
            apps: specific ? applications.map(appLabel).join(", ") : label("allApps"),
            targets: preview, action: label("action." + action),
          })}</output>}
          {warning && <p className="rule-warning" role="status">{t(warningText)} · {warning.value === "*" ? label("any") : warning.value} → {label("action." + warning.action)}</p>}
          {shadow && <p className="rule-warning" role="status">{label("shadowHint")}</p>}
          {rule && !rule.enabled && <p className="field-hint">{label("disabled")}</p>}
        </fieldset>
      </form>
    </Modal>
  );
}

function RecentLogs() {
  const t = useT();
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  return <>
    <Field label={t("settings.recentLogs")} inline>
      <button className="btn btn-outline btn-sm" type="button" onClick={() => setOpen(true)}>
        {t("settings.showLogs")}
      </button>
    </Field>
    {open && <LogDialog onClose={close} />}
  </>;
}

function LogDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const lang = useLang();
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(true);
  useEffect(() => {
    if (!pending) return;
    let active = true;
    api.logs(100).then(rows => {
      if (active) {
        setEntries([...rows].reverse());
        setError("");
      }
    }).catch(reason => {
      if (active) setError(problemTextSafe(lang, toProblem(reason)));
    }).finally(() => { if (active) setPending(false); });
    return () => { active = false; };
  }, [pending, lang]);
  return <Modal title={t("settings.recentLogs")} subtitle={t("settings.logHint")} onClose={onClose}
    footer={<button type="button" className="btn btn-outline btn-sm" onClick={() => setPending(true)} disabled={pending}>
      <Icon name="refresh" size={14} className={pending ? "spin" : undefined} />
      {t("common.refresh")}
    </button>}>
    {error ? <p role="alert">{error}</p> : entries.length === 0 ?
      <p role="status">{t(pending ? "common.loading" : "settings.emptyLogs")}</p> :
      <ol className="prefs-logs mono">{entries.map(row =>
        <li key={row.seq}>
          <time dateTime={new Date(row.ts).toISOString()}>{new Date(row.ts).toLocaleString(lang)}</time>
          <span className="badge" data-tone={row.level === "error" ? "danger" : row.level}>{t("settings.log." + row.level)}</span>
          {row.target}
          <p>{row.message}</p>
        </li>)}</ol>}
  </Modal>;
}

function TunDeployment({ ready }: { ready: boolean }) {
  const t = useT();
  const connection = useStore(state => state.snapshot!.connection);
  const busy = useStore(state => state.busy);
  const pending = useStore(state => state.deployingTun);
  const deploy = useStore(state => state.deployTun);
  const inUse = connection.phase === "connected" && connection.mode === "tun";
  const switching = connection.phase === "connecting" || connection.phase === "disconnecting";
  const hint = t(inUse ? "maintenance.tunInUse" : switching ? "maintenance.tunSwitching" : "maintenance.tunHint");
  return <Field label={t("maintenance.tun")} hint={hint} inline>
    <span className="badge" data-tone={ready ? "ok" : "warn"}>
      {t(ready ? "settings.cores.installed" : "settings.cores.unavailable")}
    </span>
    <button type="button" className="btn btn-outline btn-sm" disabled={pending || !!busy || inUse || switching}
      title={hint} onClick={() => void deploy()}>
      {t(pending ? "connection.mode.tunDeploying" : ready ? "settings.cores.reinstall" : "maintenance.tunDeploy")}
    </button>
  </Field>;
}

function AppUpdates() {
  const t = useT();
  const [enabled, setEnabled] = useState(false);
  const [pending, setPending] = useState(false);
  const [version, setVersion] = useState<string | null>(null);
  const toast = useStore(state => state.toast);
  useEffect(() => { void api.updatesConfigured().then(setEnabled).catch(() => {}); }, []);
  async function run(install: boolean) {
    setPending(true);
    try {
      if (install && version) {
        await api.installUpdate(version);
      } else {
        const available = await api.checkUpdate();
        setVersion(available);
        if (!available) toast("ok", t("maintenance.upToDate"));
      }
    } catch (error) {
      toast("danger", t("maintenance.failed"), problemTextSafe(useStore.getState().lang, toProblem(error)));
    } finally {
      setPending(false);
    }
  }
  const hint = !enabled ? t("maintenance.unconfigured")
    : version ? t("maintenance.updateAvailable") + " · " + version : t("maintenance.updateHint");
  return <Field label={t("maintenance.update")} hint={hint} inline>
    <button type="button" className="btn btn-outline btn-sm" disabled={!enabled || pending} onClick={() => void run(false)}>
      {pending ? t("maintenance.working") : t("maintenance.check")}
    </button>
    {version && <button type="button" className="btn btn-solid btn-sm" disabled={pending} onClick={() => void run(true)}>
      {t("maintenance.install")}
    </button>}
  </Field>;
}

function Maintenance({ dirty }: { dirty: boolean }) {
  const t = useT();
  const refresh = useStore((state) => state.refresh);
  const phase = useStore((state) => state.snapshot?.connection.phase);
  const [backup, setBackup] = useState<BackupPreview | null>(null);
  const [pending, setPending] = useState(false);
  const [remote, setRemote] = useState(false);
  const [url, setUrl] = useState("");
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState("");
  const run = async (operation: () => Promise<void>) => {
    setPending(true);
    setStatus("");
    try { await operation(); }
    catch (error) {
      setStatus((error && typeof error === "object" && "detail" in error && typeof error.detail === "string")
        ? error.detail : t("maintenance.failed"));
    } finally { setPending(false); }
  };
  return (
    <>
      <div className="field">
        <div>
          <div className="field-label">{t("maintenance.local")}</div>
          <p className="field-hint">{t("maintenance.backupHint")}</p>
        </div>
        <div className="field-control is-inline" style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn btn-outline btn-sm" disabled={pending} onClick={() => void run(async () => {
            if (await api.exportBackup()) setStatus(t("maintenance.saved"));
          })}>{t("maintenance.export")}</button>
          <button className="btn btn-outline btn-sm" disabled={pending} onClick={() => void run(async () => {
            const selected = await api.previewBackup();
            if (selected) setBackup(selected);
          })}>{t("maintenance.preview")}</button>
        </div>
      </div>
      <div className="field">
        <div>
          <div className="field-label">WebDAV</div>
          <p className="field-hint">{t("maintenance.webdavHint")}</p>
        </div>
        <div className="field-control is-inline">
          <button className="btn btn-outline btn-sm" disabled={pending} aria-expanded={remote} onClick={() => {
            setRemote(!remote);
            setPassword("");
          }}>WebDAV</button>
        </div>
      </div>
      {remote ? (
        <div className="field">
          <div style={{ display: "grid", gap: 6 }}>
            <label htmlFor="backup-webdav-url">{t("maintenance.webdavUrl")}</label>
            <input id="backup-webdav-url" className="control" placeholder="https://dav.example/backup.json" value={url}
              onChange={(event) => setUrl(event.target.value)} />
            <label htmlFor="backup-webdav-user">{t("maintenance.webdavUser")}</label>
            <input id="backup-webdav-user" className="control" value={user} autoComplete="off"
              onChange={(event) => setUser(event.target.value)} />
            {user ? <>
              <label htmlFor="backup-webdav-password">{t("maintenance.webdavPassword")}</label>
              <input id="backup-webdav-password" className="control" type="password" value={password} autoComplete="off"
                onChange={(event) => setPassword(event.target.value)} />
            </> : null}
          </div>
          <div className="field-control is-inline" style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn btn-outline btn-sm" disabled={pending || !url.trim()} onClick={() => void run(async () => {
              try { setBackup(await api.readWebDav(url.trim(), user || undefined, user ? password : undefined)); }
              finally { setPassword(""); }
            })}>{t("maintenance.webdavRead")}</button>
            <button className="btn btn-outline btn-sm" disabled={pending || !url.trim()} onClick={() => void run(async () => {
              try { await api.createWebDav(url.trim(), user || undefined, user ? password : undefined); setStatus(t("maintenance.saved")); }
              finally { setPassword(""); }
            })}>{t("maintenance.webdavCreate")}</button>
          </div>
        </div>
      ) : null}
      {backup ? (
        <div className="field">
          <div>
            <b>{t("maintenance.restore")}</b>
            <p className="field-hint">{t("maintenance.restoreHint")} · {backup.summary.rules}</p>
            {dirty && <p className="field-hint">{t("settings.restoreDirty")}</p>}
            {phase !== "disconnected" ? <p className="field-hint">{t("maintenance.disconnectFirst")}</p> : null}
          </div>
          <div className="field-control is-inline" style={{ display: "flex", gap: 8 }}>
            <button className="btn btn-outline btn-sm" disabled={pending} onClick={() => setBackup(null)}>{t("common.cancel")}</button>
            <button className="btn btn-solid btn-sm" disabled={pending || dirty || phase !== "disconnected"} onClick={() => void run(async () => {
              const added = await api.applyBackup(backup.content);
              setBackup(null);
              await refresh();
              setStatus(t("maintenance.restored") + " · " + added);
            })}>{t("common.confirm")}</button>
          </div>
        </div>
      ) : null}
      {pending || status ? <p className="field-hint" role="status">{pending ? t("maintenance.working") : status}</p> : null}
    </>
  );
}

export function SettingsPage() {
  const t = useT();
  const snapshot = useStore((state) => state.snapshot);
  const busy = useStore((state) => state.busy);
  const saveSettings = useStore((state) => state.saveSettings);
  const [confirmReset, setConfirmReset] = useState(false);
  const resetSettings = useStore((state) => state.resetSettings);
  const probeCores = useStore((state) => state.probeCores);
  const installCore = useStore((state) => state.installCore);
  const [savedGroup, setGroup] = useStoredState<string>("singport.settings.group", "general");
  const [drafts, setDrafts] = useStoredState<SettingsDraft>("singport.settings.drafts", {});
  const [search, setSearch] = useState("");
  const [dnsOpen, setDnsOpen] = useState(false);
  const page = useRef<HTMLDivElement>(null);
  const [expanded, setExpanded] = useState<Partial<Record<Category, boolean>>>({});
  const advancedPanel = useRef<HTMLDivElement>(null);
  const inspectComponents = !!snapshot && !isPreview && categoryOf(savedGroup) === "core";
  useEffect(() => {
    if (inspectComponents) void probeCores();
  }, [inspectComponents, probeCores]);
  if (!snapshot) return <div className="page" />;
  const { settings } = snapshot;
  const { values, patches, count } = resolveDraft(settings, drafts);
  const { startup, inbound, subscription, appearance, routing, advanced } = values;
  const category = categoryOf(savedGroup);
  const idle = ["disconnected", "failed"].includes(snapshot.connection.phase);
  const term = search.trim().toLowerCase();
  const invalid = invalidField(values);
  const showDns = dnsOpen || !!term || invalid === "settings.dnsServers";
  const saving = busy === "settings";
  const reconnect = snapshot.connection.phase === "connected" &&
    patches.some(({ group }) => group === "advanced"
      ? (Object.keys(advanced) as (keyof typeof advanced)[]).some(key =>
        !["continuousProbe", "autoRecover"].includes(key) && JSON.stringify(advanced[key]) !== JSON.stringify(settings.advanced[key]))
      : ["inbound", "routing"].includes(group));
  const patch = <K extends SettingsGroupId>(key: K, fields: Partial<SettingsView[K]>) => {
    setDrafts((current) => {
      const edits = { ...current[key], ...fields };
      for (const field of Object.keys(fields) as (keyof SettingsView[K])[]) {
        if (JSON.stringify(fields[field]) === JSON.stringify(settings[key][field])) delete edits[field];
      }
      return { ...current, [key]: edits };
    });
  };
  const selectCategory = (tab: Category) => {
    setGroup(tab);
    setSearch("");
    page.current?.scrollTo(0, 0);
  };
  const save = async () => {
    if (await saveSettings(patches)) setDrafts({});
  };
  const results: ReactNode[] = [];
  const extras: ReactNode[] = [];
  const showAdvanced = !!expanded[category];
  const toggleAdvanced = () => {
    setExpanded(previous => ({ ...previous, [category]: !previous[category] }));
    if (showAdvanced) page.current?.scrollTo(0, 0);
    else requestAnimationFrame(() => advancedPanel.current?.scrollIntoView({ block: "start" }));
  };
  const item = (keys: string[], content: ReactNode) => ({ keys, content });
  const labels = (key: string, hint?: string) => [key, ...(hint ? [hint] : [])];
  const toggle = (key: string, value: boolean, change: (v: boolean) => void, hint?: string) =>
    item(labels(key, hint), <Field label={t(key)} hint={hint && t(hint)} inline>
      <Toggle checked={value} label={t(key)} onChange={change} />
    </Field>);
  const number = (key: string, value: number, change: (v: number) => void, min: number, max: number, hint?: string) =>
    item(labels(key, hint), <Field label={t(key)} hint={invalid === key
      ? <span className="prefs-danger">{t("settings.validRange", { min: min || 1024, max })}</span>
      : hint && t(hint)} htmlFor={key}>
      <input id={key} className="control control-mono" type="number" min={min} max={max}
        aria-invalid={invalid === key} placeholder={min === 0 ? t("settings.autoPort") : undefined} value={value || ""} onChange={(e) => change(Number(e.target.value))} />
    </Field>);
  const choice = <V extends string>(key: string, value: V, change: (v: V) => void, options: [V, string][]) =>
    item([key, ...options.map(([, label]) => label)], <Field label={t(key)} htmlFor={key}>
      <Select id={key} label={t(key)} value={value} onChange={change}
        options={options.map(([value, label]) => ({ value, label: t(label) }))} />
    </Field>);
  const section = (tab: Category, title: string, icon: IconName, items: ReturnType<typeof item>[], extra = false) => {
    if (!term && tab !== category) return;
    const tabLabel = t(`settings.tab.${tab}`);
    const matches = (key: string) => t(key).toLowerCase().includes(term);
    const wholeSection = !term || matches(title) || tabLabel.toLowerCase().includes(term)
      || (extra && matches("settings.group.advanced"));
    const hits = items.filter(({ keys }) => wholeSection || keys.some(matches));
    if (!hits.length) return;
    const target = extra && !term ? extras : results;
    target.push(
      <section key={title} className="panel prefs-section" data-forward={title === "forward.title" || undefined}>
        {(title !== "forward.title" || term) && <h2 className="prefs-heading">
          <Icon name={icon} size={17} />
          {title !== "forward.title" && t(title)}
          {term && <span className="badge">{tabLabel}{extra && ` · ${t("settings.group.advanced")}`}</span>}
        </h2>}
        <div className="prefs-fields">{hits.map(({ keys, content }) =>
          <Fragment key={keys[0]}>{content}</Fragment>)}</div>
      </section>,
    );
  };

  section("general", "settings.group.startup", "power", [
    toggle("settings.launchAtLogin", startup.launchAtLogin, launchAtLogin => patch("startup", { launchAtLogin })),
    toggle("settings.connectOnLaunch", startup.connectOnLaunch, connectOnLaunch => patch("startup", { connectOnLaunch }), "settings.connectOnLaunch.hint"),
    toggle("settings.startMinimized", startup.startMinimized, startMinimized => patch("startup", { startMinimized })),
    toggle("settings.closeToTray", startup.closeToTray, closeToTray => patch("startup", { closeToTray }), "settings.trayHint"),
  ]);
  section("general", "settings.group.appearance", "sun", [
    choice<Theme>("settings.theme", appearance.theme, theme => patch("appearance", { theme }),
      [["system","settings.theme.system"], ["light","settings.theme.light"], ["dark","settings.theme.dark"]]),
    choice<Language>("settings.language", appearance.language, language => patch("appearance", { language }),
      [["system","settings.language.system"], ["zh-cn","settings.language.zh"], ["en-us","settings.language.en"]]),
  ]);
  section("general", "settings.desktopOptions", "sliders", [
    toggle("settings.compact", appearance.compact, compact => patch("appearance", { compact }), "settings.compact.hint"),
    toggle("settings.reduceMotion", appearance.reduceMotion, reduceMotion => patch("appearance", { reduceMotion })),
  ], true);

  section("rules", "settings.group.inbound", "plug", [
    number("settings.mixedPort", inbound.mixedPort, mixedPort => patch("inbound", { mixedPort }), 0, 65535, "settings.mixedPort.hint"),
    toggle("settings.bypassLocal", inbound.bypassLocal, bypassLocal => patch("inbound", { bypassLocal }), "settings.bypassLocal.hint"),
    item(["settings.lan", "settings.allowLan","settings.allowLan.hint","settings.lanBind","settings.lanBind.hint","LAN"], <>
      <Field label={t("settings.allowLan")} hint={t("settings.allowLan.hint")} inline>
        <Toggle checked={inbound.allowLan} label={t("settings.allowLan")} onChange={allowLan => patch("inbound", { allowLan })} />
      </Field>
      {inbound.allowLan && <Field label={t("settings.lanBind")} hint={t("settings.lanBind.hint")} htmlFor="lan-bind">
        <input className="control control-mono" aria-invalid={invalid === "settings.lanBind"} id="lan-bind" placeholder="192.168.1.20" value={inbound.lanBind ?? ""}
          onChange={e => patch("inbound", { lanBind: e.target.value })} />
      </Field>}
    </>),
  ]);
  section("rules", "settings.group.routing", "nodes", [
    choice("settings.dnsStrategy", routing.dnsStrategy, dnsStrategy => patch("routing", { dnsStrategy }), [
      ["prefer_ipv4","settings.prefer4"], ["prefer_ipv6","settings.prefer6"],
      ["ipv4_only","settings.only4"], ["ipv6_only","settings.only6"],
    ]),
    item(["settings.dnsServers", "settings.dnsServers.hint", "settings.customDns"],
      <div className="dns-box">
        <button className="dns-toggle" type="button" onClick={() => setDnsOpen(!showDns)} aria-expanded={showDns} aria-controls="custom-dns"
          disabled={!!term || invalid === "settings.dnsServers"}>
          {t("settings.customDns")}
          <span className="dns-meta">{routing.dnsServers.trim() ? t("settings.dnsCustom") : t("settings.dnsDefault")}</span>
          <Icon name="chevron" size={15} />
        </button>
        <div id="custom-dns" hidden={!showDns}>
          <label className="field-hint" htmlFor="dns-servers">{t("settings.dnsServers")} · {t("settings.dnsServers.hint")}</label>
          <textarea id="dns-servers" aria-invalid={invalid === "settings.dnsServers"} rows={3} className="control control-mono" value={routing.dnsServers}
            placeholder={"1.1.1.1\nhttps://dns.google/dns-query"} onChange={e => patch("routing", { dnsServers: e.target.value })} />
          {routing.dnsServers && <button type="button" className="btn btn-quiet btn-sm" onClick={() => patch("routing", { dnsServers: "" })}>{t("settings.dnsReset")}</button>}
        </div>
      </div>),
    item(["settings.rules.title", "settings.rules.hint", "settings.rules.application", "settings.rules.explicit"], <RulesEditor />),
  ]);
  section("rules", "settings.group.subscription", "rss", [
    item(["settings.pacUrl","settings.pacDefault"], <div className="prefs-pac">
      <div>
        <label htmlFor="pac-url">{t("settings.pacUrl")}</label>
        <button type="button" className="btn btn-quiet btn-sm" disabled={subscription.pacUrl === defaultPacUrl}
          onClick={() => patch("subscription", { pacUrl: defaultPacUrl })}>{t("settings.pacDefault")}</button>
      </div>
      <input type="url" className="control control-mono" id="pac-url" spellCheck={false} autoComplete="off"
        value={subscription.pacUrl} onChange={e => patch("subscription", { pacUrl: e.target.value.trim() })}
        aria-invalid={invalid === "settings.pacUrl"} />
      {invalid === "settings.pacUrl" && <span role="alert" className="prefs-danger">{t("settings.pacInvalid")}</span>}
    </div>),
    toggle("settings.updateOnStart", subscription.updateOnStart, updateOnStart => patch("subscription", { updateOnStart }), "settings.updateOnStart.hint"),
    number("settings.interval", subscription.intervalHours, intervalHours => patch("subscription", { intervalHours }), 1, 168, "settings.interval.hint"),
    item(["settings.pac", "settings.pac.hint", "settings.pac.update"],
      <PacUpdate key={settings.subscription.pacUrl} pending={subscription.pacUrl !== settings.subscription.pacUrl} />),
  ]);

  if (term && ["settings.concurrency", "speed.settings"].some(k => t(k).toLowerCase().includes(term))) {
    results.push(
      <section key="speedlink" className="panel prefs-section">
        <div className="prefs-fields">
          <Field label={t("speed.settings")} inline hint={t("settings.concurrency")}>
            <a className="btn btn-outline btn-sm" href="#/nodes">{t("speed.toNodes")}</a>
          </Field>
        </div>
      </section>,
    );
  }
  section("rules", "settings.fetch", "gauge", [
    number("settings.timeout", subscription.timeoutSecs, timeoutSecs => patch("subscription", { timeoutSecs }), 1, 120),
    toggle("settings.keepRemoved", subscription.keepRemovedNodes, keepRemovedNodes => patch("subscription", { keepRemovedNodes }), "settings.keepRemoved.hint"),
    item(["settings.userAgent","settings.userAgent.hint"], <Field label={t("settings.userAgent")} hint={t("settings.userAgent.hint")} htmlFor="ua">
      <input id="ua" className="control" value={subscription.userAgent} onChange={e => patch("subscription", { userAgent: e.target.value })} />
    </Field>),
  ], true);
  section("rules", "forward.title", "arrow-right", [
    item(["forward.hint", "forward.tun", "forward.listen", "forward.address", "forward.port", "forward.policy", "forward.follow", "forward.proxy", "forward.direct"],
      <PortForwardEditor value={advanced.portForwarding} mixedPort={inbound.mixedPort}
        onChange={portForwarding => patch("advanced", { portForwarding })} />),
  ], true);
  section("core", "settings.maintenanceTitle", "clock", [
    item(["settings.version", "API", "schema"], <Field label={t("settings.version")} inline>
      <span className="mono">{snapshot.version.appVersion} · API {snapshot.version.apiVersion} · DB {snapshot.version.dbSchema} · Schema {snapshot.version.settingsSchema}</span>
    </Field>),
    item(["maintenance.update", "maintenance.check", "maintenance.install"], <AppUpdates />),
  ]);
  section("core", "settings.coreStatus", "gauge", [
    item(["health.title"], <NetworkDiagnostics editor={(domain, close) => <RuleModal candidate={domain} onClose={close} />} />),
    toggle("health.monitor", advanced.continuousProbe ?? true, continuousProbe => patch("advanced", { continuousProbe }), "health.monitorHint"),
    toggle("health.auto", advanced.autoRecover ?? false, autoRecover => patch("advanced", { autoRecover }), "health.autoHint"),
    item(["settings.cores", "settings.cores.install", "settings.cores.probe", "sing-box"], <>
      <div className="field">
        <div>
          <div className="field-label">{t("settings.cores")}</div>
          <p className="field-hint">{t("settings.cores.hint")}</p>
        </div>
        <div className="field-control" style={{ maxWidth: 360 }}>
          <button type="button" className="btn btn-outline btn-sm" disabled={!!busy} onClick={() => void probeCores()}>
            <Icon name="refresh" size={13} />
            {t("settings.cores.probe")}
          </button>
        </div>
      </div>
      {snapshot.cores.map((core) => (
        <div key={core.kind} className="field">
          <div>
            <div className="field-label" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              {core.kind}
              <span className="badge" data-tone={core.installed ? "ok" : "warn"}>
                {core.installed ? t("settings.cores.installed") : t(core.lastError ? "settings.cores.unavailable" : "settings.cores.missing")}
              </span>
            </div>
            <p className="field-hint mono">{core.path ?? core.protocols.join(" / ")}</p>
          </div>
          <div className="field-control is-inline">
            {core.installed && <span className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>{core.version}</span>}
            <button type="button" className="btn btn-outline btn-sm" disabled={!!busy || !idle}
              title={!idle ? t("maintenance.disconnect") : undefined} onClick={() => void installCore(core.kind)}>
              {t(busy === "install-core" ? "connection.installingCore" :
                core.installed || core.lastError ? "settings.cores.reinstall" : "settings.cores.install")}
            </button>
          </div>
        </div>
      ))}
    </>),
    ...(!isPreview && snapshot.tunDeployable ? [
      item(["maintenance.tun", "maintenance.tunDeploy", "maintenance.tunHint", "TUN"],
        <TunDeployment ready={!!snapshot.tunAvailable} />),
    ] : []),
  ]);
  section("core", "settings.logs", "tag", [
    choice<LogLevel>("settings.logLevel", advanced.logLevel, logLevel => patch("advanced", { logLevel }),
      (["error", "warn", "info", "debug", "trace"] as const).map(level => [level, "settings.log." + level])),
    item(["settings.recentLogs", "settings.showLogs"], <RecentLogs />),
  ]);
  section("core", "settings.kernel", "sliders", [
    toggle("settings.sniffing", advanced.sniffing, sniffing => patch("advanced", { sniffing })),
    toggle("settings.tcpFastOpen", advanced.tcpFastOpen, tcpFastOpen => patch("advanced", { tcpFastOpen })),
    item(["settings.mux", "settings.mux.hint", "settings.muxConcurrency"], <>
      <Field label={t("settings.mux")} hint={t("settings.mux.hint")} inline>
        <Toggle checked={advanced.muxEnabled} label={t("settings.mux")} onChange={muxEnabled => patch("advanced", { muxEnabled })} />
      </Field>
      {advanced.muxEnabled && number("settings.muxConcurrency", advanced.muxConcurrency,
        muxConcurrency => patch("advanced", { muxConcurrency }), 1, 256).content}
    </>),
  ], true);
  if (!isPreview) section("core", "settings.maintenance", "download", [
    item(["maintenance.local", "maintenance.backup", "maintenance.restore", "maintenance.webdavHint", "maintenance.export", "maintenance.preview", "WebDAV"],
      <Maintenance dirty={count > 0} />),
  ], true);
  section("core", "settings.defaults", "alert", [
    item(["settings.reset"], <Field label={t("settings.reset")} hint={t("settings.resetHint")} inline>
      <button type="button" className="btn btn-outline btn-sm prefs-danger" disabled={busy !== null}
        onClick={() => setConfirmReset(true)}>{t("settings.reset")}</button>
    </Field>),
  ], true);

  return (
    <>
      {confirmReset && <ConfirmDialog
        message={t("settings.resetConfirm")}
        action={t("settings.reset")}
        onDismiss={() => setConfirmReset(false)}
        onConfirm={async () => { if (await resetSettings()) setDrafts({}); }}
      />}
      <div className="page prefs-page">
        <div className="prefs-wrap">
          <header className="prefs-top">
            <div className="prefs-title">
              <h1 className="page-title">{t("settings.title")}</h1>
              {term ? <button type="button" className="btn btn-quiet btn-sm" onClick={() => setSearch("")}>
                <Icon name="close" size={14} />{t("settings.clearSearch")}
              </button> : <button type="button" className="btn btn-outline btn-sm prefs-expand"
                aria-expanded={showAdvanced} aria-controls="prefs-advanced" onClick={toggleAdvanced}>
                <Icon name="sliders" size={14} />{t("settings.group.advanced")}<Icon name="chevron" size={14} />
              </button>}
            </div>
            <div className="prefs-toolbar">
              <div className="segmented" role="group" aria-label={t("settings.title")}>
                {categories.map(tab =>
                  <button key={tab} type="button" aria-pressed={!term && category === tab} onClick={() => selectCategory(tab)}>
                    {t(`settings.tab.${tab}`)}
                  </button>)}
              </div>
              <SearchInput value={search} onChange={next => { setSearch(next); page.current?.scrollTo(0, 0); }} placeholder={t("settings.search")} />
            </div>
          </header>
          <div className="prefs-scroll" ref={page}>
            <fieldset className="prefs-list" disabled={saving}>
              {results.length ? results : <div className="panel empty">
                <b>{t("settings.searchEmpty")}</b>
                {t("settings.searchEmptyHint")}
              </div>}
              {!term && <div ref={advancedPanel} id="prefs-advanced" hidden={!showAdvanced}>
                {showAdvanced && <>
                  <h2 className="prefs-label">{t(`settings.tab.${category}`)} · {t("settings.group.advanced")}</h2>
                  {extras}
                </>}
              </div>}
            </fieldset>
          </div>
          {count > 0 && <footer className="panel prefs-foot">
            <div role="status">
              {invalid ? <button className="prefs-danger" type="button" onClick={() => {
                setSearch(t(invalid)); page.current?.scrollTo(0, 0);
              }}>{t("settings.fix", { field: t(invalid) })} ↗</button> :
                <><strong>{t("settings.changed", { count })}</strong>
                  {reconnect && <div className="field-hint">{t("settings.liveHint")}</div>}</>}
            </div>
            <button className="btn btn-quiet" type="button" disabled={saving} onClick={() => setDrafts({})}>{t("common.revert")}</button>
            <button className="btn btn-solid" type="button" disabled={busy !== null || !!invalid} onClick={() => void save()}>
              <Icon name={saving ? "refresh" : "check"} size={15} className={saving ? "spin" : undefined} />
              {t(reconnect ? "settings.saveReconnect" : "common.save")}
            </button>
          </footer>}
        </div>
      </div>
      <div className="origin-note">
        <span>Singport / {t("settings.title")}</span>
        <span className="mono">API v{snapshot.version.apiVersion} · schema {snapshot.version.settingsSchema}</span>
      </div>
    </>
  );
}
