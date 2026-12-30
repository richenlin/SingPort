import type { RuleApplication, SettingsGroupId, SettingsPatch, SettingsView } from "./types";
import { forwardingError } from "./forwarding";

export const defaultPacUrl = "https://raw.githubusercontent.com/2dust/v2rayN/master/v2rayN/ServiceLib/Sample/pac";

export function validPacUrl(value: string): boolean {
  if (!/^https?:\/\/[^/?#]/i.test(value) || /[\s\\#\x00-\x1f\x7f-\x9f]/.test(value)) return false;
  try {
    const url = new URL(value);
    return !!url.hostname && !url.username && !url.password;
  } catch {
    return false;
  }
}

export type SettingsDraft = { [G in SettingsGroupId]?: Partial<SettingsView[G]> };
export const categories = ["general", "rules", "core"] as const;
export type Category = typeof categories[number];

export function categoryOf(saved: string): Category {
  if (["rules", "advanced", "routing", "inbound", "subscription"].includes(saved)) return "rules";
  if (["core", "diagnostics", "maintenance", "logs"].includes(saved)) return "core";
  return "general";
}

// The backend replaces the entire subscription group, including PAC values.
export function latencyPatch(settings: SettingsView, concurrency: number): SettingsPatch {
  return { group: "subscription", values: { ...settings.subscription, concurrency } };
}

export function invalidField({ inbound, subscription, advanced, routing }: SettingsView) {
  const outside = (n: number, min: number, max: number) => !Number.isInteger(n) || n < min || n > max;
  if (inbound.mixedPort && outside(inbound.mixedPort, 1024, 65535)) return "settings.mixedPort";
  if (inbound.allowLan) {
    const parts = (inbound.lanBind ?? "").trim().split(".");
    const [a, b] = parts.map(Number);
    if (parts.length !== 4 || parts.some(s => outside(Number(s), 0, 255) || String(Number(s)) !== s)
      || !(a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31))) return "settings.lanBind";
  }
  if (forwardingError(advanced.portForwarding, inbound.mixedPort)) return "forward.title";
  if (outside(subscription.intervalHours, 1, 168)) return "settings.interval";
  if (!validPacUrl(subscription.pacUrl)) return "settings.pacUrl";
  if (outside(subscription.timeoutSecs, 1, 120)) return "settings.timeout";
  if (outside(subscription.concurrency, 1, 16)) return "settings.concurrency";
  if (routing.dnsServers.split("\n").filter(line => line.trim() && !line.trim().startsWith("#")).length > 8) return "settings.dnsServers";
  if (outside(advanced.muxConcurrency, 1, 256)) return "settings.muxConcurrency";
}

// Persist only edited fields. A new snapshot may contain changes from the
// connection page, and old webviews may have stored entire groups or retired keys.
export function resolveDraft(settings: SettingsView, draft: SettingsDraft) {
  const values = { ...settings };
  const patches: SettingsPatch[] = [];
  let count = 0;
  for (const group of Object.keys(draft) as SettingsGroupId[]) {
    if (!Object.hasOwn(settings, group) || typeof settings[group] !== "object") continue;
    const edited = draft[group];
    if (!edited) continue;
    const next = { ...settings[group] } as Record<string, unknown>;
    const before = count;
    for (const [key, value] of Object.entries(edited)) {
      // Older drafts may include the former settings-page latency control.
      if (group === "subscription" && key === "concurrency") continue;
      if (Object.hasOwn(next, key) && JSON.stringify(value) !== JSON.stringify(next[key])) {
        next[key] = value;
        count++;
      }
    }
    if (count !== before) {
      Object.assign(values, { [group]: next });
      patches.push({ group, values: next });
    }
  }
  return { values, patches, count };
}

// Mirrors singport-store scope overlap for preview ordering and conflict hints.
// Keep path identity strict unless one side explicitly selects a process name.
export function ruleAppsOverlap(a: RuleApplication, b: RuleApplication): boolean {
  const covers = (selector: RuleApplication, candidate: RuleApplication) => {
    if (selector.name) return selector.name === (candidate.name ?? candidate.path?.split(/[\\/]/).pop());
    return !!candidate.path && (selector.path === candidate.path ||
      (!!selector.bundle && candidate.path.startsWith(selector.bundle + "/Contents/")));
  };
  return covers(a, b) || covers(b, a);
}
