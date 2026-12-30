/**
 * Wire types, mirroring `crates/ipc`.
 *
 * These are hand-written on purpose: the Rust side owns the contract and the
 * contract test in `crates/ipc/tests/contract.rs` pins field names. A generated
 * binding would drift silently; this file at least fails loudly in review.
 */

export type ConnectionPhase =
  | "disconnected"
  | "connecting"
  | "connected"
  | "disconnecting"
  | "failed";

export type TakeoverMode = "system-proxy" | "pac" | "tun" | "manual";
export type RoutingPolicy = "rule" | "global" | "direct";
export type CoreKind = "sing-box";
export type Theme = "system" | "light" | "dark";
export type Language = "system" | "zh-cn" | "en-us";
export type LogLevel = "trace" | "debug" | "info" | "warn" | "error";
export type LatencyMethod = "tcp" | "http" | "through-kernel";

export interface Problem {
  code: string;
  key: string;
  detail?: string;
  requiredCore?: CoreKind;
  retryable: boolean;
}

export interface LatencyView {
  ms: number;
  method: LatencyMethod;
  testedAt: string;
}

export interface NodeView {
  id: string;
  remark: string;
  protocol: string;
  transport: string;
  address: string;
  port: number;
  tls: boolean;
  subscriptionId?: string;
  subscriptionName?: string;
  tags: string[];
  favorite: boolean;
  core: CoreKind;
  latency?: LatencyView;
  lastUsedAt?: string;
}

export interface QuotaView {
  upload: number;
  download: number;
  total: number;
  expire?: string;
}

export interface SubscriptionView {
  id: string;
  name: string;
  url: string;
  urlHost: string;
  enabled: boolean;
  autoUpdate: boolean;
  intervalHours: number;
  nodeCount: number;
  lastUpdatedAt?: string;
  nextUpdateAt?: string;
  lastError?: Problem;
  quota?: QuotaView;
  format?: string;
}

export interface CoreStatus {
  kind: CoreKind;
  installed: boolean;
  version?: string;
  path?: string;
  protocols: string[];
  lastError?: Problem;
}

export type NodeProbeStatus = "ok" | "unavailable";

/** Outcome of the post-connect node probe (mirrors `singport_ipc::NodeProbe`). */
export interface NodeProbe {
  status: NodeProbeStatus;
  latencyMs?: number;
  detail?: string;
  at: string;
}

export interface ConnectionState {
  phase: ConnectionPhase;
  mode: TakeoverMode;
  policy: RoutingPolicy;
  requestedPolicy?: RoutingPolicy;
  routingWarnings?: string[];
  profileId?: string;
  profileRemark?: string;
  core?: CoreKind;
  inboundPort?: number;
  apiPort?: number;
  nodeProbe?: NodeProbe;
  health?: HealthView;
  startedAt?: string;
  takeoverApplied: boolean;
  lan?: { address: string; socksPort: number; httpPort: number };
  takeoverError?: Problem | string;
  error?: Problem;
}

export interface TrafficSample {
  ts: number;
  downBps: number;
  upBps: number;
}

export interface TrafficView {
  downBps: number;
  upBps: number;
  totalDownBytes: number;
  totalUpBytes: number;
  connections: number;
  /** Omitted by the backend while a session has no samples yet. */
  samples?: TrafficSample[];
}

export interface StartupSettings {
  launchAtLogin: boolean;
  startMinimized: boolean;
  closeToTray: boolean;
  showTrayIcon: boolean;
  singleInstance: boolean;
  connectOnLaunch: boolean;
}

export interface InboundSettings {
  mixedPort: number;
  allowLan: boolean;
  lanBind?: string;
  bypassLocal: boolean;
  tunEnabled: boolean;
}

export interface RoutingSettings {
  policy: RoutingPolicy;
  ruleSetEnabled: boolean;
  blockAds: boolean;
  dnsStrategy: string;
  dnsServers: string;
  fakeIp: boolean;
}

export interface SubscriptionSettings {
  pacUrl: string;
  intervalHours: number;
  updateOnStart: boolean;
  concurrency: number;
  timeoutSecs: number;
  userAgent: string;
  keepRemovedNodes: boolean;
}

export interface AppearanceSettings {
  theme: Theme;
  language: Language;
  compact: boolean;
  reduceMotion: boolean;
}

export interface ForwardRule {
  listenPort: number;
  address: string;
  targetPort: number;
  policy: "follow" | "direct" | "proxy";
}

export interface PortForwarding {
  enabled: boolean;
  rules: ForwardRule[];
}

export interface HealthView {
  state: "healthy" | "degraded" | "recovering" | "unavailable" | "disabled" | "offline" | "stale";
  failures: number;
  checked?: string | null;
  lastSuccess?: string | null;
  nextSecs: number;
  reason: string;
  ingress?: boolean | null;
  action: string;
}

export interface AdvancedSettings {
  continuousProbe: boolean;
  autoRecover: boolean;
  portForwarding: PortForwarding;
  logLevel: LogLevel;
  tunMtu: number;
  sniffing: boolean;
  tcpFastOpen: boolean;
  muxEnabled: boolean;
  muxConcurrency: number;
}

export interface Settings {
  schema: number;
  startup: StartupSettings;
  inbound: InboundSettings;
  routing: RoutingSettings;
  subscription: SubscriptionSettings;
  appearance: AppearanceSettings;
  advanced: AdvancedSettings;
}

export type SettingsGroupId =
  | "startup"
  | "inbound"
  | "routing"
  | "subscription"
  | "appearance"
  | "advanced";

export interface SettingsView {
  revision: number;
  startup: StartupSettings;
  inbound: InboundSettings;
  routing: RoutingSettings;
  subscription: SubscriptionSettings;
  appearance: AppearanceSettings;
  advanced: AdvancedSettings;
}

export interface SettingsPatch {
  group: SettingsGroupId;
  values: Record<string, unknown>;
}

export interface VersionInfo {
  appVersion: string;
  apiVersion: number;
  settingsSchema: number;
  dbSchema: number;
  commit?: string;
}

export interface AppSnapshot {
  version: VersionInfo;
  connection: ConnectionState;
  tunAvailable?: boolean;
  /** The platform implements TUN; false hides the option entirely. */
  tunSupported?: boolean;
  /** The app may deploy its bundled TUN helper itself. */
  tunDeployable?: boolean;
  tunRuleRouting?: boolean;
  /** Missing means the desktop does expose a takeable system proxy setting. */
  systemProxyAvailable?: boolean;
  settings: SettingsView;
  activeNode?: NodeView;
  nodes: NodeView[];
  subscriptions: SubscriptionView[];
  traffic: TrafficView;
  cores: CoreStatus[];
  warnings: Problem[];
}

export interface ImportFailure {
  source: string;
  error: Problem;
}

export interface ImportReport {
  added: NodeView[];
  duplicates: number;
  failures: ImportFailure[];
  subscriptionUrls: string[];
  detectedFormat?: string;
}

export interface LatencyResult {
  id: string;
  latency?: LatencyView;
  error?: Problem;
}

export interface LogEntry {
  seq: number;
  ts: number;
  level: LogLevel;
  target: string;
  message: string;
}

export const emptyTraffic: TrafficView = {
  downBps: 0,
  upBps: 0,
  totalDownBytes: 0,
  totalUpBytes: 0,
  connections: 0,
  samples: [],
};

/**
 * One application matcher: exactly one of `path` (full executable path) or
 * `name` (file name only, for example `Cursor.exe`). Several matchers in one
 * rule are combined with "or".
 */
export interface RuleApplication {
  bundle?: string;
  path?: string;
  name?: string;
}

/** One custom routing rule (mirrors `singport_ipc::RuleView`). */
export interface RuleView {
  id: string;
  kind: "domain" | "domain-suffix" | "ip-cidr" | "process" | "geo-ip" | "geo-site" | string;
  value: string;
  action: "proxy" | "direct" | "block" | string;
  enabled: boolean;
  position: number;
  applications?: RuleApplication[];
  /** Why the rule cannot take effect in the current setup. */
  inactiveReason?: string;
}
