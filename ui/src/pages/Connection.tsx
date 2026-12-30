import { api, isPreview, previewTun, toProblem } from "../lib/api";
import { useMemo, useState } from "react";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { Sparkline } from "../components/Sparkline";
import { SearchInput } from "../components/Controls";
import { bytes, latencyTone, protocolLabel, rate, transportLabel } from "../lib/format";
import { useStore, useT } from "../store";
import type { ConnectionState, NodeView, RoutingPolicy, TakeoverMode } from "../lib/types";

/** Circuit-board motif on the status card, drawn once. */
function Motif() {
  return (
    <svg className="status-motif" viewBox="0 0 620 260" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <g stroke="#cfe6d6" strokeOpacity="0.22" fill="none" strokeWidth="1.2">
        <path d="M330 0v52l44 44v70" />
        <path d="M420 0v44l-36 36v56l40 40v84" />
        <path d="M500 0v70l-30 30v80l52 52v28" />
        <path d="M560 0v40l-24 24v60" />
        <path d="M390 260v-54l-34-34v-46" />
        <path d="M470 260v-40l36-36v-64" />
      </g>
      <g fill="#d9f6a9">
        <circle cx="374" cy="96" r="3.2" fillOpacity="0.85" />
        <circle cx="464" cy="126" r="2.6" fillOpacity="0.6" />
        <circle cx="522" cy="230" r="2.4" fillOpacity="0.5" />
      </g>
      <g stroke="#d9f6a9" strokeOpacity="0.5" fill="none" strokeWidth="1.2">
        <circle cx="464" cy="126" r="6.5" />
        <circle cx="374" cy="96" r="4.5" />
      </g>
    </svg>
  );
}

function phaseHeadline(t: (key: string) => string, phase: string): string {
  switch (phase) {
    case "connected":
      return t("connection.connected");
    case "connecting":
      return t("connection.connecting");
    case "disconnecting":
      return t("connection.disconnecting");
    case "failed":
      return t("connection.failed");
    default:
      return t("connection.disconnected");
  }
}

function phaseSub(
  t: (key: string, vars?: Record<string, string | number>) => string,
  phase: string,
  mode: TakeoverMode,
  policy: RoutingPolicy,
  inboundPort?: number,
): string {
  if (phase === "connected") {
    if (mode === "manual") {
      return inboundPort !== undefined
        ? `${t("connection.sub.manual", { port: inboundPort })}${t(`connection.sub.policy.${policy}`)}`
        : t("connection.takeoverManual");
    }
    if (mode === "tun") {
      return t(policy === "rule" ? "connection.sub.tunRule" : "connection.sub.tunGlobal");
    }
    switch (policy) {
      case "global":
        return t("connection.sub.systemGlobal");
      case "direct":
        return t("connection.sub.systemDirect");
      default:
        return t("connection.sub.systemRule");
    }
  }
  switch (phase) {
    case "connecting":
      return t("connection.connectingSub");
    case "failed":
      return t("connection.failedSub");
    default:
      return t("connection.disconnectedSub");
  }
}

function LanAccess({ lan }: { lan: NonNullable<ConnectionState["lan"]> }) {
  const t = useT();
  const [credentials, setCredentials] = useState<{ username: string; password: string }>();
  const [error, setError] = useState(false);
  return (
    <section className="panel" style={{ marginTop: 16 }}>
      <div className="panel-head">
        <h2 className="panel-title">{t("settings.allowLan")}</h2>
        <button type="button" className="btn btn-outline btn-sm" onClick={async () => {
          if (credentials) { setCredentials(undefined); return; }
          setError(false);
          try { setCredentials(await api.lanCredentials()); } catch { setError(true); }
        }}>{t(credentials ? "connection.hideLan" : "connection.showLan")}</button>
      </div>
      <div className="panel-body">
        <p className="mono">HTTP {lan.address}:{lan.httpPort} · SOCKS {lan.address}:{lan.socksPort}</p>
        <p className="field-hint">{t("connection.lanHint")}</p>
        {credentials ? <p className="mono">{credentials.username} / {credentials.password}</p> : null}
        {error ? <p role="alert">{t("connection.lanUnavailable")}</p> : null}
      </div>
    </section>
  );
}

function TrafficPanel() {
  const t = useT();
  const traffic = useStore((state) => state.traffic);
  const down = rate(traffic?.downBps ?? 0);
  const up = rate(traffic?.upBps ?? 0);
  return (
    <section className="panel traffic-panel">
      <div className="panel-head">
        <h2 className="panel-title">{t("connection.traffic")}</h2>
        <span className="panel-note">{t("connection.traffic.window")}</span>
      </div>
      <div className="panel-body">
        <div className="traffic-numbers">
          <div className="traffic-number">
            <span>{t("connection.down")}</span>
            <b>
              {down.value} <span style={{ fontSize: 14, fontWeight: 500 }}>{down.unit}</span>
            </b>
          </div>
          <div className="traffic-number">
            <span>{t("connection.up")}</span>
            <b>
              {up.value} <span style={{ fontSize: 14, fontWeight: 500 }}>{up.unit}</span>
            </b>
          </div>
        </div>
        <Sparkline samples={traffic?.samples} />
        <p className="traffic-foot">
          {t("connection.traffic.note")} · {bytes(traffic?.totalDownBytes ?? 0)} ↓ /{" "}
          {bytes(traffic?.totalUpBytes ?? 0)} ↑
        </p>
      </div>
    </section>
  );
}

export function ConnectionPage() {
  const t = useT();
  const snapshot = useStore((state) => state.snapshot);
  const busy = useStore((state) => state.busy);
  const connect = useStore((state) => state.connect);
  const disconnect = useStore((state) => state.disconnect);
  const retry = useStore((state) => state.retry);
  const installCore = useStore((state) => state.installCore);
  const switchNode = useStore((state) => state.switchNode);
  const setMode = useStore((state) => state.setMode);
  const setPolicy = useStore((state) => state.setPolicy);
  const navigate = useStore((state) => state.navigate);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [query, setQuery] = useState("");
  const deployingTun = useStore(state => state.deployingTun);
  const deployTun = useStore(state => state.deployTun);
  const pendingTun = useStore((state) => state.pendingTun);
  const dismissTunFallback = useStore((state) => state.dismissTunFallback);
  const toast = useStore((state) => state.toast);

  const nodes = snapshot?.nodes ?? [];
  const pendingNode = pendingTun && nodes.find((node) => node.id === pendingTun.profileId);
  const connection = snapshot?.connection;
  const phase = connection?.phase ?? "disconnected";
  const mode = connection?.mode === "pac" ? "system-proxy" : connection?.mode ?? "system-proxy";
  const policy = connection?.policy ?? "rule";
  const systemProxyAvailable = snapshot?.systemProxyAvailable !== false;
  const tunSupported = snapshot?.tunSupported !== false;
  const tunAvailable = snapshot?.tunAvailable !== false;
  const modeOptions: TakeoverMode[] = [];
  if (systemProxyAvailable) modeOptions.push("system-proxy");
  modeOptions.push("manual");
  if (tunSupported || mode === "tun") modeOptions.push("tun");
  const policyOptions: RoutingPolicy[] = mode === "tun"
    ? (snapshot?.tunRuleRouting ? ["rule", "global"] : ["global"])
    : ["rule", "global", "direct"];
  const policyValue = policyOptions.includes(policy) ? policy : undefined;
  const connectMode: TakeoverMode = mode === "system-proxy" && !systemProxyAvailable ? "manual" : mode;

  const [preflight, setPreflight] = useState<string>();
  const [checking, setChecking] = useState(false);
  const selected = useMemo(() => {
    if (connection?.profileId) return nodes.find((node) => node.id === connection.profileId);
    return nodes.find((node) => node.favorite) ?? nodes[0];
  }, [connection?.profileId, nodes]);

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    if (!term) return nodes.slice(0, 40);
    return nodes
      .filter((node) => `${node.remark} ${node.address} ${node.protocol}`.toLowerCase().includes(term))
      .slice(0, 40);
  }, [nodes, query]);

  if (!snapshot || !connection) {
    return <div className="page" />;
  }

  const isBusy = phase === "connecting" || phase === "disconnecting" || busy !== null;
  const installTun = async () => {
    const installed = await deployTun();
    // Only the offline quick action may preselect TUN. An online repair
    // must never change the route, even if the user disconnected meanwhile.
    if (installed && phase === "disconnected" && useStore.getState().snapshot?.connection.phase === "disconnected") {
      await setMode("tun");
    }
  };

  const issue = connection.error ?? connection.takeoverError;
  // Refused before anything started (preflight, missing core, unsupported
  // protocol): say "connection failed", not "takeover failed".
  const preflightFailure =
    phase === "failed" &&
    typeof issue !== "string" &&
    issue !== undefined &&
    ["network_error", "config_invalid", "core_missing", "unsupported_protocol", "invalid_value", "tun_rules_unsupported", "not_found"].includes(issue.code);
  const headline =
    phase === "connected" && mode === "manual"
      ? t("connection.localOnly")
      : preflightFailure
        ? t("connection.failedPreflight")
        : phase === "failed" && mode === "tun"
          ? t("connection.failedTun")
          : phaseHeadline(t, phase);
  const transitioning = phase === "connecting" || phase === "disconnecting";
  const subline = preflightFailure
    ? t("connection.failedPreflightSub")
    : phase === "failed" && mode === "tun"
      ? t("connection.failedTunSub")
      : phaseSub(t, phase, mode, connection.policy, connection.inboundPort);
  const tunFallbackOffer = mode === "tun" && policy === "rule" && phase === "failed" && typeof issue !== "string" && issue?.code === "tun_rules_unsupported";
  const health = phase === "connected" ? connection.health : undefined;
  const probeIssue = health ? (["degraded", "unavailable"].includes(health.state)
    ? [health.reason, health.action && t("health." + health.action)].filter(Boolean).join(" · ") : undefined)
    : phase === "connected" && connection.nodeProbe?.status === "unavailable" ? connection.nodeProbe.detail : undefined;
  const issueText = typeof issue === "string" ? issue : issue?.detail ?? (issue ? t(issue.key) : undefined);
  const requiredCore = phase === "failed" && typeof issue !== "string" && issue?.code === "core_missing"
    ? issue.requiredCore : undefined;
  const missingCore = requiredCore && !snapshot.cores.some((core) => core.kind === requiredCore && core.installed && !core.lastError)
    ? requiredCore : undefined;

  const primary =
    phase === "connected"
      ? { label: t("connection.disconnect"), action: () => void disconnect(), tone: "btn-primary" }
      : missingCore
        ? {
            label: busy === "install-core" ? t("connection.installingCore") : t("connection.installAndRetry", { core: missingCore }),
            action: async () => {
              if (await installCore(missingCore)) await retry();
            },
            tone: "btn-primary",
          }
      : phase === "failed"
        ? { label: t(connection.error?.code === "proxy_recovery_pending" ? "connection.retryRecovery" : "common.retry"), action: () => void retry(), tone: "btn-primary" }
        : {
            label: phase === "connecting" ? t("connection.connecting") : t("connection.connect"),
            action: () => {
              if (selected && policyValue) void connect(selected.id, connectMode, policyValue);
            },
            tone: "btn-primary",
          };

  return (
    <>
      {preflight && <Modal title={t("health.preflight")} onClose={() => setPreflight(undefined)}><p>{preflight}</p></Modal>}
      <div className="page connection-page" data-extra={!!(connection.lan || issueText || probeIssue || connection.routingWarnings?.length || (tunSupported && !tunAvailable))}>
        <section className="status-card" aria-live="polite">
          <Motif />
          <div className="status-eyebrow">01 / CONNECTION</div>
          <h2 className="status-headline">
            <span className="connection-indicator" data-phase={phase} role="img" aria-label={headline} title={headline}>
              <Icon name={transitioning ? "refresh" : phase === "connected" ? "check" : "close"}
                size={19} strokeWidth={transitioning ? 2 : 3} className={transitioning ? "spin" : undefined} />
            </span>
            {health ? (
              <span className="badge"
                title={[health.checked && new Date(health.checked).toLocaleString(), health.reason].filter(Boolean).join(" · ")}
                data-tone={health.state === "healthy" ? "ok" : health.state === "unavailable" ? "danger" : "warn"}>
                {health.state === "healthy" ? t("connection.probe.ok", { ms: connection.nodeProbe?.latencyMs ?? 0 }) : t("health." + health.state)}
              </span>
            ) : phase === "connected" && connection.nodeProbe ? (
              connection.nodeProbe.status === "ok" ? (
                <span className="badge" data-tone="ok">
                  {t("connection.probe.ok", { ms: connection.nodeProbe.latencyMs ?? 0 })}
                </span>
              ) : (
                <span
                  className="badge"
                  data-tone="danger"
                  title={connection.nodeProbe.detail}
                >
                  {t("connection.probe.unavailable")}
                </span>
              )
            ) : null}
          </h2>
          <p className="status-line">{subline}</p>
          <div className="status-node">
            {selected ? (
              <>
                <span title={connection.profileRemark ?? selected.remark}>{connection.profileRemark ?? selected.remark}</span>
                <span className="sep">·</span>
                <span style={{ fontFamily: "var(--font-mono)", fontSize: 12 }}>
                  {protocolLabel(selected.protocol)} · {transportLabel(selected.transport)}
                  {connection.core ? ` · ${connection.core}` : ""}
                </span>
              </>
            ) : (
              <span>{t("connection.noNodesHint")}</span>
            )}
          </div>
          {issueText ? <p className="status-error">{issueText}</p> : null}
          {probeIssue && probeIssue !== issueText ? <p className="status-error" role="status">{probeIssue}</p> : null}
          <div className="connection-actions">
            <div className="status-actions">
              <button
                type="button"
                className={`btn ${primary.tone}`}
                onClick={primary.action}
                disabled={isBusy || (phase === "disconnected" && (!selected || !policyValue || (mode === "tun" && !tunAvailable)))}
              >
                {phase === "connecting" || busy === "install-core" ? <Icon name="refresh" size={15} className="spin" /> : null}
                {primary.label}
              </button>
              {!isPreview && mode === "tun" && policyValue === "rule" && phase !== "connected" && selected && tunAvailable && (
                <button type="button" className="btn btn-outline btn-sm" disabled={checking || isBusy} onClick={async () => {
                  setChecking(true);
                  try {
                    const info = await previewTun(selected.id);
                    setPreflight([selected.remark, t("health.summary", { ...info, warnings: "", fallback: "" }),
                      info.fallback && t("health.fallback"), ...info.warnings].filter(Boolean).join(" · "));
                  } catch (e) { setPreflight(toProblem(e).detail || t("maintenance.failed")); }
                  finally { setChecking(false); }
                }}>{t(checking ? "common.loading" : "health.preflight")}</button>
              )}
              {tunFallbackOffer && selected ? (
                <button
                  type="button"
                  className="btn btn-outline"
                  disabled={isBusy}
                  onClick={() => void connect(selected.id, "tun", "rule", true)}
                >
                  {t("connection.connectGlobalAnyway")}
                </button>
              ) : null}
              <button type="button" className="btn btn-outline" onClick={() => nodes.length ? setPickerOpen(true) : navigate("nodes")} disabled={isBusy}>
                {t(nodes.length ? "connection.changeNode" : "nodes.import.title")}
              </button>
            </div>
            <label className="route-choice">
              <span id="access-label">{t("connection.mode")}</span>
              <select className="control" aria-labelledby="access-label" title={t(`connection.scope.${connectMode}`)}
                value={connectMode} disabled={isBusy} onChange={e => void setMode(e.target.value as TakeoverMode)}>
                {modeOptions.map(option => (
                  <option key={option} value={option} disabled={option === "tun" && (!tunAvailable || deployingTun)}>
                    {t(`connection.mode.${option === "system-proxy" ? "system" : option}`)}
                  </option>
                ))}
              </select>
            </label>
            <label className="route-choice">
              <span id="policy-label">{t("connection.policy")}</span>
              <select className="control" aria-labelledby="policy-label"
                title={t(policyValue ? `connection.effect.${policyValue}` : "connection.effect.unavailable")}
                value={policyValue ?? ""} disabled={isBusy || (mode === "tun" && !tunAvailable)}
                onChange={e => void setPolicy(e.target.value as RoutingPolicy)}>
                {!policyValue && <option disabled value="">—</option>}
                {policyOptions.map(option => (
                  <option key={option} value={option}>{t(`connection.policy.${option}`)}</option>
                ))}
              </select>
            </label>
          </div>
          {!policyValue && <p className="field-hint">{t("connection.effect.unavailable")}</p>}
          {!systemProxyAvailable ? <p className="field-hint">{t("connection.mode.systemUnavailable")}</p> : null}
          {tunSupported && !tunAvailable && (
            <div style={{ marginTop: 8, display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <span className="field-hint">{t("connection.mode.tunUnavailable")}</span>
              {snapshot.tunDeployable && !(phase === "connected" && mode === "tun") && (
                <button type="button" className="btn btn-outline btn-sm"
                  disabled={isBusy || deployingTun || api.kind === "mock"} onClick={() => void installTun()}>
                  {t(deployingTun ? "connection.mode.tunDeploying" : "connection.mode.tunDeploy")}
                </button>
              )}
            </div>
          )}
          {phase === "connected" && connection.requestedPolicy && connection.requestedPolicy !== connection.policy ? (
            <p className="field-hint">
              {t("connection.policy.actual", {
                policy: t(`connection.policy.${connection.policy}`),
                requested: t(`connection.policy.${connection.requestedPolicy}`),
              })}
            </p>
          ) : null}
          {phase === "connected" ? (
            <div className="routing-footer">
              <span className="field-hint">{t("connection.reconnectHint")}</span>
              {connection.inboundPort ? (
                <button type="button" className="btn btn-outline btn-sm mono" title={t("connection.copyAddress")}
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(`127.0.0.1:${connection.inboundPort}`);
                      toast("ok", t("connection.copiedAddress"));
                    } catch {
                      toast("danger", t("connection.copyFailed"));
                    }
                  }}>
                  HTTP / SOCKS · 127.0.0.1:{connection.inboundPort} <Icon name="copy" size={13} />
                </button>
              ) : null}
            </div>
          ) : null}
        </section>

        {phase === "connected" && pendingTun && pendingNode ? (
          <section className="panel" style={{ marginTop: 16 }} role="alert">
            <div className="panel-body">
              <strong>{t("connection.switchRefused", { node: pendingNode.remark })}</strong>
              <p className="field-hint">{pendingTun.detail}</p>
              <div className="status-actions" style={{ marginTop: 10 }}>
                <button type="button" className="btn btn-outline" disabled={isBusy}
                  onClick={dismissTunFallback}>{t("connection.keepCurrent")}</button>
                <button type="button" className="btn btn-primary" disabled={isBusy}
                  onClick={() => void connect(pendingNode.id, "tun", "rule", true)}>
                  {t("connection.connectGlobalAnyway")}
                </button>
              </div>
            </div>
          </section>
        ) : null}

        {connection.routingWarnings?.length ? (
          <section className="panel routing-notices">
            <div className="panel-body">
              {connection.routingWarnings.map((warning) => (
                <p className="field-hint" key={warning} style={{ color: "var(--warn)" }}>{probeIssue && warning.endsWith(probeIssue) ? warning.slice(0, -probeIssue.length) : warning}</p>
              ))}
            </div>
          </section>
        ) : null}

        {phase === "connected" && connection.lan
          ? <LanAccess key={connection.startedAt} lan={connection.lan} /> : null}

        <TrafficPanel />

        {pickerOpen ? (
          <NodePicker
            nodes={filtered}
            query={query}
            onQuery={setQuery}
            currentId={phase === "connected" ? connection.profileId : undefined}
            onPick={(node) => {
              setPickerOpen(false);
              setQuery("");
              void switchNode(node.id);
            }}
            onClose={() => setPickerOpen(false)}
          />
        ) : null}
      </div>
      <div className="origin-note">
        <span>Singport / {t("connection.title")}</span>
        <span className="mono">API v{snapshot.version.apiVersion} · schema {snapshot.version.settingsSchema}</span>
      </div>
    </>
  );
}

function NodePicker({
  nodes,
  query,
  onQuery,
  currentId,
  onPick,
  onClose,
}: {
  nodes: NodeView[];
  query: string;
  onQuery: (value: string) => void;
  currentId?: string;
  onPick: (node: NodeView) => void;
  onClose: () => void;
}) {
  const t = useT();
  return (
    <Modal title={t("connection.changeNode")} subtitle={t("nodes.search")} onClose={onClose}>
      <SearchInput value={query} onChange={onQuery} placeholder={t("nodes.search")} />
      <div style={{ marginTop: 12, maxHeight: 360, overflowY: "auto" }}>
        {nodes.length === 0 ? (
          <div className="empty">
            <b>{t("nodes.empty")}</b>
            {t("nodes.emptyHint")}
          </div>
        ) : (
          nodes.map((node) => (
            <button
              key={node.id}
              type="button"
              className="row"
              style={{
                gridTemplateColumns: "minmax(0,1fr) 70px 18px",
                width: "100%",
                background: "transparent",
                border: "0",
                borderTop: "1px solid var(--line)",
                textAlign: "left",
                cursor: "pointer",
              }}
              disabled={currentId === node.id}
              onClick={() => onPick(node)}
            >
              <div style={{ minWidth: 0 }}>
                <div className="node-name">
                  <span>{node.remark}</span>
                </div>
                <div className="node-sub">
                  {protocolLabel(node.protocol)} · {node.address}:{node.port}
                </div>
              </div>
              <div className="latency" data-tone={latencyTone(node.latency?.ms)}>
                {node.latency ? `${node.latency.ms} ms` : "—"}
              </div>
              {currentId === node.id ? <Icon name="check" size={14} /> : null}
            </button>
          ))
        )}
      </div>
    </Modal>
  );
}
