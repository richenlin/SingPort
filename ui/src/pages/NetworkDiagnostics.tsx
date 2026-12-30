import { useEffect, useRef, useState, type ReactNode } from "react";
import { Modal } from "../components/Modal";
import { networkDiagnostics, type NetworkReport } from "../lib/api";
import { useStore, useT } from "../store";

export function NetworkDiagnostics({ editor }: { editor: (host: string, close: () => void) => ReactNode }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [domain, setDomain] = useState("");
  return <>
    <div className="field">
      <div><div className="field-label">{t("health.title")}</div><p className="field-hint">{t("health.hint")}</p></div>
      <button type="button" className="btn btn-outline btn-sm" onClick={() => setOpen(true)}>{t("health.title")}</button>
    </div>
    {open && <Report close={() => setOpen(false)} candidate={host => { setOpen(false); setDomain(host); }} />}
    {domain && editor(domain, () => setDomain(""))}
  </>;
}

function Report({ close, candidate }: { close: () => void; candidate: (host: string) => void }) {
  const t = useT();
  const session = useStore(s => s.snapshot?.connection.startedAt);
  const [report, setReport] = useState<NetworkReport>();
  const [watch, setWatch] = useState(false);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const revision = useRef(0);
  const load = async (test = false) => {
    const id = ++revision.current;
    setStatus("");
    setBusy(true);
    try {
      const result = await networkDiagnostics(test);
      if (revision.current === id) setReport(result);
    } catch {
      if (revision.current === id) setStatus("maintenance.failed");
    } finally {
      if (revision.current === id) setBusy(false);
    }
  };
  useEffect(() => {
    setReport(undefined);
    void load();
    return () => { revision.current++; };
  }, [session]);
  useEffect(() => {
    if (!watch) return;
    const timer = window.setTimeout(() => setWatch(false), 600_000);
    return () => window.clearTimeout(timer);
  }, [watch]);
  useEffect(() => {
    if (!watch || busy) return;
    const timer = window.setTimeout(() => { if (!document.hidden) void load(); else setWatch(false); }, 5000);
    return () => window.clearTimeout(timer);
  }, [watch, busy]);
  const yes = (v?: boolean) => t(v == null ? "health.unknown" : v ? "health.yes" : "health.no");
  const health = report?.health;
  const preview = JSON.stringify(report?.history, null, 2);
  return <Modal title={t("health.title")} subtitle={t("health.scope")} onClose={close}
    footer={<>
      {status && <span role="status">{t(status)}</span>}
      <button type="button" className="btn btn-outline btn-sm" disabled={!report || busy} onClick={async () => {
        try { await navigator.clipboard.writeText(preview); setStatus("health.copied"); }
        catch { setStatus("maintenance.failed"); }
      }}>{t("health.copy")}</button>
      <button type="button" className="btn btn-outline btn-sm" onClick={() => setWatch(!watch)}>{t(watch ? "health.stop" : "health.watch")}</button>
      <button type="button" className="btn btn-outline btn-sm" disabled={busy} onClick={() => void load()}>{t(busy ? "common.loading" : "common.refresh")}</button>
    </>}>
    {report?.mode && <>
      <p>{report.mode} · {report.policy} · {t("health.listener")} {yes(report.listener)}
        {report.mode === "system-proxy" && <> · {t("health.takeover")} {yes(report.takeover)}</>}</p>
      {health && <p className="field-hint">{t("health." + health.state)} · {health.reason} · {t("health.failures")} {health.failures}<br/>
        {t("health.checked")} {health.checked ? new Date(health.checked).toLocaleString() : "—"} · {t("health.last")} {health.lastSuccess ? new Date(health.lastSuccess).toLocaleString() : "—"}</p>}
      <p className="field-hint">{t("health.testHint")}</p>
      <button type="button" className="btn btn-outline btn-sm" disabled={busy} onClick={() => void load(true)}>{t("health.check")}</button> {report.policyTest}
    </>}
    {report?.pending && report.pending.length > 0 && <>
      <h3 className="field-label">{t("health.sockets")}</h3>
      <p className="field-hint">{t("health.socketsHint")}</p>
      {report.pending.map((row, index) => <p className="mono" key={index}>
        {row.process} · {t("health.counts", { pending: row.pending, mixed: row.mixed })}
      </p>)}
    </>}
    <h3 className="field-label">{t("health.live")}</h3>
    <p className="field-hint">{t("health.privacy")}</p>
    <div style={{ maxHeight: 220, overflow: "auto", overflowWrap: "anywhere" }}>
      {report?.routes.map((r, i) => <div className="field" key={i}>
        <div><strong>{r.process || "—"}</strong> · {r.host || "—"} · {r.network}
          <p className="field-hint">{r.expected} → {r.outbound} · {r.rule}</p></div>
        {r.host.includes(".") && !/^[\d.]+$/.test(r.host) && r.outbound === "direct" && report.policy === "rule" &&
          <button type="button" className="btn btn-outline btn-sm" onClick={() => candidate(r.host)}>{t("health.candidate")}</button>}
      </div>)}
      {report && !report.routes.length && <p className="field-hint">{t("health.empty")}</p>}
    </div>
    <details><summary>{t("health.history")}</summary>
      <pre className="mono" style={{ maxHeight: 180, overflow: "auto", fontSize: 11 }}>{preview}</pre>
    </details>
  </Modal>;
}
