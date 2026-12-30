import type { ForwardRule, PortForwarding } from "../lib/types";
import { forwardingError } from "../lib/forwarding";
import { useT } from "../store";
import { Field, Toggle } from "./Controls";
import { Icon } from "./Icon";

const emptyRule = (): ForwardRule => ({ listenPort: 0, address: "", targetPort: 0, policy: "follow" });

export function PortForwardEditor({ value, mixedPort, onChange }: {
  value: PortForwarding;
  mixedPort: number;
  onChange: (value: PortForwarding) => void;
}) {
  const t = useT();
  const { enabled, rules } = value;
  const error = forwardingError(value, mixedPort);
  const update = (index: number, patch: Partial<ForwardRule>) =>
    onChange({ enabled, rules: rules.map((r, i) => i === index ? { ...r, ...patch } : r) });
  return (
    <>
      <Field inline label={t("forward.title")} hint={t("forward.hint")}>
        <Toggle checked={enabled} label={t("forward.title")}
          onChange={(next) => onChange({ enabled: next, rules: next && !rules.length ? [emptyRule()] : rules })} />
      </Field>
      {enabled && <div className="forward-editor">
        <p className="field-hint">{t("forward.tun")}</p>
        {rules.map((rule, index) => (
          <div key={index} className="forward-rule" role="group" aria-label={t("forward.rule", { n: index + 1 })}>
            <div className="forward-head">
              <strong>{t("forward.rule", { n: index + 1 })}</strong>
              <button className="btn btn-quiet btn-sm" type="button" onClick={() =>
                onChange({ enabled: rules.length > 1, rules: rules.filter((_, i) => i !== index) })}>
                {t("common.delete")}
              </button>
            </div>
            <label>{t("forward.listen")}
              <input className="control" type="number" min={1024} max={65535} placeholder="13306"
                value={rule.listenPort || ""} onChange={(e) => update(index, { listenPort: Number(e.target.value) })} />
            </label>
            <label>{t("forward.address")}
              <input className="control" placeholder="db.example.com" spellCheck={false}
                value={rule.address} onChange={(e) => update(index, { address: e.target.value })} />
            </label>
            <label>{t("forward.port")}
              <input className="control" type="number" min={1} max={65535} placeholder="3306"
                value={rule.targetPort || ""} onChange={(e) => update(index, { targetPort: Number(e.target.value) })} />
            </label>
            <label>{t("forward.policy")}
              <select className="control" value={rule.policy}
                onChange={(e) => update(index, { policy: e.target.value as ForwardRule["policy"] })}>
                {(["follow", "direct", "proxy"] as const).map((policy) =>
                  <option key={policy} value={policy}>{t(`forward.${policy}`)}</option>)}
              </select>
            </label>
          </div>
        ))}
        {error && <p role="status" className="field-hint" style={{ color: "var(--danger)" }}>{t(error)}</p>}
        <button type="button" className="btn btn-outline btn-sm" onClick={() =>
          onChange({ enabled, rules: [...rules, emptyRule()] })}>
          <Icon name="plus" size={14} />{t("forward.add")}
        </button>
      </div>}
    </>
  );
}
