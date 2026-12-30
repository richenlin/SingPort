import type { PortForwarding } from "./types";

export function forwardingError(value: PortForwarding, mixedPort: number) {
  if (!value.enabled) return;
  if (!value.rules.length) return "forward.invalid";
  const used = new Set([mixedPort]);
  for (const { listenPort, address, targetPort } of value.rules) {
    if (!Number.isInteger(listenPort) || listenPort < 1024 || listenPort > 65535 ||
        !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535 ||
        !address.trim() || /[\s/]/.test(address.trim())) return "forward.invalid";
    if (used.has(listenPort)) return "forward.duplicate";
    used.add(listenPort);
  }
}
