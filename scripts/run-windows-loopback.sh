#!/usr/bin/env bash
# 本机 Windows 实机用例：真实内核 + 本地隔离后端（不访问外网）。
#
#   bash scripts/run-windows-loopback.sh              # 所有不写系统代理的用例
#   bash scripts/run-windows-loopback.sh flow         # 只跑 CONFIG/FLOW 往返
#   bash scripts/run-windows-loopback.sh rules        # 只跑指定应用规则 × 基础设施例外 × 节点探测
#   bash scripts/run-windows-loopback.sh takeover     # 只跑系统代理接管/还原（会改写真实系统代理）
#
# 内核默认取安装版 sidecar；也可用 SINGPORT_TEST_SING_BOX 覆盖。
set -euo pipefail

cd "$(dirname "$0")/.."

core_dir="${LOCALAPPDATA:-$HOME/AppData/Local}/Singport"
export SINGPORT_TEST_SING_BOX="${SINGPORT_TEST_SING_BOX:-$core_dir/singport-core-sing-box.exe}"

if [ ! -f "$SINGPORT_TEST_SING_BOX" ]; then
    echo "缺少内核文件: $SINGPORT_TEST_SING_BOX（先安装或设置 SINGPORT_TEST_SING_BOX 环境变量）" >&2
    exit 2
fi

extra=()
case "${1:-all}" in
    flow) filter="windows_loopback_vless_flows_through_sing_box" ;;
    rules) filter="windows_application_rules" ;;
    takeover) export SINGPORT_TEST_WININET=1; filter="windows_system_proxy_takeover" ;;
    all) filter=""; extra=(--skip windows_system_proxy) ;;
    *)
        echo "未知用例: $1（可选 all|flow|rules|takeover）" >&2
        exit 2
        ;;
esac

# `#[tokio::test]` 是单线程运行时，两个用例共用固定入站端口，必须串行。
cargo test -p singport-app --locked --test windows_loopback_flow "$filter" \
    -- --ignored --nocapture --test-threads=1 "${extra[@]}"
