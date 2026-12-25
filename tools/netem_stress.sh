#!/usr/bin/env bash
# Isolated Linux kernel `tc netem` impairment stress runner for `reelback_loadgen`.
#
# Creates a dedicated ephemeral network namespace (`ip netns`) with its own loopback interface
# so host networking is NEVER modified, injects real kernel delay/jitter/loss/reorder via
# `sch_netem`, runs `reelback_loadgen` (QUIC + WS + WebRTC simultaneously), and atomically
# deletes the namespace on exit.
#
# Usage (requires root / CAP_NET_ADMIN, e.g. WSL2 `--user root` or Linux CI `sudo`):
#   bash tools/netem_stress.sh <path-to-reelback_loadgen-binary> [extra loadgen args...]

set -euo pipefail

BIN="${1:?usage: $0 <path-to-reelback_loadgen-binary> [extra loadgen args...]}"
shift

NETEM_DELAY="${REELBACK_NETEM_DELAY:-75ms}"
NETEM_JITTER="${REELBACK_NETEM_JITTER:-15ms}"
NETEM_LOSS="${REELBACK_NETEM_LOSS:-5%}"
NETEM_CORR="${REELBACK_NETEM_CORR:-25%}"
NS="reelback_netem_$$"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
}
trap cleanup EXIT INT TERM HUP

modprobe sch_netem 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up

echo "=== [1/2] Clean Linux loopback baseline inside isolated netns '$NS' ==="
ip netns exec "$NS" "$BIN" --quic 8 --ws 8 --webrtc 8 --ticks 100 --pace-ms 16 --bad-auth 3 --churn 2 "$@"

echo ""
echo "=== [2/2] Kernel tc netem impaired loopback (one-way delay=$NETEM_DELAY ±$NETEM_JITTER => ~150ms RTT, loss=$NETEM_LOSS corr=$NETEM_CORR) ==="
ip netns exec "$NS" tc qdisc add dev lo root netem delay "$NETEM_DELAY" "$NETEM_JITTER" loss "$NETEM_LOSS" "$NETEM_CORR"
ip netns exec "$NS" tc qdisc show dev lo
ip netns exec "$NS" "$BIN" --quic 8 --ws 8 --webrtc 8 --ticks 100 --pace-ms 16 --bad-auth 3 --churn 2 "$@"
