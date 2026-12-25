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

profile=legacy
output=loadgen_netem.json
extra=()
while (($#)); do
  case "$1" in
    --profile) profile="${2:?missing profile}"; shift 2 ;;
    --json) output="${2:?missing output path}"; shift 2 ;;
    *) extra+=("$1"); shift ;;
  esac
done
case "$profile" in
  website) params=(delay 30ms 7.5ms loss 2% reorder 5%) ;;
  legacy) params=(delay "${REELBACK_NETEM_DELAY:-75ms}" "${REELBACK_NETEM_JITTER:-15ms}" loss "${REELBACK_NETEM_LOSS:-5%}" "${REELBACK_NETEM_CORR:-25%}") ;;
  *) echo "unknown netem profile $profile" >&2; exit 2 ;;
esac
prefix="${output%.json}"
mkdir -p "$(dirname "$prefix")"
NS="reelback_netem_$$"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
}
trap cleanup EXIT INT TERM HUP

modprobe sch_netem 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up

run_loadgen() {
  local phase="$1"
  local report="${prefix}_${phase}"
  {
    printf 'profile=%s phase=%s\n' "$profile" "$phase"
    if [[ $phase == impaired ]]; then
      printf 'tc qdisc add dev lo root netem'
      printf ' %q' "${params[@]}"
      printf '\n'
    fi
    ip netns exec "$NS" tc -details qdisc show dev lo
  } | tee "$report.qdisc.txt"
  ip netns exec "$NS" "$BIN" "${extra[@]}" --json "$report.json"
}

run_loadgen clean
ip netns exec "$NS" tc qdisc add dev lo root netem "${params[@]}"
run_loadgen impaired
