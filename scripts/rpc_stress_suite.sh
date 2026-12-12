#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
rpc_stress_suite.sh - Run a set of RPC stress scenarios

Usage:
  RPC_USER=USER RPC_PASS=PASS ./scripts/rpc_stress_suite.sh --url http://127.0.0.1:8778/
  ./scripts/rpc_stress_suite.sh --url http://127.0.0.1:8778/ --user USER --pass-file /path/to/rpc.pass

Options:
  --url        RPC URL (default: http://127.0.0.1:8778/)
  --user       RPC username (or RPC_USER env)
  --pass-file  Path to file containing RPC password on first line (preferred)
  --pass       RPC password (deprecated; prefer --pass-file or RPC_PASS env)
  --requests   Requests per scenario (default: 2000)
  --conc       Concurrency per scenario (default: 50)
  --timeout    Per-request curl max time seconds (default: 10)
  --warmup     Warmup requests per scenario (default: 100)
  --selftest   Run suite against the mock runner without binding local sockets

Notes:
  - By default, this suite is read-only and safe.
  - For heavy/dangerous scenarios (wallet/mempool/pruning), see docs/rpc/STRESS_*.md for guidance.
USAGE
}

url="http://127.0.0.1:8778/"
user="${RPC_USER:-}"
pass="${RPC_PASS:-}"
pass_file=""
requests=2000
conc=50
timeout_s=10
warmup=100
selftest=0

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
STRESS_SH="${SCRIPT_DIR}/rpc_stress.sh"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) url="$2"; shift 2 ;;
    --user) user="$2"; shift 2 ;;
    --pass) pass="$2"; shift 2 ;;
    --pass-file) pass_file="$2"; shift 2 ;;
    --requests) requests="$2"; shift 2 ;;
    --conc) conc="$2"; shift 2 ;;
    --timeout) timeout_s="$2"; shift 2 ;;
    --warmup) warmup="$2"; shift 2 ;;
    --selftest) selftest=1; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$selftest" -eq 1 ]]; then
  # Selftest uses --runner mock (no sockets). Some environments disallow binding to local ports.
  url="http://127.0.0.1:0/"
  user="${user:-selftest}"
  if [[ -z "$pass" && -z "$pass_file" ]]; then
    pass="selftest"
  fi
fi

if [[ -z "$user" || ( -z "$pass" && -z "$pass_file" ) ]]; then
  echo "ERROR: missing --user/--pass-file (or RPC_USER/RPC_PASS env)" >&2
  exit 2
fi

mock_pid=""
suite_tmpdir=""
cleanup() {
  if [[ -n "$mock_pid" ]]; then
    kill "$mock_pid" >/dev/null 2>&1 || true
    wait "$mock_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n "$suite_tmpdir" && -d "$suite_tmpdir" ]]; then
    rm -rf "$suite_tmpdir"
  fi
}
trap cleanup EXIT

if [[ -n "$pass_file" ]]; then
  if [[ ! -r "$pass_file" ]]; then
    echo "ERROR: cannot read --pass-file: $pass_file" >&2
    exit 2
  fi
  effective_pass_file="$pass_file"
else
  umask 077
  suite_tmpdir="$(mktemp -d)"
  effective_pass_file="$suite_tmpdir/rpc.pass"
  : > "$effective_pass_file"
  chmod 600 "$effective_pass_file"
  printf '%s\n' "$pass" > "$effective_pass_file"
fi

extra_args=()
if [[ "$selftest" -eq 1 ]]; then
  extra_args+=(--runner mock)
fi

run() {
  local name="$1"
  local method="$2"
  local params="$3"
  echo
  echo "=== $name ==="
  "$STRESS_SH" \
    --url "$url" --user "$user" --pass-file "$effective_pass_file" \
    --method "$method" --params "$params" \
    --requests "$requests" --concurrency "$conc" --timeout "$timeout_s" --warmup "$warmup" \
    "${extra_args[@]+"${extra_args[@]}"}"
}

run "Control: help" "help" "[]"
run "Chain: getblockcount" "getblockcount" "[]"
run "Chain: getblockhash(height=0)" "getblockhash" "[0]"
run "Chain: getblockchaininfo" "getblockchaininfo" "[]"
run "Network: getconnectioncount" "getconnectioncount" "[]"

echo
echo "Suite finished."
