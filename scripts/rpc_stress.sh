#!/usr/bin/env bash
set -euo pipefail
export LC_NUMERIC=C

usage() {
  cat <<'USAGE'
rpc_stress.sh - JSON-RPC load test for GeoCoin node

Usage:
  RPC_USER=USER RPC_PASS=PASS ./scripts/rpc_stress.sh --url http://127.0.0.1:8778/ \
    --method getblockcount --params '[]' --requests 5000 --concurrency 50
  ./scripts/rpc_stress.sh --url http://127.0.0.1:8778/ --user USER --pass-file /path/to/rpc.pass \
    --method getblockcount --params '[]' --requests 5000 --concurrency 50

Options:
  --url            RPC URL (default: http://127.0.0.1:8778/)
  --user           RPC username (or set RPC_USER env)
  --pass-file      Path to file containing RPC password on first line (preferred)
  --pass           RPC password (deprecated; prefer --pass-file or RPC_PASS env)
  --method         JSON-RPC method name (default: getblockcount)
  --params         JSON array string (default: [])
  --requests       Total requests to send (default: 1000)
  --concurrency    Parallel workers (default: 25)
  --timeout        Per-request curl max time seconds (default: 10)
  --warmup         Warmup request count (default: 0)
  --runner         Request runner: curl|mock (default: curl)

Output:
  - total/ok/fail
  - wall time and req/s
  - latency percentiles from curl time_total (p50/p95/p99)
USAGE
}

url="http://127.0.0.1:8778/"
user="${RPC_USER:-}"
pass="${RPC_PASS:-}"
pass_file=""
method="getblockcount"
params="[]"
requests=1000
concurrency=25
timeout_s=10
warmup=0
runner="curl"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) url="$2"; shift 2 ;;
    --user) user="$2"; shift 2 ;;
    --pass) pass="$2"; shift 2 ;;
    --pass-file) pass_file="$2"; shift 2 ;;
    --method) method="$2"; shift 2 ;;
    --params) params="$2"; shift 2 ;;
    --requests) requests="$2"; shift 2 ;;
    --concurrency) concurrency="$2"; shift 2 ;;
    --timeout) timeout_s="$2"; shift 2 ;;
    --warmup) warmup="$2"; shift 2 ;;
    --runner) runner="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -n "$pass_file" ]]; then
  if [[ ! -r "$pass_file" ]]; then
    echo "ERROR: cannot read --pass-file: $pass_file" >&2
    exit 2
  fi
  IFS= read -r pass < "$pass_file" || true
  pass="${pass%$'\r'}"
fi

if [[ -z "$user" || -z "$pass" ]]; then
  echo "ERROR: missing --user/--pass-file (or RPC_USER/RPC_PASS env)" >&2
  exit 2
fi

if [[ "$user" == *$'\n'* || "$user" == *$'\r'* || "$pass" == *$'\n'* || "$pass" == *$'\r'* ]]; then
  echo "ERROR: RPC credentials must not contain newline characters" >&2
  exit 2
fi

if [[ "$runner" != "curl" && "$runner" != "mock" ]]; then
  echo "ERROR: --runner must be curl or mock" >&2
  exit 2
fi

if [[ "$runner" == "curl" ]] && ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl not found" >&2
  exit 2
fi

if [[ ! "$method" =~ ^[A-Za-z0-9_.-]+$ ]]; then
  echo "ERROR: invalid --method name: $method" >&2
  exit 2
fi

if command -v python3 >/dev/null 2>&1; then
  if ! json_body="$(python3 -c '
import json, sys
method = sys.argv[1]
params = json.loads(sys.argv[2])
if not isinstance(params, (list, dict)):
    raise SystemExit("params must be a JSON array or object")
print(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, separators=(",", ":")))
' "$method" "$params")"; then
    echo "ERROR: invalid --params JSON" >&2
    exit 2
  fi
else
  json_body=$(printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}' "$method" "$params")
fi

umask 077
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
out_file="$tmpdir/out.txt"
curl_cfg="$tmpdir/curl.cfg"
body_file="$tmpdir/body.json"

curl_escape() {
  local val="$1"
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '%s' "$val"
}

: > "$curl_cfg"
chmod 600 "$curl_cfg"
printf 'user = "%s:%s"\n' "$(curl_escape "$user")" "$(curl_escape "$pass")" > "$curl_cfg"
printf '%s' "$json_body" > "$body_file"

now_ns() {
  local ts=""
  ts="$(date +%s%N 2>/dev/null || true)"
  if [[ "$ts" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$ts"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    ts="$(python3 -c 'import time; print(time.monotonic_ns())' 2>/dev/null || true)"
    if [[ "$ts" =~ ^[0-9]+$ ]]; then
      printf '%s\n' "$ts"
      return 0
    fi
  fi
  printf '\n'
}

run_batch() {
  local count="$1"
  local parallel="$2"
  seq 1 "$count" | xargs -P "$parallel" -n 1 bash -c '
    set -euo pipefail
    runner="$1"; url="$2"; curl_cfg="$3"; body_file="$4"; timeout_s="$5"
    if [[ "$runner" == "mock" ]]; then
      # Print one line: "<http_code> <time_total>"
      # Simulate a small and slightly jittery latency distribution.
      ms=$(( (RANDOM % 7) + 1 ))  # 1..7 ms
      time_total="$(awk -v ms="$ms" "BEGIN{printf \"%.4f\", ms/1000.0}")"
      echo "200 $time_total"
      exit 0
    fi

    # curl runner: keep stderr quiet to avoid xargs output interleaving.
    curl -s -K "$curl_cfg" -H "Content-Type: application/json" \
      --max-time "$timeout_s" \
      -o /dev/null -w "%{http_code} %{time_total}\n" \
      --data-binary "@$body_file" "$url" 2>/dev/null || echo "000 0"
  ' _ "$runner" "$url" "$curl_cfg" "$body_file" "$timeout_s"
}

if [[ "$warmup" -gt 0 ]]; then
  echo "Warmup: $warmup requests..." >&2
  run_batch "$warmup" "$concurrency" >/dev/null
fi

start_ns="$(now_ns)"

run_batch "$requests" "$concurrency" >"$out_file"

end_ns="$(now_ns)"

total="$(wc -l <"$out_file" | tr -d ' ')"
ok="$(awk '$1=="200"{c++} END{print c+0}' "$out_file")"
fail="$((total - ok))"

wall_s="n/a"
reqps="n/a"
if [[ "$start_ns" =~ ^[0-9]+$ && "$end_ns" =~ ^[0-9]+$ ]]; then
  wall_ns="$((end_ns - start_ns))"
  if [[ "$wall_ns" -gt 0 ]]; then
    wall_s="$(awk -v ns="$wall_ns" 'BEGIN{printf "%.3f", ns/1e9}')"
    reqps="$(awk -v n="$total" -v ns="$wall_ns" 'BEGIN{printf "%.1f", n/(ns/1e9)}')"
  fi
fi

times_file="$tmpdir/times.txt"
awk '$1=="200"{print $2}' "$out_file" >"$times_file"
count_times="$(wc -l <"$times_file" | tr -d ' ')"

pct() {
  local p="$1"
  if [[ "$count_times" -le 0 ]]; then
    echo "n/a"
    return
  fi
  local idx
  idx="$(awk -v n="$count_times" -v p="$p" 'BEGIN{print int((p/100.0)*n + 0.999999)}')"
  if [[ "$idx" -lt 1 ]]; then idx=1; fi
  if [[ "$idx" -gt "$count_times" ]]; then idx="$count_times"; fi
  sort -n "$times_file" | awk -v i="$idx" 'NR==i{printf "%.4f", $1; exit}'
}

echo "RPC stress: method=$method params=$params"
echo "URL: $url"
echo "Requests: total=$total ok=$ok fail=$fail concurrency=$concurrency timeout=${timeout_s}s"
echo "Wall: ${wall_s}s  Throughput: ${reqps} req/s"
echo "Latency (curl time_total, ok-only): p50=$(pct 50)s p95=$(pct 95)s p99=$(pct 99)s"
