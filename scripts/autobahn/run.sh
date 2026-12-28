#!/bin/sh
# The Autobahn conformance run for close handling and RFC 7692: cases 7.*, 12.*
# and 13.*, against the echo endpoint this repo builds. Needs Docker.
#
#     sh scripts/autobahn/run.sh          # one run
#     sh scripts/autobahn/run.sh 3        # three runs, one after another
#
# The endpoint is `src/examples/16-ws-echo`, which speaks this library's handshake,
# frames and compression over a socket from `moonbitlang/async`. The container
# shares the host's network so that ws://127.0.0.1:9001 reaches it.
#
# Each run executes the 13 RFC sub-groups (at most 18 cases each) in separate
# container invocations so Python 2.7's `wstest` releases its heap between
# sub-groups, merges them into `_build/autobahn/run-N/clients/index.json`,
# removes the temporary `part-*` directories, and judges with `summary.py`.
set -eu

runs=${1:-1}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$(dirname "$here")")
cd "$root"

# Release, or the compressed cases take hours: deflate is an order of magnitude
# slower in a debug build.
moon build src/examples/16-ws-echo --target native --release
./_build/native/release/build/examples/16-ws-echo/16-ws-echo.exe &
endpoint=$!
trap 'kill $endpoint 2>/dev/null || true' EXIT
# Wait for the endpoint rather than sleep and hope: a port something else holds
# makes the suite report no cases at all, which reads like a run of no failures.
python3 - <<'WAIT'
import socket, sys, time
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", 9001), timeout=0.2).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit("the endpoint never listened on 127.0.0.1:9001")
WAIT

# The reports of an earlier run are docker's, so they may not be ours to remove;
# a run overwrites its own directory either way.
rm -rf _build/autobahn 2>/dev/null || true
mkdir -p _build/autobahn
run=1
while [ "$run" -le "$runs" ]; do
  echo "autobahn: run $run of $runs"
  mkdir -p "_build/autobahn/run-$run/clients"
  for g in 7 12.1 12.2 12.3 12.4 12.5 13.1 13.2 13.3 13.4 13.5 13.6 13.7; do
    sed -e "s#\"outdir\": *\"[^\"]*\"#\"outdir\": \"/reports/run-$run/part-$g\"#" \
        -e "s#\"cases\": *\[[^]]*\]#\"cases\": [\"$g.*\"]#" \
      "$here/fuzzingclient.json" >"_build/autobahn/fuzzingclient-$run-$g.json"
    if ! docker run --rm --network host \
      -e PYTHONUNBUFFERED=1 \
      -v "$root/_build/autobahn/fuzzingclient-$run-$g.json:/config/fuzzingclient.json:ro" \
      -v "$root/_build/autobahn:/reports" \
      crossbario/autobahn-testsuite \
      wstest -m fuzzingclient -s /config/fuzzingclient.json; then
      rc=$?
      echo "wstest failed on group $g with rc=$rc"
      ps -p "$endpoint" -o pid,rss,vsz,comm || true
      free -m || true
      sudo -n dmesg -T | tail -25 2>/dev/null || dmesg | tail -25 2>/dev/null || true
      exit "$rc"
    fi
  done
  python3 - "$run" <<'MERGE'
import json, os, shutil, sys

run = sys.argv[1]
base = f"_build/autobahn/run-{run}"
dest = f"{base}/clients"
os.makedirs(dest, exist_ok=True)
groups = (
    "7",
    "12.1", "12.2", "12.3", "12.4", "12.5",
    "13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7",
)
merged = {}
for g in groups:
    part = f"{base}/part-{g}"
    idx_path = f"{part}/index.json"
    data = json.load(open(idx_path, encoding="utf-8"))
    for agent, cases in data.items():
        merged.setdefault(agent, {}).update(cases)
    for name in os.listdir(part):
        if name in ("index.json", "index.html"):
            continue
        shutil.copy2(os.path.join(part, name), os.path.join(dest, name))
    shutil.rmtree(part, ignore_errors=True)
with open(f"{dest}/index.json", "w", encoding="utf-8") as f:
    json.dump(merged, f)
MERGE
  python3 "$here/summary.py" "_build/autobahn/run-$run/clients/index.json"
  run=$((run + 1))
done
