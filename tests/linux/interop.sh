#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
generator="$here/../fixtures/make_lab.py"
if [[ ! -f "$generator" ]];then generator="$here/make_lab.py";fi
export generator
work=$(mktemp -d /run/atomhop-interop.XXXXXXXX)
export work
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$work"' EXIT
unshare --net bash -se <<'NS'
set -euo pipefail
ip link set lo up
test "$(ip -o link show | wc -l)" = 1
python3 "$generator" "$work/lab"
export ATOMHOP_TEST_CONFIG="$work/lab/client.yaml"
"$ATOMHOP_LAB_SERVER" run -c "$work/lab/server.json" >/dev/null 2>&1 &
ref=$!
trap 'kill "$ref" 2>/dev/null || true; wait "$ref" || true' EXIT
for i in {1..50};do
  if ss -lntH 'sport = :38170' | grep -q .;then break;fi
  sleep .1
done
kill -0 "$ref"
"$ATOMHOP_LAB_TEST" --ignored --nocapture independent_servers
NS
