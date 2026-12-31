#!/usr/bin/env bash
# Destructive to no host service. Always run the actual traffic in a fresh
# network namespace and attach only to the cgroup created by this invocation.
set -euo pipefail
umask 077
if [[ $EUID != 0 ]]; then echo "Linux test needs a privileged test runner" >&2; exit 1; fi
if [[ $# -lt 1 || $# -gt 2 ]]; then echo "usage: capture.sh /path/to/atomhop [driver.py]" >&2; exit 2;fi
bin=$(realpath "$1")
work=$(mktemp -d /run/atomhop-lab.XXXXXXXX)
cg=/sys/fs/cgroup/atomhop-lab-"$$"
mkdir "$cg"
cleanup(){
  if [[ -e "$cg/cgroup.kill" ]]; then echo 1 > "$cg/cgroup.kill";fi
  rmdir "$cg"
  python3 - "$work" <<'PY'
import shutil,sys
shutil.rmtree(sys.argv[1])
PY
}
trap cleanup EXIT
ulimit -l unlimited || :
export ATOMHOP_STATE_DIR="$work/state"
export ATOMHOP_BPF_LOG=1
export LAB_SCOPE="$cg" LAB_BIN="$bin" LAB_WORK="$work"
export LAB_DRIVER="$(realpath "${2:-$(dirname "$0")/capture.py}")"
unshare --net bash -se <<'NS'
set -euo pipefail
echo "$$" > "$LAB_SCOPE/cgroup.procs"
ip link set lo up
ip addr add 192.0.2.77/32 dev lo
ip -6 addr add 2001:db8::77/128 dev lo nodad
test "$(ip -o link show|wc -l)" = 1
exec python3 "$LAB_DRIVER"
NS
