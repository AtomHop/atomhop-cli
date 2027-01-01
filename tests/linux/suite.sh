#!/usr/bin/env bash
# The reference server is a separately provided, trusted test input.
set -euo pipefail
umask 077
if [[ $EUID != 0 || $# != 4 ]]; then
  echo 'usage: sudo suite.sh cli test-binary reference-server quick|full|stability|lifetime' >&2
  exit 2
fi
here=$(dirname "$(realpath "$0")")
bin=$(realpath "$1")
export ATOMHOP_LAB_TEST="$(realpath "$2")"
export ATOMHOP_LAB_SERVER="$(realpath "$3")"
for f in "$bin" "$ATOMHOP_LAB_TEST" "$ATOMHOP_LAB_SERVER"; do test -x "$f"; done
export GOMAXPROCS=1 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
unset LAB_MASQUE LAB_H3 LAB_REALITY LAB_MODE LAB_SUBSET LAB_IP_FRAGMENT LAB_SOAK_WARP LAB_VERBOSE
lab(){
  env "$@" bash "$here/capture.sh" "$bin" "$here/matrix.py"
}
case "$4" in
  quick|full)
    unshare --net bash -ec 'ip link set lo up; "$ATOMHOP_LAB_TEST" --test-threads=2'
    unshare --net bash -ec 'ip link set lo up; python3 "$1/boundaries.py" "$2"' _ "$here" "$bin"
    unshare --net bash -ec 'ip link set lo up; python3 "$1/cli.py" "$2" --isolated' _ "$here" "$bin"
    unshare --net bash -ec 'ip link set lo up; python3 "$1/trojan_wire.py" "$2"' _ "$here" "$bin"
    bash "$here/interop.sh"
    LAB_COUNT=100 bash "$here/capture.sh" "$bin"
    export LAB_COUNT=3
    if [[ $4 == full ]];then export LAB_COUNT=100;fi
    lab LAB_REALITY=1 LAB_MODE=stock
    lab LAB_REALITY=1 LAB_MASQUE=1 LAB_IP_FRAGMENT=1
    lab LAB_REALITY=1 LAB_MASQUE=1 LAB_H3=1
    lab LAB_REALITY=1 LAB_MODE=negative
    lab LAB_REALITY=1 LAB_MODE=negative LAB_MASQUE=1 LAB_H3=1
    lab LAB_SUBSET=trojan,anytls LAB_MODE=transaction LAB_MASQUE=1 LAB_H3=1
    lab LAB_SUBSET=trojan,anytls LAB_MODE=pool-release LAB_MASQUE=1 LAB_H3=1
    lab LAB_SUBSET=trojan LAB_MODE=resolver LAB_MASQUE=1 LAB_H3=1
    lab LAB_SUBSET=hysteria2 LAB_MODE=hop
    lab LAB_SUBSET=trojan,anytls LAB_MODE=apps
    lab LAB_SUBSET=trojan,anytls LAB_MODE=parallel-start
    lab LAB_SUBSET=trojan,anytls LAB_MODE=lifecycle
    lab LAB_SUBSET=trojan,anytls LAB_MODE=network
    lab LAB_SUBSET=trojan LAB_MODE=tunnel-reconnect LAB_MASQUE=1
    if [[ $4 == full ]];then
      lab LAB_SUBSET=trojan,anytls LAB_MODE=long-recovery
      lab LAB_REALITY=1 LAB_MODE=renew LAB_MASQUE=1 LAB_H3=1
      lab LAB_SUBSET=trojan,anytls LAB_MODE=idle LAB_MASQUE=1 LAB_H3=1
      lab LAB_SUBSET=trojan,anytls LAB_MODE=fault
      lab LAB_SUBSET=trojan,anytls LAB_MODE=warp-fault LAB_MASQUE=1 LAB_H3=1
    fi
    ;;
  lifetime)
    lab LAB_SUBSET=trojan,hysteria2 LAB_MODE=quic-lifetime
    ;;
  stability)
    # Two independent scopes, namespaces, servers, and identities.
    export LAB_MINUTES=120 LAB_MODE=soak LAB_SUBSET=trojan,anytls,vmess,vless,hysteria2
    lab LAB_MASQUE=1 LAB_H3=1 LAB_SOAK_WARP=1 &
    peer=$!
    rc=0
    lab || rc=$?
    wait "$peer" || rc=$?
    exit "$rc";;
  *) echo 'unknown suite' >&2; exit 2;;
esac
