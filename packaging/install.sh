#!/usr/bin/env bash
# Optional Linux installer. Run from an unpacked, independently verified archive.
set -euo pipefail
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ $# -lt 1 || $# -gt 2 ]]; then
  fail 'usage: bash install.sh install|status|rollback|uninstall [/absolute/private/prefix]'
fi
case "$1" in install|status|rollback|uninstall) ;; *) fail 'unknown command' ;; esac
package=$(cd -- "$(dirname -- "$0")" && pwd -P)
prefix=${2:-"$HOME/.local/opt/atomhop"}
[[ "$prefix" == /* && "$prefix" != / && "$prefix" == "$(realpath -m -- "$prefix")" ]] ||
  fail 'use an absolute, canonical directory path'
if [[ "$1" == install ]]; then
  (cd "$package" && test -f atomhop && ! test -L atomhop &&
    test -f SHA256SUMS && sha256sum --strict --quiet -c SHA256SUMS) ||
      fail 'package checksum verification failed'
  digest=$(awk '$2=="atomhop"{print $1}' "$package/SHA256SUMS")
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || fail 'missing executable checksum'
  mkdir -p -- "$prefix"
fi
[[ -d "$prefix" && ! -L "$prefix" && -O "$prefix" ]] || fail 'not an owned installation directory'
mode=$(stat -c %a -- "$prefix")
(( (8#$mode & 0022) == 0 )) || fail 'installation directory must not be writable by other accounts'
exec 9< "$prefix"
flock -n 9 || fail 'another installation is in progress'
cd "$prefix"
marker=.atomhop-linux-install-v1
if [[ "$1" == install && ! -e "$marker" ]]; then
  [[ -z "$(find . -mindepth 1 -maxdepth 1 -print -quit)" ]] ||
    fail 'choose a new or empty installation directory'
  printf 'AtomHop Linux v1\n' > "$marker"
fi
[[ -f "$marker" && ! -L "$marker" && -O "$marker" && "$(<"$marker")" == "AtomHop Linux v1" ]] ||
  fail 'unrecognized installation'
if [[ "$1" == install ]]; then mkdir -p builds; fi
[[ -d builds && ! -L builds && -O builds ]] || fail 'invalid build directory'

verify_build() {
  [[ "$1" =~ ^builds/[0-9a-f]{64}$ ]] || fail 'invalid build reference'
  [[ -f "$1" && -O "$1" && ! -L "$1" && -x "$1" ]] || fail 'missing or unsafe executable'
  printf '%s  %s\n' "${1#builds/}" "$1" | sha256sum --quiet -c - || fail 'changed executable'
}
for link in atomhop previous; do
  if [[ -L "$link" ]]; then
    verify_build "$(readlink -- "$link")"
  elif [[ -e "$link" ]]; then
    fail 'refusing to replace an unmanaged file'
  fi
done
current=$(readlink atomhop || true)
prior=$(readlink previous || true)
if [[ "$1" == status ]]; then
  printf 'current=%s\nprevious=%s\n' "${current#builds/}" "${prior#builds/}"
  exit 0
fi
if [[ "$1" == uninstall ]]; then
  # Only verified builds and our two symlinks are removed. A user's other
  # files, including state directories, remain in place.
  shopt -s nullglob dotglob
  builds=(builds/*)
  for build in "${builds[@]}"; do verify_build "$build"; done
  for link in atomhop previous; do if [[ -L "$link" ]]; then unlink "$link"; fi; done
  for build in "${builds[@]}"; do unlink "$build"; done
  rmdir builds
  unlink "$marker"
  cd /
  rmdir -- "$prefix" 2>/dev/null || true
  printf 'AtomHop binaries removed. Private configuration and state are unchanged.\n'
  exit 0
fi
stage=$(mktemp -d .stage.XXXXXXXX)
cleanup() {
  for f in "$stage/new" "$stage/next" "$stage/old"; do
    if [[ -f "$f" || -L "$f" ]]; then unlink "$f"; fi
  done
  rmdir "$stage"
}
trap cleanup EXIT
if [[ "$1" == install ]]; then
  next=builds/$digest
  if [[ ! -e "$next" && ! -L "$next" ]]; then
    install -m 0700 -- "$package/atomhop" "$stage/new"
    printf '%s  %s\n' "$digest" "$stage/new" | sha256sum --quiet -c -
    mv -T -- "$stage/new" "$next"
  fi
else
  [[ -n "$prior" && "$prior" != "$current" ]] || fail 'no previous build'
  next=$prior
fi
verify_build "$next"
"$next" version
if [[ "$current" != "$next" ]]; then
  ln -s -- "$next" "$stage/next"
  if [[ -n "$current" ]]; then
    ln -s -- "$current" "$stage/old"
    mv -Tf -- "$stage/old" previous
  fi
  mv -Tf -- "$stage/next" atomhop
fi
printf 'Active executable %s/atomhop\n' "$prefix"
