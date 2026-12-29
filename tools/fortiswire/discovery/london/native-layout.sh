#!/bin/sh
# Move a London chroot gateway to the native Node OS gateway, and back.
#
#   layout install DIR verify the package and add the native boot entry. DIR is
#                      the installed London release with the lease receiver
#   layout arm         start the native layout once, on the next boot
#   layout accept      keep the native layout for every boot
#   layout rollback    start the old layout on every following boot
#   layout upgrade     put the package this script came with in the place of the
#                      installed one. Then "arm" and "accept" it like the first
#   layout undo        put the package from before the upgrade back
#   layout status      show the running layout and the default boot entry
#
# vm-start.sh also calls "native", "early" and "boot". Install this file with
# its package as /opt/fw-native. Nothing of the old layout is replaced: the
# native programs are bind mounts that a boot of the old entry does not make.
# Both layouts use the one registry in the chroot, so grants, revocations and
# capacity survive a move in either direction.
#
# An upgrade renames whole directories, so the running programs keep their
# files. From before the first rename until "arm", every boot is the old layout,
# which needs nothing from this directory.
set -eu
umask 077
base=/opt/fw-native
next=/opt/fw-native.next
before=/opt/fw-native.before
old=/opt/fw-london
registry=var/lib/fortis/fortiswire
bin=/usr/libexec/fortis
limine=/boot/limine/limine.conf
start=$bin/vm-start.sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

fail() { echo "layout: $*" >&2; exit 1; }
native() { grep -q ' fortiswire\.layout=native\( \|$\)' /proc/cmdline; }
verify() { (cd "$base" && sha256sum -c SHA256SUMS >/dev/null && sha256sum -c receiver.sha256 >/dev/null); }
boot_disk() { mountpoint -q /boot || mount /boot; }
# The new file is complete on disk before it takes the old one's name.
replace() { sync; mv -f "$1" "$2"; sync; }
default_entry() { sed -n 's/^default_entry: \([0-9][0-9]*\)$/\1/p' "$limine"; }
choose() {
  sed "s/^default_entry: .*/default_entry: $1/" "$limine" >"$limine.new"
  grep -qx "default_entry: $1" "$limine.new" || fail 'cannot select a boot entry'
  replace "$limine.new" "$limine"
}
# Leaves the old layout as the choice for every boot.
choose_old() { boot_disk; choose "$(cat "$base/previous/entry")"; rm -f "$base/accepted"; sync; }

upgrade_layout() {
  native || fail 'the native layout is not running'
  test -e "$base/accepted" || fail 'accept the installed package first'
  test "$(cd "$(dirname "$0")" && pwd)" = "$next" || fail "unpack the new package as $next and run its own layout script"
  (cd "$next" && sha256sum -c SHA256SUMS >/dev/null) || fail 'the package is damaged'
  verify || fail 'the installed package is damaged'
  test ! -e "$before" || fail "$before exists, remove it first"
  for used in previous receiver accepted; do
    test ! -e "$next/$used" || fail 'the new package was used before'
  done
  # A download has no executable bits, and PID 1 needs them to start.
  chmod 755 "$next/fortis-init" "$next/fortiswired" "$next/fortis-receipt" "$next/fortis-register"
  cp -Rp "$base/previous" "$base/receiver" "$base/receiver.sha256" "$next/"
  (cd "$next" && sha256sum -c receiver.sha256 >/dev/null) || fail 'the lease receiver was not copied'
  choose_old
  # The kernel records CPU, memory and disk pressure only when asked.
  sed '/ fortiswire\.layout=native /{/ psi=1/!s/$/ psi=1/;}' "$limine" >"$limine.new"
  replace "$limine.new" "$limine"
  mv "$base" "$before"
  mv "$next" "$base"
  sync
  echo 'upgraded, the old layout is the default until "arm"'
}

undo_upgrade() {
  test -e "$before/previous/entry" || fail 'there is no package from before an upgrade'
  test ! -e "$next" || fail "$next exists, remove it first"
  choose_old
  mv "$base" "$next"
  mv "$before" "$base"
  rm -f "$base/accepted"
  sync
  echo 'the package from before is back, the old layout is the default until "arm"'
}

install_layout() {
  native && fail 'the native layout is running'
  (cd "$base" && sha256sum -c SHA256SUMS >/dev/null) || fail 'the package is damaged'
  (cd "$1" && sha256sum -c LONDON.SHA256 >/dev/null) || fail 'the lease receiver is damaged'
  test -c /dev/fortiswire-gateway || fail 'no gateway device'
  test -s "$old/$registry/gateway.conf" || fail 'no gateway configuration'
  test ! -e "$base/previous" || fail 'already installed'
  boot_disk
  entry=$(default_entry)
  test -n "$entry" || fail 'no default boot entry'
  # The lease receiver does not change. The boot hook of the old layout pins
  # the manifest that was just checked.
  mkdir "$base/previous" "$base/receiver"
  cp -R "$1/monitor" "$1/lib" "$base/receiver/"
  (cd "$base" && find receiver -type f -exec sha256sum {} + >receiver.sha256)
  cp -p "$start" "$base/previous/vm-start.sh"
  cp "$limine" "$base/previous/limine.conf"
  echo "$entry" >"$base/previous/entry"

  # Both layouts start from this one script. A missing /opt/fw-native
  # leaves the old commands in charge.
  awk -v layout="sh $base/layout" '
    $0 == "nft -f /etc/nftables.nft" {
      print "if " layout " native; then " layout " early; nft -f '"$base"'/nftables.nft; else " $0 "; fi"; rules++; next }
    /setsid \/bin\/sh \/opt\/fw-r2\/start / {
      print "if " layout " native; then " layout " boot || echo \"<3>FortisWire native layout failed\" >/dev/kmsg; else"
      print; print "fi"; hooks++; next }
    { print }
    END { if (rules != 1 || hooks != 1) exit 1 }' "$start" >"$start.new" || fail 'unknown vm-start.sh'
  sh -n "$start.new"
  chmod 755 "$start.new"

  # Same kernel and root as the current default, with the new PID 1.
  line=$(awk -v want="$entry" '/^\// { n++ } n == want && /^ *cmdline:/ { sub(/^ *cmdline: */, ""); print }' "$limine")
  path=$(awk -v want="$entry" '/^\// { n++ } n == want && /^ *path:/ { sub(/^ *path: */, ""); print }' "$limine")
  case "$line" in *"init=$bin/fortis-init "*) ;; *) fail 'unknown boot entry' ;; esac
  line=$(echo "$line" | sed "s#init=$bin/fortis-init#init=$base/fortis-init#")
  {
    cat "$limine"
    printf '\n/FortisWire native\n    protocol: linux\n    path: %s\n    cmdline: %s fortiswire.layout=native panic=30 psi=1\n' "$path" "$line"
  } >"$limine.new"
  grep -c '^/' "$limine.new" >"$base/previous/native-entry"
  # The old layout ignores this file.
  echo 'eth0 internet' >/etc/fortis/fortiswire.firewall
  chmod 600 /etc/fortis/fortiswire.firewall
  replace "$start.new" "$start"
  replace "$limine.new" "$limine"
  echo "installed, entry $entry is still the default"
}

# Runs before the firewall opens SSH. Until the layout is accepted, any later
# boot, also after a crash or a power cycle, is the old one again.
early() {
  test ! -e "$base/accepted" || return 0
  boot_disk && choose "$(cat "$base/previous/entry")" ||
    echo '<3>FortisWire native layout: cannot restore the old boot entry' >/dev/kmsg
}

boot() {
  if test ! -e "$base/accepted"; then
    setsid sh "$base/layout" watch </dev/null >/dev/null 2>&1 &
  fi
  verify || fail 'the package is damaged'
  chmod 600 /dev/fortiswire-gateway
  test ! -L "$old/$registry" && test ! -L "/$registry"
  mkdir -p "/$registry"
  mount -o bind "$old/$registry" "/$registry"
  # The issuer and the lease receiver enter the chroot for one command.
  mount -o bind "$base/fortiswired" "$old/fortiswired"
  mount -o bind "$base/fortis-receipt" "$bin/fortis-receipt"
  # PID 1 starts the registration agent after the first health report.
  mount -o bind "$base/fortis-register" "$bin/fortis-register"
  # PID 1 starts the gateway when this script ends. Until this mount the
  # path holds the capacity adapter, which cannot start a gateway.
  mount -o bind "$base/fortiswired" "$bin/fortiswired"
  test ! -f /etc/fortis/fortiswire.enabled ||
    setsid /lib/ld-musl-x86_64.so.1 --library-path "$base/receiver/lib" "$base/receiver/monitor" --leases \
      </dev/null >>"$old/account/pull.log" 2>&1 &
}

watch() {
  sleep "$1"
  test ! -e "$base/accepted" || exit 0
  echo '<3>FortisWire native layout was not accepted, starting the old one' >/dev/kmsg
  reboot
}

case "${1:-}" in
  native) native ;;
  early) early ;;
  boot) boot ;;
  watch) watch "${2:-900}" ;;
  install) test "$#" = 2 || fail 'name the installed London release'; install_layout "$2" ;;
  arm)
    verify || fail 'the package is damaged'
    boot_disk; rm -f "$base/accepted"
    choose "$(cat "$base/previous/native-entry")"; echo 'the next boot tries the native layout' ;;
  accept)
    native || fail 'the native layout is not running'
    boot_disk; choose "$(cat "$base/previous/native-entry")"; touch "$base/accepted"; sync; echo accepted ;;
  rollback)
    choose_old; echo 'the next boot is the old layout' ;;
  upgrade) upgrade_layout ;;
  undo) undo_upgrade ;;
  status)
    boot_disk
    if native; then echo native; else echo chroot; fi
    echo "default entry $(default_entry)"
    if test -e "$base/accepted"; then echo accepted; fi ;;
  *) sed -n '2,12p' "$0" >&2; exit 2 ;;
esac
