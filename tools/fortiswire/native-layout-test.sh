#!/bin/sh
# Exercise london/native-layout.sh with the shell the hosts use. Stubs stand
# in for the programs. The boot files are the parts of the two London hosts
# that the script edits. Needs a privileged container for its bind mounts.
set -eu
if [ "${1:-}" != inside ]; then
  cd "$(dirname "$0")/../.."
  exec docker run --rm --privileged --network none -v "$PWD/tools/fortiswire:/t:ro" \
    "${IMAGE:-alpine:3.22}" sh /t/native-layout-test.sh inside
fi
base=/opt/fw-native old=/opt/fw-london bin=/usr/libexec/fortis release=/opt/release
registry=var/lib/fortis/fortiswire limine=/boot/limine/limine.conf
layout() { sh $base/layout "$@"; }
want() { [ "$2" = "$3" ] || { echo "FAIL $1: expected '$3', got '$2'" >&2; exit 1; }; echo "ok    $1"; }
refuse() { d=$1; shift; if "$@" >/tmp/out 2>&1; then echo "FAIL $d was accepted" >&2; exit 1; fi; echo "ok    $d is refused"; }
entry() { sed -n 's/^default_entry: //p' $limine; }
cmdline() { umount /proc/cmdline 2>/dev/null || :; echo "$1" >/tmp/cmdline; mount -o bind /tmp/cmdline /proc/cmdline; }

setup() { # the hook lines of one host
  for m in /$registry $old/fortiswired $bin/fortis-receipt $bin/fortis-register $bin/fortiswired; do
    umount "$m" 2>/dev/null || :
  done
  rm -rf $base $base.next $base.before $old $bin $release /var/lib/fortis /tmp/reboot /tmp/receiver
  mkdir -p /boot $base $old/$registry $old/account $bin $release/lib /etc/fortis
  mountpoint -q /boot || mount -t tmpfs none /boot
  mkdir -p /boot/limine
  printf 'timeout: 6\ndefault_entry: 1\n\n/r3\n    protocol: linux\n    path: boot():/vmlinuz-fw-r3\n    cmdline: root=PARTUUID=x init=%s/fortis-init console=ttyS0\n\n/previous\n    protocol: linux\n    path: boot():/vmlinuz\n    cmdline: root=PARTUUID=x init=%s/fortis-init\n' $bin $bin >$limine
  printf '#!/bin/sh\nset -eu\nnft -f /etc/nftables.nft\nmountpoint -q /boot || mount /boot\n%s\n' "$1" >$bin/vm-start.sh
  chmod 755 $bin/vm-start.sh
  echo adapter >$bin/fortiswired; echo old-receipt >$bin/fortis-receipt; echo old-agent >$bin/fortis-register; echo old-gateway >$old/fortiswired
  echo 'token-exit' >$old/$registry/gateway.conf
  echo receiver >$release/monitor; echo library >$release/lib/l.so
  (cd $release && sha256sum monitor lib/l.so >LONDON.SHA256)
  # The container needs its own loader, so the script starts a stub.
  sed 's#/lib/ld-musl-x86_64.so.1#/usr/local/bin/loader#' /t/discovery/london/native-layout.sh >$base/layout
  echo gateway >$base/fortiswired; echo receipt >$base/fortis-receipt; echo agent >$base/fortis-register
  echo rules >$base/nftables.nft; echo init >$base/fortis-init
  (cd $base && sha256sum ./* >SHA256SUMS)
  cmdline 'root=PARTUUID=x init=/usr/libexec/fortis/fortis-init'
}
[ -e /dev/fortiswire-gateway ] || mknod /dev/fortiswire-gateway c 1 3
printf '#!/bin/sh\necho "$*" >/tmp/receiver\n' >/usr/local/bin/loader
printf '#!/bin/sh\ntouch /tmp/reboot\n' >/usr/sbin/reboot
chmod 755 /usr/local/bin/loader /usr/sbin/reboot
mkdir -p /etc/fortis; touch /etc/fortis/fortiswire.enabled
one='setsid /bin/sh /opt/fw-r2/start </dev/null >>/run/fw-r2-start.log 2>&1 &'
two='if [ -f /etc/fortis/fortiswire.enabled ]; then setsid /bin/sh /opt/fw-r2/start </dev/null >>/run/fw-r2-start.log 2>&1 & fi'

for host in "$one" "$two"; do
  setup "$host"
  refuse 'an install without the receiver release' layout install
  echo x >>$base/fortiswired; refuse 'a damaged package' layout install $release
  setup "$host"; echo x >>$release/monitor; refuse 'a damaged receiver' layout install $release
  setup "$host"; echo unknown >$bin/vm-start.sh; refuse 'an unknown startup script' layout install $release
  setup "$host"
  cp $limine /tmp/limine; cp $bin/vm-start.sh /tmp/start
  layout install $release
  want 'the old entry stays the default' "$(entry)" 1
  want 'the old entries are unchanged' "$(head -n "$(wc -l </tmp/limine)" $limine | cmp - /tmp/limine && echo same)" same
  want 'the native entry has the new PID 1' "$(tail -1 $limine)" \
    '    cmdline: root=PARTUUID=x init=/opt/fw-native/fortis-init console=ttyS0 fortiswire.layout=native panic=30 psi=1'
  sh -n $bin/vm-start.sh
  want 'both start commands depend on the layout' "$(grep -c 'if sh /opt/fw-native/layout native; then' $bin/vm-start.sh)" 2
  refuse 'a second install' layout install $release
  refuse 'accepting on the old layout' layout accept
  layout arm; want 'a trial is armed' "$(entry)" 3
done

cmdline 'root=PARTUUID=x init=/opt/fw-native/fortis-init fortiswire.layout=native panic=30'
layout native
layout early; want 'a trial restores the old entry first' "$(entry)" 1
layout boot; sleep 1
want 'the gateway is the package' "$(cat $bin/fortiswired)" gateway
want 'the chroot command is the package' "$(cat $old/fortiswired)" gateway
want 'the receipt program is the package' "$(cat $bin/fortis-receipt)" receipt
want 'the registration agent is the package' "$(cat $bin/fortis-register)" agent
echo revoked >/$registry/deny-x
want 'both layouts share the registry' "$(cat $old/$registry/deny-x)" revoked
want 'the receiver runs' "$(cat /tmp/receiver)" '--library-path /opt/fw-native/receiver/lib /opt/fw-native/receiver/monitor --leases'
layout watch 0; want 'an unaccepted trial restarts' "$(ls /tmp/reboot)" /tmp/reboot
rm /tmp/reboot
layout accept; want 'accept selects the native entry' "$(entry)" 3
layout early; want 'an accepted layout stays' "$(entry)" 3
layout watch 0; want 'an accepted layout does not restart' "$(ls /tmp/reboot 2>/dev/null || echo none)" none
layout rollback; want 'rollback selects the old entry' "$(entry)" 1
unmount() { for m in /$registry $old/fortiswired $bin/fortis-receipt $bin/fortis-register $bin/fortiswired; do umount "$m"; done; }
unmount
want 'the old programs were never replaced' \
  "$(cat $bin/fortiswired $old/fortiswired $bin/fortis-receipt $bin/fortis-register | tr '\n' ' ')" \
  'adapter old-gateway old-receipt old-agent '

# Upgrade the accepted package. The installed boot entry has no psi=1 yet.
new_package() {
  rm -rf $base.next; mkdir $base.next
  cp $base/layout $base/nftables.nft $base/fortis-init $base/fortis-receipt $base/fortis-register $base.next/
  echo gateway-2 >$base.next/fortiswired
  (cd $base.next && sha256sum ./* >SHA256SUMS)
}
upgrade() { sh $base.next/layout upgrade; }
sed -i 's/ psi=1$//' $limine
layout boot; sleep 1; new_package
refuse 'an upgrade before accept' upgrade
layout accept
refuse 'an upgrade with the installed script' layout upgrade
echo x >>$base.next/fortiswired; refuse 'a damaged new package' upgrade; new_package
mkdir $base.before; refuse 'an upgrade over an older copy' upgrade; rmdir $base.before
want 'a refused upgrade changes nothing' "$(entry) $(cat $base/fortiswired) $(ls $base/accepted)" "3 gateway $base/accepted"
cp $limine /tmp/limine
upgrade
want 'until arm every boot is the old layout' "$(entry)" 1
want 'only the native entry and the default change' "$(sed 's/ psi=1$//; s/^default_entry: 1$/default_entry: 3/' $limine | cmp - /tmp/limine && echo same)" same
want 'the native entry asks for pressure once' "$(grep -c 'fortiswire.layout=native panic=30 psi=1$' $limine)" 1
want 'the running gateway keeps its file' "$(cat $bin/fortiswired)" gateway
want 'the new package is in place' "$(cat $base/fortiswired)" gateway-2
want 'the new PID 1 is executable' "$(test -x $base/fortis-init && echo yes)" yes
refuse 'a second upgrade before accept' upgrade
layout arm; want 'the upgrade is armed' "$(entry)" 3
unmount
cmdline 'root=PARTUUID=x init=/opt/fw-native/fortis-init fortiswire.layout=native panic=30 psi=1'
layout early; want 'the trial of an upgrade restores the old entry' "$(entry)" 1
layout boot; sleep 1
want 'the new gateway runs' "$(cat $bin/fortiswired)" gateway-2
want 'the receiver survives the upgrade' "$(cat $base/receiver/monitor)" receiver
want 'the registry survives the upgrade' "$(cat /$registry/deny-x)" revoked
layout accept; want 'the upgrade is accepted' "$(entry)" 3
layout undo; want 'undo starts from the old layout' "$(entry)" 1
want 'undo brings the first package back' "$(cat $base/fortiswired)" gateway
want 'undo keeps the new package' "$(cat $base.next/fortiswired)" gateway-2
refuse 'a second undo' layout undo
layout arm; want 'the first package can be tried again' "$(entry)" 3
unmount; layout boot; sleep 1
want 'the first gateway runs again' "$(cat $bin/fortiswired)" gateway
layout rollback; want 'rollback still works after an upgrade' "$(entry)" 1
unmount
echo x >>$base/fortiswired; refuse 'starting a damaged gateway' layout boot
want 'a failed start leaves the adapter' "$(cat $bin/fortiswired)" adapter
refuse 'arming a damaged gateway' layout arm
echo 'London native layout passed'
