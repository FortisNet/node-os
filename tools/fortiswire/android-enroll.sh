# Sourced by the isolated and staging harnesses. The launcher supplies a
# private temporary issuer directory and a device() scoped to FortisLab.
enroll_android() {
  device emu avd name | tr -d '\r' | grep -qx FortisLab
  test "$(device shell getprop ro.hardware | tr -d '\r')" = ranchu
  device shell am force-stop "$package"
  device shell run-as "$package" mkdir -p no_backup/wire
  openssl rand -out "$tmp/challenge" 32
  device shell -T "run-as $package sh -c 'umask 077; cat > no_backup/wire/challenge'" <"$tmp/challenge"
  device shell am start -W -n "$package/.MainActivity"
  wait_android_file proof
  for file in proof device.der; do
    device exec-out run-as "$package" cat "no_backup/wire/$file" >"$tmp/$file"
  done
  device shell am force-stop "$package"
  (cd "$tmp"; sh "$tools/issue-device.sh")
  cp "$tmp/device.pem" "$tmp/client.pem"
}

wait_android_file() {
  for attempt in $(seq 1 60); do
    if device shell run-as "$package" test -s "no_backup/wire/$1"; then return 0; fi
    sleep .25
  done
  echo "Device enrollment did not produce $1" >&2
  return 1
}

activate_android() {
  for file in ca.pem server.pem client.pem endpoint scope; do
    device shell -T "run-as $package sh -c 'umask 077; cat > no_backup/wire/$file'" <"$tmp/$file"
  done
  device shell run-as "$package" touch no_backup/wire/activate
  device shell am start -W -n "$package/.MainActivity"
  wait_android_file profile.mac
  device shell run-as "$package" test ! -e no_backup/wire/client.key
  device shell run-as "$package" test ! -e no_backup/wire/identity.v1
}
