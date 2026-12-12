#!/bin/sh
# Prepare the optional sandbox and start one foreground service for Fortis init.
set -eu
umask 077
manager=/opt/fortis-sandboxes/fortis-sandbox
policy=/etc/fortis-sandbox.json

case "$1" in
  prepare)
    install -d -m 0755 -o 0 -g 0 /run/fortis-sandbox
    install -d -m 0750 -o 0 -g 10001 /run/fortis-sandbox/apps
    install -d -m 0700 -o 10001 -g 10001 /var/lib/fortis-sandbox-spool
    touch /run/fortis-sandbox/prepared
    ;;
  supervisor)
    # Delegate from the VM's cgroup root before either service creates jobs.
    printf '%s\n' '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    "$manager" "$policy" init
    "$manager" "$policy" doctor
    exec "$manager" "$policy" supervise
    ;;
  broker)
    # init may still be preparing the cgroups on another service process.
    for attempt in 1 2 3 4 5; do
      if "$manager" "$policy" report 2>/dev/null | grep -q '"ready":true'; then
        exec "$manager" "$policy" broker /run/fortis-sandbox/node.sock 10001
      fi
      sleep 1
    done
    echo 'Waiting for the sandbox supervisor heartbeat.' >&2
    exit 1
    ;;
  *) exit 2 ;;
esac
