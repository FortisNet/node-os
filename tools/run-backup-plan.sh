#!/bin/sh
# Run from an operator's scheduler with restic credentials in its environment.
set -eu
umask 077

: "${RESTIC_REPOSITORY:?set the private restic repository}"
: "${FORTIS_BACKUP_HOST:?set a stable and unique backup host name}"
fortis=${FORTIS_BACKUP_COMMAND:-fortis}
mode=${FORTIS_BACKUP_MODE:-data_backup}
daily=${FORTIS_BACKUP_KEEP_DAILY:-14}
weekly=${FORTIS_BACKUP_KEEP_WEEKLY:-8}
tag='fortis-node-database'
pending_tag="$tag-pending"

case "$mode" in data_backup|node_backup) ;; *) echo "Invalid backup mode" >&2; exit 2 ;; esac
for count in "$daily" "$weekly"; do
  case "$count" in [1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;; *) echo "Invalid retention count" >&2; exit 2 ;; esac
done
case "$FORTIS_BACKUP_HOST" in
  *[!a-zA-Z0-9._-]*) echo "Invalid backup host name" >&2; exit 2 ;;
esac

backup_root=$("$fortis" backup-dir)
case "$backup_root" in
  /*) ;;
  *) echo "Node OS did not report an absolute backup directory" >&2; exit 1 ;;
esac
backup_root=$(cd -- "$backup_root" && pwd -P)
command -v restic >/dev/null
exec 9>"$backup_root/.backup-plan.lock"
flock -n 9

result=$("$fortis" "$mode")
folder=$(printf '%s\n' "$result" | sed -n 's/^Backup written: //p')
if [ -z "$folder" ] || [ ! -d "$folder" ] || [ -L "$folder" ]; then
  echo "Node OS did not report a completed backup folder" >&2
  exit 1
fi
canonical=$(cd -- "$folder" && pwd -P)
if [ "$(dirname -- "$canonical")" != "$backup_root" ] || [ ! -f "$canonical/fortis-backup.manifest" ]; then
  echo "Backup is outside the configured spool or missing its manifest" >&2
  exit 1
fi

status=$(mktemp "$backup_root/.restic-status.XXXXXX")
trap 'rm -f -- "$status"' EXIT
trap 'exit 1' HUP INT TERM
uploaded=0
restic backup --json --host "$FORTIS_BACKUP_HOST" --tag "$pending_tag" --group-by host,tags \
  -- "$canonical" > "$status" || uploaded=$?
snapshot=$(sed -n '/"message_type":"summary"/s/.*"snapshot_id":"\([0-9a-f]\{64\}\)".*/\1/p' "$status")
if [ "$uploaded" -ne 0 ]; then
  # Restic can save a partial snapshot on a source read error. Keep it out
  # of the restore set and discard the provisional reference if identified.
  if [ -n "$snapshot" ]; then restic forget "$snapshot" || :; fi
  printf 'Restic upload failed with exit %s. Local backup kept at %s\n' "$uploaded" "$canonical" >&2
  exit "$uploaded"
fi
[ -n "$snapshot" ] || {
  echo "Restic did not identify the uploaded backup" >&2
  exit 1
}
restic tag --set "$tag" "$snapshot"
# The verified local copy is disposable after restic acknowledged the snapshot.
rm -r -- "$canonical"
restic forget --host "$FORTIS_BACKUP_HOST" --tag "$tag" --group-by host,tags --keep-daily "$daily" --keep-weekly "$weekly"
