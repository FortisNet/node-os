#!/usr/bin/env python3
"""Check publication and retention with an isolated Restic fixture."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
ID = "a" * 64


class BackupPlanTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.spool = self.root / "spool"
        self.spool.mkdir()
        self.folder = self.spool / "1234-data-fixture"
        self.log = self.root / "restic.log"
        self.command("fortis", """#!/bin/sh
set -eu
if [ "$1" = backup-dir ]; then
  printf '%s\n' "$FORTIS_FIXTURE_BACKUP_DIR"
  exit 0
fi
test "$1" = data_backup
folder="$FORTIS_FIXTURE_BACKUP_DIR/1234-data-fixture"
mkdir "$folder"
touch "$folder/fortis-backup.manifest"
printf 'Backup written: %s\n' "$folder"
""")
        self.command("restic", f"""#!/bin/sh
printf '%s\\n' "$*" >> "$RESTIC_FIXTURE_LOG"
if [ "$1" = backup ]; then
  printf '%s\\n' '{{"message_type":"summary","snapshot_id":"{ID}"}}'
  exit "$RESTIC_FIXTURE_RESULT"
fi
""")

    def command(self, name, script):
        path = self.root / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o700)

    def run_plan(self, outcome):
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}", RESTIC_REPOSITORY="fixture",
                   FORTIS_BACKUP_COMMAND=str(self.root / "fortis"), FORTIS_BACKUP_HOST="fixture-host",
                   FORTIS_FIXTURE_BACKUP_DIR=str(self.spool), RESTIC_FIXTURE_RESULT=str(outcome),
                   RESTIC_FIXTURE_LOG=str(self.log))
        return subprocess.run(["sh", str(ROOT / "tools/run-backup-plan.sh")], env=env, capture_output=True, text=True)

    def test_completed_backup_becomes_eligible_for_restore(self):
        result = self.run_plan(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        backup, tag, retention = self.log.read_text().splitlines()
        self.assertIn("--tag fortis-node-database-pending", backup)
        self.assertEqual(tag, f"tag --set fortis-node-database {ID}")
        self.assertIn("--keep-daily 14 --keep-weekly 8", retention)
        self.assertTrue((self.spool / ".backup-plan.lock").is_file())
        self.assertFalse(self.folder.exists())

    def test_partial_backup_is_discarded_without_losing_the_local_copy(self):
        result = self.run_plan(3)
        self.assertEqual(result.returncode, 3, result.stderr)
        backup, forget = self.log.read_text().splitlines()
        self.assertIn("--tag fortis-node-database-pending", backup)
        self.assertEqual(forget, f"forget {ID}")
        self.assertTrue((self.folder / "fortis-backup.manifest").is_file())


if __name__ == "__main__":
    unittest.main()
