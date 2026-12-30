"""Unit test for the dev (simulation) sysops driver. No server required.

This suite tests the simulated driver specifically, so it forces dev mode
regardless of the ambient HP_SYSOPS_MODE (must be set before app imports).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ["HP_SYSOPS_MODE"] = "dev"
for _v in ("HP_SSH_HOST", "HP_SSH_USER"):
    os.environ.pop(_v, None)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config  # noqa: E402
from app.sysops import get_sysops, reset_sysops  # noqa: E402


def main() -> int:
    reset_sysops()
    ops = get_sysops()
    results = []

    # User lifecycle.
    ops.create_user("simuser", "Passw0rd!23")
    results.append(("user_exists after create", ops.user_exists("simuser")))
    results.append(("user_exists false for unknown", not ops.user_exists("nosuchuser")))
    ops.set_user_password("simuser", "NewPassw0rd!23")
    ops.delete_user("simuser")
    results.append(("user_exists false after delete", not ops.user_exists("simuser")))

    # Webroot.
    root = ops.ensure_webroot("example.test")
    results.append(("webroot dir created", Path(root).is_dir()))
    ops.remove_webroot("example.test")
    results.append(("webroot removed", not Path(root).exists()))

    # Vhost config written.
    ops.write_vhost("example.test", "server { listen 80; }")
    vhost_file = config.DATA_DIR / "simulated" / "vhosts" / "example.test.conf"
    results.append(("vhost file written", vhost_file.exists()))
    ops.remove_vhost("example.test")
    results.append(("vhost file removed", not vhost_file.exists()))

    # Database + mailbox recorded.
    ops.create_database("simdb", "simuser", "dbpass")
    ops.create_mailbox("user@example.test", "MailPass123", quota_mb=100)
    import json
    dbs = json.loads((config.DATA_DIR / "simulated" / "databases.json").read_text())
    mbs = json.loads((config.DATA_DIR / "simulated" / "mailboxes.json").read_text())
    results.append(("database recorded", "simdb" in dbs))
    results.append(("mailbox recorded", "user@example.test" in mbs))
    ops.drop_database("simdb")
    ops.remove_mailbox("user@example.test")
    dbs = json.loads((config.DATA_DIR / "simulated" / "databases.json").read_text())
    mbs = json.loads((config.DATA_DIR / "simulated" / "mailboxes.json").read_text())
    results.append(("database dropped", "simdb" not in dbs))
    results.append(("mailbox removed", "user@example.test" not in mbs))

    # Service status.
    st = ops.service_status("nginx")
    results.append(("service_status returns object", st.name == "nginx" and st.running))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
