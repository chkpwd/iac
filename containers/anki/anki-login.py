#!/opt/anki/bin/python
"""Sign in to AnkiWeb from a terminal. The password is never stored.

Saves the login token for prepare.py, then stops Anki so the container restarts.
"""

import argparse
import json
import os
import signal
import sys
import tempfile
from getpass import getpass
from pathlib import Path

from anki.collection import Collection
from aqt.profiles import ProfileManager

DATA = Path("/data")
LOGIN = DATA / ".ankiweb-login"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--replace-local",
        action="store_true",
        help="replace this copy with AnkiWeb's when a full sync is needed",
    )
    args = parser.parse_args()

    if args.replace_local:
        print("Cards that exist only in this copy will be lost.")
        if input("Type 'replace' to continue: ").strip() != "replace":
            sys.exit("Cancelled")

    username = input("AnkiWeb email: ").strip()
    password = getpass("AnkiWeb password: ")

    pm = ProfileManager(DATA)
    pm.setupMeta()
    pm.load(pm.profiles()[0])

    # Anki has the real collection open, and signing in only needs any collection
    with tempfile.TemporaryDirectory() as tmp:
        col = Collection(f"{tmp}/collection.anki2")
        try:
            auth = col.sync_login(username, password, pm.sync_endpoint())
        except Exception as err:
            sys.exit(f"Sign-in failed: {err}")
        finally:
            col.close()

    LOGIN.unlink(missing_ok=True)
    LOGIN.touch(mode=0o600)
    LOGIN.write_text(
        json.dumps(
            {
                "username": username,
                "key": auth.hkey,
                "replace_local": args.replace_local,
            }
        )
    )
    print("Signed in. Restarting Anki, which ends this session.", flush=True)
    os.kill(1, signal.SIGTERM)


main()
