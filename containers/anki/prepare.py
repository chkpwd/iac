"""Prepare the profile before Anki starts, so nothing needs its window.

Applies a login saved by anki-login and fills an empty collection from AnkiWeb.
This never does a full upload, which would replace the decks on AnkiWeb and
every synced device.
"""

import json
from pathlib import Path

from anki.collection import Collection
from aqt.profiles import ProfileManager

DATA = Path("/data")
LOGIN = DATA / ".ankiweb-login"


def download(pm: ProfileManager, replace_local: bool) -> None:
    col = Collection(pm.collectionPath())
    try:
        if col.card_count() and not replace_local:
            return
        out = col.sync_collection(pm.sync_auth(), False)
        if out.new_endpoint:
            pm.set_current_sync_url(out.new_endpoint)
            pm.save()
        allowed = {out.FULL_DOWNLOAD}
        if replace_local:
            allowed.add(out.FULL_SYNC)
        if out.required not in allowed:
            print("No full download needed")
            return
        col.close_for_full_sync()
        col.full_upload_or_download(
            auth=pm.sync_auth(), server_usn=None, upload=False
        )
        col.reopen(after_full_sync=True)
        print(f"Downloaded {col.card_count()} cards from AnkiWeb")
    finally:
        col.close()


def main() -> None:
    pm = ProfileManager(DATA)
    if pm.setupMeta().firstTime:
        pm.setLang("en_US")
        pm.set_update_check(False)
    pm.load(pm.profiles()[0])
    # A sync on start or exit can open a dialog that nobody sees, which blocks
    # the exit. AnkiConnect's sync action returns an error instead.
    pm.profile["autoSync"] = False

    replace_local = False
    if LOGIN.exists():
        login = json.loads(LOGIN.read_text())
        pm.set_sync_key(login["key"])
        pm.set_sync_username(login["username"])
        replace_local = login["replace_local"]
        print("Applied the AnkiWeb login")
    pm.save()

    if not pm.sync_auth():
        print("Not signed in to AnkiWeb. Run anki-login in this container.")
        return

    # Start Anki even if AnkiWeb is unavailable. The next start tries again.
    try:
        download(pm, replace_local)
    except Exception as err:
        print(f"Download from AnkiWeb failed: {err}")
    else:
        LOGIN.unlink(missing_ok=True)


main()
