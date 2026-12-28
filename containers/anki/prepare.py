"""Prepare the profile before Anki starts, so nothing needs its window.

Signs in to AnkiWeb and fills an empty collection from it. This never uploads:
a full upload would replace the decks on AnkiWeb and every synced device.
"""

from pathlib import Path

from anki.collection import Collection
from aqt.profiles import ProfileManager

DATA = Path("/data")
CREDENTIALS = Path("/run/secrets/ankiweb")


def read_credential(name: str) -> str:
    path = CREDENTIALS / name
    return path.read_text().strip() if path.is_file() else ""


def sign_in(pm: ProfileManager) -> None:
    username, password = read_credential("username"), read_credential("password")
    if not (username and password):
        print("No AnkiWeb credentials, so Anki won't sync")
        return

    col = Collection(pm.collectionPath())
    try:
        auth = col.sync_login(
            username=username, password=password, endpoint=pm.sync_endpoint()
        )
    finally:
        col.close()
    pm.set_sync_key(auth.hkey)
    pm.set_sync_username(username)
    pm.save()
    print("Signed in to AnkiWeb")


def download_if_empty(pm: ProfileManager) -> None:
    col = Collection(pm.collectionPath())
    try:
        if col.card_count():
            return
        out = col.sync_collection(pm.sync_auth(), False)
        if out.new_endpoint:
            pm.set_current_sync_url(out.new_endpoint)
            pm.save()
        if out.required != out.FULL_DOWNLOAD:
            print("Nothing to download from AnkiWeb")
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
    pm.save()

    # Start Anki even if AnkiWeb is unavailable. The next start tries again.
    try:
        if not pm.sync_auth():
            sign_in(pm)
        if pm.sync_auth():
            download_if_empty(pm)
    except Exception as err:
        print(f"AnkiWeb setup failed: {err}")


main()
