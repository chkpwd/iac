#!/bin/sh
set -eu

# Anki loads add-ons from its data folder, so link the bundled one into the volume.
mkdir -p /data/addons21
ln -sfn /opt/anki-connect /data/addons21/anki-connect

# A new volume needs a profile, or Anki waits on its first-run language dialog.
# The collection stays empty, so the first AnkiWeb sync can only download.
if [ ! -e /data/prefs21.db ]; then
    python - <<'PY'
from pathlib import Path

from aqt.profiles import ProfileManager

pm = ProfileManager(Path("/data"))
pm.setupMeta()
pm.setLang("en_US")
pm.set_update_check(False)
pm.profiles()
pm.load("User 1")
pm.save()
PY
fi

exec anki --base /data "$@"
