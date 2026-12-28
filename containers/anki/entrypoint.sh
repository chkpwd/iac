#!/bin/sh
set -eu

# Anki loads add-ons from its data folder, so link the bundled one into the volume.
mkdir -p /data/addons21
ln -sfn /opt/anki-connect /data/addons21/anki-connect

python -u /usr/local/lib/anki-prepare.py

exec anki --base /data "$@"
