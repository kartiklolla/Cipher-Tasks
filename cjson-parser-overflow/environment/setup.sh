#!/bin/bash
set -e

VENDOR=/opt/cJSON-src
DEST=/workspace/cJSON

rm -rf "$DEST"
cp -r "$VENDOR" "$DEST"
chmod -R u+w "$DEST"

patch -s -p1 -d "$DEST" < /opt/inject.patch
