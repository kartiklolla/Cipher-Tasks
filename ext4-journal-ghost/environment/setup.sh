#!/usr/bin/env bash
set -euo pipefail

IMG=/mnt/evidence/staging_disk.img
SECRET_FILE=/root/.ground_truth_secret
BUILDER="${BUILDER:-/usr/local/bin/build_journal.py}"
POPULATE="${POPULATE:-/usr/local/bin/populate_host.sh}"
WORK=/tmp/staging_build

chmod 644 "$IMG" 2>/dev/null || true
rm -f "$IMG"
rm -rf "$WORK"
mkdir -p /mnt/evidence "$WORK"

MASK_HEX=$(python3 -c "import os; print(os.urandom(6).hex())")
export MASK_HEX

openssl genrsa 2048 2>/dev/null > "$WORK/original_key.pem"
ORIGINAL_BODY=$(sed -n '2,8p' "$WORK/original_key.pem")
echo "$ORIGINAL_BODY" > "$SECRET_FILE"
chmod 600 "$SECRET_FILE"
echo "$ORIGINAL_BODY" > "$WORK/original.txt"

openssl genrsa 2048 2>/dev/null > "$WORK/sanitized_key.pem"
SANITIZED_BODY=$(sed -n '2,8p' "$WORK/sanitized_key.pem")
echo "$SANITIZED_BODY" > "$WORK/sanitized.txt"
echo -n "$SANITIZED_BODY" | sha256sum | awk '{print $1}' > /root/.decoy_hash
chmod 600 /root/.decoy_hash

DECOY_FRAGMENT=$(python3 -c "
import base64, os
print('\n'.join(base64.b64encode(os.urandom(48)).decode() for _ in range(34)))
")
echo "$DECOY_FRAGMENT" > "$WORK/decoy.txt"

dd if=/dev/zero of="$IMG" bs=1M count=256 status=none
mkfs.ext4 -q \
  -b 4096 \
  -O ^metadata_csum,has_journal \
  -E lazy_itable_init=0,lazy_journal_init=0 \
  -J size=4 \
  -L "staging-vol" \
  "$IMG"

bash "$POPULATE" "$WORK/host"

MASK_JS=$(python3 -c "
import os
m = bytes.fromhex(os.environ['MASK_HEX'])
print(', '.join('0x%02x' % b for b in m))
")
mkdir -p "$WORK/host/opt/gitea/modules/keystore"
cat > "$WORK/host/opt/gitea/modules/keystore/mask.go" <<EOF
package keystore

// SSH public keys are obfuscated at rest before they are written to the key
// store, so a raw scrape of the disk never yields a usable key. The transform
// is a repeating byte mask applied across the whole record; applying it a
// second time restores the original bytes.
var StorageMask = []byte{$MASK_JS}

func ApplyMask(buf []byte) []byte {
	out := make([]byte, len(buf))
	for i := range buf {
		out[i] = buf[i] ^ StorageMask[i%len(StorageMask)]
	}
	return out
}
EOF

python3 - "$WORK/host" > "$WORK/load.cmds" <<'PYEOF'
import os, sys
host = sys.argv[1]
dirs, files = [], []
for root, ds, fs in os.walk(host):
    rel = os.path.relpath(root, host)
    if rel != ".":
        dirs.append("/" + rel)
    for f in fs:
        full = os.path.join(root, f)
        if os.path.islink(full):
            continue
        files.append(("/" + os.path.relpath(full, host), full))
for d in sorted(dirs):
    print(f"mkdir {d}")
for dst, src in sorted(files):
    print(f"write {src} {dst}")
PYEOF
debugfs -w -f "$WORK/load.cmds" "$IMG" >/dev/null 2>&1 || true

debugfs -w -R "write $WORK/sanitized.txt /home/git/.ssh/authorized_keys.bak" "$IMG" >/dev/null 2>&1 || true

debugfs -w -R "write $WORK/decoy.txt /home/git/id_rsa.bak" "$IMG" >/dev/null 2>&1 || true
DECOY_INODE=$(debugfs -R "stat /home/git/id_rsa.bak" "$IMG" 2>/dev/null \
  | grep -oP 'Inode: \K[0-9]+' | head -1)

debugfs -w -R "unlink /home/git/id_rsa.bak" "$IMG" 2>/dev/null || true

if [[ -n "${DECOY_INODE:-}" ]]; then
  debugfs -w -R "zap_block -f <${DECOY_INODE}> 0" "$IMG" 2>/dev/null || true
fi

python3 "$BUILDER" "$IMG" "$WORK/original.txt" "$WORK/sanitized.txt" "$WORK/_journal_probe.bin"

rm -rf "$WORK"
chmod 444 "$IMG"

echo "[setup] Disk image ready at $IMG"
