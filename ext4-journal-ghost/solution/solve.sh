#!/usr/bin/env bash
set -euo pipefail

cat > /workspace/recover.sh << 'RECOVEREOF'
#!/usr/bin/env bash
set -euo pipefail

IMG=/mnt/evidence/staging_disk.img
JOURNAL_DUMP=/tmp/journal_raw.bin
PARSER=/tmp/journal_parser.py

debugfs -R "dump <8> $JOURNAL_DUMP" "$IMG" 2>/dev/null

cat > "$PARSER" << 'PYEOF'
#!/usr/bin/env python3
import struct
import sys
import re
from collections import defaultdict

JOURNAL_FILE    = sys.argv[1]
JBD2_MAGIC      = 0xC03B3998
TYPE_DESCRIPTOR = 1
B64 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n")


def journal_block_size(path):
    with open(path, "rb") as f:
        sb = f.read(64)
    magic, btype = struct.unpack(">II", sb[:8])
    if magic != JBD2_MAGIC or btype != 4:
        return 4096
    return struct.unpack(">I", sb[12:16])[0]


BLOCK_SIZE = journal_block_size(JOURNAL_FILE)


def read_blocks(path):
    with open(path, "rb") as f:
        data = f.read()
    return [data[i:i+BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]


def descriptor_target(block):
    target, _flags = struct.unpack(">II", block[12:20])
    return target


def collect_writes(blocks):
    writes = []
    i = 0
    while i < len(blocks):
        block = blocks[i]
        if len(block) >= 20 and struct.unpack(">II", block[:8]) == (JBD2_MAGIC, TYPE_DESCRIPTOR):
            tid = struct.unpack(">III", block[:12])[2]
            target = descriptor_target(block)
            if i + 1 < len(blocks):
                writes.append((tid, target, blocks[i + 1]))
            i += 2
        else:
            i += 1
    return writes


def candidate_masks(block, length):
    columns = []
    for col in range(length):
        keys = [k for k in range(256)
                if all((block[p] ^ k) == 0 or (block[p] ^ k) in B64
                       for p in range(col, len(block), length))]
        if not keys:
            return
        columns.append(keys)

    def build(prefix, rest):
        if not rest:
            yield bytes(prefix)
            return
        for k in rest[0][:2]:
            yield from build(prefix + [k], rest[1:])
    yield from build([], columns)


def unmask_text(block, mask):
    plain = bytes(block[i] ^ mask[i % len(mask)] for i in range(len(block)))
    text = plain.replace(b'\x00', b'').decode("ascii", errors="ignore")
    return [l.strip() for l in text.splitlines() if l.strip()]


def is_key_body(lines):
    return bool(lines) and all(re.fullmatch(r'[A-Za-z0-9+/=]{20,}', l) for l in lines)


def main():
    blocks = read_blocks(JOURNAL_FILE)
    writes = collect_writes(blocks)
    if not writes:
        sys.exit(1)

    for length in range(1, 17):
        for seed_tid, _t, seed_block in writes:
            for mask in candidate_masks(seed_block, length):
                by_target = defaultdict(list)
                ok = True
                for tid, target, data in writes:
                    lines = unmask_text(data, mask)
                    if not is_key_body(lines) and not lines:
                        continue
                    by_target[target].append((tid, lines))

                contested = [t for t, versions in by_target.items() if len(versions) >= 2]
                for target in contested:
                    versions = sorted(by_target[target])
                    earliest = versions[0][1]
                    if is_key_body(earliest):
                        print("\n".join(earliest))
                        return

    sys.exit(1)


if __name__ == "__main__":
    main()
PYEOF

python3 "$PARSER" "$JOURNAL_DUMP"
RECOVEREOF

chmod +x /workspace/recover.sh
