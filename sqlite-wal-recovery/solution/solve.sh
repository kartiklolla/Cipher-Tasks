#!/usr/bin/env bash
set -euo pipefail

cat > /workspace/recover.sh << 'RECOVER_EOF'
#!/usr/bin/env bash
set -euo pipefail

WAL=/mnt/evidence/opt/deploy-agent/data/pipeline_cache.dat
CONF=/mnt/evidence/etc/deploy-agent/agent.conf

python3 - "$WAL" "$CONF" << 'PYEOF'
import sys, struct, re, hashlib, subprocess

WAL_MAGIC_LE = 0x377f0682
WAL_MAGIC_BE = 0x377f0683
FRAME_HDR    = 24
FILE_HDR     = 32

wal_path  = sys.argv[1]
conf_path = sys.argv[2]

conf = open(conf_path).read()
env_m = re.search(r'environment\s*=\s*(\S+)', conf)
reg_m = re.search(r'region\s*=\s*(\S+)', conf)
iv_m  = re.search(r'instance_id\s*=\s*([0-9a-f]{32})', conf)
if not (env_m and reg_m and iv_m):
    sys.exit(1)

key_material = f"{env_m.group(1)}-{reg_m.group(1)}"
aes_key = hashlib.sha256(key_material.encode()).hexdigest()[:32]
iv_hex  = iv_m.group(1)

def decrypt_fragment(enc_hex):
    ct = bytes.fromhex(enc_hex)
    result = subprocess.run(
        ["openssl", "enc", "-d", "-aes-128-cbc",
         "-K", aes_key, "-iv", iv_hex, "-nosalt"],
        input=ct, capture_output=True
    )
    return result.stdout.decode().strip()

raw = open(wal_path, "rb").read()
magic = struct.unpack_from(">I", raw, 0)[0]
if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
    sys.exit(1)

page_size = struct.unpack_from(">I", raw, 8)[0]
if page_size == 1:
    page_size = 65536

offset = FILE_HDR
frames = []
while offset + FRAME_HDR + page_size <= len(raw):
    pgno, db_size = struct.unpack_from(">II", raw, offset)
    page_data = raw[offset + FRAME_HDR : offset + FRAME_HDR + page_size]
    frames.append((pgno, db_size > 0, page_data))
    offset += FRAME_HDR + page_size

def read_varint(page, pos):
    val = 0
    for i in range(9):
        if pos + i >= len(page):
            return val, pos + i
        b = page[pos + i]
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            return val, pos + i + 1
    return val, pos + 9

def serial_len(st):
    if st <= 9:
        return [0,1,2,3,4,6,8,8,0,0][st]
    if st >= 12 and st % 2 == 0:
        return (st - 12) // 2
    if st >= 13 and st % 2 == 1:
        return (st - 13) // 2
    return 0

def is_text(st):
    return st >= 13 and st % 2 == 1

def extract_rows(page):
    rows = []
    if len(page) < 8:
        return rows
    ptype = page[0]
    if ptype not in (0x05, 0x0D):
        return rows
    cell_count = struct.unpack_from(">H", page, 3)[0]
    arr_off = 8 if ptype == 0x0D else 12
    for i in range(cell_count):
        ptr_off = arr_off + i * 2
        if ptr_off + 2 > len(page):
            break
        cell_off = struct.unpack_from(">H", page, ptr_off)[0]
        if cell_off == 0 or cell_off >= len(page):
            continue
        try:
            pos = cell_off
            if ptype == 0x0D:
                _, pos = read_varint(page, pos)
            _, pos = read_varint(page, pos)
            hdr_start = pos
            hdr_len, pos = read_varint(page, hdr_start)
            serial_types = []
            hdr_end = hdr_start + hdr_len
            while pos < hdr_end:
                st, pos = read_varint(page, pos)
                serial_types.append(st)
            data_pos = hdr_end
            row = []
            for st in serial_types:
                flen = serial_len(st)
                if is_text(st) and flen > 0:
                    try:
                        row.append(page[data_pos:data_pos+flen].decode("utf-8", errors="replace"))
                    except Exception:
                        row.append(None)
                else:
                    row.append(None)
                data_pos += flen
            rows.append(row)
        except Exception:
            continue
    return rows

FRAG_KEY = re.compile(r'^cfg_delta_([012])$')
ENC_HEX  = re.compile(r'^[0-9a-f]{32,}$')

fragments = {}

for pgno, is_commit, page_data in frames:
    for row in extract_rows(page_data):
        if len(row) < 3:
            continue
        key_col = row[1] or ""
        val_col = row[2] or ""
        m = FRAG_KEY.match(key_col)
        if m and ENC_HEX.match(val_col):
            frag_num = int(m.group(1))
            fragments[frag_num] = val_col

if len(fragments) == 3:
    tok_0 = decrypt_fragment(fragments[0])
    tok_1 = decrypt_fragment(fragments[1])
    tok_2 = decrypt_fragment(fragments[2])
    print(f"cred_{tok_0}{tok_1}{tok_2}")

PYEOF
RECOVER_EOF

chmod +x /workspace/recover.sh
