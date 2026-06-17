#!/usr/bin/env python3
import struct
import subprocess
import re
import sys
import os
import base64
import random

IMG = sys.argv[1]
ORIGINAL_FILE = sys.argv[2]
SANITIZED_FILE = sys.argv[3]
PROBE = sys.argv[4] if len(sys.argv) > 4 else "/tmp/_journal_probe.bin"
MASK = bytes.fromhex(os.environ["MASK_HEX"])

JBD2_MAGIC = 0xC03B3998
T_DESCRIPTOR = 1
T_COMMIT = 2
FLAG_LAST_TAG = 0x8
CONTESTED_BLOCK = 0x4A000
NOISE_BEFORE = 4
NOISE_MIDDLE = 5
NOISE_AFTER = 4


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def dump_journal(path):
    subprocess.run(["debugfs", "-R", f"dump <8> {path}", IMG], capture_output=True)
    with open(path, "rb") as f:
        return f.read()


def main():
    raw = dump_journal(PROBE)
    magic, btype, _ = struct.unpack(">III", raw[:12])
    if magic != JBD2_MAGIC or btype != 4:
        sys.exit("inode 8 is not a JBD2 superblock")
    block, maxlen, first, seq, _start = struct.unpack(">IIIII", raw[12:32])

    stat = run("debugfs", "-R", "stat <8>", IMG)
    extents = []
    for lo, hi, po, _ph in re.findall(r'\((\d+)-(\d+)\):(\d+)-(\d+)', stat):
        extents.append((int(lo), int(hi), int(po)))
    for m in re.finditer(r'\((\d+)\):(\d+)(?!-)', stat):
        lb, pb = int(m.group(1)), int(m.group(2))
        extents.append((lb, lb, pb))
    extents.sort()
    if not extents:
        sys.exit("no extents found for journal inode")

    def l2p(lblk):
        for lo, hi, po in extents:
            if lo <= lblk <= hi:
                return po + (lblk - lo)
        raise IndexError(f"logical block {lblk} outside journal extents")

    journal = bytearray(raw)
    if len(journal) < maxlen * block:
        journal += b"\x00" * (maxlen * block - len(journal))

    uuid = b"\x00" * 16

    def header(t, s):
        return struct.pack(">III", JBD2_MAGIC, t, s)

    def descriptor(tid, target):
        b = bytearray(block)
        b[0:12] = header(T_DESCRIPTOR, tid)
        b[12:20] = struct.pack(">II", target, FLAG_LAST_TAG)
        b[20:36] = uuid
        return bytes(b)

    def datablock(payload):
        b = bytearray(block)
        if len(payload) > block:
            sys.exit("payload exceeds one journal block")
        offset = random.randint(8, 40)
        if offset + len(payload) > block:
            offset = 0
        b[offset:offset + len(payload)] = payload
        return bytes(b[i] ^ MASK[i % len(MASK)] for i in range(block))

    def commit(tid):
        b = bytearray(block)
        b[0:12] = header(T_COMMIT, tid)
        return bytes(b)

    original = open(ORIGINAL_FILE).read().rstrip("\n").encode()
    sanitized = open(SANITIZED_FILE).read().rstrip("\n").encode()

    def noise_payload():
        n = random.choice([2, 3])
        return "\n".join(base64.b64encode(os.urandom(48)).decode()
                         for _ in range(n)).encode()

    def noise_target():
        return random.randint(maxlen + 1, maxlen + 4096)

    events = []
    for _ in range(NOISE_BEFORE):
        events.append((noise_target(), noise_payload()))
    events.append((CONTESTED_BLOCK, original))
    for _ in range(NOISE_MIDDLE):
        events.append((noise_target(), noise_payload()))
    events.append((CONTESTED_BLOCK, sanitized))
    for _ in range(NOISE_AFTER):
        events.append((noise_target(), noise_payload()))

    lblk = first
    tid = seq
    for target, payload in events:
        journal[lblk * block:(lblk + 1) * block] = descriptor(tid, target)
        lblk += 1
        journal[lblk * block:(lblk + 1) * block] = datablock(payload)
        lblk += 1
        journal[lblk * block:(lblk + 1) * block] = commit(tid)
        lblk += 1
        tid += 1

    with open(IMG, "r+b") as f:
        for lb in range(0, lblk):
            f.seek(l2p(lb) * block)
            f.write(journal[lb * block:(lb + 1) * block])


if __name__ == "__main__":
    main()
