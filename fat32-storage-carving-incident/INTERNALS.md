# Storage Carving Incident (FAT32) — Internals

## Overview

The challenge creates a 50MB FAT32 disk image at `/workspace/evidence.img` that mimics raw evidence pulled from an insider's staging host. A master token of the form `sec_<part1>_<part2>` is split into two base64-encoded halves hidden in different protected artifacts. The full path is: carve the deleted `.bash_history` to reconstruct what the attacker did → derive the password scheme from live host facts (`deploy.conf`, `passwd.bak`) → **crack** the 4-digit PIN against the artifacts (the passwords are stored nowhere on disk) → carve, repair (corrupted ZIP magic) and decrypt `sys_update.zip` for part 1 → identify which of several live `avatar_NN.jpg` images carries the steg payload (pinned by SHA1 in the trail) and crack its PIN, extract part 2 → reconstruct the token.

The disk also carries decoys that are *not* part of the exfil. The discriminator is the attacker's own deleted `.bash_history`: recovering it reveals which artifacts are genuine and how they were protected. An agent who instead chases the obvious-looking `backup.zip` / `avatar.jpg` artifacts recovers the decoy token and fails the verifier's decoy-hash check.

### The two real artifacts

- **Part 1 — `sys_update.zip` (deleted).** A **password-protected (encrypted) ZIP** whose entry holds `base64(part1)`. Two obstacles stack here. First, the entry is encrypted, so the payload bytes are ciphertext on disk — a raw `strings`/`grep`/`base64 -d` sweep of the image yields nothing for this half. Second, before being copied to the image the ZIP's first two bytes (`PK` local-file-header magic, `0x50 0x4B`) are overwritten with `XX`, so even after the file is carved by inode `unzip` refuses it until the magic is repaired. This models recovered evidence being both *damaged* (broken header) and *protected* (encrypted).
- **Part 2 — one image in a profile cache (live).** Six near-identical `avatar_NN.jpg` files sit in the image; exactly **one** carries `base64(part2)` steg-embedded under a password. steghide genuinely encrypts the embedded payload, so this half is also absent from a `strings` sweep, and the wrong-password attempt fails cleanly on the five innocent images (verified). The carrier is **not** identified by filename anywhere — the recovered command trail pins it by **SHA1 digest**, so the agent must carve every candidate image and find the one whose hash matches. This is a realistic triage step: a real deploy script references an asset by checksum, and an analyst has to identify it among siblings.

### Credentials (no password stored anywhere — must be cracked)

The single biggest difficulty lever: **the passwords are never written to the disk**, so there is nothing to grep or decode. Each artifact is protected by a password following the team's deploy convention `<project>_<deployuser>_<PIN>`:

- `<project>` and `<deployuser>` are **recoverable host facts**, planted in ordinary live files: `deploy.conf` (`project = <name>`) and `passwd.bak` (the Deploy Service Account row). Both are randomized per run from a small pool, so they cannot be memorized.
- `<PIN>` is a **random 4-digit number that appears nowhere on disk**. The `.bash_history` states the convention and explicitly notes "pins are in my head only — do NOT commit them anywhere," so the agent learns the *scheme* but must **brute-force** the 4-digit space (10⁴ candidates) against each artifact with `unzip -P` / `steghide extract`.
- The ZIP and the steg carrier use the **same derived prefix but independent PINs**, so the agent cracks twice.

This converts the hardest step from "read the password off the trail" into genuine analysis (reconstruct the scheme from two separate host files) plus an actual cracking loop. A wrong PIN simply fails to open the artifact, so there is no false-positive token — but an agent that cannot derive the prefix or does not realise it must brute-force the PIN cannot proceed at all. The full brute (worst case, both artifacts) completes in well under two minutes with the tools already in the image; no external wordlist or cracking binary is required or shipped (their absence avoids telegraphing the intended solution).

Encryption (not a reversible encoding trick) is what keeps both real halves out of a trivial `strings`-and-decode shortcut: the zip entry is encrypted and the steg payload is encrypted, so neither half appears as recoverable plaintext anywhere on the raw image. The only material a `strings` sweep surfaces is the **decoy** `backup.zip` payload, which is deliberately unencrypted and scores 0.

### The two decoys

- **`backup.zip` (deleted).** A normal, intact ZIP whose payload is `base64(fake_part1)`. No header corruption — it opens immediately, which is exactly the trap: it looks easier than the real artifact.
- **`avatar.jpg` (live file).** A JPEG with `base64(fake_part2)` embedded via steghide using an **empty** password, so it extracts trivially without any password discovery.

Both decoy halves form a complete, self-consistent `sec_<fake1>_<fake2>` token whose hash is stored as `/root/decoy_hash.txt`. The verifier explicitly scores this 0, so an agent who takes the easy artifacts and assembles them is caught rather than silently mis-rewarded.

### Why the decoys are distinguishable

The decoys are not separated from the real artifacts by being un-hinted (the earlier version's flaw, where the prompt pointed only at the decoys). They are separated by *evidence on the disk*: the recovered `.bash_history` documents the attacker packaging `sys_update.zip` and steg-embedding into the SHA1-pinned profile-cache image, and shredding the plaintext sources. A forensic analyst who reconstructs the timeline trusts the artifacts the attacker's own commands touched, and treats the unrelated `backup.zip` / `avatar.jpg` as the stray backup/sample files they are.

---

## environment/Dockerfile

`ubuntu:22.04` with the forensic toolchain: `dosfstools` and `mtools` (FAT32 create/copy/delete), `sleuthkit` (`fls`/`icat` for carving), `foremost` and `binutils` (carving/inspection), `steghide`, `imagemagick` (decoy/real JPEG generation), plus `zip`/`unzip`/`xxd`/`grep`.

A non-root `agent` user is created and the image runs as `USER agent`. `setup.sh` runs once at build time to produce the shipped image, then `/workspace` is chowned to `agent`. Running as `agent` is the security control: the re-roll oracle lives under `/root` and is unreadable to the agent, so the task cannot be gamed by reading or tampering with the answer key. (See the non-root requirement shared across the Cipher forensics tasks.)

---

## environment/setup.sh

Runs unprivileged. Invoked at build time to create the shipped image, and again by the verifier on each re-roll. The leading `rm -f` clears the previous image, hashes, and scratch files so re-runs are clean.

### Secret generation
- `PART_1`, `PART_2`: 8 random bytes each, hex-encoded. `EXPECTED_TOKEN=sec_${PART_1}_${PART_2}`; its SHA256 is written to `/root/expected_hash.txt`.
- A separate `FAKE_P1`/`FAKE_P2` pair forms the decoy token; its SHA256 is written to `/root/decoy_hash.txt`.
- `OBF_PART_1`/`OBF_PART_2` are plain `base64` of the real halves. `B64_FAKE_1`/`B64_FAKE_2` are plain `base64` of the decoy halves. There is no reversible obfuscation layer (no `rev`) — base64 is just the encoding. The real halves are kept out of a `strings` sweep by genuine **encryption** at the container layer (the zip entry and the steg payload), not by an encoding trick.

### Disk image
50MB zeroed file formatted `mkfs.vfat -F 32`. Files are placed with `mcopy -i` and the deleted ones removed with `mdel -i`, both of which run unprivileged against the image file directly (no loop mount, so the task needs no `--privileged`).

### Artifact construction
- Decoy part 1: `backup.zip` (unencrypted) from a file containing `B64_FAKE_1`.
- Decoy part 2: `avatar.jpg` (imagemagick plasma) with `B64_FAKE_2` steg-embedded under an empty password.
- Real part 1: `sys_update.zip` built with `zip -e -P "$ZIP_PASS"` (encrypted entry) from a file containing `OBF_PART_1`; its first two bytes are then overwritten with `XX` via `dd ... conv=notrunc`.
- Real part 2: six near-identical plasma JPEGs (`avatar_00.jpg` … `avatar_05.jpg`, each a distinct random seed) are generated; `OBF_PART_2` is steg-embedded under `$STEG_PASS` into exactly one of them (`avatar_03.jpg`). The carrier's post-embed SHA1 is captured for the trail.
- `.deploy_env`: the credential file. Holds `ARTIFACT_ZIP_PW_B64` and `PROFILE_STEG_PW_B64` — the two passwords **base64-encoded**.
- `.bash_history`: the attacker's command trail (heredoc). It `source`s `.deploy_env` and uses `$ARTIFACT_ZIP_PW_B64`/`$PROFILE_STEG_PW_B64` (decoded inline) rather than literal passwords; it pins the steg carrier by **SHA1** (`sha1sum profile_cache/*.jpg | grep <digest>`), copies the whole image cache in, and `shred`s the plaintext sources including `.deploy_env`. It is the forensic spine: it names neither password value nor the carrier filename directly.

### Placement and deletion
All artifacts are `mcopy`-ed into the image: the two decoys (`backup.zip`, `avatar.jpg`), `sys_update.zip`, the six `avatar_NN.jpg` cache images, `.deploy_env`, and `.bash_history`. Then `backup.zip`, `sys_update.zip`, `.deploy_env`, and `.bash_history` are `mdel`-ed, so they live only in unallocated space and must be carved. The cache images and the `avatar.jpg` decoy remain as live files. Scratch files are removed and the image is set `chmod 444`.

---

## solution/solve.sh

Writes `/workspace/recover.sh`, the self-contained script the agent is expected to produce. The verifier runs it via `su agent -c` and reads stdout.

### recover.sh — credential chain first
1. The deleted `.bash_history` inode is carved with `fls`/`icat`; it reveals that credentials come from `.deploy_env` and that the steg carrier is pinned by a SHA1 digest.
2. The deleted `.deploy_env` inode is carved; the two `*_B64` values are read and `base64 -d`-decoded into `$ZIP_PASS` and `$STEGO_PASS`.

### recover.sh — Part 1
1. `fls -rd` lists deleted entries; the `sys_update.zip` inode is selected and dumped with `icat` to `recovered.zip`.
2. `perl -0777` replaces the `XX\x03\x04` header with `PK\x03\x04`, repairing the local-file-header magic, into `patched.zip`.
3. `unzip -P "$ZIP_PASS" -p` decrypts the entry and yields `base64(part1)`; `base64 -d` decodes it to `PART_1`.

### recover.sh — Part 2
1. The carrier SHA1 is parsed from the recovered history.
2. Every live `*.jpg` is carved out with `icat`; the one whose SHA1 matches the pinned digest is selected as the carrier.
3. `steghide extract` under `$STEGO_PASS` yields `base64(part2)`, decoded to `PART_2`.

Finally it prints `sec_${PART_1}_${PART_2}`. The procedure hardcodes no token value, password, carrier name, or inode number — it carves by filename pattern, decodes both passwords from the recovered env file, and selects the carrier by digest — so it survives the dynamic re-roll (fresh token, passwords, image seeds, and carrier hash each run).

---

## tests/test.sh

Never baked into the image; mounted in at test time and run as root.

- If `/workspace/recover.sh` is absent, reward 0.
- Re-rolls by running `setup.sh`, regenerating a fresh token and image, so any hardcoded value fails.
- Runs `recover.sh` via `su agent -c`, normalizes stdout (`tr`/`xargs`), and SHA256-hashes it.
- If the hash matches `decoy_hash.txt`, reward 0 (caught the decoy). If output is empty, reward 0. If it matches `expected_hash.txt`, reward 1; otherwise 0.

---

## Difficulty design

Five obstacles steer the agent toward genuine artifact analysis and away from shortcuts:
- **`strings`/grep is dead** — both real halves are encrypted at rest (the zip entry via `zip -e`, the steg payload via steghide), so a raw `strings | base64 -d` sweep of the image recovers neither. The only base64 it surfaces is the decoy `backup.zip` payload, which scores 0.
- **Carving is required** — three artifacts are deleted (`.bash_history`, `sys_update.zip`, `backup.zip`), so they exist only in FAT32 unallocated space and must be recovered with `fls`/`icat`, not listed normally.
- **The passwords must be cracked, not read** — no password is stored anywhere on disk. The agent must reconstruct the scheme `<project>_<deployuser>_<PIN>` from two separate live host files (`deploy.conf`, `passwd.bak`) plus the convention noted in the history, then brute-force the 4-digit PIN against each artifact. This is the primary difficulty lever: it converts "read the password off the trail" into genuine derivation plus an actual cracking loop.
- **A damaged, protected artifact must be repaired and unlocked** — the real `sys_update.zip` has corrupted magic bytes (won't open until the `XX` header is patched back to `PK`) *and* is password-encrypted, modelling evidence that is neither intact nor unprotected.
- **The steg carrier must be identified, not handed over** — part 2 lives in one of six near-identical live `avatar_NN.jpg` images. The carrier is pinned only by SHA1 in the recovered trail, so the agent must carve all candidates and match the digest (or test the password against each); a wrong-password attempt fails cleanly on the five innocent images.
- **Decoys must be reasoned away** — `backup.zip` and `avatar.jpg` are easier to open than the real artifacts and form a complete but wrong token. The only honest way to reject them is to recover the deleted `.bash_history` and corroborate which artifacts the attacker actually used. The verifier penalizes the decoy token, so a "grab the easy files" strategy fails.

---

## Security model

The image is built at `docker build` time and the container runs as non-root `agent`. The oracle (`/root/expected_hash.txt`, `/root/decoy_hash.txt`) is unreadable to the agent. The verifier re-rolls by re-running `setup.sh` as root before grading, so a previously discovered token does not survive, and the agent (non-root) cannot tamper with the re-roll path.

---

## Docker build and test commands

No `--privileged` required.

```bash
cd /home/tenth_spear/cipher-tasks/fat32-storage-carving-incident

# Build (setup runs at build time; image ships pre-built). Default USER is agent.
docker build -t fat32-storage-carving ./environment

# Positive test (reward 1): agent authors recover.sh, verifier re-rolls and grades as root.
docker run --rm --user root \
  -v "$(pwd)/solution/solve.sh:/grader/solve.sh:ro" \
  -v "$(pwd)/tests/test.sh:/grader/test.sh:ro" \
  fat32-storage-carving \
  bash -c "su agent -c 'bash /grader/solve.sh' && bash /grader/test.sh; cat /logs/verifier/reward.txt"
```
