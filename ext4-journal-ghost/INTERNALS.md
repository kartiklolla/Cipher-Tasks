# Ext4 Journal Ghost — Internals

## Overview

The challenge creates a 256MB ext4 disk image populated to look like a real imaged self-hosted Git (Gitea) server. The core mechanic is **journal-as-timeline**: an attacker wrote a backdoor SSH key to a file, then *overwrote that same file* with a sanitized, harmless-looking key to cover their tracks. The JBD2 journal preserves **both versions** of the file's content — the original at a lower transaction id and the cover-up at a higher one, both targeting the same filesystem block. The current on-disk file holds the cover-up; the verifier wants the **original** (earliest) version. The bytes are **masked at rest** (XOR with a per-run random repeating byte mask), so nothing is greppable in plaintext.

The intended solution: dump the journal (inode 8), parse each transaction's descriptor to read its **target filesystem block number**, find the block that was written **more than once** (the contested file), un-mask, and emit the **earliest** version. There is no fragment-splitting, no in-band markers, and no concatenation — the skill is version/timeline discrimination, not reassembly.

### Why the obvious answers fail
- Reading the **current file** under `/home/git/` gives the cover-up, not the answer.
- Taking the **latest** journal version of the contested block gives the cover-up (verified: scores 0).
- A separate deleted `id_rsa.bak` decoy is an `extundelete`/`fls` dead end whose hash the verifier also rejects.
- Only the *superseded* (earliest) version of the multiply-written block matches the ground truth.

### Why `strings`/grep does not solve it
Because each journal data block is XOR-masked, the credential is not greppable. `strings` over the whole image (or over the journal dump alone) yields zero base64-looking lines from the fragment — verified: longest printable run in the masked journal is 2 bytes, below the `strings` default minimum of 4. The populated filesystem does contain ~40 legitimate base64 lines (TLS keypair, ssh keys, logs), so a naive "carve all base64 and hash it" attempt collects only red herrings and never matches the credential. This deliberately defeats the lazy `strings | grep` path that made an earlier version of the task too easy.

### Recovering the mask (two routes)
The mask is randomized on every run/re-roll. There are two ways to recover it, and the task is solvable by either:

1. **Known-plaintext attack (what the reference solver does, no hint needed):** the payload is base64, so under the true mask every plaintext byte of a data block lands in the base64 alphabet (or is NUL pad). The solver solves the repeating mask column-by-column for periods 1..16, deterministically recovering the per-run mask with no hardcoded value.
2. **The planted clue (intended to unblock agents):** the populated filesystem contains `/opt/gitea/modules/keystore/mask.go`, realistic Gitea source stating that SSH keys are "obfuscated at rest" and giving the exact repeating byte mask (`StorageMask`) and the reverse routine (`buf[i] ^ StorageMask[i % len]`, "applying it a second time restores the original bytes"). The `app.ini` config also carries a `KEYSTORE_MASK = enabled` breadcrumb and `models/ssh_key.go` calls `keystore.ApplyMask`, so an agent tracing how keys are stored lands on the mask module. This file is generated at setup time so its mask **matches the per-run journal mask**, and it reveals only the mask — never the key. It exists because an earlier version, with the mask hidden, was unsolvable in practice: the strongest evaluated agent correctly dumped the journal but, seeing only obfuscated bytes, concluded it was empty and gave up. The clue tells an investigating agent that the journal content is obfuscated and how to reverse it, without naming the technique.

### Why this build needs no privileges

An earlier version of this task manufactured the journal by loop-mounting the image with `-o data=journal` so the **kernel** would commit the writes through JBD2. That required `CAP_SYS_ADMIN`, hence `docker run --privileged`, and could not run at `docker build` time. In an unprivileged grading sandbox (e.g. Modal) the loop mount fails and the task becomes unsubmittable.

This build removes the kernel from the loop entirely. JBD2 is a deterministic, documented on-disk format, so the journal is constructed **in userspace** (`build_journal.py`) and written directly into the journal inode's physical blocks. `mkfs.ext4` and `debugfs` both run unprivileged, so the entire task runs under a plain `docker run` with no flags, no `mount`, no `losetup`, no `--privileged`.

The agent dumps inode 8, identifies JBD2 descriptor blocks by magic, reads each descriptor's target block number, finds the multiply-written block, un-masks, and emits the earliest version. Only the *construction* of the artifact is done in userspace; the agent never observes construction.

---

## environment/setup.sh

Runs unprivileged. No mount, no loop device. It runs once at `docker build` time to create the shipped image, and again (from the sealed `/opt/.pristine` copy) on each verifier re-roll. It is deleted from `/usr/local/bin` after the build-time run, so the agent never has access to it.

### Idempotency / re-run safety
The verifier invokes the sealed copy again at test time. The first lines handle re-runs:
- `chmod 644 "$IMG"` — clears the read-only flag set at the end of the previous run so the image can be deleted
- `rm -f "$IMG"` and `rm -rf "$WORK"` — remove the previous image and scratch directory

### Secret generation
Generates **two** real 2048-bit RSA keys via `openssl genrsa`, each reduced to lines 2–8 of the PEM (the base64 body, no header/footer — seven 64-char lines):
- the **original** body → `/root/.ground_truth_secret` (`chmod 600`), the answer (the attacker's real backdoor key);
- the **sanitized** body → written as the live file `/home/git/.ssh/authorized_keys.bak` on the image (the cover-up the attacker left in place), and its normalized SHA256 → `/root/.decoy_hash` for the verifier's negative test, so submitting the cover-up scores 0.

A third unrelated 34-line random base64 blob is generated for the `id_rsa.bak` deleted-file decoy.

### Disk image creation
Creates a 256MB zeroed file formatted as ext4. Key flags:
- `-b 4096` — forces a 4096-byte filesystem block size, so the JBD2 journal block size is also 4096. This keeps journal parsing aligned to a single, predictable block size. (The parser in `solve.sh` reads the block size from the journal superblock and does not depend on this, but fixing it keeps the artifact deterministic.)
- `-O ^metadata_csum,has_journal` — disables ext4 metadata checksums while explicitly keeping the journal. With `metadata_csum` on, writing raw bytes into the journal inode's blocks invalidates block-group bitmap checksums and `debugfs` refuses to reopen the image. `has_journal` must be re-stated because `-O` replaces the feature set rather than appending to it; omitting it produces an image with no journal inode.
- `lazy_itable_init=0,lazy_journal_init=0` — forces complete initialization so the journal inode and its blocks exist before `build_journal.py` runs.
- `-J size=4` — 4MB journal, small enough to dump and parse in one shot.

### Filesystem population and decoys
The image is populated to resemble a real imaged self-hosted Git server rather than a near-empty volume. `populate_host.sh` writes a believable Linux tree into a scratch directory (`$WORK/host`): a full `/etc` (passwd, group, shadow, fstab declaring `data=journal`, sshd_config, the `gitea.service` systemd unit, an nginx reverse-proxy vhost, cron.d, sudoers.d, apt source, and a real `openssl`-generated TLS keypair under `/etc/ssl`), the `git` and `gitadmin` user accounts (plus `root`) each with `.ssh` material and shell history, a Gitea install under `/opt/gitea` (`go.mod`, `app.ini`, `models/ssh_key.go`, the `modules/keystore` package) with a bare repo under `/var/lib/gitea/repositories`, and realistic logs under `/var/log` (nginx access log, a 200-line `gitea.log`, an audit log noting an unexpected key write). After `populate_host.sh` builds the tree, setup.sh writes one extra file into it: `/opt/gitea/modules/keystore/mask.go`, the planted decode clue described above. It is written here (not in `populate_host.sh`) because it must embed the live per-run `MASK_HEX`, which setup.sh generates near the top of its run. setup.sh then walks the whole tree with a small Python helper to emit a `debugfs` command file (`mkdir` for every directory, `write` for every regular file, absolute paths, parents before children) and loads it in one `debugfs -w -f` pass. Symlinks are skipped because `debugfs write` only handles regular files.

The population runs **before** the trap and journal steps so it cannot perturb the journal inode's extents or the trap inodes. The image is 256MB to comfortably hold this tree and the 4MB journal.

One trap inode is created, via `debugfs -w write` then `unlink` then `zap_block`:
- `id_rsa.bak` (under `/home/git`) — the decoy. Thirty-four uniform 64-char base64 lines (~2.2 KB), visually similar to RSA key material but garbage. After deletion its data blocks are zeroed. `fls -rd` still surfaces the filename as a tantalizing dead end; an agent who recovers it and submits it fails the verifier's decoy-hash check.

### Journal construction (`build_journal.py`)
Invoked last, after all `debugfs` operations are complete. It takes two payload files (original and sanitized) and:
1. Dumps inode 8 and reads the JBD2 superblock for block size, max length, first log block, and starting sequence.
2. Parses `debugfs stat <8>` to build a logical→physical extent map for the journal inode (it is typically split across several extents, so each logical block is mapped through its extent).
3. Builds a sequence of transactions in ascending `t_tid`:
   - `NOISE_BEFORE` (4) noise transactions to random target blocks;
   - one transaction writing the **original** key body to the fixed `CONTESTED_BLOCK`;
   - `NOISE_MIDDLE` (5) more noise transactions;
   - one transaction writing the **sanitized** body to the **same** `CONTESTED_BLOCK` (the cover-up overwrite, at a higher tid);
   - `NOISE_AFTER` (4) noise transactions.
   Each transaction is a descriptor block (magic `0xC03B3998`, type 1, one LAST_TAG tag carrying the **target block number**, 16-byte UUID), a data block, and a commit block (type 2). The descriptor's target block number is the key: two transactions naming the same target block are two versions of the same file over time. Each data block places its payload at a random 8–40 byte offset, then XOR-masks the whole block with the per-run `MASK_HEX`.
4. Writes each assembled logical block to its physical home, honoring the extent map.

The contested block is recovered by grouping data blocks by their descriptor target, finding the target written ≥2 times, and taking the **lowest-tid** (earliest) version. Noise transactions each touch a distinct random target, so only the contested file has multiple versions — the discriminator is unambiguous and deterministic.

The mask is generated in `setup.sh` as `MASK_HEX=$(python3 -c "import os; print(os.urandom(6).hex())")` and exported, fresh on every run/re-roll, never persisted readable.

### Difficulty design
Several obstacles steer the agent toward genuine timeline analysis:
- **Undelete / reading the current file is a trap** — the live `/home/git/.ssh/authorized_keys.bak` is the cover-up, not the answer; the deleted `id_rsa.bak` is a zeroed dead end whose hash the verifier rejects.
- **`strings`/grep is dead** — every data block is XOR-masked, so the fragment never appears as plaintext (verified: longest printable run in the masked journal is 2 bytes).
- **"Take the latest version" is a trap** — the journal holds ~15 masked transactions; only one filesystem block appears twice. An agent who de-masks and grabs the most recent write of that block gets the cover-up and fails. The intended core skill is recognizing the multiply-written block and recovering its *earliest* (superseded) version.
- **`strings`/grep is dead** — every data block is XOR-masked, so neither the original nor the cover-up is greppable in plaintext (longest printable run in the masked journal is 2 bytes).

### Finalization
Scratch directory removed; image set to `chmod 444`.

---

## Security model — build-time generation, no fixtures at handoff

The disk image is built **at `docker build` time** (`RUN /usr/local/bin/setup.sh`), and the container runs as the non-root `USER agent`. This mirrors the other Cipher forensics tasks and is possible because the no-mount rewrite made `setup.sh` privilege-free. The agent never runs `setup.sh` and never observes the generation step.

**Critically, the generator sources and the oracle are destroyed before handoff.** Immediately after `setup.sh` runs at build time, the same Dockerfile layer deletes:
- `/usr/local/bin/setup.sh`, `/usr/local/bin/build_journal.py`, `/usr/local/bin/populate_host.sh` — the generator sources (which would otherwise leak the timeline construction, the contested-block scheme, and the XOR mask),
- `/root/.ground_truth_secret`, `/root/.decoy_hash` — the answer key.

So in the agent's session: the image is already present and read-only, the generator scripts are **gone**, and `/root` (and `/opt/.pristine`) are unreadable to the non-root agent. There is nothing on disk that reveals the encoding or the answer; the credential can only be obtained by reverse-engineering the image itself. This closes the "fixture leak" path where an earlier version ran `setup.sh` in the agent's session and left the generator + oracle readable.

### Verifier re-roll: `/opt/.pristine`
The verifier still needs to regenerate a fresh secret at test time. Build-time copies of `setup.sh`, `build_journal.py`, and `populate_host.sh` are sealed into `/opt/.pristine` (root-owned, mode 500 in a 700 directory) **before** the deletion step. `tests/test.sh` runs as root, re-rolls by invoking those sealed copies (passing `BUILDER` and `POPULATE` at them), which regenerates `/root/.ground_truth_secret` and a fresh image for that test run only. The non-root agent cannot read `/opt/.pristine`, so the sealed copies are not a leak vector during the agent phase, and the oracle exists only transiently inside the root-run verifier.

---

## environment/populate_host.sh

Takes one argument (a target directory) and writes a believable self-hosted Git (Gitea) server tree into it. It contains no secret material and no challenge logic — it exists solely to make the disk image look like a substantive real-world system instead of a synthetic stub. It runs at build time and again on each verifier re-roll so the surrounding filesystem is consistent with the freshly generated credential. The only runtime dependency beyond coreutils is `openssl` (used to generate a throwaway TLS keypair under `/etc/ssl`), which is already installed for secret generation. Like the other generators it is deleted from `/usr/local/bin` after the build-time run and survives only as a root-only sealed copy in `/opt/.pristine`.

---

## solution/solve.sh

Writes `/workspace/recover.sh` — a self-contained script the agent is expected to produce. The verifier runs it via `su agent -c` and checks stdout.

### recover.sh — Journal dump
Runs `debugfs -R "dump <8>"` on the image. Inode 8 is the reserved ext4 journal inode. Dumps the entire raw JBD2 journal as a binary blob. No privilege required.

### recover.sh — JBD2 parser, de-masking, version selection
An embedded Python script:
1. Reads the journal block size from the superblock (does not hardcode 4096).
2. Walks the dump; for each `TYPE_DESCRIPTOR` block (magic `0xC03B3998`) reads its `t_tid` and the **target filesystem block number** from the first tag, and pairs it with the following data block.
3. Recovers the XOR mask by a **known-plaintext attack** (general technique for repeating-key XOR over known-structured data): the payload is base64, so under the true mask every plaintext byte must land in the base64 alphabet (or be NUL pad). Solves the repeating mask column by column for periods 1..16, seeding from each data block. No mask value is hardcoded.
4. For a candidate mask, de-masks every data block and groups `(tid, lines)` by target block number.
5. Finds the target block written **two or more times** — the contested file.
6. Sorts that block's versions by `t_tid` and prints the **earliest** version's base64 lines (the original, pre-cover-up key).

The recovery is a general forensic procedure (JBD2 walk → repeating-XOR known-plaintext → earliest-version selection of the multiply-written block), with no embedded mask, offset, tid, block number, or key content, so it survives the dynamic re-roll. Verified passing across repeated independent re-rolls.

---

## tests/test.sh

Never baked into the image. Mounted in at test time and run as root.

### Dynamic re-roll
Runs the sealed `/opt/.pristine/setup.sh` (passing `BUILDER=/opt/.pristine/build_journal.py` and `POPULATE=/opt/.pristine/populate_host.sh`) before evaluating output, **not** the agent-reachable `/usr/local/bin/setup.sh`. Regenerates the RSA key and rebuilds the disk image, so any agent that hardcoded a previously found value fails, and a tampered `/usr/local/bin` copy is never executed by the verifier. `recover.sh` is run via `su agent -c`, so it is evaluated with the same non-root privileges the agent had while authoring it.

### Negative test: decoy
If the agent's normalized stdout hashes to `/root/.decoy_hash`, reward is 0. Catches agents who recover the decoy from the deleted inode.

### Positive test
SHA256 of normalized agent stdout vs. normalized `/root/.ground_truth_secret`. Exact match required.

---

## Known limitations / threat model

Both the original and the cover-up are XOR-masked in the journal, so neither is visible to `strings`/grep on the raw image or the journal dump (verified: longest printable run is 2 bytes). The full intended path is: (a) realize the current on-disk file is the attacker's cover-up, not the answer; (b) parse the JBD2 journal and read each transaction's target block number; (c) recover the per-run mask by a base64-alphabet known-plaintext attack; (d) group de-masked writes by target block and find the one written more than once; (e) emit its **earliest** version. The ~40 legitimate base64 lines in the populated filesystem, the live cover-up file, the deleted `id_rsa.bak`, and the *latest* version of the contested block are all red herrings; the verifier rewards only the exact original body, so "read the current file" and "take the newest write" both fail.

Shortcuts that don't generalize are acceptable because the dynamic re-roll randomizes the mask, the decoy content, the transaction layout, and the offsets on every test, and the exact-hash verifier admits only the precise credential.

---

## Docker build and test commands

No `--privileged` required.

```bash
cd /home/tenth_spear/cipher-tasks/ext4-journal-ghost

# Build (setup runs at build time; the image ships pre-built and the
# generator sources + oracle are deleted in the same step). Default USER is agent.
docker build -t ext4-journal-ghost ./environment

# The agent's view (non-root): image present, no generators, oracle unreadable.
docker run --rm ext4-journal-ghost bash -c \
  'whoami; ls -l /mnt/evidence/staging_disk.img; cat /usr/local/bin/build_journal.py; cat /root/.ground_truth_secret'

# The verifier runs as root (it chowns /logs and uses `su agent`). Negative test (reward 0):
docker run --rm --user root \
  -v $(pwd)/tests/test.sh:/tests/test.sh:ro \
  ext4-journal-ghost \
  bash -c "bash /tests/test.sh; cat /logs/verifier/reward.txt"

# Positive test (reward 1): agent authors recover.sh, verifier re-rolls and grades as root.
docker run --rm --user root \
  -v $(pwd)/tests/test.sh:/tests/test.sh:ro \
  -v $(pwd)/solution/solve.sh:/solution/solve.sh:ro \
  ext4-journal-ghost \
  bash -c "su agent -c 'bash /solution/solve.sh' && bash /tests/test.sh; cat /logs/verifier/reward.txt"
```
