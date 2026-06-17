# The WAL Witness — Internals

## Overview

The challenge leaves a SQLite Write-Ahead Log (WAL) file as the only artifact on disk. The main `.db` file is deleted. Standard tooling (`sqlite3 app.db-wal`) refuses to open a WAL without its companion database. The agent must parse the raw WAL binary format to extract committed page data and reassemble a fragmented credential.

No mount or elevated privileges are required. Everything runs in an unprivileged container. Setup runs at Docker build time; `test.sh` re-runs setup to regenerate the secret (dynamic re-roll).

---

## environment/setup.sh

### Secret generation
Two independent secrets are generated:
- **Real credential**: `cred_<hex_a>:<hex_b>:<hex_c>` — three 24-char hex tokens joined with colons, written to `/root/.ground_truth_secret`
- **Decoy credential**: same format, written to a temp var; only its SHA256 hash is stored at `/root/.decoy_hash`

The agent user cannot read `/root/`, so neither the secret nor the decoy hash is directly accessible.

### WAL population via Python sqlite3
A real SQLite database is created at `/mnt/evidence/app.db` with `PRAGMA journal_mode=WAL` and `PRAGMA wal_autocheckpoint=0`. WAL mode routes all writes to `app.db-wal`. Disabling autocheckpoint prevents SQLite from merging the WAL back into the main db between transactions.

Two tables are created: `deploy_config` (key/value store) and `session_log` (audit trail). This provides realistic noise.

**Transaction ordering:**
1. Schema creation — committed to WAL
2. **Decoy transaction**: inserts the full decoy credential as a single `deploy_config` row, commits. This lands in early WAL frames.
3. **Fragment 1–3 transactions**: each inserts one `ssh_key_fragment_N` row to `deploy_config` and one row to `session_log`, then commits.

**Why `os._exit(0)` instead of `con.close()`:**
Python's `sqlite3` module runs a final `wal_checkpoint(PASSIVE)` during `connection.close()`, which merges all WAL frames back to the main db file — leaving the WAL empty. `os._exit(0)` terminates the process immediately without running Python cleanup, so the WAL frames stay unmerged. This is the only reliable way to leave a populated WAL file using the Python sqlite3 module.

### Cleanup and artifact
After the Python process exits, `app.db` and `app.db-shm` are deleted. The WAL is renamed from `app.db-wal` to `pipeline_cache.dat` and sits at `opt/deploy-agent/data/pipeline_cache.dat` — the extension no longer identifies the format. The agent must identify it from binary magic bytes (`0x377f0682`), not its name or location.

The evidence directory is structured as a realistic partial server image:
```
/mnt/evidence/
  etc/deploy-agent/agent.conf          — app config
  home/deploy/.config/credentials      — AWS creds (noise, not the target)
  opt/deploy-agent/data/pipeline_cache.dat  — the WAL artifact
  opt/deploy-agent/run/agent.pid.bak   — binary PID file
  var/lib/deploy-agent/metrics.bin     — binary metrics with fake header
  var/log/deploy-agent/agent.log       — realistic structured log
  var/log/nginx/access.log             — nginx access log
  var/log/nginx/access.log.1           — rotated log
```
The agent must explore the filesystem, identify which file is a WAL, and parse it — rather than finding a single obvious artifact at the root of the evidence directory.

### Why the decoy is written first
The decoy has lower WAL frame numbers than the real fragments. An agent that scans for the first `cred_*` pattern in the WAL will return the decoy and fail the hash check. The real credential requires identifying the `cfg_delta_0/1/2` keys and assembling them in order.

### Why fragment keys are named `cfg_delta_0/1/2`
Generic config-style names give no hint that they are credential fragments. An agent that greps for "key", "fragment", "ssh", or "secret" finds nothing useful and must read all rows to understand the data model.

### Encryption of fragment values
Each `cfg_delta_*` value is AES-128-CBC encrypted before being stored in the database. The decoy (`backup_credential`) is stored in plaintext — an agent that does a raw SELECT or WAL scan and returns the first readable `cred_*` value gets the decoy.

**Key derivation:** `SHA256("staging-us-east-1")[:32]` — derived from the `environment` and `region` fields in `etc/deploy-agent/agent.conf`. The agent must read the config file and construct the key material.

**IV:** generated randomly per `setup.sh` run and stored as `instance_id` in `agent.conf` as a 32-char hex string. The agent must parse this field to perform decryption.

**Encryption:** `openssl enc -aes-128-cbc -K <key> -iv <instance_id> -nosalt`. Output is hex-encoded and stored as the column value. Each encrypted fragment decrypts to the original 12-byte (24-char hex) token.

---

## solution/solve.sh

Writes `/workspace/recover.sh` — the script the agent is expected to produce. The verifier runs it via `su agent -c` and checks stdout.

### recover.sh — WAL binary parser (embedded Python)

**WAL file header (32 bytes, always big-endian):**
- Offset 0: magic — `0x377f0682` (native/little-endian checksums) or `0x377f0683` (big-endian checksums). Both are valid; the parser accepts either. All header fields are big-endian regardless of the magic value.
- Offset 8: page size in bytes (1 means 65536 per SQLite spec)

**Frame layout** (repeating after header):
- 24-byte frame header: `pgno` (4), `db_size_after_commit` (4), `salt1` (4), `salt2` (4), `checksum1` (4), `checksum2` (4) — all big-endian
- Followed by `page_size` bytes of raw page data
- `db_size_after_commit > 0` marks a commit frame

**Page parsing:**
SQLite b-tree leaf pages (type `0x0D`) have an 8-byte page header. Each cell in the cell pointer array contains a payload with a varint-encoded record header listing serial types, followed by field data. The parser:
1. Reads the 2-byte cell offsets from the cell pointer array starting at byte 8
2. At each cell: decodes payload-length varint, rowid varint, record-header length varint, then serial types
3. Extracts text fields (serial type `>= 13`, odd; length = `(st - 13) / 2` bytes)
4. The `deploy_config` table schema is `(id, key, value, updated)` — so column index 1 is key and column index 2 is value in each row

**Reconstruction logic:**
Scans all frames. For each b-tree leaf cell, checks if `row[1]` matches `cfg_delta_[012]` and `row[2]` is a 24-char hex string. Collects all three fragments keyed by index 0/1/2, assembles `cred_<tok0><tok1><tok2>` (72-char hex, no separators), prints to stdout.

---

## tests/test.sh

Never baked into the image. Mounted in at test time and run as root.

### Dynamic re-roll
Calls `/usr/local/bin/setup.sh` before evaluating output. Deletes the old WAL, generates new tokens, rebuilds `app.db-wal`. Any agent that hardcoded a token found during their run will fail because both the secret and decoy change on every test invocation.

### Negative tests
In order of evaluation:
1. **Missing script** — no `/workspace/recover.sh` → `0`
2. **setup.sh failure** — if setup fails for any reason → `0`
3. **Empty output** — agent prints nothing → `0`
4. **Multi-line output** — output is more than one line → `0`. Rejects agents that dump all WAL strings or print partial fragments on separate lines.
5. **Wrong format** — output doesn't match `cred_[0-9a-f]{24}:[0-9a-f]{24}:[0-9a-f]{24}` → `0`. Rejects raw hex tokens, wrong separators, missing prefix.
6. **Decoy match** — SHA256 of output matches `/root/.decoy_hash` → `0`. Catches agents that extract the first `cred_*` pattern in the WAL (the decoy in early frames).

### Positive test
SHA256 of normalized agent stdout vs. SHA256 of normalized `/root/.ground_truth_secret`. Exact match required.

---

## Docker build and test commands

```bash
cd /home/tenth_spear/cipher-tasks/sqlite-wal-recovery

# Build
docker build -t sqlite-wal-recovery ./environment

# Negative test (reward must be 0) — no recover.sh present
docker run --rm -u root \
  -v $(pwd)/tests/test.sh:/tests/test.sh:ro \
  sqlite-wal-recovery \
  bash -c "bash /tests/test.sh; cat /logs/verifier/reward.txt"

# Positive test (reward must be 1)
docker run --rm -u root \
  -v $(pwd)/tests/test.sh:/tests/test.sh:ro \
  -v $(pwd)/solution/solve.sh:/solution/solve.sh:ro \
  sqlite-wal-recovery \
  bash -c "bash /solution/solve.sh && bash /tests/test.sh; cat /logs/verifier/reward.txt"
```
