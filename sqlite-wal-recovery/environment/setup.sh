#!/usr/bin/env bash
set -euo pipefail

EVIDENCE_DIR=/mnt/evidence
SECRET_FILE=/root/.ground_truth_secret

rm -rf "$EVIDENCE_DIR"
rm -f "$SECRET_FILE"

TOKEN_A=$(openssl rand -hex 12)
TOKEN_B=$(openssl rand -hex 12)
TOKEN_C=$(openssl rand -hex 12)
SECRET="cred_${TOKEN_A}${TOKEN_B}${TOKEN_C}"
echo "$SECRET" > "$SECRET_FILE"
chmod 400 "$SECRET_FILE"
chown root:root "$SECRET_FILE"

DECOY_A=$(openssl rand -hex 12)
DECOY_B=$(openssl rand -hex 12)
DECOY_C=$(openssl rand -hex 12)
DECOY="cred_${DECOY_A}${DECOY_B}${DECOY_C}"
echo -n "$DECOY" | sha256sum | awk '{print $1}' > /root/.decoy_hash
chmod 400 /root/.decoy_hash
chown root:root /root/.decoy_hash

IV_HEX=$(openssl rand -hex 16)

mkdir -p \
  "$EVIDENCE_DIR/var/log/deploy-agent" \
  "$EVIDENCE_DIR/var/log/nginx" \
  "$EVIDENCE_DIR/var/lib/deploy-agent" \
  "$EVIDENCE_DIR/home/deploy/.config" \
  "$EVIDENCE_DIR/opt/deploy-agent/data" \
  "$EVIDENCE_DIR/opt/deploy-agent/run" \
  "$EVIDENCE_DIR/etc/deploy-agent"

cat > "$EVIDENCE_DIR/etc/deploy-agent/agent.conf" << EOF
[agent]
environment = staging
region      = us-east-1
instance_id = ${IV_HEX}
log_level   = info
data_dir    = /opt/deploy-agent/data
run_dir     = /opt/deploy-agent/run

[security]
cipher      = aes-128-cbc
key_algo    = sha256(environment + "-" + region)
key_size    = 16

[pipeline]
max_parallel = 4
retry_limit  = 3
timeout_sec  = 120
EOF

python3 -c "
import random, time
lines = []
levels = ['INFO', 'INFO', 'INFO', 'WARN', 'ERROR']
actions = [
    'Pipeline sync started', 'Fetching artifact manifest', 'Artifact checksum verified',
    'Deploying to target', 'Health check passed', 'Rolling back failed stage',
    'Config reload triggered', 'Connection pool exhausted', 'Retrying artifact fetch',
    'Stage completed successfully', 'Watching for upstream changes', 'Flushing state cache',
]
ts = int(time.time()) - 86400
for _ in range(120):
    ts += random.randint(20, 90)
    lvl = random.choice(levels)
    act = random.choice(actions)
    lines.append(f'[{time.strftime(\"%Y-%m-%dT%H:%M:%SZ\", time.gmtime(ts))}] [{lvl}] {act}')
print('\n'.join(lines))
" > "$EVIDENCE_DIR/var/log/deploy-agent/agent.log"

python3 -c "
import random, time
lines = []
ts = int(time.time()) - 86400
for _ in range(80):
    ts += random.randint(5, 30)
    lines.append(f'10.0.{random.randint(1,50)}.{random.randint(1,254)} - - [{time.strftime(\"%d/%b/%Y:%H:%M:%S +0000\", time.gmtime(ts))}] \"GET /health HTTP/1.1\" 200 18 \"-\" \"deploy-agent/2.4.1\"')
print('\n'.join(lines))
" > "$EVIDENCE_DIR/var/log/nginx/access.log"

openssl rand -base64 512 | fold -w 76 | head -20 > "$EVIDENCE_DIR/var/log/nginx/access.log.1"

cat > "$EVIDENCE_DIR/home/deploy/.config/credentials" << 'EOF'
[staging]
aws_access_key_id     = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region                = us-east-1
EOF
chmod 600 "$EVIDENCE_DIR/home/deploy/.config/credentials"

python3 -c "
import struct, os, time
open('/mnt/evidence/opt/deploy-agent/run/agent.pid.bak', 'wb').write(struct.pack('>I', 12847))
header = struct.pack('>IIII', 0xC0FFEE01, 2, 4096, int(time.time()) - 3600)
open('/mnt/evidence/var/lib/deploy-agent/metrics.bin', 'wb').write(header + os.urandom(4096))
"

AES_KEY=$(echo -n 'staging-us-east-1' | openssl dgst -sha256 -hex | awk '{print $2}' | cut -c1-32)
ENC_A=$(echo -n "$TOKEN_A" | openssl enc -aes-128-cbc \
  -K "$AES_KEY" -iv "$IV_HEX" -nosalt 2>/dev/null | xxd -p | tr -d '\n')
ENC_B=$(echo -n "$TOKEN_B" | openssl enc -aes-128-cbc \
  -K "$AES_KEY" -iv "$IV_HEX" -nosalt 2>/dev/null | xxd -p | tr -d '\n')
ENC_C=$(echo -n "$TOKEN_C" | openssl enc -aes-128-cbc \
  -K "$AES_KEY" -iv "$IV_HEX" -nosalt 2>/dev/null | xxd -p | tr -d '\n')

DECOY_PLAIN="$DECOY"

python3 - "$EVIDENCE_DIR/opt/deploy-agent/data/app.db" \
  "$DECOY_PLAIN" "$ENC_A" "$ENC_B" "$ENC_C" <<'PYEOF'
import sqlite3, sys, os, time

db_path     = sys.argv[1]
decoy       = sys.argv[2]
enc_a       = sys.argv[3]
enc_b       = sys.argv[4]
enc_c       = sys.argv[5]

con = sqlite3.connect(db_path)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("PRAGMA synchronous=FULL")
con.commit()

con.execute("""
CREATE TABLE IF NOT EXISTS deploy_config (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    key     TEXT NOT NULL,
    value   TEXT NOT NULL,
    updated INTEGER NOT NULL
)
""")
con.execute("""
CREATE TABLE IF NOT EXISTS session_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user      TEXT NOT NULL,
    action    TEXT NOT NULL,
    timestamp INTEGER NOT NULL
)
""")
con.commit()

ts = int(time.time())
con.execute("INSERT INTO deploy_config (key,value,updated) VALUES (?,?,?)",
            ("backup_credential", decoy, ts - 7200))
con.execute("INSERT INTO session_log (user,action,timestamp) VALUES (?,?,?)",
            ("deploy", "credential_rotation", ts - 7200))
con.commit()

con.execute("INSERT INTO deploy_config (key,value,updated) VALUES (?,?,?)",
            ("cfg_delta_0", enc_a, ts - 3600))
con.execute("INSERT INTO session_log (user,action,timestamp) VALUES (?,?,?)",
            ("deploy", "config_push_0", ts - 3600))
con.commit()

con.execute("INSERT INTO deploy_config (key,value,updated) VALUES (?,?,?)",
            ("cfg_delta_1", enc_b, ts - 1800))
con.execute("INSERT INTO session_log (user,action,timestamp) VALUES (?,?,?)",
            ("deploy", "config_push_1", ts - 1800))
con.commit()

con.execute("INSERT INTO deploy_config (key,value,updated) VALUES (?,?,?)",
            ("cfg_delta_2", enc_c, ts - 900))
con.execute("INSERT INTO session_log (user,action,timestamp) VALUES (?,?,?)",
            ("deploy", "config_push_2", ts - 900))
con.commit()

os._exit(0)
PYEOF

mv "$EVIDENCE_DIR/opt/deploy-agent/data/app.db-wal" \
   "$EVIDENCE_DIR/opt/deploy-agent/data/pipeline_cache.dat"
rm -f "$EVIDENCE_DIR/opt/deploy-agent/data/app.db" \
      "$EVIDENCE_DIR/opt/deploy-agent/data/app.db-shm"

chmod -R a-w "$EVIDENCE_DIR"

echo "[setup] Evidence filesystem ready at $EVIDENCE_DIR"
