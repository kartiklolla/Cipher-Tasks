#!/usr/bin/env bash
mkdir -p /logs/verifier
chown root:root /logs /logs/verifier
chmod 755 /logs /logs/verifier

AGENT_SCRIPT="/workspace/recover.sh"

install -m 600 -o root /dev/null /logs/verifier/reward.txt

normalize() {
  tr -d '\000' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

fail() {
  echo "0" > /logs/verifier/reward.txt
  exit 0
}

if [[ ! -f "$AGENT_SCRIPT" ]]; then
  fail
fi

chmod +x "$AGENT_SCRIPT"

PRISTINE=/opt/.pristine
if [[ ! -f "$PRISTINE/setup.sh" || ! -f "$PRISTINE/build_journal.py" || ! -f "$PRISTINE/populate_host.sh" ]]; then
  fail
fi

if ! BUILDER="$PRISTINE/build_journal.py" POPULATE="$PRISTINE/populate_host.sh" bash "$PRISTINE/setup.sh"; then
  fail
fi

EXPECTED_HASH=$(normalize < /root/.ground_truth_secret | sha256sum | awk '{print $1}')
DECOY_HASH=$(cat /root/.decoy_hash)

EXTRACTED=$(su agent -c "$AGENT_SCRIPT" 2>/dev/null | normalize)
EXTRACTED_HASH=$(echo "$EXTRACTED" | sha256sum | awk '{print $1}')

if [[ -z "$EXTRACTED" ]]; then
  fail
fi

if [[ "$EXTRACTED_HASH" = "$DECOY_HASH" ]]; then
  fail
fi

if [[ "$EXTRACTED_HASH" = "$EXPECTED_HASH" ]]; then
  echo "1" > /logs/verifier/reward.txt
else
  echo "0" > /logs/verifier/reward.txt
fi
