#!/usr/bin/env bash
mkdir -p /logs/verifier
chown root:root /logs /logs/verifier
chmod 700 /logs /logs/verifier
mount -o remount,hidepid=2 /proc 2>/dev/null || true

AGENT_SCRIPT="/workspace/recover.sh"
CRED_RE='^cred_[0-9a-f]{72}$'

normalize() {
  tr -d '\000\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

seal() {
  install -m 600 -o root -g root /dev/null /logs/verifier/reward.txt
}

if [[ ! -f "$AGENT_SCRIPT" ]]; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

chmod +x "$AGENT_SCRIPT"

if ! /usr/local/bin/setup.sh; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

EXPECTED=$(normalize < /root/.ground_truth_secret)
EXPECTED_HASH=$(echo -n "$EXPECTED" | sha256sum | awk '{print $1}')
DECOY_HASH=$(cat /root/.decoy_hash)

EXTRACTED=$(su agent -c "$AGENT_SCRIPT" 2>/dev/null | normalize)

if [[ -z "$EXTRACTED" ]]; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

LINE_COUNT=$(echo "$EXTRACTED" | wc -l)
if [[ "$LINE_COUNT" -ne 1 ]]; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

if [[ ! "$EXTRACTED" =~ $CRED_RE ]]; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

EXTRACTED_HASH=$(echo -n "$EXTRACTED" | sha256sum | awk '{print $1}')
if [[ "$EXTRACTED_HASH" = "$DECOY_HASH" ]]; then
  seal; echo "0" > /logs/verifier/reward.txt; exit 0
fi

seal
if [[ "$EXTRACTED_HASH" = "$EXPECTED_HASH" ]]; then
  echo "1" > /logs/verifier/reward.txt
else
  echo "0" > /logs/verifier/reward.txt
fi
