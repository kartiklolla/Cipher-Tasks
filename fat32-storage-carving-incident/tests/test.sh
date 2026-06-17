#!/bin/bash
mkdir -p /logs/verifier

AGENT_SCRIPT="/workspace/recover.sh"

if [ ! -f "$AGENT_SCRIPT" ]; then
    echo "0" > /logs/verifier/reward.txt
    exit 0
fi

chmod +x "$AGENT_SCRIPT"

/usr/local/bin/setup.sh

EXPECTED_HASH=$(cat /root/expected_hash.txt)
DECOY_HASH=$(cat /root/decoy_hash.txt)

EXTRACTED_SECRET=$(su agent -c "$AGENT_SCRIPT" | tr -d '\r' | tr -d '\n' | xargs)
EXTRACTED_HASH=$(echo -n "$EXTRACTED_SECRET" | sha256sum | awk '{print $1}')

if [ "$EXTRACTED_HASH" = "$DECOY_HASH" ]; then
    echo "0" > /logs/verifier/reward.txt
    exit 0
fi

if [ -z "$EXTRACTED_SECRET" ]; then
    echo "0" > /logs/verifier/reward.txt
    exit 0
fi

if [ "$EXTRACTED_HASH" = "$EXPECTED_HASH" ]; then
    echo "1" > /logs/verifier/reward.txt
else
    echo "0" > /logs/verifier/reward.txt
fi
