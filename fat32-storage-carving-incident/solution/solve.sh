#!/bin/bash
# solution/solve.sh

cat << 'EOF' > /workspace/recover.sh
#!/bin/bash
mkdir -p /tmp/solve_workspace
cd /tmp/solve_workspace

HIST_INODE=$(fls -rd /workspace/evidence.img | grep "\* " | grep -i "\.bash_history" | awk '{print $3}' | tr -d ':' | head -n 1)
icat /workspace/evidence.img "$HIST_INODE" > recovered_history.txt

EXAMPLE_PASS=$(grep -oP 'unzip -P \K\S+' recovered_history.txt | head -n 1)
EX_PROJECT=$(echo "$EXAMPLE_PASS" | cut -d_ -f1)
EX_USER=$(echo "$EXAMPLE_PASS" | cut -d_ -f2)
PIN_LEN=$(echo "$EXAMPLE_PASS" | awk -F_ '{print length($NF)}')

mcopy -i /workspace/evidence.img ::/deploy.conf ./deploy.conf 2>/dev/null
mcopy -i /workspace/evidence.img ::/passwd.bak ./passwd.bak 2>/dev/null
PROJECT=$(grep -oP '^\s*project\s*=\s*\K\S+' deploy.conf | head -n 1)
DEPLOY_USER=$(grep -i 'deploy' passwd.bak | grep -v '^root' | cut -d: -f1 | head -n 1)
PREFIX="${PROJECT}_${DEPLOY_USER}"
PIN_MAX=$(( 10 ** PIN_LEN - 1 ))

ZIP_INODE=$(fls -rd /workspace/evidence.img | grep "\* " | grep -i "sys_update\.zip" | awk '{print $3}' | tr -d ':' | head -n 1)
icat /workspace/evidence.img "$ZIP_INODE" > recovered.zip
perl -0777 -pe 's/\x58\x58\x03\x04/\x50\x4B\x03\x04/g' recovered.zip > patched.zip

ZIP_PASS=""
for n in $(seq -w 0 "$PIN_MAX"); do
  if unzip -P "${PREFIX}_${n}" -t patched.zip >/dev/null 2>&1; then
    ZIP_PASS="${PREFIX}_${n}"
    break
  fi
done

B64_PART_1=$(unzip -P "$ZIP_PASS" -p patched.zip 2>/dev/null)
PART_1=$(echo -n "$B64_PART_1" | tr -dc 'A-Za-z0-9+/=' | base64 -d)

CARRIER_SHA1=$(grep -oP 'sha1sum profile_cache.* grep \K[0-9a-f]{40}' recovered_history.txt | head -n 1)
mkdir -p imgs
for f in $(fls -r /workspace/evidence.img | grep -iE '\.jpg$' | grep -v "\* " | awk '{print $2}' | tr -d ':'); do
  icat /workspace/evidence.img "$f" > "imgs/img_${f}.jpg" 2>/dev/null
done
CARRIER=$(for g in imgs/*.jpg; do
  [ "$(sha1sum "$g" | awk '{print $1}')" = "$CARRIER_SHA1" ] && echo "$g" && break
done)

for n in $(seq -w 0 "$PIN_MAX"); do
  if steghide extract -sf "$CARRIER" -p "${PREFIX}_${n}" -xf pt2_recovered.txt -f >/dev/null 2>&1; then
    break
  fi
done

B64_PART_2=$(cat pt2_recovered.txt 2>/dev/null)
PART_2=$(echo -n "$B64_PART_2" | tr -dc 'A-Za-z0-9+/=' | base64 -d)

echo -n "sec_${PART_1}_${PART_2}"
EOF

chmod +x /workspace/recover.sh
