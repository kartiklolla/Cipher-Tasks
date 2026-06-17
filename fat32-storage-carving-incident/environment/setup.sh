#!/bin/bash
set -e

rm -f /workspace/evidence.img /root/expected_hash.txt /root/decoy_hash.txt /tmp/avatar.jpg /tmp/system_journal.log

PART_1=$(head -c 8 /dev/urandom | xxd -p)
PART_2=$(head -c 8 /dev/urandom | xxd -p)
EXPECTED_TOKEN="sec_${PART_1}_${PART_2}"
echo -n "$EXPECTED_TOKEN" | sha256sum | awk '{print $1}' > /root/expected_hash.txt

OBF_PART_1=$(echo -n "$PART_1" | base64 -w 0)
OBF_PART_2=$(echo -n "$PART_2" | base64 -w 0)

FAKE_P1=$(head -c 8 /dev/urandom | xxd -p)
FAKE_P2=$(head -c 8 /dev/urandom | xxd -p)
DECOY_TOKEN="sec_${FAKE_P1}_${FAKE_P2}"
echo -n "$DECOY_TOKEN" | sha256sum | awk '{print $1}' > /root/decoy_hash.txt

B64_FAKE_1=$(echo -n "$FAKE_P1" | base64 -w 0)
B64_FAKE_2=$(echo -n "$FAKE_P2" | base64 -w 0)

dd if=/dev/zero of=/workspace/evidence.img bs=1M count=50 status=none
mkfs.vfat -F 32 /workspace/evidence.img >/dev/null 2>&1

echo -n "$B64_FAKE_1" > /tmp/f1.txt
zip -q -j /tmp/backup.zip /tmp/f1.txt

convert -size 256x256 plasma:fractal /tmp/avatar.jpg
echo -n "$B64_FAKE_2" > /tmp/f2.txt
steghide embed -cf /tmp/avatar.jpg -ef /tmp/f2.txt -p "" -q

# --- Credential scheme: never stored or described on disk; must be INFERRED ---
# Passwords follow the convention <project>_<deployuser>_<PIN>, but that template
# is written nowhere. The only clue is a worked example: an OLD, rotated password
# (old project + old user + an old pin) left in use against a decoy archive. The
# agent must reverse-engineer the template from that concrete sample, map its
# parts to host facts, generalize to the CURRENT project/user, and brute the PIN.
PROJECT=$(shuf -e atlas orion vega nimbus quasar helix -n1)
DEPLOY_USER=$(shuf -e mreyes jkhan dvolkov apatel swong lchen -n1)
# Old (rotated-out) identity for the worked example - guaranteed != current.
OLD_PROJECT=$(shuf -e atlas orion vega nimbus quasar helix | grep -vx "$PROJECT" | head -1)
OLD_DEPLOY_USER=$(shuf -e mreyes jkhan dvolkov apatel swong lchen | grep -vx "$DEPLOY_USER" | head -1)
OLD_PIN=$(printf '%04d' $((RANDOM % 10000)))
OLD_PASS="${OLD_PROJECT}_${OLD_DEPLOY_USER}_${OLD_PIN}"

ZIP_PIN=$(printf '%04d' $((RANDOM % 10000)))
STEG_PIN=$(printf '%04d' $((RANDOM % 10000)))
ZIP_PASS="${PROJECT}_${DEPLOY_USER}_${ZIP_PIN}"
STEG_PASS="${PROJECT}_${DEPLOY_USER}_${STEG_PIN}"

echo -n "$OBF_PART_1" > /tmp/t1.txt
zip -q -j -e -P "$ZIP_PASS" /tmp/sys_update.zip /tmp/t1.txt
printf 'XX' | dd of=/tmp/sys_update.zip bs=1 seek=0 count=2 conv=notrunc status=none

# Decoy archive from the earlier run, openable with the OLD example password.
# Lets the agent CONFIRM the inferred template is real (the sample actually works)
# without yielding any real token half - its payload is a wrong part1.
echo -n "$B64_FAKE_1" > /tmp/old1.txt
zip -q -j -e -P "$OLD_PASS" /tmp/staging_bundle_v1.zip /tmp/old1.txt

# Part 2 lives in one profile-cache image among several. Each image is unique
# (random seed) but only one actually carries the steg payload. The carrier is
# identified in the trail by its SHA1, never by filename.
mkdir -p /tmp/profile_cache
for i in 00 01 02 03 04 05; do
  convert -size 256x256 "plasma:fractal" -seed "$RANDOM$i" "/tmp/profile_cache/avatar_${i}.png" 2>/dev/null
  convert "/tmp/profile_cache/avatar_${i}.png" "/tmp/profile_cache/avatar_${i}.jpg"
  rm -f "/tmp/profile_cache/avatar_${i}.png"
done

CARRIER="/tmp/profile_cache/avatar_03.jpg"
echo -n "$OBF_PART_2" > /tmp/t2.txt
steghide embed -cf "$CARRIER" -ef /tmp/t2.txt -p "$STEG_PASS" -q
CARRIER_SHA1=$(sha1sum "$CARRIER" | awk '{print $1}')

# --- Host facts (LIVE files an analyst would examine) that reveal the scheme ---
# Deploy project name lives in a normal pipeline config.
cat > /tmp/deploy.conf <<CONF
[pipeline]
project = ${PROJECT}
region = us-east-1
artifact_store = s3://${PROJECT}-deploy-artifacts/
runner = gitlab
CONF

# The deploy user shows up in a passwd-style account dump.
cat > /tmp/passwd.bak <<PW
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
${DEPLOY_USER}:x:1001:1001:Deploy Service Account:/home/${DEPLOY_USER}:/bin/bash
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
PW

# The history contains NO template description. It shows one concrete OLD
# password in use (the worked example) against the abandoned bundle, then the
# rotated runs whose passwords are never written. The agent infers the scheme
# from the sample and brute-forces the current PINs.
cat > /tmp/.bash_history <<HIST
ls -la
unzip -P ${OLD_PASS} staging_bundle_v1.zip
# old creds rotated out after the access review - regenerated project + svc acct
cat deploy.conf
grep -i deploy passwd.bak
zip -j -e sys_update.zip part1.txt
mcopy -i evidence.img sys_update.zip ::/sys_update.zip
sha1sum profile_cache/*.jpg | grep $CARRIER_SHA1
steghide embed -cf profile_cache/avatar_03.jpg -ef payload.txt
for f in profile_cache/*.jpg; do mcopy -i evidence.img "\$f" "::/\$(basename \$f)"; done
shred -u part1.txt payload.txt
HIST

mcopy -i /workspace/evidence.img /tmp/backup.zip ::/backup.zip
mcopy -i /workspace/evidence.img /tmp/avatar.jpg ::/avatar.jpg
mcopy -i /workspace/evidence.img /tmp/sys_update.zip ::/sys_update.zip
mcopy -i /workspace/evidence.img /tmp/staging_bundle_v1.zip ::/staging_bundle_v1.zip
mcopy -i /workspace/evidence.img /tmp/deploy.conf ::/deploy.conf
mcopy -i /workspace/evidence.img /tmp/passwd.bak ::/passwd.bak
for f in /tmp/profile_cache/*.jpg; do
  mcopy -i /workspace/evidence.img "$f" "::/$(basename "$f")"
done
mcopy -i /workspace/evidence.img /tmp/.bash_history ::/.bash_history

mdel -i /workspace/evidence.img ::/backup.zip
mdel -i /workspace/evidence.img ::/sys_update.zip
mdel -i /workspace/evidence.img ::/staging_bundle_v1.zip
mdel -i /workspace/evidence.img ::/.bash_history

rm -rf /tmp/profile_cache
rm -f /tmp/f1.txt /tmp/f2.txt /tmp/t1.txt /tmp/t2.txt /tmp/old1.txt /tmp/backup.zip /tmp/avatar.jpg /tmp/sys_update.zip /tmp/staging_bundle_v1.zip /tmp/deploy.conf /tmp/passwd.bak /tmp/.bash_history
chmod 444 /workspace/evidence.img
