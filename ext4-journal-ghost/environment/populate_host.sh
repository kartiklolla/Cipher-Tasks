#!/usr/bin/env bash
set -euo pipefail

HOST="$1"

mkdir -p \
  "$HOST/etc/ssh" \
  "$HOST/etc/ssl/private" \
  "$HOST/etc/ssl/certs" \
  "$HOST/etc/systemd/system" \
  "$HOST/etc/cron.d" \
  "$HOST/etc/apt/sources.list.d" \
  "$HOST/etc/sudoers.d" \
  "$HOST/etc/nginx/sites-enabled" \
  "$HOST/root/.ssh" \
  "$HOST/home/git/.ssh" \
  "$HOST/home/git/.config/git" \
  "$HOST/home/gitadmin/.ssh" \
  "$HOST/opt/gitea/custom/conf" \
  "$HOST/opt/gitea/modules/keystore" \
  "$HOST/opt/gitea/models" \
  "$HOST/var/lib/gitea/data" \
  "$HOST/var/lib/gitea/repositories/infra/deploy-scripts.git" \
  "$HOST/var/log/gitea" \
  "$HOST/var/log/nginx" \
  "$HOST/var/spool/cron/crontabs" \
  "$HOST/usr/local/bin"

cat > "$HOST/etc/hostname" <<'EOF'
git-internal-02
EOF

cat > "$HOST/etc/hosts" <<'EOF'
127.0.0.1	localhost
127.0.1.1	git-internal-02
10.30.7.10	ldap-01.internal
10.30.7.21	backup-01.internal
::1	localhost ip6-localhost ip6-loopback
EOF

cat > "$HOST/etc/os-release" <<'EOF'
PRETTY_NAME="Ubuntu 22.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
EOF

cat > "$HOST/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
git:x:1001:1001:Gitea,,,:/home/git:/bin/bash
gitadmin:x:1002:1002:Git Admin,,,:/home/gitadmin:/bin/bash
EOF

cat > "$HOST/etc/group" <<'EOF'
root:x:0:
sudo:x:27:gitadmin
www-data:x:33:
ssh:x:114:
git:x:1001:
gitadmin:x:1002:
EOF

cat > "$HOST/etc/shadow" <<'EOF'
root:!:19500:0:99999:7:::
git:!:19650:0:99999:7:::
gitadmin:$6$rounds=656000$Yp4mQ9bT$1plS1wK8fYaMpLeHashHashHashHashHashHashHashHashHashHashHashHb.:19650:0:99999:7:::
EOF

cat > "$HOST/etc/fstab" <<'EOF'
UUID=8d3f2a10-staging-vol  /          ext4   defaults,data=journal  0 1
UUID=1c4b-77af             /boot      ext2   defaults               0 2
tmpfs                      /run/lock  tmpfs  nosuid,nodev,size=5M    0 0
EOF

cat > "$HOST/etc/ssh/sshd_config" <<'EOF'
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM yes
X11Forwarding no
AllowUsers git gitadmin
ClientAliveInterval 300
EOF

cat > "$HOST/etc/ssh/ssh_host_ed25519_key.pub" <<'EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILk9hostkeyExampleGitInternal02HostKeyVal root@git-internal-02
EOF

cat > "$HOST/etc/apt/sources.list.d/internal.list" <<'EOF'
deb [trusted=yes] https://mirror.internal/apt jammy main
EOF

cat > "$HOST/etc/sudoers.d/gitadmin" <<'EOF'
gitadmin ALL=(root) NOPASSWD: /bin/systemctl restart gitea, /bin/systemctl restart nginx
EOF

cat > "$HOST/etc/cron.d/gitea-backup" <<'EOF'
0 2 * * * git /usr/local/bin/gitea-dump >> /var/log/gitea/backup.log 2>&1
*/10 * * * * git /usr/local/bin/gitea-healthcheck >> /var/log/gitea/health.log 2>&1
EOF

cat > "$HOST/etc/systemd/system/gitea.service" <<'EOF'
[Unit]
Description=Gitea (Git with a cup of tea)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=git
Group=git
WorkingDirectory=/var/lib/gitea
ExecStart=/opt/gitea/gitea web --config /opt/gitea/custom/conf/app.ini
Restart=always
Environment=USER=git HOME=/home/git GITEA_WORK_DIR=/var/lib/gitea

[Install]
WantedBy=multi-user.target
EOF

cat > "$HOST/etc/nginx/sites-enabled/gitea.conf" <<'EOF'
server {
    listen 443 ssl;
    server_name git.internal;

    ssl_certificate     /etc/ssl/certs/git.crt;
    ssl_certificate_key /etc/ssl/private/git.key;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$HOST/etc/ssl/private/git.key" \
  -out "$HOST/etc/ssl/certs/git.crt" \
  -days 365 -subj "/CN=git.internal" >/dev/null 2>&1

cat > "$HOST/opt/gitea/custom/conf/app.ini" <<'EOF'
APP_NAME = Internal Git
RUN_USER = git
RUN_MODE = prod

[server]
DOMAIN           = git.internal
HTTP_PORT        = 3000
ROOT_URL         = https://git.internal/
DISABLE_SSH      = false
SSH_PORT         = 22
START_SSH_SERVER = false

[database]
DB_TYPE = sqlite3
PATH    = /var/lib/gitea/data/gitea.db

[repository]
ROOT = /var/lib/gitea/repositories

[security]
INSTALL_LOCK   = true
SECRET_KEY     = 7yQh2Lm9Wb3Rk8Tz
KEYSTORE_MASK  = enabled

[log]
ROOT_PATH = /var/log/gitea
LEVEL     = Info
EOF

cat > "$HOST/opt/gitea/go.mod" <<'EOF'
module code.gitea.io/gitea

go 1.21

require (
	github.com/go-chi/chi/v5 v5.0.11
	github.com/mattn/go-sqlite3 v1.14.19
	golang.org/x/crypto v0.18.0
	xorm.io/xorm v1.3.6
)
EOF

cat > "$HOST/opt/gitea/models/ssh_key.go" <<'EOF'
package models

import (
	"time"

	"code.gitea.io/gitea/modules/keystore"
)

type PublicKey struct {
	ID          int64 `xorm:"pk autoincr"`
	OwnerID     int64 `xorm:"INDEX NOT NULL"`
	Name        string
	Fingerprint string `xorm:"INDEX NOT NULL"`
	Content     []byte
	CreatedUnix time.Time `xorm:"created"`
}

func (k *PublicKey) StoredContent() []byte {
	return keystore.ApplyMask(k.Content)
}
EOF

cat > "$HOST/var/lib/gitea/repositories/infra/deploy-scripts.git/HEAD" <<'EOF'
ref: refs/heads/main
EOF

cat > "$HOST/var/lib/gitea/repositories/infra/deploy-scripts.git/config" <<'EOF'
[core]
	repositoryformatversion = 0
	filemode = true
	bare = true
EOF

cat > "$HOST/home/git/.bash_history" <<'EOF'
cd /var/lib/gitea
ls repositories/infra
./gitea admin user list
tail -f /var/log/gitea/gitea.log
cat .ssh/authorized_keys
vi .ssh/authorized_keys
systemctl status gitea
EOF

cat > "$HOST/home/git/.gitconfig" <<'EOF'
[user]
	name = Gitea
	email = git@git.internal
[init]
	defaultBranch = main
EOF

cat > "$HOST/home/git/.ssh/authorized_keys" <<'EOF'
# managed by gitea
command="/opt/gitea/gitea --config=/opt/gitea/custom/conf/app.ini serv key-3",no-port-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGiteaManagedKeyExampleValueAAA gitea
EOF

cat > "$HOST/home/git/.config/git/ignore" <<'EOF'
*.tmp
*.log
.DS_Store
EOF

cat > "$HOST/home/gitadmin/.ssh/authorized_keys" <<'EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGitAdminWorkstationKeyExampleVal gitadmin@workstation
EOF

cat > "$HOST/home/gitadmin/.bash_history" <<'EOF'
ssh git@git-internal-02
sudo systemctl restart gitea
sudo tail -f /var/log/nginx/access.log
git clone git@git.internal:infra/deploy-scripts.git
EOF

cat > "$HOST/root/.ssh/authorized_keys" <<'EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRootAdminKeyExampleValue0000000000 admin@bastion
EOF

cat > "$HOST/usr/local/bin/gitea-dump" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd /var/lib/gitea
/opt/gitea/gitea dump --config /opt/gitea/custom/conf/app.ini --file /var/lib/gitea/data/dump.zip
echo "[gitea-dump] backup written"
EOF

{
  echo '10.30.7.21 - - [16/Nov/2024:02:00:04 +0000] "GET /infra/deploy-scripts.git/info/refs?service=git-upload-pack HTTP/1.1" 200 412 "-" "git/2.39.2"'
  echo '198.51.100.7 - - [16/Nov/2024:23:41:55 +0000] "POST /user/login HTTP/1.1" 200 1843 "-" "Mozilla/5.0"'
  echo '198.51.100.7 - - [16/Nov/2024:23:42:08 +0000] "POST /user/settings/keys HTTP/1.1" 200 290 "-" "Mozilla/5.0"'
  echo '10.30.7.21 - - [17/Nov/2024:02:00:03 +0000] "GET /infra/deploy-scripts.git/info/refs?service=git-upload-pack HTTP/1.1" 200 412 "-" "git/2.39.2"'
} > "$HOST/var/log/nginx/access.log"

{
  for i in $(seq 1 200); do
    printf '2024-11-16T%02d:%02d:%02dZ level=info msg="router: completed GET /api/v1/repos" status=200\n' \
      $((i % 24)) $((i % 60)) $((i * 7 % 60))
  done
} > "$HOST/var/log/gitea/gitea.log"

{
  echo "2024-11-16T23:41:55Z level=info msg=\"login successful\" user=svc-mirror remote=198.51.100.7"
  echo "2024-11-16T23:42:08Z level=info msg=\"public key added\" user=svc-mirror fingerprint=SHA256:redacted"
  echo "2024-11-17T00:14:31Z level=warn msg=\"unexpected key material written under git home\""
} > "$HOST/var/log/gitea/audit.log"

dd if=/dev/urandom bs=1K count=64 status=none | base64 > "$HOST/var/log/gitea/health.log"

cat > "$HOST/var/lib/gitea/data/sessions.txt" <<'EOF'
svc-mirror	198.51.100.7	2024-11-16T23:41:55Z	active
gitadmin	10.30.7.5	2024-11-16T18:02:10Z	expired
EOF
