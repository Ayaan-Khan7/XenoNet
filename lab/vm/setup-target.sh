#!/usr/bin/env bash
# XenoNet lab target setup – run INSIDE the lab VM (Ubuntu Server 22.04 / 24.04):
#
#     sudo bash setup-target.sh
#
# What it does (and nothing else):
#   * installs nginx (web server for the normal-browsing and HTTP-flood scenarios)
#     and openssh-server (for the SSH scenarios), with a few small web pages;
#   * creates the account "labuser" with a RANDOM password. With LAB_SSH_PUBKEY set
#     (an SSH public key), that key is allowed for labuser and the password is never
#     shown (set XENONET_LAB_SSH_KEY in .env); otherwise the password is printed at the
#     end (put it in .env as XENONET_LAB_SSH_PASSWORD – it is a lab-only test value);
#   * allows SSH password login ONLY for labuser and ONLY from the host-only
#     network 192.168.56.0/24; every other account keeps its normal settings.
# It does not install fail2ban or similar tools, because they would block the
# failed-login scenario part-way through.
set -euo pipefail

LAB_NET="${LAB_NET:-192.168.56.0/24}"
LAB_USER="${LAB_USER:-labuser}"
LAB_SSH_PUBKEY="${LAB_SSH_PUBKEY:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo: sudo bash $0" >&2
  exit 1
fi

echo "==> Installing nginx and openssh-server"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q nginx openssh-server openssl

echo "==> Writing small web pages"
mkdir -p /var/www/html/docs /var/www/html/images
cat > /var/www/html/index.html <<'HTML'
<!doctype html><html><head><title>XenoNet lab VM</title></head>
<body><h1>XenoNet lab target</h1><p>This VM exists only to generate labelled test traffic.</p>
<p><a href="/about.html">About</a> · <a href="/docs/">Docs</a></p><img src="/images/logo.png" alt=""></body></html>
HTML
cat > /var/www/html/about.html <<'HTML'
<!doctype html><html><body><h1>About</h1><p>Lab-only web server for XenoNet scenarios.</p></body></html>
HTML
cat > /var/www/html/docs/index.html <<'HTML'
<!doctype html><html><body><h1>Docs</h1><p>Nothing secret here.</p></body></html>
HTML
# A ~40 KB image-sized file so some responses are larger than a page of text.
head -c 40000 /dev/urandom > /var/www/html/images/logo.png
systemctl enable --now nginx

echo "==> Creating the lab account '$LAB_USER'"
if ! id "$LAB_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$LAB_USER"
fi
PASS="$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-20)"
echo "$LAB_USER:$PASS" | chpasswd
if [ -n "$LAB_SSH_PUBKEY" ]; then
  install -d -m 700 -o "$LAB_USER" -g "$LAB_USER" "/home/$LAB_USER/.ssh"
  printf '%s\n' "$LAB_SSH_PUBKEY" > "/home/$LAB_USER/.ssh/authorized_keys"
  chown "$LAB_USER:$LAB_USER" "/home/$LAB_USER/.ssh/authorized_keys"
  chmod 600 "/home/$LAB_USER/.ssh/authorized_keys"
fi

echo "==> SSH: password login only for $LAB_USER from $LAB_NET"
# sshd reads sshd_config.d/*.conf in name order and the FIRST value wins, so this
# file is named 10-… to come before e.g. 50-cloud-init.conf.
cat > /etc/ssh/sshd_config.d/10-xenonet-lab.conf <<EOF
# Added by XenoNet lab setup. Remove this file to undo.
Match User $LAB_USER Address $LAB_NET
    PasswordAuthentication yes
EOF
mkdir -p /run/sshd   # missing on a fresh boot when ssh is socket-activated; sshd -t needs it
sshd -t
systemctl restart ssh 2>/dev/null || systemctl restart sshd

if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  echo "==> ufw is active: allowing SSH and HTTP from $LAB_NET only"
  ufw allow from "$LAB_NET" to any port 22 proto tcp
  ufw allow from "$LAB_NET" to any port 80 proto tcp
fi

IP="$(ip -4 -o addr show | awk '{print $4}' | grep -E '^192\.168\.56\.' | cut -d/ -f1 | head -n1 || true)"
echo
echo "Done."
echo "  Lab VM address (host-only): ${IP:-not found – is adapter 2 attached to the host-only network?}"
echo "  Lab account               : $LAB_USER"
if [ -n "$LAB_SSH_PUBKEY" ]; then
  echo "  Login                     : the SSH key you provided (password not shown)"
  echo
  echo "On Windows, add to xenonet\\.env:  XENONET_LAB_SSH_USER=$LAB_USER  and  XENONET_LAB_SSH_KEY=<private key file>"
else
  echo "  Lab account password      : $PASS"
  echo
  echo "On Windows, add to xenonet\\.env (lab-only test values):"
  echo "  XENONET_LAB_SSH_USER=$LAB_USER"
  echo "  XENONET_LAB_SSH_PASSWORD=$PASS"
fi
