#!/usr/bin/env bash
# Install Auditor for the current Linux user: Python environment, Gitleaks, folders and systemd user units.
#
#   scripts/install.sh [--port 8113] [--listen 127.0.0.1] [--tls self-signed|proxy] [--https-url URL] [--no-units]
#
#   --tls self-signed  (default) serve HTTPS directly with a certificate generated in .private/.
#                      Browsers warn once about the self-signed certificate.
#   --tls proxy        serve plain HTTP on the port for a local reverse proxy (Caddy, nginx) that provides HTTPS
#                      and forwards from 127.0.0.1. Pass --https-url with the proxy's address.
#   --no-units         prepare everything but do not install or start the systemd units.
#
# Needs: Linux with systemd (user session), Python 3.12, openssl, and either the vendor/wheels folder (offline) or
# internet access for PyPI and the Gitleaks release. Optional system tools: pdftotext (poppler-utils),
# tesseract-ocr, bsdtar (libarchive-tools), libmagic, Docker (deep database mode).
set -euo pipefail

HOME_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
PORT=8113
LISTEN=127.0.0.1
TLS=self-signed
HTTPS_URL=""
UNITS=1
GITLEAKS_VERSION=8.30.1
GITLEAKS_X64_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --tls) TLS="$2"; shift 2 ;;
    --https-url) HTTPS_URL="$2"; shift 2 ;;
    --no-units) UNITS=0; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$TLS" in self-signed|proxy) ;; *) echo "--tls must be self-signed or proxy" >&2; exit 2 ;; esac
# Paths also appear in space-separated systemd sandbox directives.
if [[ ! "$HOME_DIR" =~ ^/[[:alnum:]_./+-]+$ ]]; then
  echo "Use an installation path containing only letters, digits, slash, dot, +, - or underscore." >&2
  exit 2
fi
if [[ ! "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( PORT > 65535 )); then
  echo "--port must be between 1 and 65535" >&2
  exit 2
fi
if [[ ! "$LISTEN" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "--listen requires an IPv4 address" >&2
  exit 2
fi
IFS=. read -ra octets <<< "$LISTEN"
for octet in "${octets[@]}"; do
  if (( 10#$octet > 255 )) || [[ "$octet" =~ ^0[0-9] ]]; then
    echo "Invalid IPv4 address for --listen" >&2
    exit 2
  fi
done
if [[ -n "$HTTPS_URL" && ! "$HTTPS_URL" =~ ^https://[a-zA-Z0-9._-]+(:[0-9]+)?(/[a-zA-Z0-9_./-]*)?$ ]]; then
  echo "--https-url requires an HTTPS address" >&2
  exit 2
fi
cd "$HOME_DIR"
umask 077

echo "1/5 Folders"
mkdir -p Target Output state .private tools/bin tools/reference work
chmod 700 Output state .private work
# Per-user private settings: the evidence key and model key files live outside the Auditor folder.
mkdir -p "$HOME/.config/auditor/keys"
chmod 700 "$HOME/.config/auditor" "$HOME/.config/auditor/keys"

echo "2/5 Python environment (.venv, Python 3.12)"
if [ ! -x .venv/bin/python ]; then
  PY="$(command -v python3.12 || true)"
  [ -n "$PY" ] || { echo "Python 3.12 is required (python3.12 not found)." >&2; exit 1; }
  "$PY" -m venv .venv
fi
if [ -d vendor/wheels ]; then
  # --no-index alone still follows the model URL in the lock file. Preserve its hash on the local wheel.
  .venv/bin/python - <<'PYTHON'
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

wheels = Path("vendor/wheels")
lock = Path("requirements.lock").read_text()
def local_wheel(match):
    url = urlsplit(match[0])
    wheel = wheels / Path(url.path).name
    if not wheel.is_file():
        sys.exit(f"Missing offline wheel: {wheel}")
    return wheel.resolve().as_uri() + "#" + url.fragment

lock = re.sub(r"https://[^\s]+", local_wheel, lock)
subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--no-index", "--find-links",
                str(wheels), "-r", "/dev/stdin"], input=lock.encode(), check=True)
PYTHON
else
  .venv/bin/python -m pip install --quiet -r requirements.lock
fi
cat > .venv/bin/auditor <<'WRAPPER'
#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
exec .venv/bin/python -m auditor.cli "$@"
WRAPPER
chmod 755 .venv/bin/auditor

echo "3/5 Gitleaks $GITLEAKS_VERSION"
if [ ! -x tools/bin/gitleaks ] && [ -d vendor/wheels ]; then
  echo "Offline install: provide tools/bin/gitleaks separately (see docs/SETUP.md)." >&2
elif [ ! -x tools/bin/gitleaks ]; then
  case "$(uname -m)" in
    x86_64) ARCH=x64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "No Gitleaks build for $(uname -m); Gitleaks checks stay off." >&2; ARCH="" ;;
  esac
  if [ -n "$ARCH" ]; then
    TMP="$(mktemp -d)"
    BASE_URL="https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION"
    FILE="gitleaks_${GITLEAKS_VERSION}_linux_${ARCH}.tar.gz"
    if curl -fsSL -o "$TMP/$FILE" "$BASE_URL/$FILE" && curl -fsSL -o "$TMP/checksums.txt" "$BASE_URL/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; then
      EXPECTED="$(grep " $FILE\$" "$TMP/checksums.txt" | cut -d' ' -f1)"
      [ "$ARCH" = x64 ] && EXPECTED="$GITLEAKS_X64_SHA256"
      ACTUAL="$(sha256sum "$TMP/$FILE" | cut -d' ' -f1)"
      if [ -n "$EXPECTED" ] && [ "$EXPECTED" = "$ACTUAL" ]; then
        tar -xzf "$TMP/$FILE" -C "$TMP" gitleaks LICENSE
        install -m 755 "$TMP/gitleaks" tools/bin/gitleaks
        mkdir -p tools/licenses && cp "$TMP/LICENSE" tools/licenses/gitleaks-LICENSE
      else
        echo "Gitleaks checksum did not match; not installed." >&2
      fi
    else
      echo "Could not download Gitleaks; Gitleaks checks stay off until tools/bin/gitleaks exists." >&2
    fi
    rm -rf "$TMP"
  fi
fi

echo "Checking document tools (missing optional tools reduce scan coverage)"
scripts/check_dependencies.sh || echo "Review the missing prerequisites above and see docs/SETUP.md." >&2

echo "4/5 Local keys and reference data"
.venv/bin/python -c "from auditor.config import installation_paths as p; x = p(); x.prepare(); x.evidence_key()"
if [ ! -e tools/reference/PSL.json ]; then
  echo "    Offline reference data is missing. When this computer may use the internet, run: .venv/bin/auditor update-data"
fi

SERVER_OPTIONS="--proxy-headers --forwarded-allow-ips 127.0.0.1,::1"
if [ "$TLS" = self-signed ]; then
  HOST_IP="$LISTEN"
  if [ "$HOST_IP" = 0.0.0.0 ]; then
    HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [ ! -s .private/tls.key ] || [ ! -s .private/tls.crt ]; then
    NAME="$(hostname -f 2>/dev/null || hostname)"
    IPS="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9.]+$' | sed 's/^/IP:/' | paste -sd, - || true)"
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$NAME" \
      -addext "subjectAltName=DNS:$NAME,DNS:localhost,IP:127.0.0.1${IPS:+,$IPS}" \
      -keyout .private/tls.key -out .private/tls.crt 2>/dev/null
    chmod 600 .private/tls.key .private/tls.crt
  fi
  SERVER_OPTIONS="--ssl-keyfile $HOME_DIR/.private/tls.key --ssl-certfile $HOME_DIR/.private/tls.crt"
  [ -n "$HTTPS_URL" ] || HTTPS_URL="https://${HOST_IP:-localhost}:$PORT/"
fi
ENVIRONMENT=""
[ -n "$HTTPS_URL" ] && ENVIRONMENT="Environment=AUDITOR_HTTPS_URL=$HTTPS_URL"

echo "5/5 systemd user units"
if [ "$UNITS" = 1 ]; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  mkdir -p "$UNIT_DIR"
  sed -e "s#@AUDITOR_HOME@#$HOME_DIR#g" -e "s#@SERVER_OPTIONS@#$SERVER_OPTIONS#" -e "s#^@ENVIRONMENT@\$#$ENVIRONMENT#" \
      -e '/^# Template:/d;/^# ~\/.config/d' systemd/auditor-web.service > "$UNIT_DIR/auditor-web.service"
  sed -e "s#@LISTEN@#$LISTEN:$PORT#" -e '/^# Template:/d' systemd/auditor-web.socket > "$UNIT_DIR/auditor-web.socket"
  chmod 644 "$UNIT_DIR/auditor-web.service" "$UNIT_DIR/auditor-web.socket"
  systemctl --user daemon-reload
  # Rebind the socket on upgrades too. An already active socket keeps its old listener.
  systemctl --user enable auditor-web.socket
  systemctl --user restart auditor-web.socket auditor-web.service
  echo "    Installed. Keep it running after logout with: loginctl enable-linger ${USER:-$(id -un)} (needs an administrator once)."
fi
echo
echo "Done. Put files to audit in $HOME_DIR/Target and open ${HTTPS_URL:-the HTTPS address of your reverse proxy}."
