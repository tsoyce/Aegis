#!/bin/sh
# Установка Aegis из релиза: curl -fsSL <адрес>/install.sh | sh
# Скачивает бинарник, сверяет sha256 и запускает `aegis install`
# (systemd, режим наблюдения — никого не банит).
set -eu
REPO="${AEGIS_REPO:-tsoyce/aegis}"
VER="${AEGIS_VERSION:-latest}"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Архитектура $(uname -m) не поддерживается" >&2; exit 1 ;;
esac
[ "$(id -u)" = 0 ] || { echo "Нужен root" >&2; exit 1; }
if [ "$VER" = latest ]; then
  URL="https://github.com/$REPO/releases/latest/download"
else
  URL="https://github.com/$REPO/releases/download/$VER"
fi
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
curl -fsSLO "$URL/aegis-linux-$ARCH"
curl -fsSLO "$URL/aegis-linux-$ARCH.sha256"
sha256sum -c "aegis-linux-$ARCH.sha256"
chmod +x "aegis-linux-$ARCH"
"./aegis-linux-$ARCH" install
