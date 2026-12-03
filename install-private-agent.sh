#!/bin/sh
# Installs the Observe private agent as a service (systemd on Linux, launchd on macOS).
#   curl -fsSL __OBSERVE_URL__/agent/private/install.sh | sudo sh -s -- --enroll YOUR_ENROLL_TOKEN
# Downloads the binary for this machine, checks it against the release's checksums.txt, writes the settings to
# /etc/observe-private-agent.env (readable by root only) and starts the service, which enrolls with the token on its
# first start. The token works once and expires after 24 hours. Run again without --enroll to upgrade: the settings
# and the enrolled identity are kept.
set -eu

OBSERVE_URL="__OBSERVE_URL__"
DOWNLOAD_URL="__DOWNLOAD_URL__"
ENROLL=""

while [ $# -gt 0 ]; do
  case "$1" in
    --enroll) ENROLL="${2:-}"; shift 2 ;;
    --enroll=*) ENROLL="${1#--enroll=}"; shift ;;
    --url) OBSERVE_URL="${2:-}"; shift 2 ;;
    --url=*) OBSERVE_URL="${1#--url=}"; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

fail() { echo "observe-private-agent: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "run as root (pipe to sudo sh)"
case "$(uname -s)" in
  Linux) OS=linux; command -v systemctl >/dev/null 2>&1 || fail "systemd is required on Linux (or run the Docker image instead)" ;;
  Darwin) OS=darwin; command -v launchctl >/dev/null 2>&1 || fail "launchctl not found" ;;
  *) fail "this script supports Linux and macOS (or run the Docker image instead)" ;;
esac

ENV_FILE=/etc/observe-private-agent.env
if [ -z "$ENROLL" ] && ! [ -f "$ENV_FILE" ]; then
  fail "pass --enroll (copy the install command from Settings > Agents in Observe)"
fi

case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) fail "unsupported architecture $(uname -m) (amd64 and arm64 are built)" ;;
esac
BINARY="observe-private-agent_${OS}_${ARCH}"

if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"; else SHA="shasum -a 256"; fi
if command -v curl >/dev/null 2>&1; then GET="curl -fsSL -o"; else GET="wget -qO"; fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
echo "Downloading $BINARY…"
$GET "$TMP/$BINARY" "$DOWNLOAD_URL/$BINARY" || fail "download failed: $DOWNLOAD_URL/$BINARY"
$GET "$TMP/checksums.txt" "$DOWNLOAD_URL/checksums.txt" || fail "download failed: $DOWNLOAD_URL/checksums.txt"
(cd "$TMP" && grep " $BINARY\$" checksums.txt | $SHA -c - >/dev/null) || fail "checksum mismatch for $BINARY; not installing"

mkdir -p /usr/local/bin
install -m 0755 "$TMP/$BINARY" /usr/local/bin/observe-private-agent

# Settings: keep what is there (an allowlist, a proxy), replace the URL and the enroll token.
umask 077
{
  [ -f "$ENV_FILE" ] && grep -v -e '^OBSERVE_URL=' -e '^OBSERVE_ENROLL_TOKEN=' "$ENV_FILE" || true
  printf 'OBSERVE_URL=%s\n' "$OBSERVE_URL"
  [ -n "$ENROLL" ] && printf 'OBSERVE_ENROLL_TOKEN=%s\n' "$ENROLL"
  true
} > "$TMP/env"
install -m 0600 "$TMP/env" "$ENV_FILE"

if [ "$OS" = "linux" ]; then
  cat > /etc/systemd/system/observe-private-agent.service <<'UNIT'
__SYSTEMD_UNIT__
UNIT
  systemctl daemon-reload
  systemctl enable observe-private-agent >/dev/null 2>&1
  systemctl restart observe-private-agent
  echo "observe-private-agent $(/usr/local/bin/observe-private-agent -version) is running (journalctl -u observe-private-agent)."
else
  mkdir -p /usr/local/var/observe-private-agent /usr/local/var/log
  chmod 700 /usr/local/var/observe-private-agent
  PLIST=/Library/LaunchDaemons/live.observe.private-agent.plist
  launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
  cat > "$PLIST" <<'PLIST'
__LAUNCHD_PLIST__
PLIST
  chmod 644 "$PLIST"
  launchctl bootstrap system "$PLIST"
  echo "observe-private-agent $(/usr/local/bin/observe-private-agent -version) is running (log: /usr/local/var/log/observe-private-agent.log)."
fi
echo "It shows as connected in Observe within a minute."
