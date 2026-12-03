#!/bin/sh
# Installs the Observe private agent as a service (systemd on Linux, launchd on macOS).
#   export OBSERVE_ENROLL_TOKEN=YOUR_ENROLL_TOKEN
#   curl --proto '=https' --tlsv1.2 -fsSL __OBSERVE_URL__/agent/private/install.sh | sudo --preserve-env=OBSERVE_ENROLL_TOKEN sh
# The token is read from OBSERVE_ENROLL_TOKEN, from stdin (--enroll-stdin, when the script is run from a file) or
# from a prompt on the terminal; --enroll TOKEN still works but shows the token in the process list and your shell
# history. This script pins version __VERSION__ and the sha256 of each binary, both written into it by Observe: it
# downloads the binary for this machine, checks it against that checksum, writes the settings to
# /etc/observe-private-agent.env (readable by root only) and starts the service, which enrolls with the token on its
# first start. As soon as the agent has enrolled the token is removed from the settings. The token works once and
# expires after 24 hours. Run again without a token to upgrade: the settings and the enrolled identity are kept.
set -eu

OBSERVE_URL="__OBSERVE_URL__"
DOWNLOAD_URL="__DOWNLOAD_URL__"
VERSION="__VERSION__"
ENROLL="${OBSERVE_ENROLL_TOKEN:-}"
# sha256 of each release asset, as Observe has them (shasum format).
CHECKSUMS=$(cat <<'SUMS'
__CHECKSUMS__
SUMS
)

fail() { echo "observe-private-agent: $*" >&2; exit 1; }

NL=$(printf '\n_'); NL=${NL%_}

# valid_value accepts the characters real settings use (URLs, host lists, CIDRs, paths) and nothing a shell, an XML
# file or an env file could treat as syntax: no quotes, backslashes, dollar signs, backticks, angle brackets, ampersands
# or newlines.
valid_value() {
  case "$1" in *"$NL"*) return 1 ;; esac
  if printf '%s' "$1" | LC_ALL=C grep -q '[^A-Za-z0-9 ._:/@,*+=%~#?-]'; then return 1; fi
  return 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --enroll)
      echo "observe-private-agent: --enroll puts the token in the process list and your shell history; prefer OBSERVE_ENROLL_TOKEN or --enroll-stdin" >&2
      ENROLL="${2:-}"; shift 2 || shift ;;
    --enroll=*)
      echo "observe-private-agent: --enroll puts the token in the process list and your shell history; prefer OBSERVE_ENROLL_TOKEN or --enroll-stdin" >&2
      ENROLL="${1#--enroll=}"; shift ;;
    --enroll-stdin) IFS= read -r ENROLL || true; shift ;;
    --url) OBSERVE_URL="${2:-}"; shift 2 || shift ;;
    --url=*) OBSERVE_URL="${1#--url=}"; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || fail "run as root (pipe to sudo sh)"
case "$(uname -s)" in
  Linux) OS=linux; command -v systemctl >/dev/null 2>&1 || fail "systemd is required on Linux (or run the Docker image instead)" ;;
  Darwin) OS=darwin; command -v launchctl >/dev/null 2>&1 || fail "launchctl not found" ;;
  *) fail "this script supports Linux and macOS (or run the Docker image instead)" ;;
esac

ENV_FILE=/etc/observe-private-agent.env
if [ -z "$ENROLL" ] && ! [ -f "$ENV_FILE" ] && [ -r /dev/tty ]; then
  printf 'Enroll token (from Settings > Agents in Observe): ' >/dev/tty
  stty -echo </dev/tty 2>/dev/null || true
  IFS= read -r ENROLL </dev/tty || true
  stty echo </dev/tty 2>/dev/null || true
  echo >/dev/tty
fi
if [ -z "$ENROLL" ] && ! [ -f "$ENV_FILE" ]; then
  fail "no enroll token: set OBSERVE_ENROLL_TOKEN (copy the install command from Settings > Agents in Observe)"
fi

# Everything below ends up in a service definition: refuse values that are not plain.
if [ -n "$ENROLL" ]; then
  case "$ENROLL" in obe_enroll_*) ;; *) fail "that does not look like an enroll token (it starts with obe_enroll_)" ;; esac
  valid_value "$ENROLL" || fail "the enroll token has characters a token never has; copy it again"
fi
valid_value "$OBSERVE_URL" || fail "the Observe URL has characters a URL for this agent never needs"
case "$OBSERVE_URL" in
  https://*) ;;
  http://localhost | http://localhost:* | http://127.0.0.1 | http://127.0.0.1:*) ;;
  *) fail "the Observe URL must be https:// (got: $OBSERVE_URL)" ;;
esac
case "$DOWNLOAD_URL" in https://*) ;; *) fail "the download URL must be https:// (got: $DOWNLOAD_URL)" ;; esac
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) fail "this Observe has no agent release to install yet (version '$VERSION')" ;;
esac

case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) fail "unsupported architecture $(uname -m) (amd64 and arm64 are built)" ;;
esac
BINARY="observe-private-agent_${OS}_${ARCH}"

WANT=$(printf '%s\n' "$CHECKSUMS" | awk -v name="$BINARY" '$2 == name { print $1; exit }')
case "$WANT" in
  "" ) fail "this Observe has no checksum for $BINARY $VERSION; not installing" ;;
  *[!0-9a-f]*) fail "the checksum for $BINARY is malformed; not installing" ;;
esac
[ "${#WANT}" -eq 64 ] || fail "the checksum for $BINARY is malformed; not installing"

if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"; else SHA="shasum -a 256"; fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
echo "Downloading $BINARY $VERSION…"
if command -v curl >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -fsSL -o "$TMP/$BINARY" "$DOWNLOAD_URL/$BINARY" || fail "download failed: $DOWNLOAD_URL/$BINARY"
elif command -v wget >/dev/null 2>&1; then
  wget --https-only --secure-protocol=TLSv1_2 -qO "$TMP/$BINARY" "$DOWNLOAD_URL/$BINARY" || fail "download failed: $DOWNLOAD_URL/$BINARY"
else
  fail "curl or wget is required"
fi
HAVE=$($SHA "$TMP/$BINARY" | awk '{ print $1 }')
[ "$HAVE" = "$WANT" ] || fail "checksum mismatch for $BINARY (expected $WANT, got $HAVE); not installing"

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
ENROLL=""

# waits for the agent to save its credential, then removes the spent token from the settings (and the plist).
enrolled() { [ -s "$1/credential" ]; }
await_enrollment() {
  i=0
  while [ "$i" -lt 30 ]; do
    if enrolled "$1"; then return 0; fi
    sleep 2
    i=$((i + 1))
  done
  return 1
}
scrub_token() {
  grep -v '^OBSERVE_ENROLL_TOKEN=' "$ENV_FILE" > "$TMP/env.clean" || true
  install -m 0600 "$TMP/env.clean" "$ENV_FILE"
}
had_token() { grep -q '^OBSERVE_ENROLL_TOKEN=' "$ENV_FILE"; }

if [ "$OS" = "linux" ]; then
  cat > /etc/systemd/system/observe-private-agent.service <<'UNIT'
__SYSTEMD_UNIT__
UNIT
  systemctl daemon-reload
  systemctl enable observe-private-agent >/dev/null 2>&1
  systemctl restart observe-private-agent
  STATE=/var/lib/observe-private-agent
  if had_token; then
    if await_enrollment "$STATE"; then scrub_token; echo "Enrolled; the enroll token is removed from $ENV_FILE."
    else echo "Not enrolled yet: remove the OBSERVE_ENROLL_TOKEN line from $ENV_FILE once the agent shows as connected." >&2; fi
  fi
  echo "observe-private-agent $(/usr/local/bin/observe-private-agent -version) is running (journalctl -u observe-private-agent)."
else
  # An unprivileged service account: the agent never runs as root.
  if ! dscl . -read /Users/_observe >/dev/null 2>&1; then
    USED=$( { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{ print $2 }')
    ID=300
    while printf '%s\n' "$USED" | grep -qx "$ID"; do ID=$((ID + 1)); done
    dscl . -create /Groups/_observe
    dscl . -create /Groups/_observe PrimaryGroupID "$ID"
    dscl . -create /Groups/_observe RealName "Observe private agent"
    dscl . -create /Users/_observe
    dscl . -create /Users/_observe UniqueID "$ID"
    dscl . -create /Users/_observe PrimaryGroupID "$ID"
    dscl . -create /Users/_observe UserShell /usr/bin/false
    dscl . -create /Users/_observe RealName "Observe private agent"
    dscl . -create /Users/_observe NFSHomeDirectory /var/empty
    dscl . -create /Users/_observe IsHidden 1
  fi
  STATE=/usr/local/var/observe-private-agent
  LOG=/usr/local/var/log/observe-private-agent.log
  mkdir -p "$STATE" /usr/local/var/log
  chown _observe:_observe "$STATE"
  chmod 700 "$STATE"
  : >> "$LOG"
  chown _observe:_observe "$LOG"
  chmod 640 "$LOG"

  PLIST=/Library/LaunchDaemons/live.observe.private-agent.plist
  # The settings go into the plist as values; the env file is parsed line by line, never run as shell, and anything
  # outside the known settings or the plain-character set is refused.
  write_plist() {
    : > "$TMP/environment"
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in '' | '#'*) continue ;; *=*) ;; *) fail "$ENV_FILE: not a NAME=value line: refusing to install" ;; esac
      key=${line%%=*}
      value=${line#*=}
      case "$key" in
        OBSERVE_URL | OBSERVE_ENROLL_TOKEN | OBSERVE_ALLOW_TARGETS | OBSERVE_BLOCK_METADATA | OBSERVE_CAPTURE_BODY | OBSERVE_CA_FILE | \
        HTTP_PROXY | HTTPS_PROXY | NO_PROXY | ALL_PROXY | http_proxy | https_proxy | no_proxy | all_proxy) ;;
        *) fail "$ENV_FILE: setting $key is not supported on macOS: refusing to install" ;;
      esac
      valid_value "$value" || fail "$ENV_FILE: the value of $key has characters that are not allowed on macOS (quotes, \$, backslash, <, >, &): refusing to install"
      printf '    <key>%s</key><string>%s</string>\n' "$key" "$value" >> "$TMP/environment"
    done < "$ENV_FILE"
    cat > "$TMP/plist.template" <<'PLIST'
__LAUNCHD_PLIST__
PLIST
    awk -v envfile="$TMP/environment" '/<!-- ENVIRONMENT -->/ { while ((getline l < envfile) > 0) print l; next } { print }' "$TMP/plist.template" > "$TMP/plist"
    launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
    # 0600: the settings (the enroll token until it is spent, proxy credentials) must not be readable by other users.
    install -m 0600 -o root -g wheel "$TMP/plist" "$PLIST"
    launchctl bootstrap system "$PLIST"
  }
  write_plist
  if had_token; then
    if await_enrollment "$STATE"; then
      scrub_token
      write_plist
      echo "Enrolled; the enroll token is removed from $ENV_FILE and the service definition."
    else echo "Not enrolled yet: remove the OBSERVE_ENROLL_TOKEN line from $ENV_FILE and re-run this installer once the agent shows as connected." >&2; fi
  fi
  echo "observe-private-agent $(/usr/local/bin/observe-private-agent -version) is running as _observe (log: $LOG)."
fi
echo "It shows as connected in Observe within a minute."
