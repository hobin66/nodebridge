/**
 * Shell scripts executed on target agents via Komari admin:exec.
 * The plugin writes each script to /tmp/nodebridge/<name>.sh with
 * admin:fileWrite, then runs it with admin:exec. Every script is idempotent
 * and prints KEY=value status lines the admin UI can parse.
 *
 * Layout on the agent:
 *   /var/lib/nodebridge/sing-box/sing-box        binary
 *   /var/lib/nodebridge/sing-box/config.json     sing-box server config
 *   /var/lib/nodebridge/sing-box/config.json.new pending config (deploy)
 *   /var/lib/nodebridge/sing-box/certs/          self-signed certs
 *   /etc/systemd/system/nodebridge-singbox.service  (systemd)
 *   /etc/init.d/nodebridge-singbox                  (OpenRC)
 *
 * Hardened after independent audit: version tags are validated before use,
 * install verifies the candidate binary before replacing the old one, deploy
 * checks the .new config before an atomic rename and can always roll back to
 * the previously working config, and both units rate-limit restarts.
 */

export const AGENT_WORKDIR = "/var/lib/nodebridge/sing-box";
export const AGENT_BIN = `${AGENT_WORKDIR}/sing-box`;
export const AGENT_CONFIG = `${AGENT_WORKDIR}/config.json`;
export const AGENT_CONFIG_NEW = `${AGENT_CONFIG}.new`;
export const SCRIPT_DIR = "/tmp/nodebridge";

const SYSTEMD_UNIT = `[Unit]
Description=NodeBridge sing-box
After=network.target
Wants=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
ExecStart=${AGENT_BIN} run -c ${AGENT_CONFIG}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`;

const OPENRC_UNIT = `#!/sbin/openrc-run
name="nodebridge-singbox"
description="NodeBridge sing-box"
command="${AGENT_BIN}"
command_args="run -c ${AGENT_CONFIG}"
supervisor="supervise-daemon"
respawn_delay=3
respawn_max=5
respawn_period=60
pidfile="/run/nodebridge-singbox.pid"
output_log="/var/log/nodebridge-singbox.out.log"
error_log="/var/log/nodebridge-singbox.err.log"

depend() {
    need net
}
`;

const INIT_DETECT = `INIT=unknown
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  INIT=systemd
elif command -v rc-service >/dev/null 2>&1 && [ -x /sbin/openrc-run ]; then
  INIT=openrc
elif command -v systemctl >/dev/null 2>&1; then
  INIT=systemd
fi`;

/** Read-only environment probe. Output: KEY=value lines. */
export function probeScript(): string {
  return `#!/bin/sh
# NodeBridge probe (read-only)
${INIT_DETECT}
ARCH=$(uname -m)
LIBC=unknown
if ldd /bin/sh 2>/dev/null | grep -qi musl; then
  LIBC=musl
elif grep -qi alpine /etc/os-release 2>/dev/null; then
  LIBC=musl
elif ldd --version 2>&1 | grep -qi glibc; then
  LIBC=glibc
fi
HAS_CURL=0; command -v curl >/dev/null 2>&1 && HAS_CURL=1
HAS_WGET=0; command -v wget >/dev/null 2>&1 && HAS_WGET=1
HAS_OPENSSL=0; command -v openssl >/dev/null 2>&1 && HAS_OPENSSL=1
HAS_TAR=0; command -v tar >/dev/null 2>&1 && HAS_TAR=1
SINGBOX_AT=
for p in "${AGENT_BIN}" /var/lib/nodectl-agent/sing-box /usr/local/bin/sing-box /etc/sing-box/sing-box; do
  if [ -x "$p" ]; then SINGBOX_AT=$p; break; fi
done
if [ -z "$SINGBOX_AT" ] && command -v sing-box >/dev/null 2>&1; then
  SINGBOX_AT=$(command -v sing-box)
fi
SINGBOX_VERSION=
if [ -n "$SINGBOX_AT" ]; then
  SINGBOX_VERSION=$("$SINGBOX_AT" version 2>/dev/null | head -n 1)
fi
NODECTL_ADOPTABLE=0
[ -f /var/lib/nodectl-agent/protocols.json ] && NODECTL_ADOPTABLE=1
CONFIG_EXISTS=0
[ -f "${AGENT_CONFIG}" ] && CONFIG_EXISTS=1
echo "INIT=$INIT"
echo "ARCH=$ARCH"
echo "LIBC=$LIBC"
echo "HAS_CURL=$HAS_CURL"
echo "HAS_WGET=$HAS_WGET"
echo "HAS_OPENSSL=$HAS_OPENSSL"
echo "HAS_TAR=$HAS_TAR"
echo "SINGBOX_AT=$SINGBOX_AT"
echo "SINGBOX_VERSION=$SINGBOX_VERSION"
echo "NODECTL_ADOPTABLE=$NODECTL_ADOPTABLE"
echo "CONFIG_EXISTS=$CONFIG_EXISTS"
echo "UID=$(id -u)"
echo "PROBE_OK=1"
`;
}

/**
 * Download & install the sing-box binary (no config written).
 * Candidates in order: libc-matching build, generic static build, other-libc
 * build. A candidate is only installed after `version` runs successfully, so
 * a failed install never destroys a working binary.
 * `pinnedVersion` is validated both server-side and here (defense in depth:
 * it must never reach the shell unvalidated).
 */
export function installScript(pinnedVersion = ""): string {
  return `#!/bin/sh
# NodeBridge: install sing-box binary to ${AGENT_BIN}
set -u
WORKDIR="${AGENT_WORKDIR}"
BIN="$WORKDIR/sing-box"
mkdir -p "$WORKDIR" || exit 1
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv7|armhf) ARCH=armv7 ;;
  i386|i686) ARCH=386 ;;
  *) echo "INSTALL_ERROR=unsupported arch $ARCH"; exit 1 ;;
esac
LIBC=""
if ldd /bin/sh 2>/dev/null | grep -qi musl || grep -qi alpine /etc/os-release 2>/dev/null; then
  LIBC=musl
fi
TAG="${pinnedVersion}"
case "$TAG" in
  v[0-9]*.[0-9]*.[0-9]*|[0-9]*.[0-9]*.[0-9]*)
    case "$TAG" in v*) ;; *) TAG="v$TAG" ;; esac
    ;;
  "") ;;
  *) echo "INSTALL_ERROR=invalid version tag"; exit 1 ;;
esac
if [ -z "$TAG" ]; then
  if command -v curl >/dev/null 2>&1; then
    TAG=$(curl -fsSL -m 15 https://api.github.com/repos/SagerNet/sing-box/releases/latest 2>/dev/null | sed -n 's/.*"tag_name": *"\\([^"]*\\)".*/\\1/p' | head -n 1)
  fi
  if [ -z "$TAG" ] && command -v wget >/dev/null 2>&1; then
    TAG=$(wget -qO- -T 15 https://api.github.com/repos/SagerNet/sing-box/releases/latest 2>/dev/null | sed -n 's/.*"tag_name": *"\\([^"]*\\)".*/\\1/p' | head -n 1)
  fi
fi
[ -n "$TAG" ] || { echo "INSTALL_ERROR=cannot resolve latest sing-box version from GitHub API"; exit 1; }
echo "TAG=$TAG"
if [ "$LIBC" = "musl" ]; then
  PREFERRED="-musl"; OTHER="-glibc"
else
  PREFERRED="-glibc"; OTHER="-musl"
fi
download() {
  url="$1"; out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -m 300 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 300 -O "$out" "$url"
  else
    return 1
  fi
}
TMP=$(mktemp -d) || { echo "INSTALL_ERROR=mktemp failed"; exit 1; }
trap 'rm -rf "$TMP"' EXIT
OK=0
for suf in "$PREFERRED" "" "$OTHER"; do
  fname="sing-box-$TAG-linux-$ARCH$suf.tar.gz"
  url="https://github.com/SagerNet/sing-box/releases/download/$TAG/$fname"
  echo "TRYING=$fname"
  if ! download "$url" "$TMP/pkg.tar.gz"; then
    echo "DOWNLOAD_FAILED=$fname"
    continue
  fi
  member=$(tar tzf "$TMP/pkg.tar.gz" 2>/dev/null | grep -E '(^|/)sing-box$' | head -n 1)
  [ -n "$member" ] || { echo "EXTRACT_FAILED=$fname"; continue; }
  rm -rf "$TMP/extract"
  mkdir -p "$TMP/extract"
  tar xzf "$TMP/pkg.tar.gz" -C "$TMP/extract" "$member" || continue
  cp "$TMP/extract/$member" "$TMP/sing-box.bin" || continue
  chmod +x "$TMP/sing-box.bin"
  if "$TMP/sing-box.bin" version >/dev/null 2>&1; then
    cp "$TMP/sing-box.bin" "$BIN.new" && mv "$BIN.new" "$BIN" || continue
    chmod +x "$BIN"
    OK=1
    break
  fi
  echo "BINARY_NOT_RUNNABLE=$fname"
  rm -f "$TMP/sing-box.bin"
done
[ "$OK" = "1" ] || { echo "INSTALL_ERROR=all download candidates failed for tag $TAG arch $ARCH"; exit 1; }
echo "VERSION=$($BIN version 2>/dev/null | head -n 1)"
echo "BIN=$BIN"
echo "INSTALL_OK=1"
`;
}

/**
 * Deploy/restart the pending config ($CONFIG.new, written by the plugin).
 * Backs up the live config first, validates the new one with
 * `sing-box check`, atomically renames it into place, installs the init unit
 * and restarts; any failure restores the previous config and restarts it.
 */
export function deployScript(needCert: boolean): string {
  const certBlock = needCert
    ? `
CERT_DIR="${AGENT_WORKDIR}/certs"
FULLCHAIN="$CERT_DIR/fullchain.pem"
PRIVKEY="$CERT_DIR/privkey.pem"
if [ ! -f "$FULLCHAIN" ] || [ ! -f "$PRIVKEY" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "DEPLOY_ERROR=openssl required to generate self-signed cert"; exit 1; }
  mkdir -p "$CERT_DIR"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 3650 \\
    -subj "/CN=www.bing.com" -keyout "$PRIVKEY.tmp" -out "$FULLCHAIN.tmp" >/dev/null 2>&1 \\
    || { rm -f "$PRIVKEY.tmp" "$FULLCHAIN.tmp"; echo "DEPLOY_ERROR=openssl self-signed cert generation failed"; exit 1; }
  mv "$PRIVKEY.tmp" "$PRIVKEY" && mv "$FULLCHAIN.tmp" "$FULLCHAIN" || { echo "DEPLOY_ERROR=installing generated cert failed"; exit 1; }
  echo "CERT_GENERATED=1"
fi
`
    : "";
  return `#!/bin/sh
# NodeBridge deploy: validate $CONFIG.new, swap in, restart via init unit.
BIN="${AGENT_BIN}"
CONFIG="${AGENT_CONFIG}"
NEW="${AGENT_CONFIG_NEW}"
WORKDIR="${AGENT_WORKDIR}"
[ -x "$BIN" ] || { echo "DEPLOY_ERROR=sing-box binary missing at $BIN (run install first)"; exit 1; }
[ -f "$NEW" ] || { echo "DEPLOY_ERROR=pending config missing at $NEW"; exit 1; }
mkdir -p "$WORKDIR"
${certBlock}if [ -f "$CONFIG" ]; then
  cp "$CONFIG" "$CONFIG.prev" || { echo "DEPLOY_ERROR=backing up current config failed"; exit 1; }
fi
rollback() {
  echo "ROLLING_BACK=1"
  if [ -f "$CONFIG.prev" ]; then
    cp "$CONFIG.prev" "$CONFIG" && echo "CONFIG_RESTORED=1" || echo "CONFIG_RESTORED=0"
  else
    rm -f "$CONFIG"
    echo "CONFIG_RESTORED=0"
  fi
}
alive() {
  pidof sing-box >/dev/null 2>&1 && return 0
  pgrep -f 'sing-box run' >/dev/null 2>&1 && return 0
  return 1
}
if ! "$BIN" check -c "$NEW" >/dev/null 2>&1; then
  echo "DEPLOY_ERROR=sing-box check failed:"
  "$BIN" check -c "$NEW" 2>&1 | head -n 20
  rollback
  exit 1
fi
mv "$NEW" "$CONFIG" || { echo "DEPLOY_ERROR=installing new config failed"; rollback; exit 1; }
${INIT_DETECT}
echo "INIT=$INIT"
case "$INIT" in
  systemd)
    cat > /etc/systemd/system/nodebridge-singbox.service <<'NB_UNIT_EOF'
${SYSTEMD_UNIT}NB_UNIT_EOF
    systemctl daemon-reload || { echo "DEPLOY_ERROR=daemon-reload failed"; rollback; exit 1; }
    systemctl enable nodebridge-singbox.service >/dev/null 2>&1 || { echo "DEPLOY_ERROR=systemctl enable failed"; rollback; exit 1; }
    systemctl restart nodebridge-singbox.service || { echo "DEPLOY_ERROR=systemctl restart failed"; rollback; systemctl restart nodebridge-singbox.service >/dev/null 2>&1 || true; exit 1; }
    sleep 1
    if ! systemctl is-active --quiet nodebridge-singbox.service || ! alive; then
      echo "DEPLOY_ERROR=service not active after restart"
      rollback
      systemctl restart nodebridge-singbox.service >/dev/null 2>&1 || true
      exit 1
    fi
    ;;
  openrc)
    cat > /etc/init.d/nodebridge-singbox <<'NB_UNIT_EOF'
${OPENRC_UNIT}NB_UNIT_EOF
    chmod +x /etc/init.d/nodebridge-singbox
    rc-update add nodebridge-singbox default >/dev/null 2>&1 || { echo "DEPLOY_ERROR=rc-update add failed"; rollback; exit 1; }
    rc-service nodebridge-singbox restart || { echo "DEPLOY_ERROR=rc-service restart failed"; rollback; exit 1; }
    sleep 1
    if ! alive; then
      echo "DEPLOY_ERROR=sing-box process not running after restart"
      rollback
      rc-service nodebridge-singbox restart >/dev/null 2>&1 || true
      exit 1
    fi
    ;;
  *)
    echo "DEPLOY_ERROR=unsupported init system (need systemd or OpenRC)"
    rollback
    exit 1
    ;;
esac
cp "$CONFIG" "$CONFIG.nb-bak" 2>/dev/null || echo "WARN=backup update failed"
rm -f "$CONFIG.prev"
echo "PID=$(pidof sing-box 2>/dev/null | awk '{print $1}')"
echo "VERSION=$($BIN version 2>/dev/null | head -n 1)"
echo "DEPLOY_OK=1"
`;
}

/** Runtime status snapshot (version, active flag, pid, listen ports, config hash). */
export function statusScript(): string {
  return `#!/bin/sh
# NodeBridge status (read-only)
BIN="${AGENT_BIN}"
CONFIG="${AGENT_CONFIG}"
${INIT_DETECT}
ACTIVE=0
if [ "$INIT" = "systemd" ]; then
  systemctl is-active --quiet nodebridge-singbox.service 2>/dev/null && ACTIVE=1
elif [ "$INIT" = "openrc" ]; then
  pidof sing-box >/dev/null 2>&1 && ACTIVE=1
fi
PID=$(pidof sing-box 2>/dev/null | awk '{print $1}')
[ -n "$PID" ] || PID=$(pgrep -f 'sing-box run' 2>/dev/null | head -n 1)
echo "INIT=$INIT"
echo "ACTIVE=$ACTIVE"
echo "PID=$PID"
if [ -x "$BIN" ]; then
  echo "VERSION=$($BIN version 2>/dev/null | head -n 1)"
else
  echo "VERSION="
fi
if [ -f "$CONFIG" ]; then
  H=$(md5sum "$CONFIG" 2>/dev/null | cut -c1-16)
  [ -n "$H" ] || H=$(sha256sum "$CONFIG" 2>/dev/null | cut -c1-16)
  echo "CONFIG_HASH=$H"
fi
PORTS=
if command -v ss >/dev/null 2>&1; then
  PORTS=$(ss -tulnp 2>/dev/null | grep sing-box | awk '{print $5}' | sed 's/.*:\\([0-9][0-9]*\\)$/\\1/' | sort -un | tr '\\n' ' ')
fi
if [ -z "$PORTS" ] && command -v netstat >/dev/null 2>&1; then
  PORTS=$(netstat -tulnp 2>/dev/null | grep sing-box | awk '{print $4}' | sed 's/.*:\\([0-9][0-9]*\\)$/\\1/' | sort -un | tr '\\n' ' ')
fi
echo "PORTS=$PORTS"
echo "STATUS_OK=1"
`;
}

/** Stop/disable the unit; optionally wipe /var/lib/nodebridge entirely. */
export function removeScript(clean: boolean): string {
  return `#!/bin/sh
# NodeBridge remove
${INIT_DETECT}
if [ "$INIT" = "systemd" ]; then
  systemctl disable --now nodebridge-singbox.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/nodebridge-singbox.service
  systemctl daemon-reload >/dev/null 2>&1 || true
elif [ "$INIT" = "openrc" ]; then
  rc-service nodebridge-singbox stop >/dev/null 2>&1 || true
  rc-update del nodebridge-singbox default >/dev/null 2>&1 || true
  rm -f /etc/init.d/nodebridge-singbox
else
  echo "REMOVE_ERROR=unknown init system; refusing to delete files under a possibly running sing-box"
  exit 1
fi
${clean ? `rm -rf "${AGENT_WORKDIR}"` : `echo "KEPT_WORKDIR=${AGENT_WORKDIR}"`}
echo "REMOVE_OK=1"
`;
}
