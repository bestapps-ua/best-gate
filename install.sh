#!/usr/bin/env bash
# bestgate bootstrap for Ubuntu/Debian: makes sure Node.js >= 22.13 is installed,
# installs the package globally and starts `bestgate setup`.
# Run as root on a tunnel server. Options: --yes (do not ask before installing Node.js).
set -euo pipefail

MIN_NODE="22.13.0"
NODE_MAJOR="24"
PACKAGE="@bestapps/bestgate"

assume_yes=0
for arg in "$@"; do
  case "$arg" in
    --yes|-y) assume_yes=1 ;;
    -h|--help) echo "Usage: install.sh [--yes]"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root (sudo ./install.sh)"

[ -r /etc/os-release ] || die "cannot read /etc/os-release"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}:${ID_LIKE:-}" in
  ubuntu:*|debian:*|*:*ubuntu*|*:*debian*) ;;
  *) die "this script supports Ubuntu and Debian only (found: ${PRETTY_NAME:-unknown})" ;;
esac

# true when "$1" >= "$2" (dotted versions)
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]; }

node_ok() {
  command -v node >/dev/null 2>&1 || return 1
  version_ge "$(node -p 'process.versions.node')" "$MIN_NODE"
}

if node_ok; then
  echo "Node.js $(node -p 'process.versions.node') found."
else
  if command -v node >/dev/null 2>&1; then
    echo "Node.js $(node -p 'process.versions.node') is older than the required $MIN_NODE."
  else
    echo "Node.js is not installed. bestgate needs $MIN_NODE or newer."
  fi
  echo
  echo "This script can install Node.js ${NODE_MAJOR} LTS system-wide. It will:"
  echo "  1. download the NodeSource setup script from https://deb.nodesource.com/setup_${NODE_MAJOR}.x"
  echo "     and run it as root (it adds the NodeSource apt repository)"
  echo "  2. run: apt-get install -y nodejs"
  if [ "$assume_yes" -ne 1 ]; then
    printf 'Install Node.js %s now? [y/N] ' "$NODE_MAJOR"
    read -r answer </dev/tty || answer=""
    case "$answer" in
      y|Y|yes|YES) ;;
      *) die "Node.js not installed; install Node ${NODE_MAJOR} LTS yourself and run this script again" ;;
    esac
  fi
  command -v curl >/dev/null 2>&1 || { apt-get update && apt-get install -y curl ca-certificates; }
  setup_script="$(mktemp)"
  trap 'rm -f "$setup_script"' EXIT
  curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" -o "$setup_script"
  bash "$setup_script"
  rm -f "$setup_script"
  apt-get install -y nodejs
  node_ok || die "Node.js is still missing or too old after the installation"
fi

# The server side must not depend on a Node under /home or /root (systemd units run it).
node_path="$(command -v node)"
case "$(readlink -f "$node_path")" in
  /home/*|/root/*) die "node is installed under a home directory ($node_path); install it system-wide (for example /usr/bin/node)" ;;
esac

echo
echo "Installing $PACKAGE (npm install -g $PACKAGE)"
npm install -g "$PACKAGE"

echo
exec bestgate setup
