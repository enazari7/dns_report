#!/usr/bin/env bash
#
# Install from a git checkout.
#
#   git clone https://github.com/enazari7/dns_report
#   cd dns_report
#   sudo bash deploy/install.sh            # interactive
#   sudo bash deploy/install.sh --yes ...  # same flags as install.py
#
# This is deliberately a thin wrapper. It builds install.py from the checkout
# and runs it, so a git install and a single-file install go through exactly
# the same code: the same prerequisite checks, the same venv repair, the same
# port-safety check, the same doctor run. Two installers implemented twice
# drift apart; this one cannot.
#
# Nothing here is specific to a particular server. Run it on any systemd Linux
# with Python 3.10 or newer.

set -euo pipefail

die() { printf '\033[1;31m  x %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root:  sudo bash deploy/install.sh"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -d "$REPO/src/smartdns_dash" ]] \
  || die "$REPO/src/smartdns_dash is missing - run this from a full checkout"

command -v systemctl >/dev/null || die "systemd is required (systemctl not found)"

# Pick the newest Python >= 3.10 on PATH. Distributions whose default python3
# is older may offer a newer one side by side (RHEL/Alma/Rocky 9: `dnf install
# python3.11`); this finds it without the operator having to say so. Debian 11
# and Ubuntu 20.04 have none.
PY=""
for cand in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$cand" >/dev/null 2>&1 \
     && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
        2>/dev/null; then
    PY="$(command -v "$cand")"
    break
  fi
done

if [[ -z "$PY" ]]; then
  have="$(python3 -V 2>&1 || echo 'no python3')"
  die "Python 3.10+ is required; found: $have
      Install a newer one alongside the system Python, then re-run:
        RHEL/Alma/Rocky:   dnf install -y python3.11
        openSUSE:          zypper install -y python311
      Debian 11 and Ubuntu 20.04 have no newer Python in their repositories:
      upgrade to Debian 12 or Ubuntu 22.04, or newer."
fi
echo "==> using $PY ($("$PY" -V 2>&1))"

"$PY" "$REPO/tools/build_installer.py"
exec "$PY" "$REPO/install.py" "$@"
