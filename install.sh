#!/usr/bin/env bash
# install.sh - get the portal running. Scanner tools are NOT installed here any more:
# open the portal, go to "Plugins" and click Install (RustScan, httpx, nuclei, Vuls, testssl.sh, ...).
#
# What this script does: install the build prerequisites (curl, a C compiler), Rust (rustup, ~/.cargo, no root),
# build the portal in release mode and start it.
#
# Usage: ./install.sh [options]
#   --scope VALUE    SCOPE for the server: "any", or e.g. "127.0.0.0/8,192.168.1.0/24"
#                    (default: $SCOPE if set, otherwise "any" = scan any target; use --scope "127.0.0.0/8,::1" to restrict)
#   --no-run         build only, do not start the portal
#   --ask            ask for confirmation before each install step
#   --check          only report what is installed / missing, change nothing
#   --dry-run        print what would be done, change nothing
#   --no-rust        do not install the Rust toolchain
#   -y, --yes        accepted for compatibility (already the default)
#   -h, --help       show this help
#
# System packages (curl, a C compiler) are installed with your package manager via sudo.
# Rust goes to ~/.cargo (rustup). Plugins go to ~/.local/share/vuln-scanner/plugins (see PLUGIN_DIR).

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

CHECK=0 DRY=0 YES=1 DO_RUST=1 DO_RUN=1
SCOPE_ARG="${SCOPE:-any}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------- output helpers ----------
if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; N=$'\033[0m'; else B= G= R= Y= N=; fi
info() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '  %s✔%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*" >&2; }
bad()  { printf '  %s✘%s %s\n' "$R" "$N" "$*"; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK=1 ;;
    --dry-run) DRY=1 ;;
    -y|--yes) YES=1 ;;
    --ask) YES=0 ;;
    --no-run) DO_RUN=0 ;;
    --scope) [ $# -ge 2 ] || die "--scope needs a value"; SCOPE_ARG="$2"; shift ;;
    --no-rust) DO_RUST=0 ;;
    # Options of the old installer: tools are installed from the Plugins page now.
    --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; warn "--prefix is ignored: plugins are installed from the portal (Plugins page, PLUGIN_DIR)"; shift ;;
    --with-nmap|--no-nmap|--no-rustscan|--no-vuls|--no-nuclei|--no-httpx|--no-sslscan)
      warn "$1 is ignored: scanner tools are installed from the portal (Plugins page)" ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

# ---------- environment detection ----------
OS="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "$OS" in
  Linux|Darwin) ;;
  *) die "unsupported OS: $OS (Linux and macOS only)" ;;
esac

PM=""
for p in apt-get dnf yum pacman zypper apk brew; do
  if command -v "$p" >/dev/null 2>&1; then PM="$p"; break; fi
done

SUDO=""
if [ "$(id -u)" -ne 0 ] && [ "$PM" != "brew" ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi
fi

have() { command -v "$1" >/dev/null 2>&1; }
# `cargo` may live in ~/.cargo/bin without being on PATH yet.
CARGO_ENV="${CARGO_HOME:-${HOME}/.cargo}/env"
[ -f "$CARGO_ENV" ] && . "$CARGO_ENV" || true

run() {
  if [ "$DRY" -eq 1 ]; then printf '  [dry-run] %s\n' "$*"; return 0; fi
  "$@"
}

confirm() {
  [ "$YES" -eq 1 ] || [ "$DRY" -eq 1 ] && return 0
  [ -t 0 ] || die "not a terminal; re-run with --yes to proceed non-interactively"
  read -r -p "  $1 [y/N] " a
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

pkg_install() { # pkg_install <pkg>...  (names are for the detected package manager)
  [ -n "$PM" ] || die "no supported package manager found; install manually: $*"
  if [ "$PM" != "brew" ] && [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then
    die "need root to install packages ($*) but sudo is not available"
  fi
  case "$PM" in
    apt-get) run $SUDO apt-get update -qq; run $SUDO apt-get install -y "$@" ;;
    dnf)     run $SUDO dnf install -y "$@" ;;
    yum)     run $SUDO yum install -y "$@" ;;
    pacman)  run $SUDO pacman -S --needed --noconfirm "$@" ;;
    zypper)  run $SUDO zypper --non-interactive install "$@" ;;
    apk)     run $SUDO apk add "$@" ;;
    brew)    run brew install "$@" ;;
  esac
}

# ---------- status ----------
print_status() {
  info "Status"
  local missing=0
  for t in curl cc; do
    if have "$t"; then ok "$t"; else bad "$t (missing)"; missing=1; fi
  done
  if [ "$DO_RUST" -eq 1 ]; then
    if have cargo; then ok "cargo: $(cargo --version)"; else bad "cargo (missing)"; missing=1; fi
  fi
  ok "scanner tools: managed from the portal (Plugins page)"
  return "$missing"
}

if [ "$CHECK" -eq 1 ]; then
  if print_status; then exit 0; else exit 1; fi
fi

# ---------- installers ----------
install_base() {
  local need=()
  have curl || need+=(curl)
  have cc || need+=("$(case "$PM" in apt-get) echo build-essential ;; dnf|yum) echo gcc ;; pacman) echo base-devel ;; zypper) echo gcc ;; apk) echo build-base ;; brew) echo "" ;; esac)")
  # drop empty entries (brew: Xcode CLT provides cc)
  local pk=(); for x in "${need[@]:-}"; do [ -n "$x" ] && pk+=("$x"); done
  if [ "${#pk[@]}" -gt 0 ]; then
    info "Installing base packages: ${pk[*]}"
    confirm "Install ${pk[*]} with $PM?" || die "base packages are required"
    pkg_install "${pk[@]}"
  fi
  have cc || [ "$DRY" -eq 1 ] || [ "$PM" != "brew" ] || warn "no C compiler: run 'xcode-select --install'"
}

install_rust() {
  if have cargo; then ok "Rust already installed ($(cargo --version))"; return; fi
  info "Installing Rust via rustup (to ~/.cargo, no root)"
  confirm "Download and run the official rustup installer from sh.rustup.rs?" || { warn "skipped Rust"; return; }
  if [ "$DRY" -eq 1 ]; then echo "  [dry-run] curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy"; return; fi
  local tmp; tmp="$(mktemp)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$tmp"
  sh "$tmp" -y --profile minimal -c clippy
  rm -f "$tmp"
  CARGO_ENV="${CARGO_HOME:-${HOME}/.cargo}/env"
  . "$CARGO_ENV"
  ok "Rust installed: $(cargo --version)"
}

# ---------- main ----------
info "vuln-scanner installer  (os=${OS} arch=${ARCH_RAW} pkg-manager=${PM:-none})"
[ "$DRY" -eq 1 ] && warn "dry-run: nothing will be changed"

install_base
[ "$DO_RUST" -eq 1 ] && install_rust

if [ "$DRY" -eq 1 ]; then
  info "Would build and start the portal (cargo run --release -p vs-server)"
  exit 0
fi

echo
STATUS_OK=0
print_status || STATUS_OK=1
[ "$STATUS_OK" -eq 0 ] || die "prerequisites are missing (see above)"

cd "$PROJECT_DIR"
if [ "$DO_RUN" -eq 0 ]; then
  info "Building the portal"
  cargo build --release -p vs-server
  echo
  echo "Run later with:  cd ${PROJECT_DIR} && cargo run --release -p vs-server"
  echo "Then open the portal and use the Plugins page to install the scanner tools."
  exit 0
fi

echo
info "Building and starting the portal"
if [ -n "$SCOPE_ARG" ]; then
  export SCOPE="$SCOPE_ARG"
  info "scope: $SCOPE"
  [ "$SCOPE" = "any" ] && warn "scope=any: the portal will accept ANY target. Only scan systems you are authorised to test; restrict with --scope \"127.0.0.0/8,::1,<your CIDR>\""
else
  warn "scope: loopback only (default). To scan other targets: ./install.sh --scope any   (or SCOPE=\"192.168.1.0/24\")"
fi
echo "  Portal:  http://${BIND:-127.0.0.1:8080}   (Ctrl+C to stop)"
echo "  Next:    open it, go to Plugins and click \"Install all missing Core plugins\"."
exec cargo run --release -p vs-server
