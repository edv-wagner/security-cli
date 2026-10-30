#!/usr/bin/env bash
# Installs the scanner tools secaudit needs on Ubuntu/Debian (the README's brew steps are macOS only).
# Idempotent: tools that are already on PATH are skipped. sudo is only used for apt/docker steps.
#
#   scripts/install-tools-ubuntu.sh [--skip semgrep,trivy,gitleaks,nuclei,docker]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$HOME/.local/bin"
SKIP=","
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip) SKIP=",$2,"; shift 2 ;;
    -h|--help) sed -n '2,6p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

skipped() { [[ "$SKIP" == *",$1,"* ]]; }
have()    { command -v "$1" >/dev/null 2>&1; }
log()     { printf '\n==> %s\n' "$*"; }
need_sudo() { have sudo || { echo "sudo is required for: $*" >&2; exit 1; }; }

case "$(uname -m)" in
  x86_64)        GL_ARCH=x64;   NU_ARCH=amd64 ;;
  aarch64|arm64) GL_ARCH=arm64; NU_ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

mkdir -p "$BIN"
export PATH="$BIN:$PATH"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

log "base packages"
need_sudo apt
sudo apt-get update -qq
sudo apt-get install -y -qq curl wget gnupg unzip pipx ca-certificates

# Latest GitHub release tag without the leading "v".
latest() { curl -fsSL "https://api.github.com/repos/$1/releases/latest" | grep -Po '"tag_name":\s*"v?\K[^"]+' | head -1; }

# Download a release asset and verify it against the project's checksums file before extracting.
fetch_release() {  # repo version asset checksums-file
  local repo=$1 v=$2 asset=$3 sums=$4 base="https://github.com/$1/releases/download/v$2"
  curl -fsSL -o "$TMP/$asset" "$base/$asset"
  curl -fsSL -o "$TMP/$sums"  "$base/$sums"
  local want; want="$(awk -v a="$asset" '$2==a {print $1}' "$TMP/$sums")"
  [[ -n "$want" ]] || { echo "no checksum for $asset in $sums" >&2; exit 1; }
  echo "$want  $TMP/$asset" | sha256sum -c --status || { echo "checksum mismatch for $asset" >&2; exit 1; }
}

if ! skipped semgrep; then
  log "semgrep"
  if have semgrep; then echo "already installed"; else
    pipx install semgrep || { echo "pipx failed (Python too new?) — retrying with python3.12"; pipx install --python python3.12 semgrep; }
  fi
fi

if ! skipped trivy; then
  log "trivy"
  if have trivy; then echo "already installed"; else
    need_sudo apt
    wget -qO- https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor --yes -o /usr/share/keyrings/trivy.gpg
    echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
      | sudo tee /etc/apt/sources.list.d/trivy.list >/dev/null
    sudo apt-get update -qq && sudo apt-get install -y -qq trivy
  fi
fi

if ! skipped gitleaks; then
  log "gitleaks"
  if have gitleaks; then echo "already installed"; else
    v="$(latest gitleaks/gitleaks)"
    a="gitleaks_${v}_linux_${GL_ARCH}.tar.gz"
    fetch_release gitleaks/gitleaks "$v" "$a" "gitleaks_${v}_checksums.txt"
    tar -xzf "$TMP/$a" -C "$TMP" gitleaks && install -m 0755 "$TMP/gitleaks" "$BIN/gitleaks"
  fi
fi

if ! skipped nuclei; then
  log "nuclei"
  if have nuclei; then echo "already installed"; else
    v="$(latest projectdiscovery/nuclei)"
    a="nuclei_${v}_linux_${NU_ARCH}.zip"
    fetch_release projectdiscovery/nuclei "$v" "$a" "nuclei_${v}_checksums.txt"
    unzip -oq "$TMP/$a" nuclei -d "$TMP" && install -m 0755 "$TMP/nuclei" "$BIN/nuclei"
  fi
  nuclei -update-templates         # scans never download templates themselves
fi

if ! skipped docker; then
  log "docker (ZAP + testssl.sh run as containers)"
  if have docker; then echo "docker already installed"; else
    need_sudo docker
    sudo apt-get install -y -qq docker.io
  fi
  if ! id -nG | grep -qw docker; then
    sudo usermod -aG docker "$USER"
    echo "added $USER to the docker group — log out and back in, then run this script again to pull the images"
    DOCKER_PENDING=1
  fi
  if [[ -z "${DOCKER_PENDING:-}" ]]; then
    PY="$ROOT/.venv/bin/python"; [[ -x "$PY" ]] || PY=python3
    # Digest-pinned images from the (default) tools config; scans never pull.
    "$PY" -c 'from secaudit.config.models import ToolsConfig; print(*ToolsConfig().images.values(), sep="\n")' \
      | xargs -n1 docker pull
  fi
fi

log "done — checking"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "note: add ~/.local/bin to PATH for new shells" ;; esac
if [[ -x "$ROOT/.venv/bin/secaudit" ]]; then "$ROOT/.venv/bin/secaudit" doctor || true; else echo "run: secaudit doctor"; fi
