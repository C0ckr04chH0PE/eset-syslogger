#!/usr/bin/env bash
# build-in-docker.sh - runs validate.sh and build.sh in a disposable Debian container, the repository at /work
#   ./scripts/build-in-docker.sh [build.sh arguments]        e.g. ./scripts/build-in-docker.sh --seed-only
# For hosts without the build tools, e.g. Windows with Docker Desktop, or macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1                                   # Git Bash on Windows must not rewrite the container paths
host_pwd="$(pwd -W 2>/dev/null || pwd)"                     # Windows path for Docker Desktop, else as is
docker run --rm --cap-add NET_ADMIN -v "$host_pwd:/work" -w /work debian:trixie-slim bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null
  apt-get install -y -q --no-install-recommends qemu-utils xorriso openssl curl python3 ca-certificates dash nftables rsyslog rsyslog-openssl systemd shellcheck whois gnupg >/dev/null
  bash scripts/validate.sh
  bash build.sh "$@"' -- "$@"
