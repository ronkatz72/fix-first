#!/usr/bin/env bash
# Downloads a file over HTTPS and checks it against a SHA-256 pinned by the caller, not against
# a checksum file published next to it (a compromised release can ship matching checksums).
#
# Usage: fetch-verified.sh URL SHA256 OUTPUT
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 URL SHA256 OUTPUT" >&2
  exit 2
fi
url=$1
sha256=$2
output=$3

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --max-time 120 --output "$output" "$url"
echo "$sha256  $output" | sha256sum --check --strict
