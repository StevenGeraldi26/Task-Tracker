#!/usr/bin/env sh
# Download Go modules directly; on failure retry once through $FETCH_PROXY if set.
# Usage: ./scripts/fetch.sh        (optional: FETCH_PROXY=http://proxy.example.com:8080)
set -u
export GOTOOLCHAIN=local   # never auto-download a newer Go toolchain

if go mod download; then
  echo "Modules downloaded directly."
  exit 0
fi

if [ -z "${FETCH_PROXY:-}" ]; then
  echo "Direct fetch failed. If you are behind a proxy, set FETCH_PROXY and run again." >&2
  exit 1
fi
echo "Direct fetch failed; retrying through proxy $FETCH_PROXY" >&2
export HTTP_PROXY="$FETCH_PROXY" HTTPS_PROXY="$FETCH_PROXY"
if ! go mod download; then
  echo "Fetch failed through the proxy too. If the error mentions x509/certificate, see README 'Proxy CA certificate'." >&2
  exit 1
fi
go mod verify
