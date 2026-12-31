#!/usr/bin/env bash
# Load a Trivy vulnerability database into the Docker volume used by the
# vulnera:tools image, so Trivy runs fully offline without stalling.
#
# Usage:
#   scripts/setup-trivy-db.sh /path/to/trivy-db.tar.gz
#   scripts/setup-trivy-db.sh /path/to/extracted-db-dir
#   scripts/setup-trivy-db.sh --download
#
# The tar.gz must contain trivy.db and metadata.json (the layout of the
# aquasecurity/trivy-db OCI layer). TRIVY_VOLUME overrides the volume name.
set -euo pipefail

VOL="${TRIVY_VOLUME:-vulnera-trivy}"
IMG="${VULNERA_TOOLS_IMAGE:-vulnera:tools}"

usage() {
  echo "usage: $0 <trivy-db.tar.gz|db-dir> | --download" >&2
  exit 2
}

[ $# -eq 1 ] || usage

if [ "$1" = "--download" ]; then
  docker volume create "$VOL" >/dev/null
  docker run --rm -v "$VOL":/opt/trivy-cache --entrypoint trivy "$IMG" image --download-db-only
  exit 0
fi

SRC="$(readlink -f "$1" 2>/dev/null || true)"
[ -n "$SRC" ] && [ -e "$SRC" ] || usage
docker volume create "$VOL" >/dev/null

if [ -d "$SRC" ]; then
  docker run --rm -u 0 \
    -v "$VOL":/opt/trivy-cache \
    -v "$SRC":/tmp/trivy-db:ro \
    --entrypoint /bin/sh "$IMG" -c 'set -e
      mkdir -p /opt/trivy-cache/db
      if [ -f /tmp/trivy-db/trivy.db ]; then
        cp /tmp/trivy-db/trivy.db /tmp/trivy-db/metadata.json /opt/trivy-cache/db/
      elif [ -f /tmp/trivy-db/db/trivy.db ]; then
        cp /tmp/trivy-db/db/trivy.db /tmp/trivy-db/db/metadata.json /opt/trivy-cache/db/
      else
        echo "trivy.db not found in directory" >&2; exit 1
      fi
      chmod -R a+rX /opt/trivy-cache
      ls -lh /opt/trivy-cache/db'
  exit 0
fi

case "$SRC" in
  *.tar.gz|*.tgz)
    docker run --rm -u 0 \
      -v "$VOL":/opt/trivy-cache \
      -v "$SRC":/tmp/trivy-db.tar.gz:ro \
      --entrypoint /bin/sh "$IMG" -c 'set -e
        rm -rf /opt/trivy-cache/db
        mkdir -p /opt/trivy-cache/db
        tar -xzf /tmp/trivy-db.tar.gz -C /opt/trivy-cache/db
        if [ ! -f /opt/trivy-cache/db/trivy.db ] && [ -f /opt/trivy-cache/db/db/trivy.db ]; then
          mv /opt/trivy-cache/db/db/trivy.db /opt/trivy-cache/db/db/metadata.json /opt/trivy-cache/db/
        fi
        [ -f /opt/trivy-cache/db/trivy.db ] || { echo "trivy.db missing from archive" >&2; exit 1; }
        chmod -R a+rX /opt/trivy-cache
        ls -lh /opt/trivy-cache/db'
    ;;
  *)
    usage
    ;;
esac
