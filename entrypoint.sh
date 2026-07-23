#!/bin/sh
set -eu

PROGRAM="${1:-hello}"

case "$PROGRAM" in
  hello)
    exec /app/hello-loader
    ;;
  bpf-filter)
    exec /app/bpf-filter-loader
    ;;
  streaming)
    exec /app/streaming-loader
    ;;
  *)
    echo "Unsupported program: $PROGRAM" >&2
    echo "Usage: hello|bpf-filter|streaming" >&2
    exit 1
    ;;
esac
