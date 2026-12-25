#!/usr/bin/env bash
# Regenerate assets/*.min.{js,css} and their .gz copies from the editable sources.
# Needs node/npm (npx fetches the pinned esbuild on first use) and GNU gzip.
# After changing ESBUILD_VERSION, re-run and commit every generated file.
set -euo pipefail

ESBUILD_VERSION=0.28.2

cd "$(dirname "$0")/../assets"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# es2020 keeps esbuild from emitting newer JS syntax than the sources use.
npx --yes "esbuild@$ESBUILD_VERSION" app.js flyover.js flyover_gl.js style.css \
    --minify --target=es2020 --log-level=warning \
    --outdir="$tmp" --out-extension:.js=.min.js --out-extension:.css=.min.css

# -n leaves out the file name and timestamp, so the output is reproducible.
gzip -9 -n -k "$tmp"/*

# Only replace the committed files once every step above has succeeded.
for f in "$tmp"/*; do
    cat "$f" > "${f##*/}"
done
wc -c -- *.min.*
