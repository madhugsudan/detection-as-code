#!/usr/bin/env bash
# Downloads the public attack-log datasets into datasets/ (gitignored).
# EVTX-ATTACK-SAMPLES is roughly 300 MB; a shallow clone keeps it small.
set -euo pipefail
cd "$(dirname "$0")/../datasets"
if [ ! -d EVTX-ATTACK-SAMPLES ]; then
  git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git
else
  echo "EVTX-ATTACK-SAMPLES already present"
fi
mkdir -p benign
echo "Done. Put benign baseline .evtx files in datasets/benign/ (see datasets/README.md)."
