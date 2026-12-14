#!/usr/bin/env bash
# Usage: bash reproduce.sh quick | cross | full
set -euo pipefail
cd "$(dirname "$0")"
root=$PWD
mode="${1:-quick}"
case "$mode" in
  quick|cross|full) ;;
  *) echo "Choose quick, cross or full" >&2; exit 2 ;;
esac
unset PYTHONOPTIMIZE PYTHONPATH FOUNDRY_CONFIG FOUNDRY_PROFILE CAPTURE
export PYTHONDONTWRITEBYTECODE=1
sha256sum --check --quiet SHA256SUMS
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd)
python3 implementation/check_compact.py
python3 check/unpack.py "$work"
e0="$work/CRYPTOOPS_EVMHASH_E0"
python3 "$e0/quickcheck.py"
python3 check/tables.py "$work/benchmark.csv"
cmp "$work/benchmark.csv" evidence/benchmark.csv
if [[ "$mode" == quick ]]; then
    python3 check/audit.py "$e0" "$work/out" quick
    echo "Quick verification complete. This mode does not execute an EVM."
    exit
fi
install_node() {
    (cd "$1" && npm ci --ignore-scripts --no-audit --no-fund)
}
# Install dependencies only in the isolated working copy.
mkdir "$work/engine"
cp check/package*.json check/evm.mjs "$work/engine/"
install_node "$work/engine"
install_node "$e0"
if [[ "$mode" == full ]]; then
    python3 -m venv "$work/venv"
    "$work/venv/bin/python" -m pip install --disable-pip-version-check -r "$e0/requirements.txt"
    PATH="$work/venv/bin:$PATH" bash "$e0/reproduce.sh"
fi
python3 check/audit.py "$e0" "$work/out"
node "$work/engine/evm.mjs" "$e0" "$work/out"
for f in independent.json transcripts.csv ethereumjs-frames.json ethereumjs-wallet.json ethereumjs-controls.json; do
    cmp "$work/out/$f" "$root/evidence/$f"
done
echo "PASS | $mode | E1 evidence matched byte for byte"
