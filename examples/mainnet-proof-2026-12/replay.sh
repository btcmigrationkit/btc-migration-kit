#!/bin/sh
# The proof on the main network of 2026-12-13, replayed offline with the command line: every file the
# app wrote is written again by `bmk` from the files it came from, and compared byte for byte; then
# the check after. Nothing is sent anywhere, and no key is needed.
#
#   BMK=/path/to/bmk sh examples/mainnet-proof-2026-12/replay.sh
#
# BMK is the `bmk` of a release (bmk on the PATH by default). Exit 0 when every file is the same and
# the migration is complete; 1 at the first difference.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BMK=${BMK:-bmk}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

# Runs a command of the kit, its messages kept aside and shown only if it fails.
run() {
    if ! "$@" 2>"$OUT/messages"; then
        cat "$OUT/messages" >&2
        echo "FAILED: $1 $2" >&2
        exit 1
    fi
}

same() {
    if cmp -s "$1" "$2"; then
        echo "same: $3"
    else
        echo "DIFFERENT: $3 ($1, $2)" >&2
        exit 1
    fi
}

# The four descriptors the window read, as --descriptor arguments (they hold no space).
set --
while IFS= read -r line; do
    [ -n "$line" ] && set -- "$@" --descriptor "$line"
done < "$HERE/descriptors.txt"
DESTINATION=$(sed -n 3p "$HERE/descriptors.txt")

"$BMK" --version
run "$BMK" scan --facts "$HERE/facts.json" --network bitcoin "$@" --out "$OUT/report.json"
same "$OUT/report.json" "$HERE/report.json" "the report"

for step in 1-first:0.1 2-raised:1.1; do
    dir=${step%%:*}
    rate=${step#*:}
    mkdir -p "$OUT/$dir"
    run "$BMK" plan --report "$HERE/report.json" --facts "$HERE/facts.json" --accept-partial-history --network bitcoin "$@" \
        --destination "$DESTINATION" --fee-rate "$rate" --max-fee 500 --out "$OUT/$dir/plan.json"
    same "$OUT/$dir/plan.json" "$HERE/$dir/plan.json" "$dir: the plan at $rate sat/vB"
    run "$BMK" psbt --plan "$HERE/$dir/plan.json" --facts "$HERE/facts.json" --signer bitcoin-core --out-dir "$OUT/$dir"
    same "$OUT/$dir/tx-0.psbt.txt" "$HERE/$dir/tx-1.psbt.txt" "$dir: the PSBT"
    run "$BMK" finalize --plan "$HERE/$dir/plan.json" --psbt "$HERE/$dir/tx-1.psbt.txt" \
        --answer "$HERE/$dir/tx-1.signed.psbt.txt" --out "$OUT/$dir/tx.hex"
    same "$OUT/$dir/tx.hex" "$HERE/$dir/tx-1.hex" "$dir: the finalized transaction"
done

run "$BMK" scan --facts "$HERE/after/facts-after.json" --network bitcoin "$@" --out "$OUT/report-after.json"
same "$OUT/report-after.json" "$HERE/after/report-after.json" "the report after"
"$BMK" after --plan "$HERE/2-raised/plan.json" --before "$HERE/report.json" --after "$HERE/after/report-after.json"
echo "replay: every file the same, the migration complete"
