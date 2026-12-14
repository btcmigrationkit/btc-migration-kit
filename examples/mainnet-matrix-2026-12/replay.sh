#!/bin/sh
# The matrix on the main network of 2026-12-14, replayed offline with the command line: every file
# the kit wrote is written again by `bmk` from the files it came from, and compared byte for byte;
# then the check after of each migration, and the custodian's log verified. Nothing is sent
# anywhere, and no key is needed.
#
#   BMK=/path/to/bmk sh examples/mainnet-matrix-2026-12/replay.sh
#
# BMK is the `bmk` of a release (bmk on the PATH by default); `bmk-custody`, which verifies the
# custodian's log, is the one beside it (BMK_CUSTODY names another). Exit 0 when every file is the
# same and every migration complete; 1 at the first difference.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BMK=${BMK:-bmk}
case $BMK in
    */*) CUSTODY=${BMK_CUSTODY:-$(dirname "$BMK")/bmk-custody} ;;
    *) CUSTODY=${BMK_CUSTODY:-bmk-custody} ;;
esac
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

# The check after of a migration, its lines shown: one that is not complete stops the replay.
complete() {
    what=$1
    shift
    if ! "$BMK" after "$@"; then
        echo "NOT COMPLETE: $what" >&2
        exit 1
    fi
    echo "complete: $what"
}

"$BMK" --version

# Three address types: the local API made these files, the command line the same bytes. The
# destination is the fifth descriptor, the SegWit receive chain.
D=$HERE/three-address-types
O=$OUT/three-address-types
mkdir -p "$O"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/descriptors.txt"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "three address types: the report"
run "$BMK" plan --report "$D/report.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
    --destination "$(sed -n 5p "$D/descriptors.txt")" --fee-rate 1.5 --max-fee 1500 --include-small --out "$O/plan.json"
same "$O/plan.json" "$D/plan.json" "three address types: the plan"
run "$BMK" psbt --plan "$D/plan.json" --facts "$D/facts.json" --signer bitcoin-core --out-dir "$O"
same "$O/tx-0.psbt.txt" "$D/tx-0.psbt.txt" "three address types: the PSBT"
run "$BMK" finalize --plan "$D/plan.json" --psbt "$D/tx-0.psbt.txt" --answer "$D/tx-0.signed.psbt.txt" --out "$O/tx.hex"
same "$O/tx.hex" "$D/tx.hex" "three address types: the finalized transaction"
run "$BMK" scan --facts "$D/after/facts-after.json" --network bitcoin "$@" --out "$O/report-after.json"
same "$O/report-after.json" "$D/after/report-after.json" "three address types: the report after"
complete "three address types" --plan "$D/plan.json" --before "$D/report.json" --after "$D/after/report-after.json"

# Small Taproot outputs: the window wrote these files through the local API. The destination is the
# third descriptor as the window read it; one transaction per BIP 329 label.
D=$HERE/small-taproot
O=$OUT/small-taproot
mkdir -p "$O/1-first" "$O/2-second" "$O/3-raised"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/descriptors.txt"
DESTINATION=$(sed -n 3p "$D/descriptors.txt")
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "small Taproot outputs: the report"
for plan in plan-at-0.5:0.5 plan:1.5; do
    name=${plan%%:*}
    rate=${plan#*:}
    run "$BMK" plan --report "$D/report.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
        --destination "$DESTINATION" --fee-rate "$rate" --max-fee 1500 --per-cluster --include-small \
        --labels "$D/labels.jsonl" --out "$O/1-first/$name.json"
    same "$O/1-first/$name.json" "$D/1-first/$name.json" "small Taproot outputs: the first plan at $rate sat/vB"
done
# The second and the third plan were made from facts the window did not keep: their PSBTs and
# transactions are made again from them, the previous transaction of their inputs (the funding) read
# from the facts before.
for step in 1-first 2-second 3-raised; do
    run "$BMK" psbt --plan "$D/$step/plan.json" --facts "$D/facts.json" --signer bitcoin-core --out-dir "$O/$step"
    same "$O/$step/tx-0.psbt.txt" "$D/$step/tx-1.psbt.txt" "small Taproot outputs, $step: the PSBT"
    run "$BMK" finalize --plan "$D/$step/plan.json" --psbt "$D/$step/tx-1.psbt.txt" \
        --answer "$D/$step/tx-1.signed.psbt.txt" --out "$O/$step/tx.hex"
    same "$O/$step/tx.hex" "$D/$step/tx-1.hex" "small Taproot outputs, $step: the finalized transaction"
done
complete "small Taproot outputs" --plan "$D/3-raised/plan.json" --before "$D/3-raised/report.json" \
    --after "$D/after/report-after.json"

# A multisig, in the custodian's mode: the gate of bmk psbt and bmk finalize holds the plan to the
# policy and its approvals, and appends to a copy of the custodian's log.
D=$HERE/multisig
O=$OUT/multisig
mkdir -p "$O"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/descriptors.txt"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "a multisig: the report"
run "$BMK" plan --report "$D/report.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
    --destination "$(sed -n 1p "$D/descriptors.txt")" --fee-rate 1 --max-fee 400 --include-small --out "$O/plan.json"
same "$O/plan.json" "$D/plan.json" "a multisig: the plan"
cp "$D/custody/audit.log" "$O/audit.log"
run "$BMK" psbt --plan "$D/plan.json" --facts "$D/facts.json" --signer bitcoin-core --out-dir "$O" \
    --policy "$D/custody/policy.json" --approvals "$D/custody/approvals.jsonl" --log "$O/audit.log"
same "$O/tx-0.psbt.txt" "$D/psbt/tx-0.psbt.txt" "a multisig: the PSBT, under the custodian's gate"
run "$BMK" finalize --plan "$D/plan.json" --psbt "$D/psbt/tx-0.psbt.txt" --answer "$D/answer.psbt.txt" --out "$O/tx.hex" \
    --policy "$D/custody/policy.json" --approvals "$D/custody/approvals.jsonl" --log "$O/audit.log"
same "$O/tx.hex" "$D/tx.hex" "a multisig: the finalized transaction, both signatures"
run "$BMK" scan --facts "$D/after/facts-after.json" --network bitcoin "$@" --out "$O/report-after.json"
same "$O/report-after.json" "$D/after/report-after.json" "a multisig: the report after"
complete "a multisig" --plan "$D/plan.json" --before "$D/report.json" --after "$D/after/report-after.json" \
    --min-confirmations 1
run "$CUSTODY" log-verify --log "$D/custody/audit.log" --policy "$D/custody/policy.json"
echo "verified: a multisig: the custodian's log"
run "$CUSTODY" log-verify --log "$O/audit.log" --policy "$D/custody/policy.json"
lines=$(wc -l < "$D/custody/audit.log" | tr -d ' ')
head -n "$lines" "$O/audit.log" > "$O/audit-before.log"
same "$O/audit-before.log" "$D/custody/audit.log" "a multisig: the log, the replay's lines after its own"

# Locker Vault: the account given to bmk scan as its watch-only code; the plan made from its four
# chains; the PSBT shown to Locker Vault's camera as parts, and its answer read from its parts.
D=$HERE/vault-account
O=$OUT/vault-account
mkdir -p "$O/recheck"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin --descriptor-file "$D/vault.ur.txt" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "Locker Vault: the report of its code"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin --descriptor-file "$D/mirror-descriptors.txt" \
    --out "$O/report-mirror.json"
same "$O/report-mirror.json" "$D/report-mirror.json" "Locker Vault: the report of Bitcoin Core's descriptors"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/descriptors.txt"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report-singles.json"
same "$O/report-singles.json" "$D/report-singles.json" "Locker Vault: the report of its four chains"
run "$BMK" plan --report "$D/report-singles.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
    --destination "$(sed -n 1p "$D/descriptors.txt")" --fee-rate 1 --max-fee 200 --include-small --out "$O/plan.json"
same "$O/plan.json" "$D/plan.json" "Locker Vault: the plan"
run "$BMK" psbt --plan "$D/plan.json" --facts "$D/facts.json" --signer locker-vault --out-dir "$O"
same "$O/tx-0.psbt.txt" "$D/psbt/tx-0.psbt.txt" "Locker Vault: the PSBT"
same "$O/tx-0.ur.txt" "$D/psbt/tx-0.ur.txt" "Locker Vault: the parts of the code shown to its camera"
run "$BMK" finalize --plan "$D/plan.json" --psbt "$D/psbt/tx-0.psbt.txt" --answer "$D/answer.ur.txt" --out "$O/tx.hex"
same "$O/tx.hex" "$D/tx.hex" "Locker Vault: the finalized transaction, from its answer's parts"
run "$BMK" scan --facts "$D/after/facts-after.json" --network bitcoin "$@" --out "$O/report-after.json"
same "$O/report-after.json" "$D/after/report-after.json" "Locker Vault: the report after"
complete "Locker Vault" --plan "$D/plan.json" --before "$D/report-singles.json" --after "$D/after/report-after.json" \
    --min-confirmations 1
# Read again later: the plan made from the account's code itself, the destination given beside it.
DESTINATION=$(sed -n 1p "$D/recheck/destination.txt")
run "$BMK" scan --facts "$D/recheck/facts.json" --network bitcoin --descriptor-file "$D/vault.ur.txt" \
    --descriptor "$DESTINATION" --out "$O/recheck/report.json"
same "$O/recheck/report.json" "$D/recheck/report.json" "Locker Vault, read again: the report"
run "$BMK" plan --report "$D/recheck/report.json" --facts "$D/recheck/facts.json" --accept-partial-history \
    --network bitcoin --descriptor-file "$D/vault.ur.txt" --descriptor "$DESTINATION" --destination "$DESTINATION" \
    --fee-rate 1 --max-fee 200 --include-small --out "$O/recheck/plan.json"
same "$O/recheck/plan.json" "$D/recheck/plan.json" "Locker Vault, read again: the plan from its code"

echo "replay: every file the same, every migration complete"
