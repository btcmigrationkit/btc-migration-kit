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
# same and every check after says what it said then; 1 at the first difference.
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

# The local API: each file below is its answer to a call (api/), made again here by the command line,
# which gives the same. One transaction per label; the rest sent at 0.1 sat/vB, then raised.
D=$HERE/local-api
O=$OUT/local-api
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/descriptors.txt"
DESTINATION=$(sed -n 1p "$D/descriptors.txt")
# Each step: its folder, its rate, its ceiling, and the transaction of its plan that was sent.
for step in 1-first:1:250:1 2-rest:0.1:40:0 3-raised:1.1:260:0; do
    dir=${step%%:*}
    rest=${step#*:}
    rate=${rest%%:*}
    rest=${rest#*:}
    ceiling=${rest%%:*}
    sent=${rest#*:}
    mkdir -p "$O/$dir"
    run "$BMK" scan --facts "$D/$dir/facts.json" --network bitcoin "$@" --out "$O/$dir/report.json"
    same "$O/$dir/report.json" "$D/$dir/report.json" "the local API, $dir: the report"
    run "$BMK" plan --report "$D/$dir/report.json" --facts "$D/$dir/facts.json" --accept-partial-history \
        --network bitcoin "$@" --destination "$DESTINATION" --fee-rate "$rate" --max-fee "$ceiling" --per-cluster \
        --include-small --labels "$D/labels.jsonl" --out "$O/$dir/plan.json"
    same "$O/$dir/plan.json" "$D/$dir/plan.json" "the local API, $dir: the plan at $rate sat/vB"
    run "$BMK" psbt --plan "$D/$dir/plan.json" --facts "$D/$dir/facts.json" --signer bitcoin-core --out-dir "$O/$dir"
    for n in 0 1; do
        same "$O/$dir/tx-$n.psbt.txt" "$D/$dir/tx-$n.psbt.txt" "the local API, $dir: the PSBT of transaction $n"
    done
    run "$BMK" finalize --plan "$D/$dir/plan.json" --transaction "$sent" --psbt "$D/$dir/tx-$sent.psbt.txt" \
        --answer "$D/$dir/tx-$sent.signed.psbt.txt" --out "$O/$dir/tx.hex"
    same "$O/$dir/tx.hex" "$D/$dir/tx-$sent.hex" "the local API, $dir: the finalized transaction $sent"
done
mkdir -p "$O/after"
run "$BMK" scan --facts "$D/after/facts-after.json" --network bitcoin "$@" --out "$O/after/report-after.json"
same "$O/after/report-after.json" "$D/after/report-after.json" "the local API: the report after"
# Each plan holds a transaction that was never sent: the check after says the migration is not
# complete (exit 7), as it did then.
for dir in 1-first 2-rest 3-raised; do
    set +e
    "$BMK" after --plan "$D/$dir/plan.json" --before "$D/$dir/report.json" --after "$D/after/report-after.json" \
        >"$OUT/messages" 2>&1
    code=$?
    set -e
    if [ "$code" != 7 ]; then
        cat "$OUT/messages" >&2
        echo "DIFFERENT: the local API, $dir: the check after gave $code, where it said not complete (7)" >&2
        exit 1
    fi
    echo "same: the local API, $dir: the check after says not complete, as it did then"
done

# The window once more, on the code that became the release, as the proof of 0.1.2 went: the wallet
# as it was pasted, the destination its third descriptor (the proof wallet's SegWit receive chain).
D=$HERE/window-raise
O=$OUT/window-raise
mkdir -p "$O/1-first" "$O/2-raised"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/wallet-input.txt"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "the window once more: the report"
run "$BMK" plan --report "$D/report.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
    --destination "$(sed -n 3p "$D/wallet-input.txt")" --fee-rate 0.1 --max-fee 300 --out "$O/1-first/plan.json"
same "$O/1-first/plan.json" "$D/1-first/plan.json" "the window once more: the first plan at 0.1 sat/vB"
# The raised plan was made from facts the window did not keep: its PSBT and its transaction are made
# again from it, the previous transaction of its input (the funding) read from the facts before.
for step in 1-first 2-raised; do
    run "$BMK" psbt --plan "$D/$step/plan.json" --facts "$D/facts.json" --signer bitcoin-core --out-dir "$O/$step"
    same "$O/$step/tx-0.psbt.txt" "$D/$step/tx-1.psbt.txt" "the window once more, $step: the PSBT"
    run "$BMK" finalize --plan "$D/$step/plan.json" --psbt "$D/$step/tx-1.psbt.txt" \
        --answer "$D/$step/tx-1.signed.psbt.txt" --out "$O/$step/tx.hex"
    same "$O/$step/tx.hex" "$D/$step/tx-1.hex" "the window once more, $step: the finalized transaction"
done
complete "the window once more" --plan "$D/2-raised/plan.json" --before "$D/2-raised/report.json" \
    --after "$D/after/report-after.json"
complete "the window once more, both versions of its plan" --plan "$D/2-raised/plan.json" \
    --earlier-plan "$D/1-first/plan.json" --before "$D/2-raised/report.json" --after "$D/after/report-after.json"

# The command line of the release 0.1.3 as downloaded made these files: the kit given to this script
# writes them again. The wallet as pasted for the window's last migration, the destination its third
# descriptor; the outputs at UNDETERMINED kept where they are.
D=$HERE/release-cli
O=$OUT/release-cli
mkdir -p "$O"
set --
while IFS= read -r line; do
    if [ -n "$line" ]; then set -- "$@" --descriptor "$line"; fi
done < "$D/wallet-input.txt"
run "$BMK" scan --facts "$D/facts.json" --network bitcoin "$@" --out "$O/report.json"
same "$O/report.json" "$D/report.json" "the release's command line: the report"
run "$BMK" plan --report "$D/report.json" --facts "$D/facts.json" --accept-partial-history --network bitcoin "$@" \
    --destination "$(sed -n 3p "$D/wallet-input.txt")" --fee-rate 1 --max-fee 150 --include-small --keep-undetermined \
    --out "$O/plan.json"
same "$O/plan.json" "$D/plan.json" "the release's command line: the plan"
run "$BMK" psbt --plan "$D/plan.json" --facts "$D/facts.json" --signer bitcoin-core --out-dir "$O"
same "$O/tx-0.psbt.txt" "$D/tx-0.psbt.txt" "the release's command line: the PSBT"
run "$BMK" finalize --plan "$D/plan.json" --psbt "$D/tx-0.psbt.txt" --answer "$D/tx-0.signed.psbt.txt" --out "$O/tx.hex"
same "$O/tx.hex" "$D/tx.hex" "the release's command line: the finalized transaction"
run "$BMK" scan --facts "$D/after/facts-after.json" --network bitcoin "$@" --out "$O/report-after.json"
same "$O/report-after.json" "$D/after/report-after.json" "the release's command line: the report after"
complete "the release's command line" --plan "$D/plan.json" --before "$D/report.json" --after "$D/after/report-after.json"

# The hardware signers on their emulators, and Sparrow: from each one's export, the report, the plan, the
# PSBT and the code shown to the device, the transaction from its answer, the report after and the check
# after. Their files were written by 0.1.3; from 0.1.4 on, the reports of the Coldcards, the Passport and
# Krux are written otherwise (crates/bmk-cli/tests/mainnet_matrix.rs names each change).
# signer FOLDER SIGNER RATE CEILING ANSWER CODE CONFIRMATIONS INPUTS...: the inputs given to the scan and,
# but for Krux below, to the plan; CODE is the file of the code shown to the device, - for none.
signer() {
    S=$HERE/signers/$1
    O=$OUT/signers/$1
    what="signer $1"
    who=$2 rate=$3 ceiling=$4 answer=$5 code=$6 confirmations=$7
    shift 7
    mkdir -p "$O"
    run "$BMK" scan --facts "$S/facts.json" --network bitcoin "$@" --out "$O/report.json"
    same "$O/report.json" "$S/report.json" "$what: the report"
    if [ -z "${PLAN_INPUTS:-}" ]; then
        run "$BMK" plan --report "$S/report.json" --facts "$S/facts.json" --accept-partial-history --network bitcoin \
            "$@" --destination "$(sed -n 1p "$S/destination.txt")" --fee-rate "$rate" --max-fee "$ceiling" \
            --include-small --out "$O/plan.json"
        same "$O/plan.json" "$S/plan.json" "$what: the plan"
    fi
    run "$BMK" psbt --plan "$S/plan.json" --facts "$S/facts.json" --signer "$who" --out-dir "$O"
    same "$O/tx-0.psbt.txt" "$S/tx-0.psbt.txt" "$what: the PSBT"
    if [ "$code" != - ]; then same "$O/$code" "$S/$code" "$what: the code shown to the device"; fi
    run "$BMK" finalize --plan "$S/plan.json" --psbt "$S/tx-0.psbt.txt" --answer "$S/$answer" --out "$O/tx.hex"
    same "$O/tx.hex" "$S/tx.hex" "$what: the transaction from the device's answer"
    run "$BMK" scan --facts "$S/after/facts-after.json" --network bitcoin "$@" --out "$O/report-after.json"
    same "$O/report-after.json" "$S/after/report-after.json" "$what: the report after"
    complete "$what" --plan "$S/plan.json" --before "$S/report.json" --after "$S/after/report-after.json" \
        --min-confirmations "$confirmations"
}
G=$HERE/signers
for c in coldcard-mk4:-:tx-0-final.txn coldcard-q:tx-0.bbqr.txt:answer-qr.txt; do
    dir=${c%%:*}
    rest=${c#*:}
    signer "$dir" "$dir" 1 300 "${rest#*:}" "${rest%%:*}" 1 --descriptor-file "$G/$dir/coldcard-export.json" \
        --descriptor "$(sed -n 1p "$G/$dir/destination.txt")"
done
signer jade jade 1 150 answer.ur.txt tx-0.ur.txt 1 --descriptor-file "$G/jade/export-tr.ur.txt" \
    --descriptor-file "$G/jade/export-wpkh.ur.txt" --descriptor "$(sed -n 1p "$G/jade/destination.txt")"
signer keystone-3-pro keystone-3-pro 1 150 answer.ur.txt tx-0.ur.txt 1 \
    --descriptor-file "$G/keystone-3-pro/descriptors.txt" --descriptor "$(sed -n 1p "$G/keystone-3-pro/destination.txt")"
signer passport passport 1.1 300 tx-0.answer.ur.txt tx-0.ur.txt 6 --descriptor-file "$G/passport/passport-sparrow.json" \
    --descriptor "$(sed -n 1p "$G/passport/destination.txt")"
signer seedsigner seedsigner 1.1 300 tx-0.answer.ur.txt tx-0.ur.txt 1 \
    --descriptor-file "$G/seedsigner/seedsigner-tr.ur.txt" --descriptor-file "$G/seedsigner/seedsigner-wpkh.ur.txt" \
    --descriptor "$(sed -n 1p "$G/seedsigner/destination.txt")"
signer sparrow sparrow 1 300 tx-0.txn tx-0.ur.txt 1 --descriptor-file "$G/sparrow/taproot-rc.txt" \
    --descriptor-file "$G/sparrow/segwit-rc.txt" --descriptor "$(sed -n 1p "$G/sparrow/destination.txt")"
# Krux: its two keys with their origin to the scan; to the plan, the four descriptors 0.1.3 read from each.
TR=$(sed -n 1p "$G/krux/krux-tr-xpub.txt")
WP=$(sed -n 1p "$G/krux/krux-wpkh-xpub.txt")
DESTINATION=$(sed -n 1p "$G/krux/destination.txt")
mkdir -p "$OUT/signers/krux"
run "$BMK" plan --report "$G/krux/report.json" --facts "$G/krux/facts.json" --accept-partial-history --network bitcoin \
    --descriptor "pkh($TR/<0;1>/*)" --descriptor "sh(wpkh($TR/<0;1>/*))" --descriptor "wpkh($TR/<0;1>/*)" \
    --descriptor "tr($TR/<0;1>/*)" --descriptor "pkh($WP/<0;1>/*)" --descriptor "sh(wpkh($WP/<0;1>/*))" \
    --descriptor "wpkh($WP/<0;1>/*)" --descriptor "tr($WP/<0;1>/*)" --descriptor "$DESTINATION" \
    --destination "$DESTINATION" --fee-rate 1.1 --max-fee 300 --include-small --out "$OUT/signers/krux/plan.json"
same "$OUT/signers/krux/plan.json" "$G/krux/plan.json" "signer krux: the plan"
PLAN_INPUTS=given signer krux krux 1.1 300 tx-0.answer.bbqr.txt tx-0.bbqr.txt 1 --xpub "$TR" --xpub "$WP" \
    --descriptor "$DESTINATION"

echo "replay: every file the same, every check after as it was"
