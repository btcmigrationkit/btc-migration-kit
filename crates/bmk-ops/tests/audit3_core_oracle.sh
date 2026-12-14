#!/bin/bash
# The Core oracle of the third audit (crates/bmk-ops/tests/audit3_core_oracle.rs): starts a
# Bitcoin Core 32.1 of its own on regtest with the default relay policy (-acceptnonstdtxn=0, what a
# node of the main network relays), runs the ignored tests against it, one at a time, and removes it.
# No port is published: the tests speak to the node through `docker exec`.
#
#   bash crates/bmk-ops/tests/audit3_core_oracle.sh [test name filter]
#
# AUDIT3_KEEP=1 keeps the container (audit3-fonds-core) for another run. Never touches another
# container.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/../../.." && pwd)
NAME=audit3-fonds-core
if [ -f "$KIT/../btc-migration-kit/pocs/lib/travail-lourd.sh" ]; then
    # The shared heavy-job lock of the audit's machine.
    source "$KIT/../btc-migration-kit/pocs/lib/travail-lourd.sh"
    heavy_lock "audit3 fonds: Core oracle"
fi
if ! docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
    docker run -d --name "$NAME" bitcoin/bitcoin:32.1 \
        -regtest -server=1 -txindex=1 -acceptnonstdtxn=0 -fallbackfee=0.0002 >/dev/null || exit 1
elif [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
    docker start "$NAME" >/dev/null || exit 1
fi
i=0
until docker exec -u bitcoin "$NAME" bitcoin-cli -regtest -datadir=/home/bitcoin/.bitcoin getblockcount >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "bitcoind did not answer" >&2; exit 1; }
    sleep 1
done
cd "$KIT" || exit 1
cargo test -p bmk-ops --test audit3_core_oracle -- --ignored --test-threads=1 --nocapture "$@"
status=$?
[ "${AUDIT3_KEEP:-0}" = 1 ] || docker rm -f "$NAME" >/dev/null
exit $status
