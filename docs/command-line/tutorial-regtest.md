# Tutorial on regtest

A whole migration, from the wallet to the check after the move, on a test chain of your own
(regtest), with Bitcoin Core as the wallet and as the signer. It is written for developers, and for
anyone who wants to see every file of a migration before moving real coins. Each step gives the
command, then what it printed when this page was written: your keys, addresses and transaction
ids will differ, the shape will not.

To migrate a wallet you do not need any of this: [Migrate a wallet](../guide/migrate-a-wallet.md)
reads the chain through a public server, with nothing to install. Here the chain is your own, so
that the facts are complete and every level can show.

## What you need

* the kit's command-line tools on your `PATH` ([Install](../guide/install.md));
* Docker, to run Bitcoin Core 32.1 in a container, or Bitcoin Core 30 or later installed;
* `jq`, to read the JSON files.

## 1. A test chain of your own

Start Bitcoin Core in regtest, its RPC and REST interfaces on this machine only, and name the way you
call it:

```
docker run -d --name bmk-tutorial -p 127.0.0.1:18443:18443 bitcoin/bitcoin:32.1 \
  -regtest -server=1 -rest=1 -txindex=1 -rpcbind=0.0.0.0 -rpcallowip=0.0.0.0/0 -fallbackfee=0.0002
cli() { docker exec -u bitcoin bmk-tutorial bitcoin-cli -regtest "$@"; }
```

With Bitcoin Core installed instead of Docker:

```
bitcoind -regtest -daemon -server=1 -rest=1 -txindex=1 -fallbackfee=0.0002
cli() { bitcoin-cli -regtest "$@"; }
```

## 2. A wallet with a key on chain

Two wallets: `miner` mines the test coins, `alice` is the wallet to migrate. Alice receives twice at
one address, once at another, then spends the first payment: that spend publishes the key of its
address, and the second payment to the same address now waits behind a key the chain shows.

```
cli createwallet miner
cli createwallet alice
MINER=$(cli -rpcwallet=miner getnewaddress)
cli generatetoaddress 101 "$MINER" > /dev/null
A1=$(cli -rpcwallet=alice getnewaddress)
A2=$(cli -rpcwallet=alice getnewaddress)
cli -rpcwallet=miner sendtoaddress "$A1" 0.5
cli -rpcwallet=miner sendtoaddress "$A1" 0.3
cli -rpcwallet=miner sendtoaddress "$A2" 0.2
cli generatetoaddress 1 "$MINER" > /dev/null
COIN=$(cli -rpcwallet=alice listunspent 1 9999999 "[\"$A1\"]" | jq -c '[.[] | select(.amount == 0.5) | {txid, vout}]')
cli -rpcwallet=alice -named send outputs="{\"$MINER\": 0.1}" options="{\"inputs\": $COIN, \"add_inputs\": false}"
cli generatetoaddress 1 "$MINER" > /dev/null
cli -rpcwallet=alice listunspent | jq -r '.[] | "\(.txid):\(.vout)  \(.amount)  \(.address)"'
```

```text
9e4fc3c93886c8f7cbefadc1316380cccd2f32ccf76b5fe9a2bf7f8752459a4f:0  0.39997180  bcrt1q95fjr5fzq35xahuv7dftk49l45ta637sxfcakv
f1d8f2a0d1475441ff4ded815f06d821d2a66aa8e042a52a63a5b5600f98a3d6:0  0.20000000  bcrt1q3tuyxsqhjrsyp4u0nvuldfunecvz9yym8l9477
0e5c041e7a5558944de089156eb4f67cb5519a233ff2fa2baa8a1aba7aee760d:0  0.30000000  bcrt1qhnmnwac6uy6h9xrzg6z4hgvh9a3rzh7ndwcz6u
```

Three outputs: the change of Alice's payment, the 0.2 at the second address, and the 0.3 at the
first one, whose key the chain now shows.

## 3. The wallet's public data

Bitcoin Core's `listdescriptors` gives the wallet's public descriptors (without `true`, it gives no
private key):

```
cli -rpcwallet=alice listdescriptors > wallet.json
jq -r '.descriptors[].desc' wallet.json
```

```text
pkh([b6445ec6/44h/1h/0h]tpubDDepdfndywCHebBaZmgbkc4tbvZwPum8BkULG1GehaCJdGkWfFCvqLemLgHutrJ3wmTnWTQq6LpJQmutTgp5BTuC7aqFvrQNbcRR9V7VKvP/0/*)#jtx0qfmw
pkh([b6445ec6/44h/1h/0h]tpubDDepdfndywCHebBaZmgbkc4tbvZwPum8BkULG1GehaCJdGkWfFCvqLemLgHutrJ3wmTnWTQq6LpJQmutTgp5BTuC7aqFvrQNbcRR9V7VKvP/1/*)#rlrwautk
sh(wpkh([b6445ec6/49h/1h/0h]tpubDCseFNaqoRX22KTXd3RGdykVTimAQpSVUzDZX4NhVQcDGZnaz3ajbCM818UCg2xsf2HLnuAzJDFrSYSTsn96QyW8hJtwTeKQz6pD9ySMX3m/0/*))#8c2kyuhu
sh(wpkh([b6445ec6/49h/1h/0h]tpubDCseFNaqoRX22KTXd3RGdykVTimAQpSVUzDZX4NhVQcDGZnaz3ajbCM818UCg2xsf2HLnuAzJDFrSYSTsn96QyW8hJtwTeKQz6pD9ySMX3m/1/*))#jeyqurzr
tr([b6445ec6/86h/1h/0h]tpubDCd3HYnf7McyBD748uUcfryWuCrBH6JaT7MH4Ujw7Baw1oCLMHomhWsrQknAMahMBq7Hza36XNTKQWfx3KSzfL8eQTeDurRCWrktk2o4xRe/0/*)#3t69l0q6
tr([b6445ec6/86h/1h/0h]tpubDCd3HYnf7McyBD748uUcfryWuCrBH6JaT7MH4Ujw7Baw1oCLMHomhWsrQknAMahMBq7Hza36XNTKQWfx3KSzfL8eQTeDurRCWrktk2o4xRe/1/*)#qllyz6sz
wpkh([b6445ec6/84h/1h/0h]tpubDD5N3x26xzWqHJ8pe4HvNbVdzHCVP5JsHoXHpyzkkwtJePDXEmx8RcrpN3M3Ft6k9wdbS3QokaNwiT4DxdvGQUAESptu9dQPU5w1jdBAcHy/0/*)#lg3v9aah
wpkh([b6445ec6/84h/1h/0h]tpubDD5N3x26xzWqHJ8pe4HvNbVdzHCVP5JsHoXHpyzkkwtJePDXEmx8RcrpN3M3Ft6k9wdbS3QokaNwiT4DxdvGQUAESptu9dQPU5w1jdBAcHy/1/*)#wu5dcgd0
```

## 4. The facts, then the report

`bmk-facts full` reads every block of your node over REST into a local index (`index/`), then
writes the facts of the wallet's scripts, with a complete history:

```
bmk-facts full --rest http://127.0.0.1:18443 --index-dir index --network regtest --descriptor-file wallet.json --out facts.json
```

```text
index: no reorganisation
index: 104 block(s) read; best chain 0 to 103 (0eef40d1ac35ecb6ed8c7d7ce5f3f95d79ba1297041c3c5a55b6e489b57f5717); 313 REST requests, 34297 bytes
index: replayed 108 transactions, 4 spent outputs checked against the node's undo data, 60 commitments
full: tip 103 (0eef40d1ac35ecb6ed8c7d7ce5f3f95d79ba1297041c3c5a55b6e489b57f5717); 163 wallet scripts, 3 with history, 3 unspent outputs, 3 commitment lookups, 1 evidence transactions listed
```

`bmk scan` reads the facts and the same wallet, and writes the report. It opens no connection:

```
bmk scan --network regtest --facts facts.json --descriptor-file wallet.json --out report.json
jq -r '.outputs[] | "\(.outpoint)  \(.value_sats)  \(.level)  \(.action)"' report.json
bmk report-pdf --report report.json --out report.pdf
```

```text
btc-migration-kit 0.1.2, BIP 362 0.8.1
facts: regtest at height 103 (0eef40d1ac35ecb6ed8c7d7ce5f3f95d79ba1297041c3c5a55b6e489b57f5717), history complete
outputs: 3 (89997180 sats)
  EXPOSED_AT_REST         1 outputs           30000000 sats  action MIGRATE
  EXPOSED_ON_SPEND        2 outputs           59997180 sats  action SWEEP_WHEN_SPENDING  (no exposure found on chain up to the tip)
  NOT_EXPOSED             0 outputs                  0 sats  action NONE
  UNDETERMINED            0 outputs                  0 sats  action MIGRATE
report: report.json (digest sha256:0de002ec5b3323c65b01a49a4ff6467f052ec730c23c6c2ee887512ca106fab2)
```

```text
0e5c041e7a5558944de089156eb4f67cb5519a233ff2fa2baa8a1aba7aee760d:0  30000000  EXPOSED_AT_REST  MIGRATE
9e4fc3c93886c8f7cbefadc1316380cccd2f32ccf76b5fe9a2bf7f8752459a4f:0  39997180  EXPOSED_ON_SPEND  SWEEP_WHEN_SPENDING
f1d8f2a0d1475441ff4ded815f06d821d2a66aa8e042a52a63a5b5600f98a3d6:0  20000000  EXPOSED_ON_SPEND  SWEEP_WHEN_SPENDING
```

```text
PDF: report.pdf (3241 bytes)
```

The 0.3 is `EXPOSED_AT_REST`: the chain shows its key. The two others are `EXPOSED_ON_SPEND`: with a
complete history, no exposure found on chain; their keys will show when they are spent.

## 5. The plan

The plan moves what the report says to move, to a fresh index of Alice's own receiving descriptor:

```
RECEIVE=$(jq -r '.descriptors[] | select(.internal == false and (.desc | startswith("wpkh("))) | .desc' wallet.json)
CHANGE=$(jq -r '.descriptors[] | select(.internal == true and (.desc | startswith("wpkh("))) | .desc' wallet.json)
bmk plan --report report.json --facts facts.json --network regtest --descriptor "$RECEIVE" --descriptor "$CHANGE" \
  --destination "$RECEIVE" --fee-rate 2 --max-fee 10000 --out plan.json
jq '{moved: [.transactions[].inputs[] | {outpoint, value_sats, level}], to: [.transactions[].outputs[] | {index, value_sats}], fee_sats: [.transactions[].fee_sats], kept: .kept}' plan.json
```

```text
plan: 1 transaction(s), 1 output(s) moving, 2 kept; digest 969b6ccec1b98d276e1599a432bfa8f583e3231c6a6df15e3064ad2629669a42
```

```text
{
  "moved": [
    {
      "outpoint": "0e5c041e7a5558944de089156eb4f67cb5519a233ff2fa2baa8a1aba7aee760d:0",
      "value_sats": 30000000,
      "level": "EXPOSED_AT_REST"
    }
  ],
  "to": [
    {
      "index": 2,
      "value_sats": 29999781
    }
  ],
  "fee_sats": [
    219
  ],
  "kept": [
    {
      "outpoint": "9e4fc3c93886c8f7cbefadc1316380cccd2f32ccf76b5fe9a2bf7f8752459a4f:0",
      "reason": "exposed_on_spend"
    },
    {
      "outpoint": "f1d8f2a0d1475441ff4ded815f06d821d2a66aa8e042a52a63a5b5600f98a3d6:0",
      "reason": "exposed_on_spend"
    }
  ]
}
```

One output moves, to a fresh index of the receiving descriptor (no history, no published key, past
the last index its chain used); the two others stay, with their reason. The fee is computed on an
upper bound of the signed weight, and stays under `--max-fee`.

## 6. The PSBT for the signer

A signer proves the amount of a segwit input with the whole previous transaction: take it from your
node, one hex transaction per line. Then the PSBT, here for Bitcoin Core, which reads a file:

```
for t in $(jq -r '.transactions[].inputs[].outpoint | split(":")[0]' plan.json | sort -u); do cli getrawtransaction "$t"; done > prev.txt
bmk psbt --plan plan.json --prev-txs prev.txt --signer bitcoin-core --out-dir psbt
ls psbt
```

```text
tx-0: 1 input(s), PSBT version 0 for bitcoin-core, 472 bytes
```

```text
tx-0.psbt
tx-0.psbt.txt
```

For a signer that reads QR codes, `--signer coldcard-q` (or another of the nine) also writes the
parts to show it.

## 7. Sign, then finalize

Bitcoin Core holds Alice's keys: it signs the PSBT. Here it is asked not to finalize
(`finalize=false`); an answer it finalized would be taken as well, the kit taking each signature out
of the final witness to verify it itself.

```
cli -rpcwallet=alice -named walletprocesspsbt psbt="$(cat psbt/tx-0.psbt.txt)" finalize=false | jq -r .psbt > signed.psbt.txt
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt.txt --out tx.hex
```

```text
finalized: txid f3e757254a07e29e090284d625b8b3f8c2a915195850592ae7c10e38a16978d5, 11 checks held, 1 signature(s) kept
next: regtest has no public server: broadcast it from your regtest node, bitcoin-cli testmempoolaccept, then sendrawtransaction
```

Every signature was verified against the plan, and the transaction held to it: its inputs, its
outputs, its fee, and the txid the plan fixed before signing.

## 8. Broadcast

```
cli testmempoolaccept "[\"$(cat tx.hex)\"]"
cli sendrawtransaction "$(cat tx.hex)"
cli generatetoaddress 6 "$MINER" > /dev/null
```

```text
[
  {
    "txid": "f3e757254a07e29e090284d625b8b3f8c2a915195850592ae7c10e38a16978d5",
    "wtxid": "b113da7873579eb8751950bdf265c229fa760232d6cf5be96d3589e240668c8c",
    "allowed": true,
    "vsize_adjusted": 110,
    "vsize": 110,
    "vsize_bip141": 110,
    "fees": {
      "base": 0.00000219,
      "effective-feerate": 0.00001990,
      "effective-includes": [
        "b113da7873579eb8751950bdf265c229fa760232d6cf5be96d3589e240668c8c"
      ]
    }
  }
]
```

```text
f3e757254a07e29e090284d625b8b3f8c2a915195850592ae7c10e38a16978d5
```

## 9. After the move

Read the facts again (the index takes only the new blocks), scan the same wallet, and compare:

```
bmk-facts full --rest http://127.0.0.1:18443 --index-dir index --network regtest --descriptor-file wallet.json --out facts-after.json
bmk scan --network regtest --facts facts-after.json --descriptor-file wallet.json --out report-after.json
bmk after --plan plan.json --before report.json --after report-after.json --min-confirmations 6
```

```text
index: no reorganisation
index: 6 block(s) read; best chain 0 to 109 (03d01b7ef920b40927e20f812fd54f653f3bcc341041225f52eacd443581fa13); 20 REST requests, 2662 bytes
index: replayed 115 transactions, 5 spent outputs checked against the node's undo data, 60 commitments
full: tip 109 (03d01b7ef920b40927e20f812fd54f653f3bcc341041225f52eacd443581fa13); 164 wallet scripts, 4 with history, 3 unspent outputs, 3 commitment lookups, 0 evidence transactions listed
```

```text
btc-migration-kit 0.1.2, BIP 362 0.8.1
facts: regtest at height 109 (03d01b7ef920b40927e20f812fd54f653f3bcc341041225f52eacd443581fa13), history complete
outputs: 3 (89996961 sats)
  EXPOSED_AT_REST         0 outputs                  0 sats  action MIGRATE
  EXPOSED_ON_SPEND        3 outputs           89996961 sats  action SWEEP_WHEN_SPENDING  (no exposure found on chain up to the tip)
  NOT_EXPOSED             0 outputs                  0 sats  action NONE
  UNDETERMINED            0 outputs                  0 sats  action MIGRATE
report: report-after.json (digest sha256:83e8d2da3bbc2780cda0859f270f13df570d331598d4441d16d8d08981cef51a)
```

```text
ok   the second report was read at a later tip: 103 then 109
ok   a spent output is gone: 0e5c041e7a5558944de089156eb4f67cb5519a233ff2fa2baa8a1aba7aee760d:0
ok   a planned output arrived, script and amount, confirmed enough: f3e757254a07e29e090284d625b8b3f8c2a915195850592ae7c10e38a16978d5:0: 29999781 sats, 6 confirmation(s), 6 asked
ok   a kept output did not move and kept its level: 9e4fc3c93886c8f7cbefadc1316380cccd2f32ccf76b5fe9a2bf7f8752459a4f:0: EXPOSED_ON_SPEND
ok   a kept output did not move and kept its level: f1d8f2a0d1475441ff4ded815f06d821d2a66aa8e042a52a63a5b5600f98a3d6:0: EXPOSED_ON_SPEND
EXPOSED_AT_REST: 1 output(s), 30000000 sats before; 0 output(s), 0 sats after
UNDETERMINED: 0 output(s), 0 sats before; 0 output(s), 0 sats after
EXPOSED_ON_SPEND: 2 output(s), 59997180 sats before; 3 output(s), 89996961 sats after
NOT_EXPOSED: 0 output(s), 0 sats before; 0 output(s), 0 sats after
```

The output that showed its key is gone; its coins wait at a fresh address, behind a key the chain
has never shown. The old key stays shown, and the new one will show the day that output is spent.

## 10. Clean up

```
docker rm -f bmk-tutorial
```

The same steps on a real wallet, with a public server and your own signer, are in
[Migrate a wallet](../guide/migrate-a-wallet.md) (the window) and in
[Migrating your outputs](../MIGRATING.md) (the command line). Every option of every command is in
the [command reference](reference/bmk.md).
