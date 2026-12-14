# The matrix on the main network, 2026-12-14

The files of the migrations version 0.1.3 of the kit made on Bitcoin's main network before its
release, each by a path [the proof of 0.1.2](../mainnet-proof-2026-12/README.md) had not taken: other
address types, a 2-of-3 multisig in the custodian's mode, a Locker Vault account, three chain
sources, the local API, the command line and the window, and a raise of the fee through the local
API alone; then the window once more, on the code that became the release, as the proof of 0.1.2
went; then the command line of the release itself, as downloaded; and the hardware signers on their
makers' emulators, with Sparrow (`signers/`). The guide tells what each migration found and what 0.1.3 fixed:
[The matrix on the main network](../../docs/guide/mainnet-matrix.md).

Public data only: the wallets' public descriptors and Locker Vault's watch-only code (they give
addresses, never a key), chain data read from public servers, the reports, the plans, the PSBTs,
the signers' answers, the transactions, and the custodian's policy, approvals, log and exports,
which hold the approvers' public keys and signatures, never their keys. No private key, recovery
phrase, approver's key, credential of the local API or screenshot is here.

## The code

Version 0.1.3 of the kit, from the commits that made it: the command line, the local API and
`bmk-facts` built from commit `6b6362b` made the files of `three-address-types`, `multisig` and
`vault-account` up to their transactions and checks after (the check after of
`three-address-types` ran on the same tools rebuilt from `3959cc0`); the window of `small-taproot`
was built from `420fa58` and called the local API of the same commits; the second plan of
`vault-account` (`vault-account/recheck/`) was made with `af0db70`, which taught `bmk plan` to read
the account's code; the tools of `local-api` were built from `f1eaabf`; the window of
`window-raise` was built from `8fceaa3`; the signers' migrations ran the command line of 0.1.3 built
from `3419c15` (the crates of the release). Every report names version 0.1.3.

`release-cli` ran the release itself: `bmk` and `bmk-facts` of `bmk-0.1.3-aarch64-apple-darwin.tar.gz`,
downloaded from the release `v0.1.3` (built by its workflow from the tag, commit `b9e76f9`), nothing
built again, after these checks, in the folder of the download (the two public keys are those of
[keys/](../../keys/README.md)):

```
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify bmk-0.1.3-aarch64-apple-darwin.tar.gz --repo btcmigrationkit/btc-migration-kit
minisign -Vm SHA256SUMS -p minisign.pub
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub
```

The sums held, the attestation named the release workflow at the tag `v0.1.3`, and both signatures
held, with the trusted comment `btc-migration-kit 0.1.3 SHA256SUMS, signed by the maintainer`.

## The migrations

| Folder | What moved | To | Chain read through | Signed by | Through | Transaction |
| --- | --- | --- | --- | --- | --- | --- |
| `three-address-types` | 3 outputs whose key the chain shows: legacy, nested SegWit, SegWit (8,400 sats) | indexes 1 to 3 of the SegWit receive chain of the same wallet | mempool.space | Bitcoin Core | the local API (`bmk-api`), then the command line: the same report, plan, PSBT and transaction | [ce374f91...5832](https://mempool.space/tx/ce374f91b2f5e005e398c8bf9fa51be862f7ad28f7009a2dba1cfeb1dd0d5832), 617 sats of fee, block 980,080 |
| `small-taproot` | 21 Taproot outputs of 500 sats | a new SegWit account (`m/84h/0h/1h`), indexes 0 to 20 | blockstream.info | Bitcoin Core | the window: one transaction per BIP 329 label; the second sent at 0.1 sat/vB, then replaced with **Raise the fee** | [42eaa305...9d03](https://mempool.space/tx/42eaa305b5bac50141cf570a449ef21188e3323155967783d190df239b629d03), 1,481 sats of fee, block 980,086; `37693d9f...3dac`, 90 sats of fee, replaced by [632d087d...968c](https://mempool.space/tx/632d087dc518ff75d13d9fe97b050ac651d8b0b0910d1396be7fb06b78e6968c), 988 sats of fee, block 980,100 |
| `multisig` | the output of a 2-of-3 multisig whose keys the chain shows (2,750 sats) | index 1 of the multisig's own receive chain | a public Electrum server (Fulcrum 2.1.3) | two Bitcoin Core wallets, one after the other | the custodian's mode: a policy and its approvals, the gate of `bmk psbt` and `bmk finalize`, the log, the exports | [4e9023a7...105b](https://mempool.space/tx/4e9023a7257384fb1abff759bf984ada4ec64b53e6d548957cdc47810395105b), 158 sats of fee, block 980,079 |
| `vault-account` | the Taproot output of a Locker Vault account (3,000 sats) | index 0 of the account's own SegWit receive chain | mempool.space | Locker Vault, through its camera: the PSBT shown as 14 parts, its answer read as 9 | the command line, the account given as its watch-only code (`ur:crypto-account`) | [0fcf87e0...7b12](https://mempool.space/tx/0fcf87e00c0aafc405b601583c965af743fafd4bc3d24d37ae5ebccd71247b12), 100 sats of fee, block 980,082 |
| `local-api` | the 3 outputs `three-address-types` had paid, their level undetermined by a partial history (7,783 sats), under two BIP 329 labels | indexes 6 to 8 of the same SegWit receive chain | mempool.space | Bitcoin Core | the local API alone, every call and every answer kept: one transaction per label, the second sent at 0.1 sat/vB, then raised to 1.1 sat/vB | [51400a3c...9c09](https://mempool.space/tx/51400a3cbce9ca51d000be537cdcd13a541a7a41ca63b4e03461c1e72f989c09), 110 sats of fee, block 980,108; `81dcf7a0...f603`, 21 sats of fee, replaced by [7e8c19af...29c3](https://mempool.space/tx/7e8c19af17033c5107106f6eb6c2575f3bd0b1d6f7ccc79080d2c629639429c3), 230 sats of fee, block 980,109 |
| `window-raise` | a Taproot output of 17,328 sats, whose key the chain shows | index 3 of the proof wallet's SegWit receive chain | mempool.space | Bitcoin Core | the window, as the proof of 0.1.2 went: sent at 0.1 sat/vB, then raised to 1.1 sat/vB with **Raise the fee** | `fbe4daf2...84cf`, 10 sats of fee, replaced by [7f32af0d...eca6](https://mempool.space/tx/7f32af0d57e85fd9bf493fadfca5b200e306bdcabec3564dd19a506b8893eca6), 110 sats of fee, block 980,116 |
| `release-cli` | a Taproot output of 7,183 sats, whose key the chain shows | index 17 of the proof wallet's SegWit receive chain | a public Electrum server (Fulcrum 2.1.3) | Bitcoin Core | the command line of the release 0.1.3, downloaded: `bmk-facts light`, `bmk scan`, `bmk plan --keep-undetermined`, `bmk psbt`, `bmk finalize`, `bmk after` | [d31d451a...face](https://mempool.space/tx/d31d451a2be3e62aab53862e248e7c3d29d9dcd0c8339a16869620fca55facea), 100 sats of fee, block 980,149 |

A replaced transaction leaves mempool.space's mempool, and its page there may no longer show it: the
hex of `37693d9f...3dac` is `small-taproot/2-second/tx-1.hex`, that of `81dcf7a0...f603`
`local-api/2-rest/tx-0.hex`, that of `fbe4daf2...84cf` `window-raise/1-first/tx-1.hex`. `txids.json`
holds every txid, the plan and the file of each, its outcome and its block, for programs.

The coins came from the proof's wallet, in [e9a29cc6...e346](https://mempool.space/tx/e9a29cc6e73e95e38ebd6b091310c48021f08f96e1a280230069690a1ff2e346)
(the funding, block 980,078). The keys of the outputs `three-address-types` and `multisig` moved were
made visible on the chain first, each address spent once, in
[849537c8...eab2](https://mempool.space/tx/849537c83e7e3300650f25d3174e219be51eca6b98e8a5171b1f8a6bb0feeab2)
and [76be2ab9...8e00](https://mempool.space/tx/76be2ab933f1d1ef5ca63acc842a9f49496d4b69399a87a8bca0774216e58e00)
(block 980,078). A Taproot output shows its key as soon as it is paid.

What the migrations left went back to the proof's wallet in one transaction made with Bitcoin Core
alone, not with the kit: [46eec1b1...0275](https://mempool.space/tx/46eec1b1abfc7394eb200884357f091ac29974c2a2cd7d1c52220a852b350275)
(the return, block 980,108): the outputs `small-taproot`, `multisig` and `vault-account` paid, 23 in
all, 12,693 sats to index 2 of the proof wallet's SegWit receive chain, 830 sats of fee. Its hex is
`return/tx.hex`.

The coin `window-raise` moved came from the proof's wallet too, made the same way, in
[4fb40a77...b212](https://mempool.space/tx/4fb40a77d690581c0c6e2128b6adf332ad12ff0934b58f9e2529d6a6151ab212)
(its funding, block 980,109): it spent the return's output and the change of the first funding,
17,528 sats, and paid 17,328 sats to the Taproot index 21 of the matrix's wallet, 200 sats of fee.
Its hex is `window-raise/funding.hex`.

The coin `release-cli` moved was what `local-api` had paid, gathered by Bitcoin Core alone in
[30a61363...c561](https://mempool.space/tx/30a613632f20f93a57a620cbd028a6b2c461a1145ca7b0d350de93c7e42fc561)
(its funding, block 980,122): it spent the three outputs of `local-api`'s two confirmed transactions,
7,443 sats, and paid 7,183 sats to the Taproot index 22 of the matrix's wallet, 260 sats of fee. Its
hex is `release-cli/funding.hex`. The plan's new address is index 17 of the proof wallet's receive
chain, not 4: when the chain was read, two transactions waited in the mempool paying its indexes 10
and 16 (the returns of the Coldcard Q and of the Passport, below), and a plan counts an address a
waiting transaction pays as used.

## The hardware signers, on their emulators

Each signer made a new recovery phrase in its emulator, never shown and kept on the machine that
ran it, and gave its public export; its first Taproot receive address took 1,500 sats (the
Coldcards' first SegWit one, paid twice so that the chain shows its key, as their firmware spends
no Taproot), and the command line moved that output to the signer's own SegWit receive chain, the
device signing what the kit showed or handed it in its own format. The check after held, and each
output went back to an address of the proof wallet's receive chain, made with Bitcoin Core and the
device, not with the kit. The coins came from the proof's wallet in [2fe1fb13...15c8](https://mempool.space/tx/2fe1fb13483ebf42bbeb4f8b1d6016ef84bd38258b8c12a3b450ca19197b15c8) (the proof's wallet to three addresses of the matrix's wallet, 250 sats of fee), [e12daf8c...e19f](https://mempool.space/tx/e12daf8c6018b2ba8b9f4580e729774b9489952e521e37423897f9f98e75e19f) (the two Coldcards, 200 sats of fee), [18b51128...83a8](https://mempool.space/tx/18b51128d03b239f17979ce8131849604ded773317ddf0efa43665f01bfa83a8) (the Jade and the Keystone, 300 sats of fee), [b16e738f...ba41](https://mempool.space/tx/b16e738fb992359561a401a4b1fc09346668b1778f06d207a9bbbd7ae0a0ba41) (Krux, SeedSigner and the Passport, 290 sats of fee), [07a9fadc...d597](https://mempool.space/tx/07a9fadcd238c4ae1d28715a0b7613c02ddcd85a8dfdf8d5237aced16c59d597) (Sparrow, 156 sats of fee).

| Folder | Emulator and version | Signing channel | Transactions |
| --- | --- | --- | --- |
| `signers/coldcard-mk4`: Coldcard Mk4 | Coinkite's simulator (`Coldcard/firmware` at `182bcbc`, `--mk4`) | microSD card: the PSBT file, then the signed transaction | key made visible [6169c811...55b6](https://mempool.space/tx/6169c811e8f93aa3c4de816cad2082a48fdbe5f070713f128efa5d6b4a0b55b6); migration [78d14969...8396](https://mempool.space/tx/78d14969997914c4bacce599a350c7466b40f390da4d3f4f9afb169c3df78396) (110 sats of fee, block 980,137); return [d20281ef...aa6f](https://mempool.space/tx/d20281efc7530c7ae2900c21d3fa8e6784b9a558007b7199d8be232190c7aa6f) |
| `signers/coldcard-q`: Coldcard Q | Coinkite's simulator (`Coldcard/firmware` at `182bcbc`, `--q1`) | QR: the PSBT in BBQr parts to its scanner, the signed transaction in one QR | key made visible [59f10010...1ac5](https://mempool.space/tx/59f100104d2aaaf107cbb2c6d7921c675df4ac1bd0050185fc7e5839610d1ac5); migration [72b802a9...82a3](https://mempool.space/tx/72b802a99ead6ba078684a710bfeaa690b78113c1e449bc67f44350aadd182a3) (110 sats of fee, block 980,137); return [6e1fdaab...a3fe](https://mempool.space/tx/6e1fdaabdc3cb32a583a14b0056455133cbaa8fb4de4930a2a38943f770fa3fe) |
| `signers/jade`: Jade | Blockstream's QEMU emulator (`Blockstream/Jade` at `f68906d`, after 1.0.42) | camera: `ur:crypto-psbt` parts both ways | migration [fc44c70b...3b47](https://mempool.space/tx/fc44c70be270b2c97ea413a4be445926937d9474b3c27d4d7c5f234e601b3b47) (100 sats of fee, block 980,149); return [30170416...d4c6](https://mempool.space/tx/30170416569a6e208874c281bd1d4307436b793b660cc47da3f370f933dcd4c6) |
| `signers/keystone-3-pro`: Keystone 3 Pro | Keystone's simulator, firmware 4.0.2 BTC-only (`keystone3-firmware` at `4237f81`) | camera: `ur:crypto-psbt` parts both ways, its answer in fountain parts | migration [de6df9f7...2c0c](https://mempool.space/tx/de6df9f764e31477eb64ed8232db3c2b9979e18e71e74dde3db50a12e0422c0c) (100 sats of fee, block 980,149); return [6a379974...6654](https://mempool.space/tx/6a379974123c74027d0d1b6ac103d7abc8052a4e23d660c6542da8c9d91a6654) |
| `signers/krux`: Krux | its simulator, `selfcustody/krux` 26.11.0, M5StickV | camera: BBQr parts both ways | migration [772cf613...f6d8](https://mempool.space/tx/772cf613ae1c93bfd1b17196a00bf1feea1577444895d3f0de66289c632ff6d8) (110 sats of fee, block 980,149); return [3237414d...f410](https://mempool.space/tx/3237414d1d3dd0e6b26ab3e8bf9861004c353f9bc3b22c7b4f09e044a767f410) |
| `signers/passport`: Passport | Foundation's simulator, `passport2` 2.4.0 | camera: `ur:crypto-psbt` parts both ways | migration [279d12a1...500a](https://mempool.space/tx/279d12a13b74d624af0ede252ebbcf206588bd7dd8fa86c551934bf88c94500a) (110 sats of fee, block 980,137); return [abd0952d...6b48](https://mempool.space/tx/abd0952d94a3d670ca37dc86bc910a04ff2afdb309d86a10ff686dcb8e356b48) |
| `signers/seedsigner`: SeedSigner | SeedSigner 0.8.8's own code, its camera, screen and buttons replaced (the project has no emulator) | camera: `ur:crypto-psbt` parts both ways | migration [018652f7...aed0](https://mempool.space/tx/018652f76897bd9872cb4ce33f1756de9bfbb1834141ebc261f41beeb245aed0) (110 sats of fee, block 980,149); return [2d989596...4fea](https://mempool.space/tx/2d989596c4f5b9ad7368743b0b2c751f4e845d22021f191f2423922a7f3e4fea) |
| `signers/sparrow`: Sparrow | Sparrow 2.5.7 as released, a software signer, offline, on a virtual screen | file: the PSBT opened, the final transaction saved | migration [31045ab4...6623](https://mempool.space/tx/31045ab4402fdc24f4118b31c4eb4cb1fd632f2de104e38394ddbb5ad6eb6623) (100 sats of fee, block 980,154); return [1e5f01ba...092a](https://mempool.space/tx/1e5f01bad9d293b015528dafb6783023975c1c10492133a718997e851188092a) |

0.1.4 reads otherwise some of these files than 0.1.3 did: the warnings on a generic JSON export's
multisig sections no longer call it a Coldcard's (the Coldcards' and the Passport's reports), and a
key given with its origin is read as the one script type its purpose names (Krux's reports); the
test names each with its commit. It also reads what 0.1.3 refused: the Keystone's own export
(`signers/keystone-3-pro/export-sparrow.ur.txt`, which the migration replaced with the four
descriptors decoded beside the kit, `descriptors.txt`), SeedSigner's export read once its first parts
had gone by (`signers/seedsigner/late-parts/`), and the Jade's first reading
(`signers/jade/first-reading/`), whose plan 0.1.3 refused for a destination not scanned as a
descriptor of its own.

## The files

In the folder of each migration: `facts.json`, the chain facts read before it (`chain-facts/1`,
partial history: a server's index of the wallet's scripts); `report.json`, the exposure report;
`plan.json`; the PSBT for the signer and the signer's answer; the finalized transaction; and in
`after/`, the facts and the report read once the transaction had confirmed (the window keeps the
report only).

| File | What it is |
| --- | --- |
| `three-address-types/descriptors.txt` | The six public descriptors given to `bmk-facts`, the local API and `bmk`, as Bitcoin Core's `listdescriptors` gives them (receive and change of the legacy, nested SegWit and SegWit accounts); the destination is the fifth |
| `three-address-types/tx-0.psbt.txt` | The local API's PSBT for Bitcoin Core (base64) |
| `three-address-types/tx-0.signed.psbt.txt` | Bitcoin Core's answer (`walletprocesspsbt`), finalized as it signs by default |
| `three-address-types/tx.hex` | The transaction the local API finalized and the command line made again |
| `three-address-types/api-psbt.json`, `api-finalize.json` | The local API's results for `psbt` and `finalize`, as its caller saved them |
| `small-taproot/wallet-input.txt` | What was pasted on the window's Wallet step: four public descriptors, as Bitcoin Core gives them |
| `small-taproot/descriptors.txt` | The same four, as the window read them (its notation and checksums); the destination is the third |
| `small-taproot/labels.jsonl` | The BIP 329 labels opened in the window: two labels, one transaction each |
| `small-taproot/1-first/` | The first plan (`plan.json`, at 1.5 sat/vB, and `plan-at-0.5.json`, the plan the window showed first, at 0.5 sat/vB), the PSBT of its first transaction, Bitcoin Core's answer and the transaction, as the window saves them (`tx-1.*`); its second transaction was not sent |
| `small-taproot/2-second/` | Once the first had confirmed, the report read then (`report.json`), the plan of the rest at 0.1 sat/vB, its PSBT, answer and transaction, which was sent and then replaced |
| `small-taproot/3-raised/` | The report read while it waited, the plan of **Raise the fee** at 1.1 sat/vB, its PSBT, answer and transaction |
| `small-taproot/after/report-after.json` | The report of the window's last check, which said the migration complete |
| `multisig/descriptors.txt` | The multisig's receive and change chains, given to `bmk-facts`, `bmk scan` and `bmk plan`; the destination is the receive chain |
| `multisig/psbt/tx-0.psbt.txt` | The PSBT `bmk psbt` wrote under the custodian's gate |
| `multisig/answer-ms1.psbt.txt` | The first cosigner's answer: one signature of the two |
| `multisig/answer.psbt.txt` | The second cosigner's, given the first's: both signatures, which `bmk finalize` read |
| `multisig/custody/policy.json` | The custodian's policy: limits, the allowed destination, two approvers and their public keys |
| `multisig/custody/approvals.jsonl` | Both approvers' signatures of the policy and of the plan |
| `multisig/custody/audit.log` | The custodian's log: the check, the gates of `bmk psbt` and `bmk finalize`, the PSBT written, the transaction finalized, a checkpoint signed by an approver, the two exports |
| `multisig/custody/export-before-confirmation.*`, `export.*` | The batch exported before the transaction confirmed, then with the report after (JSON and CSV), each tied to the head of the log |
| `vault-account/vault.ur.txt` | Locker Vault's watch-only code of the account (`ur:crypto-account`, 2 parts), given to `bmk-facts` and `bmk scan` as a file |
| `vault-account/descriptors.txt` | The account's four chains, each of the code's two descriptors cut into its receive and change chain, given to `bmk scan` and `bmk plan`; the destination is the first |
| `vault-account/mirror-descriptors.txt` | The same account in Bitcoin Core, from the same recovery phrase: its public descriptors, which give the same scripts |
| `vault-account/report.json`, `report-singles.json`, `report-mirror.json` | The reports of the code, of the four chains and of Bitcoin Core's descriptors, from the same facts: the same outputs; the plan was made from the second |
| `vault-account/psbt/` | The PSBT for Locker Vault (`tx-0.psbt.txt`) and the 14 parts of its animated code (`tx-0.ur.txt`) |
| `vault-account/answer.ur.txt` | Locker Vault's answer: the signed PSBT in 9 parts (`ur:crypto-psbt`), which `bmk finalize` read |
| `vault-account/recheck/` | Read again once the transaction had confirmed: the facts, the report and the plan made from the account's code itself (`--descriptor-file`), with the destination given beside it (`destination.txt`); never signed |
| `local-api/descriptors.txt` | The receive and change chains of the SegWit account, given to `bmk-facts` and to the local API; the destination is the receive chain |
| `local-api/labels.jsonl` | Two BIP 329 labels: `A` for index 1, `B` for indexes 2 and 3 |
| `local-api/1-first/` | The facts, and the report and the plan the local API made (one transaction per label), the PSBT of each transaction, Bitcoin Core's answer for the second (label `A`) and that transaction, sent first |
| `local-api/2-rest/` | Once it had confirmed: the facts read then, the report, the plan at 0.1 sat/vB, its PSBTs, Bitcoin Core's answer for its first transaction (label `B`) and that transaction, sent and then replaced. Its second transaction moves again the output the first one paid: the plan was made without the plan before it, and that transaction was never signed |
| `local-api/3-raised/` | While it waited: the facts that list it, the report, the plan that raises its fee to 1.1 sat/vB (the same inputs, the same addresses), its PSBTs, the answer and the transaction; its second transaction is the plan before's again, never signed |
| `local-api/after/` | The facts and the report read once the raise had six confirmations |
| `local-api/api/` | Every call to the local API in its order (`NN-method.request.json`, the JSON-RPC request its caller sent) and its answer (`NN-method.response.json`): the reports, plans, PSBTs and transactions above are their results |
| `window-raise/wallet-input.txt` | What was pasted on the window's Wallet step: the matrix wallet's Taproot receive and change chains, and the proof wallet's SegWit ones, which hold the destination (the third) |
| `window-raise/funding.hex` | The funding of the coin it moved |
| `window-raise/1-first/` | The plan at 0.1 sat/vB, made from `report.json` and `facts.json`, its PSBT for Bitcoin Core, the answer and the transaction, sent and then replaced (`tx-1.*`, as the window saves them) |
| `window-raise/2-raised/` | The report of the window's check while it waited (block 980,113), the plan of **Raise the fee** made from it at 1.1 sat/vB, its PSBT, the answer and the transaction |
| `window-raise/after/` | The reports of the window's checks at two confirmations (`report-confirming.json`) and at six (`report-after.json`) |
| `release-cli/wallet-input.txt` | The wallet given to the release's command line: the same four descriptors as `window-raise`'s; the destination is the third |
| `release-cli/funding.hex` | The funding of the coin it moved |
| `release-cli/facts.json`, `report.json`, `plan.json` | What `bmk-facts light`, `bmk scan` and `bmk plan` of the release wrote |
| `release-cli/tx-0.psbt.txt`, `tx-0.signed.psbt.txt`, `tx.hex` | The PSBT `bmk psbt` wrote, Bitcoin Core's answer, and the transaction `bmk finalize` wrote |
| `release-cli/after/` | The facts and the report read at six confirmations, by the same server |
| `signers/funding-*.hex`, `signers/sparrow/funding.hex` | The fundings of the signers' coins, in the order above |
| `signers/<signer>/` | The signer's public export as it gave it, the destination given beside it (`destination.txt`), `facts.json`, `report.json`, `plan.json`, the PSBT (`tx-0.psbt.txt`) and the code shown to the device, the device's answer, the transaction (`tx.hex`), `after/` (the facts and the report of the check after) and `return.hex`; for the Coldcards, `exposure.hex`, the transaction that made their key visible |
| `return/tx.hex` | The return |
| `txids.json` | The txids, their outcome and their block |
| `replay.sh` | Every file made again with the command line, and compared |
| `SHA256SUMS` | The SHA-256 of every file above |

The window does not keep the facts it reads after a transaction, only the report it makes of them:
the second and the third plan of `small-taproot`, and the raised plan of `window-raise`, cannot be
made again, but their reports hold their digests and each plan names its report, and their PSBTs and
transactions are made again from them. The check after of `window-raise`'s raised plan, alone or
with the first plan before it (`bmk after --earlier-plan`), says the migration complete; at two
confirmations, not yet.

With any one of its three plans, the check after of `local-api` says the migration is not complete
(`api/14-after-plan-1` to `api/16-after-plan-3`, and `bmk after`): each plan holds a transaction that
was never sent, though every output arrived.

## Check it yourself

* Each txid on mempool.space.
* With the command line of the release 0.1.3:
  `BMK=/path/to/bmk sh examples/mainnet-matrix-2026-12/replay.sh`. It writes every report, plan,
  PSBT and transaction again, offline, compares each with the file here, runs `bmk after` on each
  migration (for `local-api`, it says not complete, as it did then), and verifies the custodian's
  log with `bmk-custody`, taken beside `bmk`.
* From the source as it is now: `cargo test -p bmk-cli --test mainnet_matrix` replays the same
  steps, `three-address-types` and `local-api` through the local API too (each call of `local-api`
  answered as it was), makes the custodian's log and exports again from the replayed steps, and
  checks that an altered signature, facts that are not the report's, a rewritten fee, one cosigner
  of two and one approval of two are refused.
* `shasum -a 256 -c SHA256SUMS`, in this folder.
