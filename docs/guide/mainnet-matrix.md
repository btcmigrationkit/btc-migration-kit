# The matrix on the main network

Before its release, version 0.1.3 moved real bitcoin on Bitcoin's main network in several
migrations, each a different path through the kit: other address types, a 2-of-3 multisig, a Locker
Vault account, three chain sources, four ways to use the kit (the command line, the local API, the
window, the custodian's mode) and two kinds of signer. The
[proof of 0.1.2](mainnet-proof.md) had taken one path: one Taproot output, one server, one signer,
the window. Every gap a path showed became a test, then a fix in 0.1.3, listed below. Once 0.1.3
was out, its command line as downloaded moved one more output, and the hardware signers the kit
prepares its transactions for each signed a migration on its maker's emulator, with Sparrow; what
they found went into 0.1.4.

Every public file of these migrations (the descriptors given, the facts read, the reports, the
plans, the PSBTs, the signers' answers, the transactions, the checks after) is in the repository, in
[examples/mainnet-matrix-2026-12](https://github.com/btcmigrationkit/btc-migration-kit/tree/main/examples/mainnet-matrix-2026-12),
and `crates/bmk-cli/tests/mainnet_matrix.rs` replays them offline with the kit as released.

## The wallets and the coins

| What | Detail |
| --- | --- |
| The money | 32,335 sats, the coins of the proof of 0.1.2, sent from its wallet to the matrix's wallets in [e9a29cc6...e346](https://mempool.space/tx/e9a29cc6e73e95e38ebd6b091310c48021f08f96e1a280230069690a1ff2e346) (27 outputs, 2,000 sats of fee); for the last migration in the window, 17,328 sats more from the same wallet in [4fb40a77...b212](https://mempool.space/tx/4fb40a77d690581c0c6e2128b6adf332ad12ff0934b58f9e2529d6a6151ab212) (200 sats of fee); for the release's command line, the three outputs the local API had paid, gathered in [30a61363...c561](https://mempool.space/tx/30a613632f20f93a57a620cbd028a6b2c461a1145ca7b0d350de93c7e42fc561) (260 sats of fee) |
| The wallets | Bitcoin Core 32.1 descriptor wallets in a container started with no network: one wallet with legacy (`m/44h`), nested SegWit (`m/49h`), SegWit (`m/84h`, two accounts) and Taproot (`m/86h`) addresses; three wallets holding the keys of a 2-of-3 multisig (`wsh(sortedmulti)`, `m/48h/0h/0h/2h`); and a Locker Vault account |
| Keys made visible | Each address that would be migrated as "Key already visible" spent once first, so that the chain shows its key: [849537c8...eab2](https://mempool.space/tx/849537c83e7e3300650f25d3174e219be51eca6b98e8a5171b1f8a6bb0feeab2) (legacy, nested SegWit, SegWit) and [76be2ab9...8e00](https://mempool.space/tx/76be2ab933f1d1ef5ca63acc842a9f49496d4b69399a87a8bca0774216e58e00) (the multisig). A Taproot output shows its key as soon as it is paid |
| Amounts | 500 to 3,000 sats an output: each migration ticked "Move outputs of 10,000 sats or less too" (`--include-small`) |

## The migrations

| | What moved | To | Chain read through | Signed by | Through | Transactions |
| --- | --- | --- | --- | --- | --- | --- |
| Three address types | 3 outputs whose key the chain shows: legacy, nested SegWit, SegWit (8,400 sats) | 3 new SegWit addresses of the same account | mempool.space | Bitcoin Core | the local API (`bmk-api`), then the command line: the same report, plan, PSBT and transaction, byte for byte | [ce374f91...5832](https://mempool.space/tx/ce374f91b2f5e005e398c8bf9fa51be862f7ad28f7009a2dba1cfeb1dd0d5832), 617 sats of fee, block 980,080 |
| Small Taproot outputs | 21 Taproot outputs of 500 sats | a new SegWit account (`m/84h/0h/1h`), from its index 0 | blockstream.info | Bitcoin Core | the window: two transactions, one per BIP 329 label, the second sent at 0.1 sat/vB then replaced with **Raise the fee** | [42eaa305...9d03](https://mempool.space/tx/42eaa305b5bac50141cf570a449ef21188e3323155967783d190df239b629d03) (block 980,086); 37693d9f...3dac, replaced by [632d087d...968c](https://mempool.space/tx/632d087dc518ff75d13d9fe97b050ac651d8b0b0910d1396be7fb06b78e6968c) (block 980,100); 2,469 sats of fee |
| A multisig | the 2-of-3 multisig's output whose keys the chain shows (2,750 sats) | a new address of the same multisig | a public Electrum server (Fulcrum 2.1.3), every transaction it relied on proved by its Merkle path | two Bitcoin Core wallets | the custodian's mode: a policy approved by two approvers, the gate, the signed log, the export | [4e9023a7...105b](https://mempool.space/tx/4e9023a7257384fb1abff759bf984ada4ec64b53e6d548957cdc47810395105b), 158 sats of fee, block 980,079 |
| Locker Vault | the Taproot output of a Locker Vault account (3,000 sats) | the account's own SegWit receive chain, index 0 | mempool.space | Locker Vault: the PSBT shown to its camera as 14 animated parts, its answer read back the same way | the command line, the wallet given as the account's watch-only code (`ur:crypto-account`) | [0fcf87e0...7b12](https://mempool.space/tx/0fcf87e00c0aafc405b601583c965af743fafd4bc3d24d37ae5ebccd71247b12), 100 sats of fee, block 980,082 |
| The local API | the three outputs the first migration left on the account's SegWit chain (7,783 sats), in two groups of BIP 329 labels | new addresses of the same account | mempool.space | Bitcoin Core | the local API (`bmk-api`): the report, the plans, the PSBTs, the finalization and the check after; the second transaction sent at 0.1 sat/vB, then replaced by a plan made again at 1.1 | [51400a3c...9c09](https://mempool.space/tx/51400a3cbce9ca51d000be537cdcd13a541a7a41ca63b4e03461c1e72f989c09) (block 980,108); 81dcf7a0...f603, replaced by [7e8c19af...29c3](https://mempool.space/tx/7e8c19af17033c5107106f6eb6c2575f3bd0b1d6f7ccc79080d2c629639429c3) (block 980,109); 340 sats of fee |
| The window, last | a Taproot output of 17,328 sats, its key shown by its address | a new SegWit address of the proof's wallet, index 3 of its receive chain | mempool.space | Bitcoin Core | the window, on the code of this release before its last fixes: the first transaction sent at 0.1 sat/vB, then replaced with **Raise the fee** at 1.1, as in the proof of 0.1.2 | fbe4daf2...84cf, replaced by [7f32af0d...eca6](https://mempool.space/tx/7f32af0d57e85fd9bf493fadfca5b200e306bdcabec3564dd19a506b8893eca6) (block 980,116); 110 sats of fee |
| The release's command line | a Taproot output of 7,183 sats, its key shown by its address | index 17 of the proof wallet's receive chain (the indexes before it paid, or waiting to be paid, when the chain was read) | a public Electrum server (Fulcrum 2.1.3) | Bitcoin Core | `bmk` and `bmk-facts` of the release 0.1.3 as downloaded, after its SHA-256, its attestation and the maintainer's two signatures were checked; `--keep-undetermined` given | [d31d451a...face](https://mempool.space/tx/d31d451a2be3e62aab53862e248e7c3d29d9dcd0c8339a16869620fca55facea) (block 980,149), 100 sats of fee |

Before each transaction was sent, every output was checked to belong to the wallet it was planned
for (Bitcoin Core's `getaddressinfo`), the fee to stay under the plan's cap, and the kit's checks at
finalization to hold. Each transaction was sent once. After it, the check after (`bmk after`, or the
window's step 7) said the migration complete: the old outputs spent, every planned output arrived,
nothing else moved.

What the migrations left went back to the proof's wallet in one transaction made with Bitcoin Core
alone, not with the kit: [46eec1b1...0275](https://mempool.space/tx/46eec1b1abfc7394eb200884357f091ac29974c2a2cd7d1c52220a852b350275)
(23 outputs, 12,693 sats to index 2 of the proof wallet's SegWit receive chain, 830 sats of fee).

## Hardware signers on their official emulators

Each signer made a new recovery phrase in its emulator (the maker's own, but for SeedSigner, which
has none: its own code ran with its camera, screen and buttons replaced; Sparrow, a software signer,
ran as released on a virtual screen), never shown and kept on the machine that ran it, and gave its
public export as the guide says ([Find your public data](find-your-public-data.md)). Its first Taproot receive address took 1,500
sats (the Coldcards' first SegWit one, paid twice so that the chain shows its key: their firmware
spends no Taproot), and the kit's command line moved that output to the signer's own SegWit receive
chain: the export read, the plan, the PSBT shown or handed to the device in its own format, the
device's answer finalized, the transaction sent once through mempool.space, and the check after.
Each output then went back to the proof's wallet. The coins came from the proof's wallet in
[2fe1fb13...15c8](https://mempool.space/tx/2fe1fb13483ebf42bbeb4f8b1d6016ef84bd38258b8c12a3b450ca19197b15c8) (the proof's wallet to three addresses of the matrix's wallet, 250 sats of fee), [e12daf8c...e19f](https://mempool.space/tx/e12daf8c6018b2ba8b9f4580e729774b9489952e521e37423897f9f98e75e19f) (the two Coldcards, 200 sats of fee), [18b51128...83a8](https://mempool.space/tx/18b51128d03b239f17979ce8131849604ded773317ddf0efa43665f01bfa83a8) (the Jade and the Keystone, 300 sats of fee), [b16e738f...ba41](https://mempool.space/tx/b16e738fb992359561a401a4b1fc09346668b1778f06d207a9bbbd7ae0a0ba41) (Krux, SeedSigner and the Passport, 290 sats of fee), [07a9fadc...d597](https://mempool.space/tx/07a9fadcd238c4ae1d28715a0b7613c02ddcd85a8dfdf8d5237aced16c59d597) (Sparrow, 156 sats of fee).

| Signer | Emulator and version | Signing channel | Transactions |
| --- | --- | --- | --- |
| Coldcard Mk4 | Coinkite's simulator (`Coldcard/firmware` at `182bcbc`, `--mk4`) | microSD card: the PSBT file, then the signed transaction | key made visible [6169c811...55b6](https://mempool.space/tx/6169c811e8f93aa3c4de816cad2082a48fdbe5f070713f128efa5d6b4a0b55b6); migration [78d14969...8396](https://mempool.space/tx/78d14969997914c4bacce599a350c7466b40f390da4d3f4f9afb169c3df78396) (110 sats of fee, block 980,137); return [d20281ef...aa6f](https://mempool.space/tx/d20281efc7530c7ae2900c21d3fa8e6784b9a558007b7199d8be232190c7aa6f) |
| Coldcard Q | Coinkite's simulator (`Coldcard/firmware` at `182bcbc`, `--q1`) | QR: the PSBT in BBQr parts to its scanner, the signed transaction in one QR | key made visible [59f10010...1ac5](https://mempool.space/tx/59f100104d2aaaf107cbb2c6d7921c675df4ac1bd0050185fc7e5839610d1ac5); migration [72b802a9...82a3](https://mempool.space/tx/72b802a99ead6ba078684a710bfeaa690b78113c1e449bc67f44350aadd182a3) (110 sats of fee, block 980,137); return [6e1fdaab...a3fe](https://mempool.space/tx/6e1fdaabdc3cb32a583a14b0056455133cbaa8fb4de4930a2a38943f770fa3fe) |
| Jade | Blockstream's QEMU emulator (`Blockstream/Jade` at `f68906d`, after 1.0.42) | camera: `ur:crypto-psbt` parts both ways | migration [fc44c70b...3b47](https://mempool.space/tx/fc44c70be270b2c97ea413a4be445926937d9474b3c27d4d7c5f234e601b3b47) (100 sats of fee, block 980,149); return [30170416...d4c6](https://mempool.space/tx/30170416569a6e208874c281bd1d4307436b793b660cc47da3f370f933dcd4c6) |
| Keystone 3 Pro | Keystone's simulator, firmware 4.0.2 BTC-only (`keystone3-firmware` at `4237f81`) | camera: `ur:crypto-psbt` parts both ways, its answer in fountain parts | migration [de6df9f7...2c0c](https://mempool.space/tx/de6df9f764e31477eb64ed8232db3c2b9979e18e71e74dde3db50a12e0422c0c) (100 sats of fee, block 980,149); return [6a379974...6654](https://mempool.space/tx/6a379974123c74027d0d1b6ac103d7abc8052a4e23d660c6542da8c9d91a6654) |
| Krux | its simulator, `selfcustody/krux` 26.11.0, M5StickV | camera: BBQr parts both ways | migration [772cf613...f6d8](https://mempool.space/tx/772cf613ae1c93bfd1b17196a00bf1feea1577444895d3f0de66289c632ff6d8) (110 sats of fee, block 980,149); return [3237414d...f410](https://mempool.space/tx/3237414d1d3dd0e6b26ab3e8bf9861004c353f9bc3b22c7b4f09e044a767f410) |
| Passport | Foundation's simulator, `passport2` 2.4.0 | camera: `ur:crypto-psbt` parts both ways | migration [279d12a1...500a](https://mempool.space/tx/279d12a13b74d624af0ede252ebbcf206588bd7dd8fa86c551934bf88c94500a) (110 sats of fee, block 980,137); return [abd0952d...6b48](https://mempool.space/tx/abd0952d94a3d670ca37dc86bc910a04ff2afdb309d86a10ff686dcb8e356b48) |
| SeedSigner | SeedSigner 0.8.8's own code, its camera, screen and buttons replaced (the project has no emulator) | camera: `ur:crypto-psbt` parts both ways | migration [018652f7...aed0](https://mempool.space/tx/018652f76897bd9872cb4ce33f1756de9bfbb1834141ebc261f41beeb245aed0) (110 sats of fee, block 980,149); return [2d989596...4fea](https://mempool.space/tx/2d989596c4f5b9ad7368743b0b2c751f4e845d22021f191f2423922a7f3e4fea) |
| Sparrow | Sparrow 2.5.7 as released, a software signer, offline, on a virtual screen | file: the PSBT opened, the final transaction saved | migration [31045ab4...6623](https://mempool.space/tx/31045ab4402fdc24f4118b31c4eb4cb1fd632f2de104e38394ddbb5ad6eb6623) (100 sats of fee, block 980,154); return [1e5f01ba...092a](https://mempool.space/tx/1e5f01bad9d293b015528dafb6783023975c1c10492133a718997e851188092a) |

The emulators found what 0.1.4 fixed: the Keystone's export and SeedSigner's, once its first parts
had gone by, were refused; a key given with its origin was read as four script types; `bmk plan`
took no `--xpub`; an account's receive chain read from a `<0;1>` export was refused as the
destination under a partial history; a Passport's file was called a Coldcard's. The test of the
matrix reads each of these files with 0.1.4.

## What the matrix found

Each of these is fixed in 0.1.3, with its tests in the five classes:

* **`bmk finalize` named the wrong file** (three address types): a PSBT given with `--psbt` that it could not open was
  called "the answer". It now names the PSBT, and the answer only for `--answer`
  (`crates/bmk-cli/tests/fix3_matrix_finalize_names.rs`).
* **A wallet given as one `<0;1>` descriptor could not migrate to its own receive chain** under a
  partial history (the multisig read from an Electrum server, and Locker Vault's code), though the
  guide said it could: the receive chain was refused as "not one the report's scan derived", then
  the history as partial, since the scan counted the receive chain twice. A branch of a `<0;1>`
  descriptor the scan derived is now one it derived, and each script is counted once.
* **"Every check is printed" was not true under `--policy`** (the multisig): `bmk psbt` and `bmk finalize`
  printed the failed checks of the custodian's gate and its two quorums only. They now print every
  check, held or not, as `bmk-custody check` does.
* **`bmk plan` did not take `--descriptor-file`** (Locker Vault): a wallet given to `bmk scan` as a file, such
  as Locker Vault's `ur:crypto-account` code or a wallet's export, had to be given to the plan another
  way. The plan now reads the same file the same way.
* **The advice to send the transaction did not work on mempool.space** (Locker Vault): `bmk finalize` advised
  posting `tx.hex` as a file, whose final line break mempool.space refuses. It now advises posting the
  hex alone: `curl -s --data "$(cat tx.hex)" https://mempool.space/api/tx`.
* **"Nothing to move" gave the wrong reason** (Locker Vault): when every output whose key shows, or whose key
  is not known, held 10,000 sats or less, the plan said that no output was exposed. It now says that
  they stay for being small, and names `--include-small`; the window names its tick box.

* **A plan per label without the labels** (small Taproot outputs): reopened, the window keeps "One transaction per
  BIP 329 label" ticked, but not the labels, which are not public data and are not kept. The plan
  made again then put each address in its own transaction, ten instead of one, without a word. The
  window now refuses to plan per label until the labels are open, in the custodian's mode too.
* **The rest of a plan was made as a raise** (small Taproot outputs): once the first transaction confirmed, the only way
  to send the second at another rate was **Raise the fee**, whose banner announced a raise from 1.5
  to 2.5 sat/vB while the plan was made at 0.1, replacing nothing. When nothing that waits was sent,
  the window now offers **Plan what was not sent**, at any rate; a raise names only the transactions
  sent, and refuses a rate that does not beat theirs.
* **Texts of the window** (small Taproot outputs): "The new address" for eleven; the fee's share,
  27% of what moved in the first transaction, nowhere; a reopened migration said "0 answers" and "Add the signer's answer"
  above a transaction already sent; Bitcoin Core's answer, finalized as it signs by default, raised
  the same warning once per input, eleven times. The window now writes the plural, says the fee's
  share from 10%, says under the small outputs' box that each keeps its own new address and pays its
  own fee, shows a sent transaction as sent, and tells a finalized answer once, as information.
* **A server that refuses for load** (small Taproot outputs): blockstream.info allows 700 requests an hour to one
  computer, and a reading asks about five for each key of the wallet (its own address and the other
  encodings of the same key). The window said "Try again in a minute", cut the server's own words
  before the limit they gave, and the check after could only read the server of the migration. The
  window now says to try again later with up to 300 characters of the server's words; the source
  reads `Retry-After`, waits what it asks up to a minute or stops at once and says the wait, and
  spaces its next requests after a refusal; and step 7 offers **Choose another server**, with its
  agreement.
* **A tip the server could not find** (small Taproot outputs): blockstream.info named a block as its tip, then answered
  "Block not found" for it, and the window took that for a final refusal, with no **Try again**. The
  source now asks again, as for a refusal for load, and the window offers **Try again** and
  **Choose another server**.

* **A plan made again moved the migration's own new outputs** (the local API): read through a
  public server, the outputs a migration has just paid are "Not known" like the others, and the plans
  made again to send the rest and to raise its fee planned to move the first transaction's output
  once more. A plan now takes the earlier plans of the same migration (`earlier_plans` in the API,
  `--earlier-plan` on the command line; the window gives its own) and leaves where they are the
  outputs they paid.
* **No check after held a migration made of several plans** (the local API): the check after took
  one plan, while the first transaction came from the first plan and the replacement from the third.
  It now takes the earlier plans too, and says complete when each transaction arrived in one of its
  versions, as the window already did.
* **A replaced output read as waiting** (the local API): "0 confirmation(s), 6 asked" for an output
  whose inputs another transaction had spent. The check after now says that it will not arrive, and
  which transaction spent its inputs.

* **One refusal slowed the whole reading** (the window, last): after a server refused for load, the
  source spaced every following request by a second until the reading ended. With three refusals,
  239 requests took eleven minutes, and a check after 24, while the window said "This can take a
  minute". The spacing now ends after 30 answers without a refusal, and the window says that a
  reading through a public server can take several minutes.
* **Texts** (the window, last): the sources wrote "1 unspent outputs"; the line under "Or a file from
  your wallet" was cut at 1,280 pixels; a typed rate left the chosen speed lit, and "Below the slow
  estimate" waited for **Make the plan**; and the plan of a raise asked whether the transaction
  waiting was "a payment you made", though the window had sent it. Each now says what is so.

## What the matrix does not show

* **Physical devices.** The hardware signers signed on their makers' emulators, above, whose
  cameras, screens, storage and random sources stand in for the device's own; no physical device
  took part. The NGRAVE ZERO took no part at all: its formats are held by the kit's tests and
  vectors.
* **A node of one's own** as the chain source (Bitcoin Core's RPC, block files): played on testnet4
  and in the tests, not here.
* **The window** was the kit's development bench, which runs the window's own page and commands in a
  browser, as for the proof of 0.1.2; its pictures in the guide and on the download page come from
  the last migration in the window, those its last fixes changed taken again from the same files.
* **Large wallets.** The outputs were small and the transactions few; a plan cut into several
  transactions by weight is held by the migration vectors.

## Fees

9,470 sats in all for the migrations, the fundings and the transactions that made keys visible, and
1,775 sats for the returns: most of it for the 21 Taproot outputs of 500 sats, each of which keeps
its own new output, so that its first sat stays the person's.
