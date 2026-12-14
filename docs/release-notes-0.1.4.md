# btc-migration-kit 0.1.4

The fifth release of btc-migration-kit. Before it, seven hardware signers each signed a migration of
real bitcoin on Bitcoin's main network, run from their makers' published source without the device:
the Coldcard Q and Mk4, the Keystone 3 Pro, the Passport, the Jade, SeedSigner and the Krux. What
they found is fixed here, and the kit reads their exports as they show them. The NGRAVE ZERO joins
the signers, the eleventh, from NGRAVE's published specification, and the guide has a section for
each device. The full list is in [CHANGELOG.md](../CHANGELOG.md).

The files carry no developer certificate yet: macOS and Windows warn the first time they are opened,
and [RELEASING.md](RELEASING.md) says what that looks like. GitHub attests the provenance of every
file, which `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks, and the
maintainer's two signatures of `SHA256SUMS`, made once the release is out, are checked with the keys
of [keys/](../keys/README.md).

## The signers on the main network

Each device made a new seed, gave its public export to the command line of 0.1.3, and signed, by its
own way, the migration of an output whose key the chain shows to a new SegWit address of its own
wallet; the check after said the migration complete, and the coins were sent back.

| Signer | Run from | Its export | It signed | The migration |
| --- | --- | --- | --- | --- |
| Coldcard Mk4 | Coinkite's simulator, source of 2026-12-08 | Generic JSON, on its microSD card | the PSBT on its microSD card | [78d14969...8396](https://mempool.space/tx/78d14969997914c4bacce599a350c7466b40f390da4d3f4f9afb169c3df78396), block 980,137 |
| Coldcard Q | Coinkite's simulator, source of 2026-12-08 | Generic JSON, on its microSD card | two BBQr parts, through its QR reader | [72b802a9...82a3](https://mempool.space/tx/72b802a99ead6ba078684a710bfeaa690b78113c1e449bc67f44350aadd182a3), block 980,137 |
| Keystone 3 Pro | its simulator, firmware 4.0.2 (Bitcoin only) | Connect Software Wallet, Sparrow: an animated `ur:crypto-account` | five UR parts, shown to its camera | [de6df9f7...2c0c](https://mempool.space/tx/de6df9f764e31477eb64ed8232db3c2b9979e18e71e74dde3db50a12e0422c0c), block 980,149 |
| Passport | its simulator, firmware v2.4.0 | Connect Wallet, Sparrow: a file on its microSD card | six UR parts, shown to its camera | [279d12a1...500a](https://mempool.space/tx/279d12a13b74d624af0ede252ebbcf206588bd7dd8fa86c551934bf88c94500a), block 980,137 |
| Jade | its QEMU emulator, source after 1.0.42 | Export Xpub: two animated `ur:crypto-account` codes | five UR parts, shown to its camera | [fc44c70b...3b47](https://mempool.space/tx/fc44c70be270b2c97ea413a4be445926937d9474b3c27d4d7c5f234e601b3b47), block 980,149 |
| SeedSigner | its own code, 0.8.8, without the device | Export xpub: two animated `ur:crypto-account` codes | six UR parts, shown to its camera | [018652f7...aed0](https://mempool.space/tx/018652f76897bd9872cb4ce33f1756de9bfbb1834141ebc261f41beeb245aed0), block 980,149 |
| Krux | its simulator, v26.11.0 | XPUB - QR Code: each key with its origin | two BBQr parts, shown to its camera | [772cf613...f6d8](https://mempool.space/tx/772cf613ae1c93bfd1b17196a00bf1feea1577444895d3f0de66289c632ff6d8), block 980,149 |

The Coldcards' firmware, but for its EDGE version, spends no Taproot output: theirs was a SegWit
output whose key a first spend had shown. The others moved a Taproot output. Locker Vault, the tenth signer, had signed its
migration on the main network in [the matrix of 0.1.3](guide/mainnet-matrix.md).

Sparrow 2.5.7 ran end to end on the main network too, with the command line of 0.1.3, on a virtual
screen, not a person's desktop: two new wallets, their Output Descriptor exports, the migration of a
Taproot output to the SegWit wallet, signed in Sparrow
([31045ab4...6623](https://mempool.space/tx/31045ab4402fdc24f4118b31c4eb4cb1fd632f2de104e38394ddbb5ad6eb6623),
block 980,154), the check after, and the coins sent back. The exports as Sparrow writes them were
refused by the plan, the defect fixed below: the run gave the kit each file without its `<0;1>` line.

## Reading the devices' exports

* **Sparrow's descriptor file is taken as it is.** It writes its wallet as `<0;1>` and again as
  `/0/*` and `/1/*`: 0.1.3 derived each script twice, and under a partial history the plan refused,
  81 wallet scripts asked and 162 derived. A script described twice is now one script. If 0.1.3 made
  your report from such a file, read the facts and scan again.
* **A script written two ways is one script.** An address list beside the wallet's descriptor, an
  `addr()` of one of its addresses, or a chain with and without its key origin no longer stops a plan
  under a partial history: the report then says how many distinct scripts there are
  (`distinct_scripts`), and each output stays with the descriptor that can spend it.
* **Every animated code is read, however late the reading begins.** After its first parts, a
  Keystone or a SeedSigner shows only parts mixed by the fountain code of BCR-2020-005. The kit now
  rebuilds the account's code from whichever parts suffice, pure or mixed, within the bounds of
  0.1.3, and says what to give when they do not.
* **The Keystone's export is read**: the depth its keys' children path carries, a field
  BCR-2020-007 has, is read.
* **A key with its origin is read as its one type.** The Krux's `[fingerprint/86h/0h/0h]xpub...` is
  a Taproot key: the kit reads it as `tr` only, as the purpose of its path says, where 0.1.3 read
  four types; `bmk plan` takes the keys too (`--xpub`), as `bmk scan` does.
* **The destination is the wallet's own receive chain.** `bmk scan` writes each descriptor it read,
  whole, and each chain of a `<0;1>` one: a device's export shows neither its keys nor its
  descriptors. The receive chain of an account read from an export is a destination, with facts
  read from a server too.
* **The Passport's file is named as what it is**: a generic JSON export, Coldcard's format, which a
  Passport writes too.

## The NGRAVE ZERO

`--signer ngrave-zero`, in the command line, the API and the window. The kit gives the ZERO its PSBT
in NGRAVE's signing request (`ur:sign-request`), shown to its camera, and reads its signing response
(`ur:sign-response`); it reads the accounts the ZERO shows, `ur:portfolio` and
`ur:detailed-account`, as their Bitcoin accounts. All of it is built from NGRAVE's published
specification and held to NGRAVE's own libraries by a test. No emulator of the ZERO is published, and
the kit has not been tried on the device.

## A guide for each device

[Where do I find my descriptor or xpub?](guide/find-your-public-data.md) has a section for each
signing device, in the order the app lists them: its menus, the export to take and the one not to,
how to give it to the app and to the command line, its `--signer`, and what it shows when it signs a
migration to its own wallet, read in its maker's source at the firmware of the run above. The window's
"Where do I find it?" has a line for each.

## Reading the chain

A request that times out or fails in passing no longer ends a reading: it is made again, four times
at most, and a long reading says on the error output what was read and what is left, and ends after
4 hours at most with an Esplora or Electrum server (`bmk-facts --time-limit`); the facts written do
not change.

## For wallet makers: the library

`bmk-core` does not change, and `bmk-inputs` and `bmk-scan` only add to their interfaces: code
written for 0.1.3 builds unchanged. `bmk-inputs` reads a key whose origin's purpose names a script
type as that type only (`xpub::parse_xpub_every_type` reads it as 0.1.3 did), passes over a
descriptor of a file that only writes others again, rebuilds an account's code from its mixed parts,
and reads NGRAVE's account codes (`ur_account::is_account_code`, `account_code_descriptors`,
`parse_account_code`). `bmk-scan` adds `scripts_counted_by_inputs` and the report's
`distinct_scripts`, and changes the text of a warning.

The other crates make no promise yet:

* `bmk-psbt`: `Signer` has an eleventh variant, `NgraveZero`, and `QrPreference` has
  `UrSignRequest`; neither is `#[non_exhaustive]`, so a `match` that names every variant must name
  them.
* `bmk-transport`: `sign_request_cbor`, `sign_request_encode`, `sign_request_id` and
  `SIGN_REQUEST_ORIGIN`; `UrDecoder::for_answers` reads a `sign-response`.
* `bmk-ops`: `scan::descriptors_read` and `scan::DescriptorRead`; `migrate::partial_freshness` takes
  the facts' text and the given descriptors as `SingleDescriptor`.

## Known limits

* **The devices themselves.** The seven signers ran from their makers' source without the device:
  the makers' simulators or emulators (the Keystone's with one line of its simulated storage fixed,
  so that it could save a new wallet), and SeedSigner, which publishes no emulator, its own code. None
  has been tried on the device itself.
* **The NGRAVE ZERO** has not been tried at all. NGRAVE's specification describes a Bitcoin PSBT
  both in a signing request and bare; the kit writes the signing request, and which one the device
  reads is not checked on it.
* **Facts read by 0.1.3 with a key with its origin** list the four types' scripts: a scan of 0.1.4,
  which reads one type, does not fit them under a partial history, and the plan says so. Read the
  facts again; a report of 0.1.3 with its facts still plans with `--xpub`.
* **Signatures.** No file carries a developer certificate: macOS and Windows warn at the first
  launch ([RELEASING.md](RELEASING.md)).
