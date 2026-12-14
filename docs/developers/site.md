# The address-check page and the site

The site, [btcmigrationkit.com](https://btcmigrationkit.com/), is built from `web/`: how its page
reads the chain, and how it is built and checked.

## The address-check page

`web/` holds a static page for a person without the command line: paste addresses, and the kit's
WebAssembly module classifies them in the browser, in three steps (the addresses, the check, the
results).

* **On this computer**, by default: only the addresses are read. An address that shows its key
  (P2PK, Taproot) is `EXPOSED_AT_REST` at once; for the others the page says that only the chain
  can tell. Nothing is sent.
* **From a server**, only when the person chooses one and ticks that it will see the addresses:
  one of the public Esplora servers the page lists (mempool.space, blockstream.info, btcscan.org,
  mempool.bitaroo.net, mempool.ninja). The page reads each address's statistics, unspent outputs
  and a few transactions at one tip, writes `chain-facts/1` facts (`history: partial`) and the
  module classifies them as `bmk scan` would; the facts and the report can be downloaded. An
  address the server does not give (public servers refuse an address with very many outputs) is
  left out of the facts and shown from the address alone, and so is one whose statistics do not
  add up; if no address can be read, or the tip, a block or a transaction cannot, nothing is
  concluded. The tip is checked as the kit's sources check it: the block the server holds at its
  height, and on the main network its header's work from the kit's checkpoint and its first
  transaction (BIP 34, under a Merkle proof); a block arriving on top during the reading changes
  nothing unless it touches an address read. The transactions themselves remain the server's word:
  the page proves no other one is in a block.
* **Then the move.** Under the check, the page says how to move coins whose key is visible, in the
  person's own wallet, the page touching no coin and no key: a new SegWit address (`bc1q...`), never
  used, and not a Taproot one, whose key shows once it is paid; everything at once; the new address
  checked. The results of a key already visible lead there. For a whole wallet, the command line
  plans the move and prepares the transactions for the person's own signer (see
  [Migration and custodian mode](migration.md)).
* **Which servers.** `node web/servers.mjs --check` reads every candidate server as the page would
  (the page's CORS permission on every answer, every route, the example addresses) and passes those
  within one block of the common tip that give the examples the counts the others give; it fails
  unless the page lists exactly those. On 2026-12-11 it kept five of the eighteen tried: the others
  gave no answer or a rate limit, no CORS permission, no route or no valid certificate, a tip of
  another chain, or counted no spent output at all, which would read as no spend. Two more answer
  but are left out on purpose (`EXCLUDED`: a second domain of mempool.space, and a server run by a
  directory of coin mixers).

## The page on BIP 362

`/bip-362/` (in the 16 languages) classifies one output: an address, or a `scriptPubKey` in
hexadecimal, so that pay-to-public-key and bare multisig outputs, which have no address, are
classified too. The sample buttons are the BIP's script vectors
(`vectors/bip362-0.8.1-text.json`), and the table of output types takes its levels from the
module. For an output whose level depends on its history (P2PKH, P2WPKH, P2SH, P2WSH, P2MR), the
page reads that history from a public server the person chooses and ticks, with the same reader as
the address check; a server gives only part of the history, so the page never concludes
`EXPOSED_ON_SPEND` and says so. The page runs its own build of the module, `wasm/pkg-page/`: the
module of `wasm/pkg/` with one more export, `classify_script` (feature `page` of `crates/bmk-wasm`),
so that the npm package's module stays as published. `web/bip362.mjs` holds what the page is built
from, `web/bip362-model.js` what it computes, `web/bip362.js` what it draws, and
`node --test web/bip362.test.mjs` holds it.

## Addresses of other networks

An address of another network pasted by mistake is named (Ethereum and the networks that share its
addresses, Tron, Litecoin, Dogecoin, XRP Ledger, Stellar, Cosmos chains, Monero, Zcash, Solana),
only when its whole shape and, where it has one, its checksum say so (`web/other-chains.js`);
anything else stays "not a Bitcoin address".

## Languages and build

The page exists in 16 languages, written by hand in `web/i18n/<lang>.json` (English is the
reference; Arabic and Hebrew run right to left); `node web/i18n/check.mjs` holds every language to
the English keys, placeholders and plural forms, and to the repository's typography rules.
`node web/build.mjs` writes `web/dist/` from `web/template.html`: one finished HTML page per
language (English at the root, the others under `/<lang>/`), each with its canonical address, the
alternates of the 15 others, structured data and its texts, so that the page reads without
running anything; then the module from `wasm/pkg/` (its SHA-256 is checked by the page before it
runs), a sitemap, `robots.txt`, the picture a shared link shows and the icon a phone keeps (both
drawn by `web/og.mjs` and committed), and a manifest of SHA-256. The same sources give the same
bytes. Its Content-Security-Policy opens the page's own files and the servers it lists only; the
fonts (Inter,
SIL Open Font License) and the icons (Lucide, ISC) are files of the page, nothing is fetched from
elsewhere. Every page opens with the same header (Check, Learn, Docs and Download, folded into a
menu on a phone) and with the exposure figures of the whole chain (`web/data/exposure-census.json`).
`node --test web/page.test.mjs` holds the 16 pages to the module and to each other,
`node --test web/header.test.mjs` their header and their figures;
`web/smoke.mjs` drives them in a headless Chrome on the developer's machine (`CHROME_BIN=...`;
`SMOKE_SHOTS=<dir>` keeps screenshots, `SMOKE_LIVE=1` adds a reading from every public server the
page lists).

## The learn pages

The learn pages (`web/learn.mjs`, `web/learn.html`) are 16 articles in the same 16 languages, one
file per language in `web/i18n/learn/<lang>.json`, English being the master: the check holds every
language to its blocks, links, code and commands. The build writes the list of articles at
`/learn/` and each article at `/learn/<slug>/` (under `/<lang>/` but English), each with the
alternates of its 15 translations, structured data and no script; the home page lists six of them;
the sitemap names every page in every language with its alternates; `404.html` answers an address
the site does not hold, in the 16 languages.
