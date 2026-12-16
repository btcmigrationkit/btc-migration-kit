# Security policy

## Reporting a vulnerability

Please report a vulnerability **privately**, never in a public issue, a pull request or a
discussion.

* Contact: GitHub's private vulnerability reporting on this repository: the **Security** tab, then
  **Report a vulnerability**. Only the maintainers read a report sent this way.

Please include: the version or commit, the command and inputs that show the problem (public data
only: never send a private key, an extended private key or a recovery phrase, real or not), what
you expected and what happened. A facts file and an address list that reproduce it are the most
useful.

The maintainer acknowledges each report, works on a fix with the reporter, and agrees with the
reporter on when the issue is made public. Credit is given to reporters who want it.

## What counts

In particular:

* an output given a level the facts do not support, above all `EXPOSED_ON_SPEND` where the facts
  show the key, the script or a spend;
* a private key, an extended private key or a recovery phrase that is accepted, parsed, stored or
  repeated in any output, log or error message;
* `bmk scan` opening a network connection, running another program, or reading a file it was not
  given;
* `bmk-facts` contacting a host other than the one named on its command line, or a remote host
  without `--allow-remote`;
* a facts file, an input file or a report that makes either program crash, hang or use memory out
  of proportion to its size;
* the window (the app BTC Migration Kit) letting its page call a command of a plugin, or any
  command from a page of another origin; writing a file the person did not name in its dialog; or
  asking a server the person did not choose, or a remote one before the person agreed;
* `bmk-api` answering a request that does not carry its credential, or one sent by a web page
  (a cross-origin request, DNS rebinding);
* the custodian mode (`bmk-custody`, `bmk-api`, the window) letting through a plan its policy
  refuses, counting an approval for another plan or twice, or an audit log changed without its
  check failing;
* the address-check page of btcmigrationkit.com running a script from what it is given (a pasted
  text, a file, a server's answer), or sending an address to a server before the visitor agrees;
* a report or a PDF whose digest check can be passed by a report that was changed;
* the WebAssembly module, rebuilt from its tag (`node wasm/build.mjs --check`), not giving the bytes
  that are published. The other files of a release are not proven reproducible yet
  ([docs/RELEASING.md](docs/RELEASING.md)): a rebuild that differs from them is not a vulnerability by
  itself.

## What does not

* Disagreement with BIP 362 itself: please raise it on the BIP's discussion, or open an issue with
  the "level question" template if you think the kit departs from the BIP's text.
* Facts a source got wrong: the kit classifies what the facts state; a source that lies is in
  [THREAT-MODEL.md](THREAT-MODEL.md).

## Supported versions

Until version 1.0, only the latest release and the main branch receive fixes.
