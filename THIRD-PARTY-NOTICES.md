# Third-party components

The crates and other components each program of a release is built from, besides the kit's own
crates (MIT OR Apache-2.0, [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

Written by `node scripts/third-party.mjs` from the lock files (`Cargo.lock`,
`desktop/src-tauri/Cargo.lock`) with `cargo tree`, for the targets of the release; `node
scripts/third-party.mjs --check` (step `repo` of `scripts/ci.sh`) fails when this file is not the
one the lock files give. A crate is listed when it is compiled into the program on at least one
target: the program's normal dependencies and theirs; build-only and test-only dependencies, and
the procedural macros that run in the compiler, are not. Each licence is the SPDX expression the
crate's `Cargo.toml` declares, as written there; its text is in the crate's source at that
version, on [crates.io](https://crates.io). No component is proprietary.

## Licences

| Licence | Crates |
| --- | --- |
| MIT OR Apache-2.0 | 99 |
| MIT | 56 |
| Apache-2.0 OR MIT | 18 |
| CC0-1.0 | 15 |
| Unicode-3.0 | 15 |
| Zlib OR Apache-2.0 OR MIT | 6 |
| MIT/Apache-2.0 | 4 |
| Unlicense OR MIT | 3 |
| Apache-2.0 | 2 |
| Apache-2.0/MIT | 2 |
| BSD-3-Clause | 2 |
| MIT OR Zlib OR Apache-2.0 | 2 |
| Unlicense/MIT | 2 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 1 |
| 0BSD OR MIT OR Apache-2.0 | 1 |
| Apache-2.0 / MIT | 1 |
| Apache-2.0 AND MIT | 1 |
| BlueOak-1.0.0 | 1 |
| BSD-3-Clause AND MIT | 1 |
| BSD-3-Clause/MIT | 1 |
| CC0-1.0 OR MIT-0 OR Apache-2.0 | 1 |
| MIT OR Apache-2.0 OR Zlib | 1 |
| MITNFA | 1 |
| MPL-2.0 | 1 |
| Zlib | 1 |

## The command line: bmk, bmk-facts, bmk-custody, bmk-api

The four programs of each command-line archive. 43 crates.

| Crate | Version | Licence | Programs | Systems |
| --- | --- | --- | --- | --- |
| anstyle | 1.0.15 | MIT OR Apache-2.0 | bmk | all |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 | all four | all |
| base58ck | 0.1.101 | CC0-1.0 | all four | all |
| base64 | 0.21.7 | MIT OR Apache-2.0 | all four | all |
| bbqr | 0.6.0 | MIT | bmk, bmk-api | all |
| bech32 | 0.11.1 | MIT | all four | all |
| bitcoin | 0.32.102 | CC0-1.0 | all four | all |
| bitcoin_hashes | 0.14.101 | CC0-1.0 | all four | all |
| bitcoin_hashes | 1.2.0 | CC0-1.0 | bmk, bmk-api | all |
| bitcoin-consensus-encoding | 1.3.0 | CC0-1.0 | bmk, bmk-api | all |
| bitcoin-internals | 0.6.0 | CC0-1.0 | bmk, bmk-api | all |
| bitcoin-internals | 0.7.0 | CC0-1.0 | bmk, bmk-api | all |
| bitcoin-io | 0.1.101 | CC0-1.0 | all four | all |
| bitcoin-units | 0.1.102 | CC0-1.0 | all four | all |
| clap | 4.6.10 | MIT OR Apache-2.0 | bmk | all |
| clap_builder | 4.6.10 | MIT OR Apache-2.0 | bmk | all |
| clap_lex | 1.1.2 | MIT OR Apache-2.0 | bmk | all |
| crc | 3.4.0 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| crc-catalog | 2.5.0 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| data-encoding | 2.11.1 | MIT | bmk, bmk-api | all |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| hex_lit | 0.1.1 | MITNFA | all four | all |
| hex-conservative | 0.2.3 | CC0-1.0 | all four | all |
| hex-conservative | 1.3.0 | CC0-1.0 | all four | all |
| itoa | 1.0.19 | MIT OR Apache-2.0 | all four | all |
| log | 0.4.35 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| memchr | 2.8.4 | Unlicense OR MIT | all four | all |
| minicbor | 2.3.1 | BlueOak-1.0.0 | bmk, bmk-api | all |
| miniscript | 13.2.0 | CC0-1.0 | all four | all |
| psbt-v2 | 0.4.0 | CC0-1.0 | bmk, bmk-api | all |
| radix_fmt | 1.0.0 | Apache-2.0 | bmk, bmk-api | all |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| rand_xoshiro | 0.8.2 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| secp256k1 | 0.29.100 | CC0-1.0 | all four | all |
| secp256k1-sys | 0.10.1 | CC0-1.0 | all four | all |
| serde | 1.0.230 | MIT OR Apache-2.0 | all four | all |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | all four | all |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | all four | all |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | bmk, bmk-api | all |
| ur | 0.5.2 | MIT | bmk, bmk-api | all |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | all four | all |
| zlib-rs | 0.6.9 | Zlib | bmk, bmk-api | all |
| zmij | 1.0.23 | MIT | all four | all |

## The window: BTC Migration Kit

The app of the `.dmg`, the Windows installer, the `.AppImage` and the `.deb`. 231 crates.

| Crate | Version | Licence | Systems |
| --- | --- | --- | --- |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | macOS |
| aho-corasick | 1.1.5 | Unlicense OR MIT | all |
| alloc-no-stdlib | 3.0.0 | BSD-3-Clause | all |
| alloc-stdlib | 0.3.0 | BSD-3-Clause | all |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | all |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 | all |
| atk | 0.18.2 | MIT | Linux |
| atk-sys | 0.18.2 | MIT | Linux |
| base58ck | 0.1.101 | CC0-1.0 | all |
| base64 | 0.21.7 | MIT OR Apache-2.0 | all |
| base64 | 0.23.1 | MIT OR Apache-2.0 | all |
| bbqr | 0.6.0 | MIT | all |
| bech32 | 0.11.1 | MIT | all |
| bitcoin | 0.32.102 | CC0-1.0 | all |
| bitcoin_hashes | 0.14.101 | CC0-1.0 | all |
| bitcoin_hashes | 1.2.0 | CC0-1.0 | all |
| bitcoin-consensus-encoding | 1.3.0 | CC0-1.0 | all |
| bitcoin-internals | 0.6.0 | CC0-1.0 | all |
| bitcoin-internals | 0.7.0 | CC0-1.0 | all |
| bitcoin-io | 0.1.101 | CC0-1.0 | all |
| bitcoin-units | 0.1.102 | CC0-1.0 | all |
| bitflags | 1.3.2 | MIT/Apache-2.0 | Linux |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | all |
| block2 | 0.6.2 | MIT | macOS |
| brotli | 9.1.5 | BSD-3-Clause AND MIT | all |
| brotli-decompressor | 6.4.2 | BSD-3-Clause/MIT | all |
| bytes | 1.12.2 | MIT | all |
| cairo-rs | 0.18.5 | MIT | Linux |
| cairo-sys-rs | 0.18.2 | MIT | Linux |
| cfb | 0.14.0 | MIT | all |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | all |
| cookie | 0.18.4 | MIT OR Apache-2.0 | all |
| core-foundation | 0.10.1 | MIT OR Apache-2.0 | macOS |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | macOS |
| core-graphics | 0.25.0 | MIT OR Apache-2.0 | macOS |
| core-graphics-types | 0.2.0 | MIT OR Apache-2.0 | macOS |
| crc | 3.4.0 | MIT OR Apache-2.0 | all |
| crc-catalog | 2.5.0 | MIT OR Apache-2.0 | all |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | macOS |
| crossbeam-channel | 0.5.17 | MIT OR Apache-2.0 | all |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 | all |
| ctor | 1.0.14 | Apache-2.0 OR MIT | all |
| data-encoding | 2.11.1 | MIT | all |
| dbus | 0.9.12 | Apache-2.0/MIT | Linux |
| deranged | 0.5.9 | MIT OR Apache-2.0 | all |
| dirs | 7.0.0 | MIT OR Apache-2.0 | all |
| dirs-sys | 0.5.0 | MIT OR Apache-2.0 | all |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT | macOS |
| dlopen2 | 0.8.2 | MIT | Linux |
| dpi | 0.1.2 | Apache-2.0 AND MIT | all |
| dunce | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | all |
| embed_plist | 1.2.2 | MIT OR Apache-2.0 | macOS |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | all |
| erased-serde | 0.4.11 | MIT OR Apache-2.0 | all |
| fdeflate | 0.3.7 | MIT OR Apache-2.0 | macOS |
| field-offset | 0.3.6 | MIT OR Apache-2.0 | Linux |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | all |
| fnv | 1.0.7 | Apache-2.0 / MIT | all |
| foreign-types | 0.5.0 | MIT/Apache-2.0 | macOS |
| foreign-types-shared | 0.3.1 | MIT/Apache-2.0 | macOS |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | all |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | Linux |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | Linux |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | Linux |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | Linux |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | Linux |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | Linux |
| gdk | 0.18.2 | MIT | Linux |
| gdk-pixbuf | 0.18.5 | MIT | Linux |
| gdk-pixbuf-sys | 0.18.0 | MIT | Linux |
| gdk-sys | 0.18.2 | MIT | Linux |
| gdkwayland-sys | 0.18.2 | MIT | Linux |
| gdkx11 | 0.18.2 | MIT | Linux |
| gdkx11-sys | 0.18.2 | MIT | Linux |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | all |
| gio | 0.18.4 | MIT | Linux |
| gio-sys | 0.18.1 | MIT | Linux |
| glib | 0.18.5 | MIT | Linux |
| glib-sys | 0.18.1 | MIT | Linux |
| glob | 0.3.4 | MIT OR Apache-2.0 | all |
| gobject-sys | 0.18.0 | MIT | Linux |
| gtk | 0.18.2 | MIT | Linux |
| gtk-sys | 0.18.2 | MIT | Linux |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | all |
| hex_lit | 0.1.1 | MITNFA | all |
| hex-conservative | 0.2.3 | CC0-1.0 | all |
| hex-conservative | 1.3.0 | CC0-1.0 | all |
| http | 1.6.0 | MIT OR Apache-2.0 | all |
| icu_collections | 2.4.0 | Unicode-3.0 | all |
| icu_locale_core | 2.4.0 | Unicode-3.0 | all |
| icu_normalizer | 2.4.0 | Unicode-3.0 | all |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | all |
| icu_properties | 2.4.0 | Unicode-3.0 | all |
| icu_properties_data | 2.4.0 | Unicode-3.0 | all |
| icu_provider | 2.4.0 | Unicode-3.0 | all |
| idna | 1.1.0 | MIT OR Apache-2.0 | all |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | all |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | all |
| infer | 0.22.0 | MIT | all |
| itoa | 1.0.19 | MIT OR Apache-2.0 | all |
| javascriptcore-rs | 1.1.2 | MIT | Linux |
| javascriptcore-rs-sys | 1.1.1 | MIT | Linux |
| json-patch | 4.2.0 | MIT/Apache-2.0 | all |
| jsonptr | 0.7.1 | MIT OR Apache-2.0 | all |
| keyboard-types | 0.8.3 | MIT OR Apache-2.0 | all |
| libc | 0.2.191 | MIT OR Apache-2.0 | all |
| libdbus-sys | 0.2.7 | Apache-2.0/MIT | Linux |
| litemap | 0.8.3 | Unicode-3.0 | all |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | Linux, Windows |
| log | 0.4.35 | MIT OR Apache-2.0 | all |
| memchr | 2.8.4 | Unlicense OR MIT | all |
| memoffset | 0.9.1 | MIT | Linux |
| mime | 0.3.18 | MIT OR Apache-2.0 | all |
| minicbor | 2.3.1 | BlueOak-1.0.0 | all |
| miniscript | 13.2.0 | CC0-1.0 | all |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | macOS |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | macOS |
| muda | 0.20.0 | Apache-2.0 OR MIT | all |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | all |
| objc2 | 0.6.5 | MIT | macOS |
| objc2-app-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | macOS |
| objc2-core-foundation | 0.3.2 | Zlib OR Apache-2.0 OR MIT | macOS |
| objc2-encode | 4.1.0 | MIT | macOS |
| objc2-exception-helper | 0.1.1 | Zlib OR Apache-2.0 OR MIT | macOS |
| objc2-foundation | 0.3.2 | MIT | macOS |
| objc2-quartz-core | 0.3.2 | Zlib OR Apache-2.0 OR MIT | macOS |
| objc2-web-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | macOS |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | all |
| option-ext | 0.2.0 | MPL-2.0 | all |
| pango | 0.18.3 | MIT | Linux |
| pango-sys | 0.18.0 | MIT | Linux |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | Linux, Windows |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | Linux, Windows |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | all |
| phf | 0.13.1 | MIT | all |
| phf_shared | 0.13.1 | MIT | all |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | all |
| plist | 1.10.5 | MIT | all |
| png | 0.18.1 | MIT OR Apache-2.0 | macOS |
| potential_utf | 0.1.6 | Unicode-3.0 | all |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | all |
| psbt-v2 | 0.4.0 | CC0-1.0 | all |
| quick-xml | 0.42.0 | MIT | all |
| radix_fmt | 1.0.0 | Apache-2.0 | all |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | all |
| rand_xoshiro | 0.8.2 | MIT OR Apache-2.0 | all |
| raw-window-handle | 0.6.2 | MIT OR Apache-2.0 OR Zlib | all |
| regex | 1.13.2 | MIT OR Apache-2.0 | all |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | all |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | all |
| rfd | 0.17.2 | MIT | all |
| same-file | 1.0.6 | Unlicense/MIT | all |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | Linux, Windows |
| secp256k1 | 0.29.100 | CC0-1.0 | all |
| secp256k1-sys | 0.10.1 | CC0-1.0 | all |
| semver | 1.0.28 | MIT OR Apache-2.0 | all |
| serde | 1.0.230 | MIT OR Apache-2.0 | all |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | all |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | all |
| serde_spanned | 1.1.3 | MIT OR Apache-2.0 | all |
| serde_with | 3.25.0 | MIT OR Apache-2.0 | all |
| serde-untagged | 0.1.9 | MIT OR Apache-2.0 | all |
| serialize-to-javascript | 0.1.2 | MIT OR Apache-2.0 | all |
| simd-adler32 | 0.3.10 | MIT | macOS |
| siphasher | 1.0.5 | MIT OR Apache-2.0 | all |
| slab | 0.4.12 | MIT | Linux |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | all |
| softbuffer | 0.4.8 | MIT OR Apache-2.0 | Windows |
| soup3 | 0.5.0 | MIT | Linux |
| soup3-sys | 0.5.0 | MIT | Linux |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | all |
| tao | 0.37.3 | Apache-2.0 | all |
| tauri | 2.12.7 | Apache-2.0 OR MIT | all |
| tauri-plugin-dialog | 2.8.4 | Apache-2.0 OR MIT | all |
| tauri-plugin-fs | 2.7.1 | Apache-2.0 OR MIT | all |
| tauri-runtime | 2.12.4 | Apache-2.0 OR MIT | all |
| tauri-runtime-wry | 2.12.5 | Apache-2.0 OR MIT | all |
| tauri-utils | 2.10.4 | Apache-2.0 OR MIT | all |
| thiserror | 1.0.69 | MIT OR Apache-2.0 | Linux |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | all |
| time | 0.3.55 | MIT OR Apache-2.0 | all |
| time-core | 0.1.9 | MIT OR Apache-2.0 | all |
| tinystr | 0.8.5 | Unicode-3.0 | all |
| tokio | 1.54.2 | MIT | all |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | all |
| toml_datetime | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | all |
| toml_parser | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | all |
| toml_writer | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | all |
| tracing | 0.1.44 | MIT | Windows |
| tracing-core | 0.1.37 | MIT | Windows |
| typeid | 1.0.3 | MIT OR Apache-2.0 | all |
| unicode-segmentation | 1.14.0 | MIT OR Apache-2.0 | Windows |
| ur | 0.5.2 | MIT | all |
| url | 2.5.9 | MIT OR Apache-2.0 | all |
| urlpattern | 0.6.0 | MIT | all |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | all |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | all |
| uuid | 1.29.3 | Apache-2.0 OR MIT | all |
| walkdir | 2.5.1 | Unlicense/MIT | all |
| web-time | 1.1.0 | MIT OR Apache-2.0 | all |
| webkit2gtk | 2.0.2 | MIT | Linux |
| webkit2gtk-sys | 2.0.2 | MIT | Linux |
| webview2-com | 0.39.1 | MIT | Windows |
| webview2-com-sys | 0.39.1 | MIT | Windows |
| winapi-util | 0.1.11 | Unlicense OR MIT | Windows |
| window-vibrancy | 0.8.1 | Apache-2.0 OR MIT | macOS, Windows |
| windows | 0.62.2 | MIT OR Apache-2.0 | Windows |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | Windows |
| windows-core | 0.62.2 | MIT OR Apache-2.0 | Windows |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | Windows |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | Windows |
| windows-link | 0.101.0 | MIT OR Apache-2.0 | Windows |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | Windows |
| windows-result | 0.4.1 | MIT OR Apache-2.0 | Windows |
| windows-strings | 0.5.1 | MIT OR Apache-2.0 | Windows |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | Windows |
| windows-sys | 0.101.0 | MIT OR Apache-2.0 | Windows |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | Windows |
| windows-version | 0.1.7 | MIT OR Apache-2.0 | Windows |
| winnow | 1.0.5 | MIT | all |
| writeable | 0.6.4 | Unicode-3.0 | all |
| wry | 0.57.4 | Apache-2.0 OR MIT | all |
| x11 | 2.21.0 | MIT | Linux |
| x11-dl | 2.21.0 | MIT | Linux |
| yoke | 0.8.4 | Unicode-3.0 | all |
| zerofrom | 0.1.8 | Unicode-3.0 | all |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | all |
| zerotrie | 0.2.5 | Unicode-3.0 | all |
| zerovec | 0.11.9 | Unicode-3.0 | all |
| zlib-rs | 0.6.9 | Zlib | all |
| zmij | 1.0.23 | MIT | all |

## The WebAssembly module

`bmk_wasm_bg.wasm` and its JavaScript, in the npm package `@btcmigrationkit/wasm` and on the site. 24 crates.

| Crate | Version | Licence |
| --- | --- | --- |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 |
| base58ck | 0.1.101 | CC0-1.0 |
| base64 | 0.21.7 | MIT OR Apache-2.0 |
| bech32 | 0.11.1 | MIT |
| bitcoin | 0.32.102 | CC0-1.0 |
| bitcoin_hashes | 0.14.101 | CC0-1.0 |
| bitcoin-io | 0.1.101 | CC0-1.0 |
| bitcoin-units | 0.1.102 | CC0-1.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| hex_lit | 0.1.1 | MITNFA |
| hex-conservative | 0.2.3 | CC0-1.0 |
| hex-conservative | 1.3.0 | CC0-1.0 |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| memchr | 2.8.4 | Unlicense OR MIT |
| miniscript | 13.2.0 | CC0-1.0 |
| secp256k1 | 0.29.100 | CC0-1.0 |
| secp256k1-sys | 0.10.1 | CC0-1.0 |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_core | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 |
| zmij | 1.0.23 | MIT |

## Other components of the pages

The window's page and the site carry no npm package and load nothing from another server; these
are copied into the repository, each with its licence:

| Component | Version | Licence | In | Licence file |
| --- | --- | --- | --- | --- |
| [Inter (font)](https://github.com/rsms/inter) | not recorded | OFL-1.1 | the window and the site | [desktop/ui/fonts/LICENSE-Inter.txt](desktop/ui/fonts/LICENSE-Inter.txt), [web/fonts/LICENSE-Inter.txt](web/fonts/LICENSE-Inter.txt) |
| [Lucide (icons, the paths written in icons.js)](https://lucide.dev) | not recorded | ISC | the window and the site | [desktop/ui/LICENSE-Lucide.txt](desktop/ui/LICENSE-Lucide.txt), [web/LICENSE-Lucide.txt](web/LICENSE-Lucide.txt) |
| [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) | 2.0.4 | MIT | the window | [desktop/ui/vendor/LICENSE-qrcode-generator.txt](desktop/ui/vendor/LICENSE-qrcode-generator.txt) |

On Windows the window draws its page with Microsoft Edge WebView2, a component of Windows that the
installer does not carry: if it is missing, the installer downloads Microsoft's WebView2
installer from Microsoft ([PRIVACY.md](PRIVACY.md)).
