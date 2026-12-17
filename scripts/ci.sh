#!/usr/bin/env bash
# The kit's continuous integration: one script, run by .github/workflows/ci.yml and desktop.yml job by job and by a
# person on their own machine, so that a pass on either means the same thing.
#
#   scripts/ci.sh                 every step, in order, then a summary (exit 1 if any failed)
#   scripts/ci.sh STEP [STEP...]  only those steps
#   scripts/ci.sh --list          the steps, one per line, nothing run
#
# Steps:
#   build    cargo build of the workspace, release profile, Cargo.lock as it is (--locked); then the
#            crates whose Cargo.toml says `publish = true` (docs/PUBLISHING.md) packaged as crates.io
#            would receive them, each built from its package alone (cargo package), and their
#            documentation as docs.rs builds it, warnings refused (cargo doc)
#   test     the workspace's tests, release profile (the embedded BIP 362 and reference vectors among
#            them), then every example of the crates (crates/*/examples/*.rs), run: each checks its
#            own results
#   clippy   cargo clippy, every target, warnings refused
#   fmt      cargo fmt --check
#   deny     cargo-deny: licences, sources, banned crates, advisories, of the workspace (deny.toml)
#            and of the window's own workspace (desktop/src-tauri/deny.toml); CARGO_DENY names the
#            binary if it is not cargo-deny on the PATH
#   vectors  bmk vectors (the BIP 362 text vectors and the 145 reference vectors), then the
#            differential bench against the reference implementation of BIP 362, read from the
#            checkout KIT_REFERENCE_DIR names (github.com/duncan0k/pubkey-exposure-classification),
#            on its vectors and on every report of the migration vectors (vectors/migration/), and the
#            keys the facts' unspent outputs show (scripts/fix3-differential.test.mjs), and the
#            offline parts of the known answers' reading at block 975,019
#            (vectors/known-answers-975019/refetch.test.mjs; the kit's replay of them is in test);
#            without it the step fails: a bench not run is not a bench passed
#   wasm     the WebAssembly modules (crates/bmk-wasm): rebuilt from a copy of the sources and
#            compared byte for byte with wasm/pkg/manifest.json and wasm/pkg-page/manifest.json (the
#            site's page on BIP 362), then the module's tests and those of the npm
#            package wasm/ is (wasm/build.mjs --check, wasm/module.test.mjs, wasm/package.test.mjs);
#            needs the tools wasm/build.mjs pins (WASM_PACK_CACHE and LLVM_BIN name where they are);
#            then the third audit's parity of the command line, the API and the module, byte for byte
#            (scripts/audit3-parity.test.mjs, against a debug build of bmk)
#   web      the address-check page (web/): built twice and compared byte for byte, then its tests
#            (web/build.mjs --check, web/page.test.mjs) against the module of wasm/pkg/, the header
#            and the figures that open every page (web/header.test.mjs), the comprehension audit
#            of the site and the guide (web/audit-ux.test.mjs), the page on BIP 362 and its module
#            (web/bip362.test.mjs, wasm/pkg-page/), and the page for custodians, the line
#            that says who makes the kit and the download page's check of a file (web/custody.test.mjs),
#            and what the third audit held of the page and what its fixes ask (web/audit3-*.test.mjs,
#            web/fix3-*.test.mjs), and the home page's presentation video, its window, its files and
#            its structured data (web/video.test.mjs), and the kit's name in the structured data of
#            every page, with its other spellings and its pages elsewhere (web/brand-seo.test.mjs),
#            and the home page's card text, that link previews and directories copy (web/og-description.test.mjs),
#            and every page served at its address without the closing slash too (web/bare-path.test.mjs)
#   desktop  the kit's window (desktop/): its page and development server against the kit's bmk-api
#            and the window's own commands (desktop/dev/window.test.mjs), the comprehension audit of
#            its pages (desktop/dev/audit-ux.test.mjs) and what that audit and the completeness audit
#            asked of it (desktop/dev/fix-window.test.mjs), the third audit's fixes (desktop/dev/fix3-*.test.mjs),
#            the window driven in a browser (desktop/dev/audit3-*.test.mjs, desktop/dev/fix3-window.test.mjs:
#            CHROME_BIN names a Chrome or Chromium, AUDIT3_NODE_MODULES a node_modules holding
#            playwright-core and @ngraveio/bc-ur, as `npm ci --ignore-scripts --prefix desktop/dev/browser-modules`
#            installs them from their lock file; on macOS with swiftc, in a WKWebView too), then its native side, a
#            Cargo workspace of its own, on Tauri's mock runtime (desktop/src-tauri, cargo test
#            --locked); on Linux it needs the WebKitGTK and GTK development packages
#   repo     the repository itself: its documents' links, no product name of its authors, no em dash
#            or emoji, the README's badges, contents, command blocks and pictures, the workflow running exactly these steps (scripts/repo-checks.mjs and its tests),
#            the audit's checks of the supply chain, the CI and the page (scripts/audit-kit.test.mjs),
#            the second security audit's checks of the workflows' token, tags and scripts and of the
#            window's rights (scripts/audit2.test.mjs),
#            a release's text written from its notes, each link absolute at the tag
#            (scripts/release-body.test.mjs), the release workflow's signing and provenance (every
#            file attested, each signing step under its settings, the release unchanged without
#            them: scripts/release-signing.test.mjs) and the signature of SHA256SUMS
#            (scripts/sign-sums.test.mjs), the third audit's checks of the workflows and its fixes of the
#            release (scripts/audit3-workflows.test.mjs, scripts/fix3-*.test.mjs), what is published
#            (crates.io, npm, the release, the site, the documentation, GitHub's settings) held against
#            the records of scripts/audit3-data/ and the commits it was made from
#            (scripts/audit3-claims.test.mjs, scripts/audit3-published.test.mjs),
#            docs/API.md's methods as the schema gives them (scripts/api-doc.py --check), the tree
#            of the documentation site written from docs/ (scripts/publish-docs.test.mjs), the
#            third-party components of each program as the lock files give them
#            (scripts/third-party.mjs --check, from cargo tree), the Windows installer's licence
#            and privacy text as LICENSE-MIT and PRIVACY.md give it (scripts/installer-text.mjs
#            --check) and the readiness for SignPath Foundation (scripts/signpath-readiness.test.mjs:
#            the privacy policy against the code, the pipeline policy, the GitHub rulesets), the
#            completeness audit of the window and its guide (scripts/audit-gaps.test.mjs) and the
#            checks of the 2026-12-16 audit of the outer surfaces and the supply chain
#            (scripts/surf-audit.test.mjs: every test file of the repository run by this script)
set -u -o pipefail

cd "$(dirname "$0")/.."

STEPS=(build test clippy fmt deny vectors wasm web desktop repo)
# Where cargo writes what it builds: the scripts that run a built binary are told, so that a pass
# with CARGO_TARGET_DIR set runs the binaries it just built.
TARGET_DIR=${CARGO_TARGET_DIR:-target}

step_build() {
    cargo build --locked --release --workspace || return 1
    # --allow-dirty: what is checked is the package, not the tree (a publication runs from a clean
    # checkout, without it).
    local manifest packages=()
    for manifest in crates/*/Cargo.toml; do
        grep -qx 'publish = true' "$manifest" && packages+=(--package "$(basename "$(dirname "$manifest")")")
    done
    [ ${#packages[@]} -gt 0 ] || { echo "build: no crate says publish = true" >&2; return 1; }
    cargo package --locked --allow-dirty "${packages[@]}" || return 1
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps "${packages[@]}"
}
step_test() {
    local failed=0 example crate
    cargo test --locked --release --workspace --no-fail-fast || failed=1
    for example in crates/*/examples/*.rs; do
        [ -e "$example" ] || continue
        crate=${example#crates/}
        crate=${crate%%/*}
        echo "== example $crate $(basename "$example" .rs)"
        cargo run --locked --release --quiet --package "$crate" --example "$(basename "$example" .rs)" ||
            { echo "test: the example $example failed" >&2; failed=1; }
    done
    return "$failed"
}
step_clippy() { cargo clippy --locked --workspace --all-targets -- -D warnings; }
step_fmt() { cargo fmt --all --check; }
step_deny() {
    "${CARGO_DENY:-cargo-deny}" check || return 1
    "${CARGO_DENY:-cargo-deny}" --manifest-path desktop/src-tauri/Cargo.toml --config desktop/src-tauri/deny.toml check
}
step_vectors() {
    cargo run --locked --release --quiet --package bmk-cli --bin bmk -- vectors || return 1
    if [ -z "${KIT_REFERENCE_DIR:-}" ]; then
        echo "vectors: KIT_REFERENCE_DIR is not set: the differential bench needs a checkout of the reference implementation" >&2
        return 1
    fi
    BMK_BIN="$TARGET_DIR/release/bmk" PYTHONDONTWRITEBYTECODE=1 python3 -I bench/differential/diff.py \
        --reference "$KIT_REFERENCE_DIR" vectors || return 1
    BMK_BIN="$TARGET_DIR/release/bmk" PYTHONDONTWRITEBYTECODE=1 python3 -I bench/differential/diff.py \
        --reference "$KIT_REFERENCE_DIR" migration vectors/migration/migration-vectors-1.json || return 1
    cargo build --locked --package bmk-cli && node --test scripts/fix3-differential.test.mjs || return 1
    node --test vectors/known-answers-975019/refetch.test.mjs || return 1
    # NGRAVE's own libraries (MIT), pinned by their lock file, the reference the kit's sign-request,
    # sign-response and account codes are held to; installed without running any of their scripts.
    npm ci --ignore-scripts --no-audit --no-fund --prefix scripts/ngrave-reference && node --test scripts/fix4-ngrave.test.mjs
}
step_wasm() { node wasm/build.mjs --check && node --test wasm/module.test.mjs wasm/package.test.mjs && cargo build --locked --package bmk-cli && node --test scripts/audit3-parity.test.mjs; }
step_web() {
    node web/build.mjs --check && node --test web/page.test.mjs web/header.test.mjs web/audit-ux.test.mjs web/custody.test.mjs web/lang-offer.test.mjs web/indexnow.test.mjs \
        web/audit3-page.test.mjs web/audit3-census.test.mjs web/audit3-serveur.test.mjs web/fix3-secrets.test.mjs \
        web/fix3-suite-tip.test.mjs web/fix3-suite-keys.test.mjs web/bip362.test.mjs web/video.test.mjs web/brand-seo.test.mjs \
        web/og-description.test.mjs web/bare-path.test.mjs
}
step_desktop() {
    cargo build --locked --package bmk-api --package bmk-custody || return 1
    (cd desktop/src-tauri && cargo build --locked --features dev-native --bin bmk-window-native) || return 1
    BMK_BIN_DIR="$TARGET_DIR/debug" BMK_NATIVE="${CARGO_TARGET_DIR:-desktop/src-tauri/target}/debug/bmk-window-native" \
        node --test desktop/dev/window.test.mjs desktop/dev/audit-ux.test.mjs desktop/dev/fix-window.test.mjs \
        desktop/dev/fix3-rate.test.mjs desktop/dev/fix3-page.test.mjs desktop/dev/fix3-funds.test.mjs \
        desktop/dev/fix3-suite-page.test.mjs desktop/dev/fix3-vault.test.mjs desktop/dev/fix3-matrix-small.test.mjs \
        desktop/dev/fix3-m2.test.mjs desktop/dev/fix3-m5.test.mjs desktop/dev/fix3-m6.test.mjs desktop/dev/fix4-window.test.mjs \
        desktop/dev/audit-final-step.test.mjs || return 1
    if [ -z "${CHROME_BIN:-}" ] || [ -z "${AUDIT3_NODE_MODULES:-}" ]; then
        echo "desktop: CHROME_BIN and AUDIT3_NODE_MODULES are not set: the window's tests in a browser need a Chrome and a node_modules holding playwright-core and @ngraveio/bc-ur" >&2
        return 1
    fi
    BMK_BIN_DIR="$TARGET_DIR/debug" BMK_NATIVE="${CARGO_TARGET_DIR:-desktop/src-tauri/target}/debug/bmk-window-native" \
        node --test --test-concurrency=1 desktop/dev/audit3-window.test.mjs desktop/dev/audit3-steps.test.mjs \
        desktop/dev/audit3-locale.test.mjs desktop/dev/fix3-window.test.mjs || return 1
    (cd desktop/src-tauri && cargo fmt --check && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked)
}
step_repo() {
    node scripts/repo-checks.mjs && node --test scripts/repo-checks.test.mjs scripts/audit-kit.test.mjs scripts/release-body.test.mjs scripts/release-signing.test.mjs scripts/sign-sums.test.mjs scripts/audit2.test.mjs scripts/travail-lourd.test.mjs &&
        python3 -I scripts/api-doc.py --check && node --test scripts/publish-docs.test.mjs &&
        node scripts/third-party.mjs --check && node scripts/installer-text.mjs --check &&
        node --test scripts/third-party.test.mjs scripts/signpath-readiness.test.mjs &&
        node --test scripts/ci-split.test.mjs scripts/audit3-workflows.test.mjs scripts/fix3-release-jobs.test.mjs scripts/fix3-release-runs.test.mjs \
            scripts/fix3-notices.test.mjs scripts/fix3-texts.test.mjs scripts/fix3-vault.test.mjs scripts/fix3-release-repo.test.mjs &&
        node --test scripts/audit3-claims.test.mjs scripts/audit3-published.test.mjs &&
        node --test scripts/audit-gaps.test.mjs scripts/surf-audit.test.mjs
}

if [ "${1:-}" = "--list" ]; then
    printf '%s\n' "${STEPS[@]}"
    exit 0
fi

asked=("$@")
[ ${#asked[@]} -eq 0 ] && asked=("${STEPS[@]}")
for s in "${asked[@]}"; do
    case " ${STEPS[*]} " in
        *" $s "*) ;;
        *) echo "ci: no step \"$s\" (steps: ${STEPS[*]})" >&2; exit 2 ;;
    esac
done

failed=()
for s in "${asked[@]}"; do
    echo "== ci: $s"
    if "step_$s"; then
        echo "== ci: $s passed"
    else
        echo "== ci: $s FAILED"
        failed+=("$s")
    fi
done

if [ ${#failed[@]} -eq 0 ]; then
    echo "== ci: ${#asked[@]} of ${#asked[@]} steps passed (${asked[*]})"
    exit 0
fi
echo "== ci: ${#failed[@]} of ${#asked[@]} steps failed: ${failed[*]}"
exit 1
