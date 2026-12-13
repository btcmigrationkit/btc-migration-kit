// Proofs of .github/workflows/release.yml's signing and provenance, read by scripts/release-signing.mjs
// (node --test scripts/release-signing.test.mjs, step `repo` of scripts/ci.sh). Five classes.
//
//   PASSING   the workflow as it is: every file attested, every signing step under its settings,
//             the actions pinned, the permissions as needed; its first step accepts each route
//             whole and no route at all; no step that compiles sees a signing secret (the window
//             built by cargo tauri build --no-bundle, then packaged by cargo tauri bundle);
//   BREAKING  workflows with a trap, each refused: a signing step without its condition or under one
//             that || opens, a signing secret given to every step, an action on a tag, a file
//             published without its attestation, a permission wider than needed; a step that
//             compiles with a secret in reach (the order of 0.1.1, where the certificate was written
//             for the window's build, Tauri's build in the signing step, a secret before the command
//             line's build); and the first step refuses a route given in part;
//   NEUTRAL   with no signing setting, no signing step runs, the release receives the nine files of
//             the convention under their names, and the builds run the commands of 0.1.1, the
//             window's in two steps with its options;
//   INVERSE   with each route's settings, its steps run on its system and only there, before the
//             attachment, and the other route's do not; the window is packaged once, after its
//             build, signed and notarized, signed only, or unsigned, as the secrets say; the
//             documents give the commands that check a download against what the workflow makes;
//   DERIVED   every secret and variable the workflow reads is the table of docs/RELEASING.md and the
//             first step's; RELEASING.md says how the window is built and packaged, with the version
//             of Tauri's command line the workflow pins; the code signing policy is linked from the
//             README and RELEASING.md, its SignPath sentence in its conditional section only; this
//             file runs in step `repo`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, brokenLinks } from './repo-checks.mjs';
import {
    APPLE_SIGNING,
    COMPILES,
    CONVENTION_FILES,
    GATES,
    REPOSITORY,
    SETTINGS,
    VERSION,
    attestedFiles,
    conjuncts,
    evaluate,
    isolationFindings,
    parseYaml,
    permissionFindings,
    publishedFiles,
    readWorkflow,
    releaseFindings,
    signingSteps,
    simulate,
    summedFiles,
} from './release-signing.mjs';
import { REPO as SITE_REPO, offeredFiles } from '../web/download.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const TEXT = readWorkflow();
const DOC = parseYaml(TEXT);

/** The workflow with `from` replaced by `to`, which must be there: a trap that changes nothing proves nothing. */
function trap(from, to, text = TEXT) {
    assert.ok(text.includes(from), `the trap's text is in the workflow: ${from.slice(0, 80)}`);
    return text.replace(from, to);
}
const findingsMatching = (text, re) => releaseFindings(text).filter((f) => re.test(f));

/** The first step of the release job, run by bash with the settings given ('true' for a secret's *_SET). */
function settingsCheck(settings) {
    const script = DOC.jobs.release.steps[0].run;
    const env = { PATH: process.env.PATH };
    for (const name of Object.keys(DOC.jobs.release.steps[0].env)) env[name] = name.endsWith('_SET') ? 'false' : '';
    Object.assign(env, settings);
    return spawnSync('bash', ['-eo', 'pipefail', '-c', script], { encoding: 'utf8', env });
}
/** A route's settings, as the first step receives them. */
const asCheck = ({ secrets = {}, vars = {} }) => ({ ...Object.fromEntries(Object.keys(secrets).map((k) => [`${k}_SET`, 'true'])), ...vars });

// ---- PASSING

test('PASSING: release.yml as it is: every file attested, every signing step under its settings, the release unchanged without them, the actions pinned, the permissions as needed', () => {
    assert.deepEqual(releaseFindings(TEXT), []);
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'release-signing.mjs')], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /every file attested/);
});

test('PASSING: the nine files of a release, SHA256SUMS included, are attested by one pinned step of the sums job, after SHA256SUMS is written and before the release is published', () => {
    const runs = simulate(DOC, SETTINGS.none);
    assert.deepEqual(attestedFiles(runs), CONVENTION_FILES);
    const steps = DOC.jobs.sums.steps;
    const at = steps.findIndex((s) => /^actions\/attest-build-provenance@[0-9a-f]{40}$/.test(s.uses ?? ''));
    assert.ok(at > 0, 'the attestation step is in the sums job');
    assert.ok(/> SHA256SUMS/.test(steps[at - 1].run) && /--draft=false/.test(steps[at + 1].run), 'after the sums, before the publication');
    assert.deepEqual([DOC.jobs.sums.needs].flat().sort(), ['cli', 'release', 'window']);
    assert.equal(Object.values(DOC.jobs).filter((j) => (j.steps ?? []).some((s) => /attest/.test(s.uses ?? ''))).length, 1, 'one job attests');
});

test('PASSING: the first step accepts no signing setting, and each route given whole, saying what it signs', () => {
    const none = settingsCheck({});
    assert.equal(none.status, 0, none.stderr);
    assert.match(none.stdout, /macOS: not signed/);
    assert.match(none.stdout, /Windows: not signed/);
    const apple = settingsCheck(asCheck(SETTINGS.apple));
    assert.equal(apple.status, 0, apple.stderr);
    assert.match(apple.stdout, /macOS: signed with the Developer ID/);
    assert.match(apple.stdout, /macOS: notarized/);
    const signpath = settingsCheck(asCheck(SETTINGS.signpath));
    assert.equal(signpath.status, 0, signpath.stderr);
    assert.match(signpath.stdout, /the installer signed through SignPath/);
    assert.match(signpath.stdout, /the command line signed through SignPath/);
    const azure = settingsCheck(asCheck(SETTINGS['artifact-signing']));
    assert.equal(azure.status, 0, azure.stderr);
    assert.match(azure.stdout, /Artifact Signing/);
});

test('PASSING: no step that compiles sees a signing secret: each secret goes to steps after the last one of its job that compiles, and the window is built by cargo tauri build --no-bundle with none, then packaged by cargo tauri bundle', () => {
    assert.deepEqual(isolationFindings(DOC), []);
    const secret = /\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Z0-9_]+\s*\}\}/;
    const receives = (s) => [s.run, ...Object.values(s.env ?? {}), ...Object.values(s.with ?? {})].some((v) => typeof v === 'string' && secret.test(v));
    let checked = 0;
    for (const [id, job] of Object.entries(DOC.jobs)) {
        const steps = job.steps ?? [];
        const lastCompile = steps.findLastIndex((s) => COMPILES.test(s.run ?? ''));
        const firstSecret = steps.findIndex(receives);
        if (lastCompile < 0 || firstSecret < 0) continue;
        assert.ok(firstSecret > lastCompile, `${id}: "${steps[firstSecret].name}" receives a secret before "${steps[lastCompile].name}" compiles`);
        checked++;
    }
    assert.equal(checked, 2, 'the command line and the window both compile, then sign');
    const win = DOC.jobs.window.steps;
    const build = win.find((s) => s.name === 'Build the window');
    assert.match(build.run, /^cargo tauri build --ci --no-bundle /);
    assert.equal(build.env, undefined, 'the build receives nothing');
    const packaging = win.filter((s) => /\bcargo tauri bundle\b/.test(s.run ?? ''));
    assert.equal(packaging.length, 3, 'unsigned, signed, signed and notarized');
    for (const p of packaging) {
        assert.doesNotMatch(p.run, COMPILES, `${p.name} compiles nothing`);
        assert.ok(win.indexOf(p) > win.indexOf(build), `${p.name} comes after the build`);
    }
    // The Apple secrets reach the signed packaging and the steps after it, none before.
    const firstApple = win.findIndex((s) => Object.keys(s.env ?? {}).some((k) => k.startsWith('APPLE_')));
    assert.ok(firstApple > win.indexOf(build) && /cargo tauri bundle/.test(win[firstApple].run), win[firstApple].name);
    // Tauri's command line, as the workflow pins it, offers both (read in its sources, tag tauri-cli-v2.13.0).
    assert.equal(DOC.env.TAURI_CLI, '2.13.0');
    assert.ok(!COMPILES.test('cargo tauri bundle --ci --target universal-apple-darwin --bundles dmg'));
    assert.ok(COMPILES.test('cargo tauri build --ci --no-bundle -- --locked') && COMPILES.test('cargo install tauri-cli --locked'));
});

// ---- BREAKING

test('BREAKING: a signing step without its condition, under one that || opens, under another route\'s, or off its system, is refused', () => {
    const codesign = "        if: runner.os == 'macOS' && env.SIGN_MACOS == 'true'\n        env:\n          APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}";
    const noIf = trap(codesign, codesign.split('\n').slice(1).join('\n'));
    assert.ok(findingsMatching(noIf, /^gated: cli: "macOS, Developer ID, the four programs signed.*without a condition/).length === 1, releaseFindings(noIf).join('\n'));
    assert.ok(findingsMatching(noIf, /^neutral: with no signing setting, cli \(macOS\)/).length > 0, 'and the simulation sees it run without settings');
    const opened = trap(codesign, codesign.replace("runner.os == 'macOS' && env.SIGN_MACOS == 'true'", "runner.os == 'macOS' || env.SIGN_MACOS == 'true'"));
    assert.ok(findingsMatching(opened, /without a condition that holds it/).length === 1);
    assert.ok(findingsMatching(opened, /^neutral: with no signing setting, cli \(macOS\)/).length > 0);
    const azure = "        if: matrix.name == 'windows' && vars.WINDOWS_SIGNING == 'artifact-signing'\n        uses: azure/artifact-signing-action";
    const wrongRoute = trap(azure, azure.replace("vars.WINDOWS_SIGNING == 'artifact-signing'", "env.SIGN_MACOS == 'true'"));
    assert.ok(findingsMatching(wrongRoute, /under the condition of another route/).length === 1, releaseFindings(wrongRoute).join('\n'));
    const offSystem = trap(azure, azure.replace("matrix.name == 'windows' && ", ''));
    assert.ok(findingsMatching(offSystem, /is not kept to the system it signs for/).length === 1);
    assert.ok(findingsMatching(offSystem, /runs on (macOS|Linux)/).length > 0, 'the simulation sees it run on macOS and Linux');
    const notary = "        if: matrix.name == 'macos' && env.SIGN_MACOS == 'true' && env.NOTARIZE_MACOS == 'true'\n        env:\n          APPLE_API_ISSUER: ${{ secrets.APPLE_API_ISSUER }}\n          APPLE_API_KEY: ${{ secrets.APPLE_API_KEY }}\n          APPLE_API_PRIVATE_KEY: ${{ secrets.APPLE_API_PRIVATE_KEY }}\n        run: |\n          DMG=";
    const halfNotary = trap(notary, notary.replace(" && env.NOTARIZE_MACOS == 'true'", ''));
    assert.ok(findingsMatching(halfNotary, /notarizes without both/).length === 1);
});

test('BREAKING: a signing secret given to the build or to every step, a route condition that holds without one of its secrets, a signing step that changes the release\'s files: each refused', () => {
    const build = '      - name: Build the window\n';
    const secretToBuild = trap(build, `${build}        env:\n          APPLE_CERTIFICATE: \${{ secrets.APPLE_CERTIFICATE }}\n`);
    assert.ok(findingsMatching(secretToBuild, /"Build the window" signs without a condition/).length === 1, releaseFindings(secretToBuild).join('\n'));
    const flag = "      SIGN_MACOS: ${{ secrets.APPLE_CERTIFICATE != '' && secrets.APPLE_CERTIFICATE_PASSWORD != '' && secrets.APPLE_SIGNING_IDENTITY != '' }}\n      NOTARIZE_MACOS: ${{ secrets.APPLE_API_ISSUER != '' && secrets.APPLE_API_KEY != '' && secrets.APPLE_API_PRIVATE_KEY != '' }}\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n          - { name: macos";
    const toEvery = trap(flag, flag.replace('    strategy:', '      APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}\n    strategy:'));
    assert.ok(findingsMatching(toEvery, /^gated: the job window gives the secret APPLE_CERTIFICATE to every step/).length === 1, releaseFindings(toEvery).join('\n'));
    const loose = trap(flag, flag.replace("secrets.APPLE_CERTIFICATE != '' && secrets.APPLE_CERTIFICATE_PASSWORD", "secrets.APPLE_CERTIFICATE != '' || secrets.APPLE_CERTIFICATE_PASSWORD"));
    assert.ok(findingsMatching(loose, /^gated: window's SIGN_MACOS holds without APPLE_CERTIFICATE$/).length === 1, releaseFindings(loose).join('\n'));
    const verify = "          if ($s.Status -ne 'Valid') { Write-Error \"${name}: $($s.Status) $($s.StatusMessage)\"; exit 1 }\n          \"${name}: $($s.SignerCertificate.Subject)\"\n      - name: Windows, Artifact Signing, the installer signed";
    const uploads = trap(verify, verify.replace('\n      - name: Windows, Artifact Signing', '\n          gh release upload "$TAG" "dist/$name" --clobber\n      - name: Windows, Artifact Signing'));
    assert.ok(findingsMatching(uploads, /changes the release's files/).length === 1, releaseFindings(uploads).join('\n'));
});

test('BREAKING: an action named by a tag, or pinned without its version named, is refused', () => {
    const signpath = 'signpath/github-action-submit-signing-request@a2c5b60d9c75f073142b653c354b632eedce097b # v3.2';
    const onTag = TEXT.replaceAll(signpath, 'signpath/github-action-submit-signing-request@v3');
    assert.notEqual(onTag, TEXT);
    assert.deepEqual(findingsMatching(onTag, /^pinned:/), ['pinned: signpath/github-action-submit-signing-request@v3 is not pinned to a commit', 'pinned: signpath/github-action-submit-signing-request@v3 is not pinned to a commit']);
    const attest = trap('actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2', 'actions/attest-build-provenance@main');
    assert.deepEqual(findingsMatching(attest, /^pinned:/), ['pinned: actions/attest-build-provenance@main is not pinned to a commit']);
    const silent = trap('actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2', 'actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8');
    assert.deepEqual(findingsMatching(silent, /^pinned:/), ['pinned: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 does not name its version in a comment']);
});

test('BREAKING: a file published without its attestation is refused: a line taken from the subjects, a file attached that no one attests, no attestation at all, one made too early', () => {
    const line = '            dist/btc-migration-kit_${{ needs.release.outputs.version }}_linux_amd64.deb\n';
    const lost = trap(line, '');
    assert.ok(findingsMatching(lost, /btc-migration-kit_X\.Y\.Z_linux_amd64\.deb is published without an attestation/).length >= 1, releaseFindings(lost).join('\n'));
    const rpm = '              cp "$B/release/bundle/deb/"*.deb "dist/btc-migration-kit_${V}_linux_amd64.deb"\n';
    const extra = trap(rpm, `${rpm}              cp "$B/release/bundle/rpm/"*.rpm "dist/btc-migration-kit_\${V}_linux_x86_64.rpm"\n`);
    const found = releaseFindings(extra);
    assert.ok(found.some((f) => /btc-migration-kit_X\.Y\.Z_linux_x86_64\.rpm is published without an attestation/.test(f)), found.join('\n'));
    assert.ok(found.some((f) => /linux_x86_64\.rpm is published but not in SHA256SUMS/.test(f)));
    assert.ok(found.some((f) => /^neutral: with no signing setting, the release receives/.test(f)), 'and the release would differ from the convention');
    const steps = DOC.jobs.sums.steps;
    const start = TEXT.indexOf('      - name: The provenance of each file and of SHA256SUMS');
    const end = TEXT.indexOf('      - name: Publish, for a tag pushed');
    assert.ok(start > 0 && end > start && steps.length === 3);
    const none = TEXT.slice(0, start) + TEXT.slice(end);
    assert.ok(releaseFindings(none).includes('attested: no step attests the provenance of the release'));
    const early = TEXT.slice(0, TEXT.indexOf('      - name: Every file of the convention')) + TEXT.slice(start, end) + TEXT.slice(TEXT.indexOf('      - name: Every file of the convention'), start) + TEXT.slice(end);
    assert.ok(releaseFindings(early).includes('attested: sums attests before it writes SHA256SUMS'), releaseFindings(early).join('\n'));
});

test('BREAKING: permissions wider than needed are refused: write at the top, write-all, the OIDC token or attestations in a build job, actions: read without SignPath, an attesting job without them', () => {
    const top = trap('permissions: {}\n', 'permissions:\n  contents: write\n  id-token: write\n');
    assert.deepEqual(findingsMatching(top, /^permissions:/), ['permissions: the workflow grants {"contents":"write","id-token":"write"} to every job']);
    const all = trap('    permissions:\n      contents: write\n    outputs:', '    permissions: write-all\n    outputs:');
    assert.deepEqual(findingsMatching(all, /^permissions:/), ['permissions: release asks write-all']);
    const cli = '  cli:\n    name: command line, ${{ matrix.target }}\n    needs: release\n    runs-on: ${{ matrix.os }}\n    permissions:\n      contents: write\n      actions: read\n';
    const oidc = trap(cli, `${cli}      id-token: write\n      attestations: write\n`);
    assert.deepEqual(findingsMatching(oidc, /^permissions:/), ['permissions: cli asks id-token: write, which it does not need', 'permissions: cli asks attestations: write, which it does not need']);
    const release = '    permissions:\n      contents: write\n    outputs:';
    const reads = trap(release, '    permissions:\n      contents: write\n      actions: read\n    outputs:');
    assert.deepEqual(findingsMatching(reads, /^permissions:/), ['permissions: release asks actions: read, which it does not need']);
    const sums = '    permissions:\n      contents: write\n      id-token: write\n      attestations: write\n';
    const cannot = trap(sums, '    permissions:\n      contents: write\n');
    assert.deepEqual(findingsMatching(cannot, /^permissions:/), ['permissions: sums attests without id-token: write and attestations: write']);
    assert.deepEqual(permissionFindings({ jobs: {} }), ['permissions: the workflow leaves its permissions to the repository default']);
});

test('BREAKING: a step that compiles with a signing secret in reach is refused: the order of 0.1.1 (the certificate written for the window\'s build), a key written before the build, Tauri\'s build in the signing step, a secret before the command line\'s build or in a build\'s own environment', () => {
    const isolated = (text) => findingsMatching(text, /^isolated:/);
    // The signed and notarized packaging moved before the build, as 0.1.1 wrote the secrets for it.
    const start = TEXT.indexOf('      - name: macOS, Developer ID and notarization, the window packaged, signed and notarized');
    const end = TEXT.indexOf("      - name: Rename to the release's names");
    const build = TEXT.indexOf('      - name: Build the window\n');
    assert.ok(build > 0 && start > build && end > start);
    const order011 = TEXT.slice(0, build) + TEXT.slice(start, end) + TEXT.slice(build, start) + TEXT.slice(end);
    assert.deepEqual(isolated(order011), [
        'isolated: window: "Build the window" compiles after "macOS, Developer ID and notarization, the window packaged, signed and notarized (only with the Apple secrets)" received APPLE_CERTIFICATE, APPLE_CERTIFICATE_PASSWORD, APPLE_SIGNING_IDENTITY, APPLE_API_ISSUER, APPLE_API_KEY, APPLE_API_PRIVATE_KEY, which a step can leave in $GITHUB_ENV, a file or a keychain',
    ]);
    // The step of 0.1.1 itself: the certificate written to $GITHUB_ENV, under its route's condition,
    // which only the isolation rule refuses.
    const written = trap('      - name: Build the window\n', `      - name: macOS, Developer ID, the certificate for the next steps (only with the Apple secrets)\n        if: matrix.name == 'macos' && env.SIGN_MACOS == 'true'\n        env:\n          APPLE_CERTIFICATE: \${{ secrets.APPLE_CERTIFICATE }}\n        run: echo "APPLE_CERTIFICATE=$APPLE_CERTIFICATE" >> "$GITHUB_ENV"\n      - name: Build the window\n`);
    assert.deepEqual(releaseFindings(written), [
        'isolated: window: "Build the window" compiles after "macOS, Developer ID, the certificate for the next steps (only with the Apple secrets)" received APPLE_CERTIFICATE, which a step can leave in $GITHUB_ENV, a file or a keychain',
    ]);
    // Tauri's build, which compiles, run by the step that holds the secrets.
    const builds = trap('          export APPLE_CERTIFICATE APPLE_API_KEY_PATH\n          cargo tauri bundle', '          export APPLE_CERTIFICATE APPLE_API_KEY_PATH\n          cargo tauri build');
    // The rule reads the steps in order whatever their conditions: the signed packaging without
    // notarization, which never runs with this one, counts too.
    assert.deepEqual(isolated(builds), [
        'isolated: window: "macOS, Developer ID and notarization, the window packaged, signed and notarized (only with the Apple secrets)" compiles with the secret APPLE_CERTIFICATE, APPLE_CERTIFICATE_PASSWORD, APPLE_SIGNING_IDENTITY, APPLE_API_ISSUER, APPLE_API_KEY, APPLE_API_PRIVATE_KEY in its environment',
        'isolated: window: "macOS, Developer ID and notarization, the window packaged, signed and notarized (only with the Apple secrets)" compiles after "macOS, Developer ID, the window packaged and signed, without notarization (only with the signing secrets and not the notary key)" received APPLE_CERTIFICATE, APPLE_CERTIFICATE_PASSWORD, APPLE_SIGNING_IDENTITY, which a step can leave in $GITHUB_ENV, a file or a keychain',
    ]);
    // The command line: a signing step moved before its build.
    const cliBuild = '      - name: Build bmk, bmk-facts, bmk-custody and bmk-api\n';
    const early = trap(cliBuild, `      - name: macOS, the notary key early (only with the Apple secrets)\n        if: runner.os == 'macOS' && env.SIGN_MACOS == 'true' && env.NOTARIZE_MACOS == 'true'\n        env:\n          APPLE_API_PRIVATE_KEY: \${{ secrets.APPLE_API_PRIVATE_KEY }}\n        run: printf '%s' "$APPLE_API_PRIVATE_KEY" > "$RUNNER_TEMP/key.p8"\n${cliBuild}`);
    assert.deepEqual(isolated(early), [
        'isolated: cli: "Build bmk, bmk-facts, bmk-custody and bmk-api" compiles after "macOS, the notary key early (only with the Apple secrets)" received APPLE_API_PRIVATE_KEY, which a step can leave in $GITHUB_ENV, a file or a keychain',
    ]);
    // A Windows secret in a build's own environment is refused the same way.
    const azure = trap(`${cliBuild}        run: cargo build`, `${cliBuild}        env:\n          AZURE_CLIENT_SECRET: \${{ secrets.AZURE_CLIENT_SECRET }}\n        run: cargo build`);
    assert.ok(isolated(azure).includes('isolated: cli: "Build bmk, bmk-facts, bmk-custody and bmk-api" compiles with the secret AZURE_CLIENT_SECRET in its environment'), releaseFindings(azure).join('\n'));
    // And the workflow of 0.1.2 before this change (the order of 0.1.1) is the one the rule refuses.
    assert.ok(isolated(order011).length > 0 && isolated(TEXT).length === 0);
});

test('BREAKING: the first step refuses a route given in part, a notarization without the signature, a Windows route it does not know, and names what is missing', () => {
    const partial = settingsCheck({ APPLE_CERTIFICATE_SET: 'true' });
    assert.equal(partial.status, 1);
    assert.match(partial.stderr, /APPLE_CERTIFICATE, APPLE_CERTIFICATE_PASSWORD and APPLE_SIGNING_IDENTITY go together/);
    const notary = settingsCheck({ APPLE_API_ISSUER_SET: 'true', APPLE_API_KEY_SET: 'true', APPLE_API_PRIVATE_KEY_SET: 'true' });
    assert.equal(notary.status, 1);
    assert.match(notary.stderr, /the notarization needs the Developer ID signature/);
    const halfKey = settingsCheck({ ...asCheck(SETTINGS.apple), APPLE_API_KEY_SET: 'false' });
    assert.equal(halfKey.status, 1);
    assert.match(halfKey.stderr, /APPLE_API_ISSUER, APPLE_API_KEY and APPLE_API_PRIVATE_KEY go together/);
    const signpath = settingsCheck({ ...asCheck(SETTINGS.signpath), SIGNPATH_SIGNING_POLICY_SLUG: '' });
    assert.equal(signpath.status, 1);
    assert.match(signpath.stderr, /WINDOWS_SIGNING is signpath: it needs/);
    assert.doesNotMatch(signpath.stdout, /signed through SignPath/);
    const azure = settingsCheck({ ...asCheck(SETTINGS['artifact-signing']), AZURE_CLIENT_SECRET_SET: 'false' });
    assert.equal(azure.status, 1);
    assert.match(azure.stderr, /WINDOWS_SIGNING is artifact-signing: it needs/);
    const unknown = settingsCheck({ WINDOWS_SIGNING: 'osslsigncode' });
    assert.equal(unknown.status, 1);
    assert.match(unknown.stderr, /WINDOWS_SIGNING is "osslsigncode": signpath, artifact-signing, or not set/);
});

// ---- NEUTRAL

test('NEUTRAL: with no signing setting, no signing step runs, and the release receives the nine files of the convention, as RELEASING.md and the download page name them', () => {
    const runs = simulate(DOC, SETTINGS.none);
    for (const run of runs) {
        const signing = new Set(signingSteps(run.job).map((s) => s.index));
        assert.deepEqual(run.steps.filter((s) => signing.has(s.index)).map((s) => s.step.name), [], `${run.id} ${run.os}`);
        assert.ok(['false', undefined].includes(run.ctx.env.SIGN_MACOS) && ['false', undefined].includes(run.ctx.env.NOTARIZE_MACOS));
    }
    assert.deepEqual(publishedFiles(runs), CONVENTION_FILES);
    assert.deepEqual(summedFiles(runs), CONVENTION_FILES);
    assert.deepEqual([...offeredFiles(VERSION)].sort(), CONVENTION_FILES);
    const table = [...read('docs/RELEASING.md').matchAll(/^\| `([^`]+)` \| The /gm)].map((m) => m[1]);
    assert.deepEqual([...table].sort(), CONVENTION_FILES);
});

test('NEUTRAL: with no signing setting the builds, the archives and the sums run the commands of 0.1.1, the window\'s in two steps with the options of 0.1.1, and the window\'s build differs only by a word that only a signing step sets', () => {
    const runOf = (job, name) => DOC.jobs[job].steps.find((s) => s.name === name)?.run ?? '';
    const build = runOf('window', 'Build the window');
    const unset = build.replace(/\$\{MACOS_SIGNING_CONFIG:\+[^}]*\}\s*/, '');
    assert.equal(unset.trim(), 'cargo tauri build --ci --no-bundle ${{ matrix.target }} -- --locked');
    assert.equal(runOf('window', 'Package the window, unsigned (without the Apple secrets, and on Windows and Linux)').trim(), 'cargo tauri bundle --ci ${{ matrix.target }} ${{ matrix.bundles }}');
    // 0.1.1 ran `cargo tauri build --ci ${{ matrix.build }} -- --locked` with these options: the same,
    // split between the build (the target) and the packaging (the target and the bundles).
    const of011 = { macos: '--target universal-apple-darwin --bundles dmg', windows: '--bundles nsis', linux: '--bundles appimage,deb' };
    for (const e of DOC.jobs.window.strategy.matrix.include) assert.equal([e.target, e.bundles].filter((x) => x).join(' '), of011[e.name], e.name);
    for (const run of simulate(DOC, SETTINGS.none).filter((r) => r.id === 'window')) {
        const tauri = run.steps.map(({ step }) => step.run ?? '').filter((r) => /cargo tauri (build|bundle)/.test(r));
        assert.deepEqual(tauri.map((r) => /cargo tauri (build|bundle)/.exec(r)[1]), ['build', 'bundle'], run.os);
    }
    const setters = Object.values(DOC.jobs).flatMap((j) => j.steps ?? []).filter((s) => /MACOS_SIGNING_CONFIG=/.test(s.run ?? ''));
    assert.equal(setters.length, 1);
    assert.deepEqual(conjuncts(setters[0].if), ["matrix.name == 'macos'", "env.SIGN_MACOS == 'true'"]);
    for (const [job, line] of [
        ['cli', 'cargo build --locked --release --target "${{ matrix.target }}" -p bmk-cli -p bmk-sources -p bmk-custody -p bmk-api'],
        ['cli', 'for b in bmk bmk-facts bmk-custody bmk-api; do cp "target/${{ matrix.target }}/release/$b$EXE" "dist/$BMK_NAME/"; done'],
        ['cli', 'cp README.md LICENSE-MIT LICENSE-APACHE "dist/$BMK_NAME/"'],
        ['cli', `pwsh -NoProfile -Command "Compress-Archive -Path '$BMK_NAME' -DestinationPath '$BMK_NAME.zip'"`],
        ['cli', 'tar -czf "$BMK_NAME.tar.gz" "$BMK_NAME"'],
        ['window', 'cargo install tauri-cli --version "$TAURI_CLI" --locked'],
        ['sums', 'sha256sum $EXPECTED > SHA256SUMS'],
    ]) assert.ok(DOC.jobs[job].steps.some((s) => (s.run ?? '').split('\n').some((l) => l.trim() === line)), `${job}: ${line}`);
    // The folder of an archive is the name 0.1.1 gave it, now from the job's variable.
    assert.equal(DOC.jobs.cli.env.BMK_NAME, 'bmk-${{ needs.release.outputs.version }}-${{ matrix.target }}');
    // The sums job leaves a release without the maintainer's signatures as it was.
    assert.match(TEXT, /if \[ -e SHA256SUMS\.minisig \]; then gh release delete-asset "\$TAG" SHA256SUMS\.minisig --repo "\$GITHUB_REPOSITORY" --yes; fi/);
    assert.match(TEXT, /if \[ -e SHA256SUMS\.minisig2 \]; then gh release delete-asset "\$TAG" SHA256SUMS\.minisig2 --repo "\$GITHUB_REPOSITORY" --yes; fi/);
});

test('NEUTRAL: the reader of YAML loses nothing of a workflow: every job, every step, every action and every script of the three workflows is read', () => {
    for (const file of ['.github/workflows/ci.yml', '.github/workflows/pages.yml', '.github/workflows/release.yml']) {
        const text = read(file);
        const doc = parseYaml(text);
        const jobsBlock = text.slice(text.indexOf('\njobs:\n'));
        assert.deepEqual(Object.keys(doc.jobs), [...jobsBlock.matchAll(/^ {2}([a-z][a-z0-9-]*):\s*$/gm)].map((m) => m[1]), file);
        const steps = Object.values(doc.jobs).flatMap((j) => j.steps ?? []);
        assert.equal(steps.filter((s) => s.uses).length, [...text.matchAll(/^[ \t]*(?:-[ \t]+)?uses:/gm)].length, `${file}: the actions`);
        assert.equal(steps.filter((s) => s.run !== undefined).length, [...text.matchAll(/^[ \t]*(?:-[ \t]+)?run:[ \t]*\S/gm)].length, `${file}: the scripts`);
        for (const s of steps) if (typeof s.run === 'string' && s.run.includes('\n')) assert.ok(s.run.endsWith('\n') && !s.run.startsWith(' '), `${file}: a script read whole`);
    }
    // Expressions: GitHub compares text without case, and an unset value equals the empty text.
    assert.equal(evaluate("runner.os == 'macos'", { runner: { os: 'macOS' } }), true);
    assert.equal(evaluate("vars.NOPE != ''", { vars: {} }), false);
    assert.equal(evaluate("${{ github.event.inputs.tag || github.ref_name }}", { github: { event: { inputs: {} }, ref_name: 'v1.2.3' } }), 'v1.2.3');
});

// ---- INVERSE

test('INVERSE: with each route\'s settings, its steps run on its system and only there, before the attachment (what Tauri reads, before the build; the rest after it), and the other route\'s do not', () => {
    const order = (run, re) => run.steps.findIndex(({ step }) => re.test(step.name ?? ''));
    for (const route of ['apple', 'signpath', 'artifact-signing']) {
        const runs = simulate(DOC, SETTINGS[route]);
        const system = route === 'apple' ? 'macOS' : 'Windows';
        let ran = 0;
        for (const run of runs) {
            const signing = new Set(signingSteps(run.job).map((s) => s.index));
            const mine = run.steps.filter((s) => signing.has(s.index));
            if (run.os !== system) {
                assert.deepEqual(mine.map((s) => s.step.name), [], `${route}: nothing signs on ${run.id} ${run.os}`);
                continue;
            }
            if (run.id === 'release' || run.id === 'sums') continue;
            assert.ok(mine.length > 0, `${route}: ${run.id} signs on ${run.os}`);
            ran += mine.length;
            const built = order(run, /^Build /);
            const attach = order(run, /^(Attach|Archive and attach)$/);
            for (const { step } of mine) {
                const at = run.steps.findIndex((s) => s.step === step);
                // A step that hands Tauri its configuration comes before the build (never a secret); every other one packages, signs or checks what the build made.
                if (/>> "\$GITHUB_ENV"/.test(step.run ?? '')) assert.ok(at < built, `${route}: ${step.name} runs before the build`);
                else assert.ok(at > built && at < attach, `${route}: ${step.name} runs between the build and the attachment`);
            }
            const names = mine.map((s) => s.step.name).join('\n');
            if (route === 'apple') assert.doesNotMatch(names, /Windows/);
            else assert.doesNotMatch(names, /macOS/);
            if (route === 'signpath') assert.doesNotMatch(names, /Artifact Signing/);
            if (route === 'artifact-signing') assert.doesNotMatch(names, /SignPath/);
        }
        assert.equal(ran, { apple: 8, signpath: 6, 'artifact-signing': 4 }[route], `${route}: the signing steps that run`);
        // Signed or not, the release receives the same nine files, each attested.
        assert.deepEqual(publishedFiles(runs), CONVENTION_FILES, route);
        assert.deepEqual(attestedFiles(runs), CONVENTION_FILES, route);
    }
    // SignPath signs the command line only with its own configuration: without it, the installer alone.
    const installerOnly = { ...SETTINGS.signpath, vars: { ...SETTINGS.signpath.vars, SIGNPATH_CLI_CONFIGURATION_SLUG: '' } };
    const cliWindows = simulate(DOC, installerOnly).find((r) => r.id === 'cli' && r.os === 'Windows');
    assert.deepEqual(cliWindows.steps.filter(({ step }) => /SignPath/.test(step.name ?? '')), []);
    assert.equal(simulate(DOC, installerOnly).find((r) => r.id === 'window' && r.os === 'Windows').steps.filter(({ step }) => /SignPath/.test(step.name ?? '')).length, 3);
});

test('INVERSE: the window is packaged once, after its build: signed and notarized with every Apple secret, signed only without the notary key, unsigned without them and on Windows and Linux', () => {
    const signOnly = { secrets: Object.fromEntries(APPLE_SIGNING.map((n) => [n, `the ${n.toLowerCase()}`])) };
    const expected = {
        none: { macOS: /^Package the window, unsigned/, Windows: /^Package the window, unsigned/, Linux: /^Package the window, unsigned/ },
        signOnly: { macOS: /^macOS, Developer ID, the window packaged and signed, without notarization/, Windows: /^Package the window, unsigned/, Linux: /^Package the window, unsigned/ },
        apple: { macOS: /^macOS, Developer ID and notarization, the window packaged, signed and notarized/, Windows: /^Package the window, unsigned/, Linux: /^Package the window, unsigned/ },
    };
    for (const [label, settings] of [['none', SETTINGS.none], ['signOnly', signOnly], ['apple', SETTINGS.apple]]) {
        for (const run of simulate(DOC, settings).filter((r) => r.id === 'window')) {
            const packaging = run.steps.filter(({ step }) => /\bcargo tauri bundle\b/.test(step.run ?? ''));
            assert.equal(packaging.length, 1, `${label} ${run.os}: one packaging`);
            assert.match(packaging[0].step.name, expected[label][run.os], `${label} ${run.os}`);
            const built = run.steps.findIndex(({ step }) => step.name === 'Build the window');
            assert.ok(built >= 0 && run.steps.indexOf(packaging[0]) > built, `${label} ${run.os}: after the build`);
            // Only a signed packaging holds the Apple secrets.
            const holds = Object.keys(packaging[0].step.env ?? {}).filter((k) => k.startsWith('APPLE_'));
            assert.equal(holds.length > 0, label !== 'none' && run.os === 'macOS', `${label} ${run.os}`);
        }
    }
});

test('INVERSE: the documents check a download the other way round, with the repository the workflow attests from and the key the signature script checks against', () => {
    const verify = `gh attestation verify <file> --repo ${REPOSITORY}`;
    assert.ok(read('README.md').includes(verify), 'the README');
    assert.ok(read('docs/RELEASING.md').includes(`gh attestation verify btc-migration-kit_X.Y.Z_macos_universal.dmg --repo ${REPOSITORY}`), 'RELEASING.md');
    assert.ok(read('docs/RELEASING.md').includes(`--signer-workflow ${REPOSITORY}/.github/workflows/release.yml`));
    assert.equal(`https://github.com/${REPOSITORY}`, SITE_REPO, 'the repository the site names');
    for (const doc of ['README.md', 'docs/RELEASING.md']) {
        assert.ok(read(doc).includes('minisign -Vm SHA256SUMS -p minisign.pub'), doc);
        assert.ok(read(doc).includes('minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub'), doc);
    }
    assert.match(read('scripts/sign-sums.mjs'), /publicKey: 'keys\/minisign\.pub',/);
    assert.match(read('scripts/sign-sums.mjs'), /publicKey: 'keys\/minisign2\.pub',/);
    assert.match(read('docs/RELEASING.md'), /minisign -G -E -p keys\/minisign\.pub/);
    assert.match(read('docs/RELEASING.md'), /minisign -G -p keys\/minisign2\.pub/);
});

// ---- DERIVED

test('DERIVED: every secret and variable the workflow reads is in the table of docs/RELEASING.md with its kind, the table names no other, and the first step checks each of them', () => {
    const used = new Map();
    for (const m of TEXT.matchAll(/\b(secrets|vars)\.([A-Z][A-Z0-9_]*)/g)) if (m[2] !== 'GITHUB_TOKEN') used.set(m[2], m[1] === 'secrets' ? 'secret' : 'variable');
    const table = new Map([...read('docs/RELEASING.md').matchAll(/^\| `([A-Z][A-Z0-9_]*)` \| (secret|variable) \|/gm)].map((m) => [m[1], m[2]]));
    assert.deepEqual([...table.keys()].sort(), [...used.keys()].sort());
    for (const [name, kind] of used) assert.equal(table.get(name), kind, name);
    const checked = Object.keys(DOC.jobs.release.steps[0].env).map((k) => k.replace(/_SET$/, ''));
    assert.deepEqual(checked.sort(), [...used.keys()].sort());
    for (const [k, v] of Object.entries(DOC.jobs.release.steps[0].env)) {
        if (k.endsWith('_SET')) assert.equal(v, `\${{ secrets.${k.slice(0, -4)} != '' }}`, `${k}: only whether it is set`);
        else assert.equal(v, `\${{ vars.${k} }}`, k);
    }
    assert.equal(Object.keys(GATES).length, 4);
});

test('DERIVED: docs/RELEASING.md says the window is built with no secret and packaged by Tauri\'s bundle command, with the version of Tauri\'s command line the workflow pins', () => {
    const releasing = read('docs/RELEASING.md');
    assert.ok(releasing.includes('`cargo tauri build --no-bundle`'), 'the build');
    assert.ok(releasing.includes('`cargo tauri bundle`'), 'the packaging');
    assert.match(releasing, /no secret/);
    assert.ok(releasing.includes(`cargo install tauri-cli --version ${DOC.env.TAURI_CLI} --locked`), 'the pinned version');
});

test('DERIVED: CODE-SIGNING-POLICY.md is linked from the README and RELEASING.md as "Code signing policy", names its roles, the workflow and the rules SignPath asks for, and holds the SignPath sentence in its conditional section only', () => {
    const policy = read('CODE-SIGNING-POLICY.md');
    assert.match(read('README.md'), /\[Code signing policy\]\(CODE-SIGNING-POLICY\.md\)/);
    assert.match(read('docs/RELEASING.md'), /\[Code signing policy\]\(\.\.\/CODE-SIGNING-POLICY\.md\)/);
    assert.deepEqual(brokenLinks('CODE-SIGNING-POLICY.md', policy), []);
    for (const role of ['Author', 'Reviewer', 'Approver']) assert.match(policy, new RegExp(`^\\| ${role}[^|]*\\| Mounir R'Quiba \\|`, 'm'), role);
    for (const words of ['.github/workflows/release.yml', 'Two-factor authentication', 'approved by hand', '## Privacy', 'transfer no information to other networked systems unless', 'What a signature tells you, and what it does not', 'uninstaller'])
        assert.ok(policy.includes(words), words);
    const sentence = 'Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by\n> [SignPath Foundation](https://signpath.org)';
    assert.equal(policy.split(sentence).length, 2, 'the sentence, once');
    const section = policy.slice(policy.indexOf('## SignPath Foundation (only if that route is taken)'));
    assert.ok(section.includes(sentence) && /This section is not in effect/.test(section), 'in its conditional section');
    assert.ok(!section.slice(3).includes('\n## '), 'the last section, so that nothing after it reads as conditional');
});

test('DERIVED: step repo of scripts/ci.sh runs these proofs and those of the signature of SHA256SUMS, after the release text\'s', () => {
    assert.match(read('scripts/ci.sh'), /node --test scripts\/repo-checks\.test\.mjs scripts\/audit-kit\.test\.mjs scripts\/release-body\.test\.mjs scripts\/release-signing\.test\.mjs scripts\/sign-sums\.test\.mjs/);
});
