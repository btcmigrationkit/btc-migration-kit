// Proofs of what the repository holds for SignPath Foundation's conditions (node --test
// scripts/signpath-readiness.test.mjs, step `repo` of scripts/ci.sh): the privacy policy and what
// the code does, the text the Windows installer shows, the pipeline policy SignPath reads, the GitHub
// rulesets and the readiness table of docs/RELEASING.md. Five classes. The installer's own reading
// of its configuration is proved on Tauri's reader in desktop/src-tauri/tests/installer.rs.
//
//   PASSING   the installer's text is the one LICENSE-MIT and PRIVACY.md give, and Windows' configuration
//             names it; the pipeline policy holds every rule; the privacy policy is linked where
//             SignPath looks;
//   BREAKING  a stale or missing installer text, a configuration that does not name it, a policy that
//             signs re-runs, allows a bypass, drops a rule, asks for a review or hides that its names
//             are to replace: each refused, said;
//   NEUTRAL   the check writes nothing; macOS's and Linux' configuration has no licence page; the
//             policy and the installer's text hold no secret;
//   INVERSE   the rulesets RELEASING.md asks for give every rule the policy demands, and the policy
//             demands nothing they do not give; the installer's text keeps every word of the policy;
//   DERIVED   each fact PRIVACY.md states is the code's (the servers, the consent, the gap limit, the
//             identifier, no updater, no outside address); the release reads the programs' version
//             resource back before signing; the readiness table covers SignPath's conditions and
//             says what remains.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { INSTALLER_TEXT, WINDOWS_CONFIG, findings, installerText, plainText } from './installer-text.mjs';
import { NAMES_MARK, POLICY, REQUIRED_RULES, policyFaults, readinessRows, rulesetsOf } from './signpath-readiness.mjs';
import { ROOT } from './repo-checks.mjs';
import { parseYaml, readWorkflow } from './release-signing.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const PRIVACY = read('PRIVACY.md');
const RELEASING = read('docs/RELEASING.md');
const POLICY_TEXT = read(POLICY);

// ---- PASSING

test('PASSING: the installer\'s text is the one LICENSE-MIT and PRIVACY.md give, and Windows\' configuration names it', () => {
    assert.deepEqual(findings(), []);
    assert.equal(JSON.parse(read(WINDOWS_CONFIG)).bundle.licenseFile, 'installer/license-and-privacy.txt');
    const text = read(INSTALLER_TEXT);
    assert.ok(text.includes('\nLICENCE\n') && text.includes('\nPRIVACY POLICY\n'));
});

test('PASSING: the pipeline policy holds every rule: GitHub\'s runners, no signed re-run, no force push and no deletion with no bypass', () => {
    assert.deepEqual(policyFaults(POLICY_TEXT), []);
});

test('PASSING: the privacy policy is linked from the README and the code signing policy, and its summary is the sentence SignPath proposes', () => {
    for (const doc of ['README.md', 'CODE-SIGNING-POLICY.md', 'docs/RELEASING.md']) assert.ok(read(doc).includes('PRIVACY.md)'), doc);
    assert.ok(PRIVACY.replace(/\s+/g, ' ').includes('this program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it'));
});

// ---- BREAKING

test('BREAKING: a stale or missing installer text, or a configuration that does not name it, is refused, said', () => {
    const real = (f) => read(f);
    assert.deepEqual(findings({ text: (f) => (f === INSTALLER_TEXT ? real(f).replace('PRIVACY POLICY', 'PRIVACY') : real(f)) }), [`${INSTALLER_TEXT} is not the one LICENSE-MIT and PRIVACY.md give: run node scripts/installer-text.mjs`]);
    assert.deepEqual(findings({ text: (f) => (f === INSTALLER_TEXT ? null : real(f)) }), [`${INSTALLER_TEXT} is missing: run node scripts/installer-text.mjs`]);
    assert.deepEqual(findings({ text: (f) => (f === WINDOWS_CONFIG ? '{"bundle": {}}' : real(f)) }), [`${WINDOWS_CONFIG} does not name ${INSTALLER_TEXT} as bundle > licenseFile`]);
    assert.deepEqual(findings({ text: (f) => (f === WINDOWS_CONFIG ? '{"bundle": ' : real(f)) }), [`${WINDOWS_CONFIG} is not JSON`, `${WINDOWS_CONFIG} does not name ${INSTALLER_TEXT} as bundle > licenseFile`]);
});

test('BREAKING: a policy that signs re-runs, allows other runners, allows a bypass, drops a rule, asks for a review, hides that its names are to replace, or is empty is refused', () => {
    const cases = [
        [POLICY_TEXT.replace('disallow_reruns: true', 'disallow_reruns: false'), /a re-run must not be signed/],
        [POLICY_TEXT.replace('require_github_hosted: true', 'require_github_hosted: false'), /every job on GitHub-hosted runners/],
        [POLICY_TEXT.replace('allow_bypass_actors: false', 'allow_bypass_actors: true'), /the rule deletion, with no bypass actor/],
        [POLICY_TEXT.replace('        - type: deletion\n', ''), /the rule deletion, with no bypass actor/],
        [POLICY_TEXT.replace('        - type: non_fast_forward\n', ''), /the rule non_fast_forward, with no bypass actor/],
        [POLICY_TEXT.replace('        - type: deletion\n', '        - type: deletion\n        - type: pull_request\n'), /no pull_request rule/],
        [POLICY_TEXT.replace(NAMES_MARK, 'Names'), /its names are SignPath's to give/],
        ['', /github-build-policies: version 1\.0\n.*github-scm-policies: the rule deletion/s],
    ];
    for (const [text, message] of cases) assert.match(policyFaults(text).join('\n'), message, String(message));
});

// ---- NEUTRAL

test('NEUTRAL: the check writes nothing; macOS\' and Linux\' configuration has no licence page; the policy and the installer\'s text hold no secret', () => {
    const before = statSync(join(ROOT, INSTALLER_TEXT)).mtimeMs;
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'installer-text.mjs'), '--check'], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(statSync(join(ROOT, INSTALLER_TEXT)).mtimeMs, before);
    const shared = JSON.parse(read('desktop/src-tauri/tauri.conf.json'));
    assert.equal(shared.bundle.licenseFile, undefined, 'the shared configuration, which macOS and Linux build from, has no licence file');
    assert.deepEqual(Object.keys(JSON.parse(read(WINDOWS_CONFIG))).sort(), ['$schema', 'bundle']);
    assert.deepEqual(Object.keys(JSON.parse(read(WINDOWS_CONFIG)).bundle), ['licenseFile']);
    for (const text of [POLICY_TEXT, read(INSTALLER_TEXT)]) assert.ok(!/api[-_ ]?token|secret|password|BEGIN [A-Z ]*KEY/i.test(text));
});

// ---- INVERSE

test('INVERSE: the rulesets RELEASING.md asks for give every rule the policy demands, active and with no bypass, and the policy demands nothing they do not give', () => {
    const rulesets = rulesetsOf(RELEASING);
    assert.deepEqual(rulesets.map((r) => [r.name, r.target, r.include.join()]), [['main', 'branch', '~DEFAULT_BRANCH'], ['release tags', 'tag', 'refs/tags/v*']]);
    for (const r of rulesets) {
        assert.equal(r.enforcement, 'active');
        assert.deepEqual(r.bypass, []);
        for (const rule of REQUIRED_RULES) assert.ok(r.rules.includes(rule), `${r.name}: ${rule}`);
        assert.ok(!r.rules.includes('pull_request'), `${r.name}: no required review`);
    }
    assert.deepEqual(rulesets[1].rules, ['deletion', 'non_fast_forward', 'update'], 'a release tag is never moved');
    const demanded = [...POLICY_TEXT.matchAll(/- type: ([a-z_]+)/g)].map((m) => m[1]).sort();
    assert.deepEqual(demanded, REQUIRED_RULES);
    // The table of RELEASING.md says the same rules in words.
    assert.match(RELEASING, /\| `main` \| branch, the default branch \(`~DEFAULT_BRANCH`\) \| Restrict deletions; Block force pushes \|/);
    assert.match(RELEASING, /\| `release tags` \| tags `v\*` \(`refs\/tags\/v\*`\) \| Restrict deletions; Block force pushes; Restrict updates \|/);
});

test('INVERSE: the installer\'s text keeps every word of the privacy policy, in order', () => {
    const words = (s) => s.replace(/\(https?:[^)\s]+\)/g, ' ').replace(/https?:\S+/g, ' ').toLowerCase().match(/[a-z0-9%~]+/g);
    const policy = words(PRIVACY.replace(/\]\([^)]*\)/g, ']'));
    const shown = words(plainText(PRIVACY));
    assert.deepEqual(shown, policy);
    assert.ok(installerText(read('LICENSE-MIT'), PRIVACY).endsWith(`${plainText(PRIVACY)}\n`));
});

// ---- DERIVED

test('DERIVED: each fact PRIVACY.md states is the code\'s: the servers and their order, the consent, the gap limit, the identifier, the folders, no updater, no outside address', () => {
    const personal = read('desktop/ui/personal.js');
    assert.match(personal, /bitcoin: \[\['mempool\.space', 'https:\/\/mempool\.space\/api'\], \['blockstream\.info', 'https:\/\/blockstream\.info\/api'\]\]/);
    assert.ok(PRIVACY.includes('mempool.space is proposed first, blockstream.info second'));
    assert.ok(personal.includes("'Agree and read')") && PRIVACY.includes('"Agree and read"'));
    assert.ok(personal.includes('will see the addresses of this wallet') && personal.includes('It can link them together.'));
    assert.match(read('desktop/src-tauri/src/personal.rs'), /pub const GAP_LIMIT: u32 = 20;/);
    // Since BMK-SRC-11 (2186500) the default is a named constant: its value, and the option that falls back to it.
    const facts = read('crates/bmk-sources/src/bin/bmk-facts.rs');
    assert.match(facts, /const DEFAULT_GAP_LIMIT: &str = "20";/);
    assert.match(facts, /\.opt\("gap-limit"\)\n\s+\.unwrap_or\(DEFAULT_GAP_LIMIT\)/);
    assert.ok(PRIVACY.includes('up to the gap limit, 20 by default'));
    assert.match(read('desktop/src-tauri/src/personal.rs'), /if params\["confirmed"\] != true \{\n\s+return Err\(refused\("usage", "a transaction is broadcast only once the person confirms it"\)\);/);
    assert.match(facts, /fn get\(&self, name: &str\) -> Result<&str, Failure> \{\n\s+self\.opt\(name\)\.ok_or_else\(\|\| usage\(format!\("--\{name\} is required"\)\)\)/);
    assert.match(read('crates/bmk-sources/src/core_wallet.rs'), /pub const DEFAULT_WALLET: &str = "bmk-facts-watch";/);
    const tauri = JSON.parse(read('desktop/src-tauri/tauri.conf.json'));
    assert.equal(tauri.identifier, 'com.btcmigrationkit.kit');
    for (const folder of ['%LOCALAPPDATA%\\com.btcmigrationkit.kit', '%APPDATA%\\com.btcmigrationkit.kit', '~/.local/share/com.btcmigrationkit.kit', `%LOCALAPPDATA%\\${tauri.productName}`]) assert.ok(PRIVACY.includes(folder), folder);
    assert.equal(tauri.bundle.windows.nsis.installMode, 'currentUser');
    assert.equal(tauri.plugins, undefined, 'no plugin configured, no updater');
    const manifest = read('desktop/src-tauri/Cargo.toml');
    assert.ok(!/updater/i.test(manifest) && !/updater/i.test(read('desktop/src-tauri/Cargo.lock')), 'no updater crate');
    assert.match(tauri.app.security.csp, /connect-src 'self' ipc: http:\/\/ipc\.localhost;/);
    assert.ok(!/https?:\/\/(?!ipc\.localhost)/.test(tauri.app.security.csp), 'the page may reach no outside address');
    for (const word of ['telemetr', 'analytics', 'sentry', 'posthog', 'crash report']) {
        const r = spawnSync('git', ['-C', ROOT, 'grep', '-l', '-i', word, '--', 'crates/*/src', 'desktop/src-tauri/src', 'desktop/ui/*.js', 'wasm/*.js'], { encoding: 'utf8' });
        assert.equal(r.stdout.trim(), '', `${word} in the code`);
    }
});

test('DERIVED: the release reads each program\'s version resource back on Windows, before SignPath or Artifact Signing signs it, as the artifact configuration of RELEASING.md restricts it', () => {
    // Read back in the job that builds the programs, which signs nothing; the job cli signs them, and
    // runs only once that job is done.
    const doc = parseYaml(readWorkflow());
    const steps = doc.jobs['cli-build'].steps;
    const readBack = steps.findIndex((s) => s.name === 'Windows, each program\'s version resource read back');
    assert.ok(readBack > 0, 'the step is there');
    assert.equal(steps[readBack].if, "runner.os == 'Windows'");
    const signs = (s) => /signpath|artifact-signing/.test(s.uses ?? '');
    assert.equal(steps.findIndex(signs), -1, 'nothing is signed where the programs are built');
    assert.ok(doc.jobs.cli.steps.some(signs), 'the job cli signs them');
    assert.ok([doc.jobs.cli.needs].flat().includes('cli-build'), 'read back before anything is signed');
    const copied = steps.findIndex((s) => /cp "target\/\$\{MATRIX_TARGET\}\/release\/\$b\$EXE"/.test(s.run ?? ''));
    assert.ok(copied >= 0 && copied < readBack, 'after the programs are copied');
    for (const field of ["$v.ProductName -ne 'BTC Migration Kit'", '$v.ProductVersion -ne $env:VERSION', '$v.FileVersion -ne $env:VERSION', '$v.OriginalFilename -ne "$b.exe"']) {
        assert.ok(steps[readBack].run.includes(field), field);
    }
    assert.equal(steps[readBack].env.VERSION, '${{ needs.release.outputs.version }}');
    assert.equal([...RELEASING.matchAll(/<pe-file path="(bmk(?:-[a-z]+)?)\.exe" product-name="BTC Migration Kit" product-version="\$\{version\}">/g)].length, 4);
});

test('DERIVED: the readiness table covers SignPath\'s conditions and says honestly what remains: the reputation, the GitHub settings, the names to receive', () => {
    const rows = readinessRows(RELEASING);
    const criteria = rows.map((r) => r.criterion);
    for (const c of ['No malware, no unwanted program', 'No hacking tool', 'An OSI licence, for every component', 'No proprietary code', 'Metadata: product name and version in every file signed', 'Privacy policy, published and linked', 'Privacy policy shown during installation', 'Uninstallation', 'Code signing policy on the home and download pages', 'Team roles, approver', 'Two-factor authentication', 'Main and tags protected', 'SignPath\'s names for the project', 'Reputation']) {
        assert.ok(criteria.includes(c), c);
    }
    for (const r of rows) assert.ok(r.evidence && r.status, r.criterion);
    const status = (c) => rows.find((r) => r.criterion === c).status;
    assert.match(status('Reputation'), /SignPath Foundation's judgment/);
    assert.match(status('Main and tags protected'), /^Met: set on 2026-12-14$/);
    assert.match(status('SignPath\'s names for the project'), /^To receive once accepted/);
    assert.match(status('An OSI licence, for every component'), /^To confirm with SignPath: .*CC0-1\.0.*MITNFA/);
    // The policy's names are marked as SignPath's to give, as the table says.
    assert.ok(POLICY_TEXT.includes(NAMES_MARK) && RELEASING.includes(POLICY));
});
