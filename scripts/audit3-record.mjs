#!/usr/bin/env node
// Audit 3, perimeter "publication": records what the public is served, so that the tests of
// scripts/audit3-*.test.mjs can hold it against the repository without the network.
//
//   AUDIT3_SCRATCH=/some/empty/dir node scripts/audit3-record.mjs crates npm release site docs docs-online github
//   AUDIT3_SCRATCH=... node scripts/audit3-record.mjs repackage wasm rebuild   (a clone of the tag: cargo package, wasm/build.mjs --check, bmk built again)
//   AUDIT3_SCRATCH=... AUDIT3_RELEASE_DIR=... node scripts/audit3-record.mjs binaries   (macOS: strings, codesign, hdiutil)
//   CARGO_DENY=/path/to/cargo-deny node scripts/audit3-record.mjs deps
//   AUDIT3_VERSION=0.1.3 ...           any of the above for another release than 0.1.2
//
// Each word refreshes one file of scripts/audit3-data/. Nothing is written elsewhere in the
// repository; downloads go to AUDIT3_SCRATCH (each archive unpacked in a folder of its own) and web
// pages are hashed in memory, never saved. `release` and `github` read GitHub through `gh` (read
// only); `release` also wants AUDIT3_RELEASE_DIR, a folder holding the release's eight files.
// A generic User-Agent, at most one request a second to crates.io and npm.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DATA = join(ROOT, 'scripts', 'audit3-data');
const SCRATCH = process.env.AUDIT3_SCRATCH;
const UA = 'audit-script/1.0 (generic client)';
// The release recorded: 0.1.2, the one this audit read, unless AUDIT3_VERSION names another
// (AUDIT3_VERSION=0.1.3 once that release is published).
const VERSION = process.env.AUDIT3_VERSION ?? '0.1.2';
if (!/^\d+\.\d+\.\d+$/.test(VERSION)) throw new Error(`AUDIT3_VERSION is not a version: ${VERSION}`);
const REPO = 'btcmigrationkit/btc-migration-kit';
const CRATES = ['bmk-core', 'bmk-inputs', 'bmk-scan', 'bmk-plan', 'bmk-psbt', 'bmk-transport', 'bmk-finalize', 'bmk-custody', 'bmk-ops'];

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const save = (name, value) => {
    mkdirSync(DATA, { recursive: true });
    writeFileSync(join(DATA, name), `${JSON.stringify(value, null, 1)}\n`);
    console.log(`written: scripts/audit3-data/${name}`);
};
function run(cmd, args, options = {}) {
    const r = spawnSync(cmd, args, { encoding: 'buffer', maxBuffer: 1 << 30, ...options });
    if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')}: ${r.status} ${r.stderr}`);
    return r.stdout;
}
const curl = (url, extra = []) => run('curl', ['-sSfL', '-A', UA, ...extra, url]);
const gh = (...args) => JSON.parse(run('gh', args).toString());
function freshDir(...parts) {
    if (!SCRATCH) throw new Error('AUDIT3_SCRATCH is not set');
    const dir = join(SCRATCH, ...parts);
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    return dir;
}
function walk(dir, prefix = '') {
    const out = {};
    for (const name of readdirSync(dir).sort()) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) Object.assign(out, walk(path, `${prefix}${name}/`));
        else out[`${prefix}${name}`] = sha256(readFileSync(path));
    }
    return out;
}

async function crates() {
    const out = {};
    for (const name of CRATES) {
        const meta = JSON.parse(curl(`https://crates.io/api/v1/crates/${name}/${VERSION}`).toString()).version;
        await sleep(1100);
        const dir = freshDir('crates', name);
        const archive = join(dir, `${name}-${VERSION}.crate`);
        curl(`https://static.crates.io/crates/${name}/${name}-${VERSION}.crate`, ['-o', archive]);
        await sleep(1100);
        const unpacked = join(dir, 'x');
        mkdirSync(unpacked);
        run('tar', ['-xzf', archive, '-C', unpacked]);
        const top = readdirSync(unpacked);
        const base = join(unpacked, top[0]);
        const text = (file) => (existsSync(join(base, file)) ? readFileSync(join(base, file), 'utf8') : null);
        out[name] = {
            registry: { checksum: meta.checksum, yanked: meta.yanked, created_at: meta.created_at, published_by: meta.published_by?.login ?? null, license: meta.license, rust_version: meta.rust_version, crate_size: meta.crate_size },
            archive_sha256: sha256(readFileSync(archive)),
            top_level: top,
            vcs_info: JSON.parse(text('.cargo_vcs_info.json') ?? 'null'),
            manifest: text('Cargo.toml'),
            files: walk(base),
        };
        console.log(`${name}: ${Object.keys(out[name].files).length} files`);
    }
    save('crates.json', { recorded: 'crates.io, ' + new Date().toISOString().slice(0, 10), version: VERSION, crates: out });
}

async function npm() {
    const doc = JSON.parse(curl('https://registry.npmjs.org/@btcmigrationkit%2fwasm').toString());
    const v = doc.versions[VERSION];
    const dir = freshDir('npm');
    const archive = join(dir, 'package.tgz');
    await sleep(1100);
    curl(v.dist.tarball, ['-o', archive]);
    const unpacked = join(dir, 'x');
    mkdirSync(unpacked);
    run('tar', ['-xzf', archive, '-C', unpacked]);
    const bytes = readFileSync(archive);
    save('npm.json', {
        recorded: 'registry.npmjs.org, ' + new Date().toISOString().slice(0, 10),
        name: doc.name,
        version: VERSION,
        latest: doc['dist-tags'].latest,
        versions: Object.keys(doc.versions),
        published: doc.time[VERSION],
        publisher: v._npmUser?.name ?? null,
        maintainers: (doc.maintainers ?? []).map((m) => m.name),
        dist: { tarball: v.dist.tarball, integrity: v.dist.integrity, shasum: v.dist.shasum, fileCount: v.dist.fileCount, attestations: v.dist.attestations ?? null, signatures: (v.dist.signatures ?? []).map((s) => s.keyid) },
        scripts: v.scripts ?? null,
        dependencies: v.dependencies ?? null,
        archive_sha512_base64: createHash('sha512').update(bytes).digest('base64'),
        archive_sha1: createHash('sha1').update(bytes).digest('hex'),
        top_level: readdirSync(unpacked),
        files: walk(join(unpacked, 'package')),
    });
}

function release() {
    const dir = process.env.AUDIT3_RELEASE_DIR;
    if (!dir) throw new Error('AUDIT3_RELEASE_DIR is not set');
    const tag = `v${VERSION}`;
    const r = gh('api', `repos/${REPO}/releases/tags/${tag}`);
    const sig = freshDir('release-sig');
    run('gh', ['release', 'download', tag, '-R', REPO, '-p', 'SHA256SUMS*', '-D', sig]);
    const signed = {};
    for (const name of readdirSync(sig).sort()) signed[name] = readFileSync(join(sig, name), 'utf8');
    const files = {};
    const attestations = {};
    for (const asset of r.assets) {
        if (asset.name.startsWith('SHA256SUMS.')) continue;
        const path = asset.name === 'SHA256SUMS' ? join(sig, asset.name) : join(dir, asset.name);
        files[asset.name] = sha256(readFileSync(path));
        const verified = JSON.parse(run('gh', ['attestation', 'verify', path, '--repo', REPO, '--format', 'json']).toString());
        attestations[asset.name] = verified.map(({ verificationResult: v }) => ({
            predicateType: v.statement.predicateType,
            subjects: Object.fromEntries(v.statement.subject.map((s) => [s.name, s.digest.sha256])),
            workflow: v.statement.predicate.buildDefinition.externalParameters.workflow,
            resolvedDependencies: v.statement.predicate.buildDefinition.resolvedDependencies,
            invocation: v.statement.predicate.runDetails.metadata.invocationId,
            certificate: Object.fromEntries(['subjectAlternativeName', 'issuer', 'sourceRepositoryURI', 'sourceRepositoryRef', 'sourceRepositoryDigest', 'buildSignerURI', 'buildSignerDigest', 'buildTrigger', 'runnerEnvironment', 'githubWorkflowRef', 'githubWorkflowSHA'].map((k) => [k, v.signature.certificate[k]])),
        }));
    }
    // The attempts before the one that published: each job that did not succeed, the machine it had and what GitHub said.
    const [, id, last] = /\/runs\/(\d+)\/attempts\/(\d+)$/.exec(attestations.SHA256SUMS[0].invocation);
    const reruns = [];
    for (let attempt = 1; attempt < Number(last); attempt += 1) {
        const jobs = gh('api', `repos/${REPO}/actions/runs/${id}/attempts/${attempt}/jobs?per_page=100`).jobs;
        for (const job of jobs.filter((j) => !['success', 'skipped'].includes(j.conclusion))) {
            const said = gh('api', `repos/${REPO}/check-runs/${job.id}/annotations`).map((a) => a.message);
            reruns.push({ attempt, job: job.name, conclusion: job.conclusion, runner: job.runner_name || null, said });
        }
    }
    save('release.json', {
        recorded: 'GitHub, ' + new Date().toISOString().slice(0, 10),
        tag: r.tag_name,
        draft: r.draft,
        prerelease: r.prerelease,
        immutable: r.immutable ?? null,
        published_at: r.published_at,
        author: r.author.login,
        assets: r.assets.map((a) => ({ name: a.name, size: a.size, digest: a.digest, uploader: a.uploader.login, created_at: a.created_at })),
        body: r.body,
        downloaded_sha256: files,
        signed,
        attestations,
        reruns,
    });
}

async function site() {
    const manifest = JSON.parse(readFileSync(join(ROOT, 'web', 'dist', 'manifest.json'), 'utf8'));
    const served = {};
    const paths = [...manifest.files.map((f) => f.path), 'manifest.json'];
    for (const path of paths) {
        const response = await fetch(`${manifest.site}/${path}`, { headers: { 'user-agent': UA }, redirect: 'manual' });
        served[path] = response.status === 200 ? sha256(Buffer.from(await response.arrayBuffer())) : `HTTP ${response.status}`;
        await sleep(1000);
    }
    const root = await fetch(`${manifest.site}/`, { headers: { 'user-agent': UA } });
    const deployments = gh('api', `repos/${REPO}/deployments?environment=github-pages&per_page=1`);
    save('site.json', {
        recorded: `${manifest.site}, ${new Date().toISOString().slice(0, 10)}`,
        built_from: run('git', ['-C', ROOT, 'rev-parse', 'HEAD']).toString().trim(),
        deployed_commit: deployments[0]?.sha ?? null,
        root_sha256: sha256(Buffer.from(await root.arrayBuffer())),
        root_headers: Object.fromEntries(['content-security-policy', 'strict-transport-security', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'server', 'content-type'].map((h) => [h, root.headers.get(h)])),
        served,
    });
}

function docs() {
    const dir = freshDir('docs-repo');
    run('git', ['clone', '-q', '--depth', '1', 'https://github.com/btcmigrationkit/docs.git', dir]);
    const head = run('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim();
    rmSync(join(dir, '.git'), { recursive: true, force: true });
    // The kit's commit whose docs/ the repository was written from: recorded right after a publication from it.
    const from = run('git', ['-C', ROOT, 'rev-parse', 'HEAD']).toString().trim();
    save('docs.json', { recorded: 'github.com/btcmigrationkit/docs, ' + new Date().toISOString().slice(0, 10), head, from, files: walk(dir) });
}

/** A text as the comparison of a page with its rendering reads it: links and pictures by their text, no Markdown marks, one space. */
const plain = (text) => text.replace(/!\[[^\]]*\]\([^)]*\)/g, ' ').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[*_`#>|]/g, ' ').replace(/\s+/g, ' ').trim();

/**
 * docs.btcmigrationkit.com as GitBook serves each page of the tree scripts/publish-docs.mjs writes
 * from docs/ (its Markdown, the page's address with .md): each paragraph of the page (a block between
 * blank lines, the front matter aside) is held when its first 60 characters, read plainly, are in the
 * rendering read plainly. Tables and code are rendered otherwise: a page holds when half its
 * paragraphs or more are found. One request a second.
 */
async function docsOnline() {
    const out = freshDir('docs-tree');
    run('node', [join(ROOT, 'scripts', 'publish-docs.mjs'), '--out', out]);
    const pages = {};
    for (const space of ['guide', 'command-line', 'developers']) {
        let group = '';
        for (const line of readFileSync(join(out, space, 'SUMMARY.md'), 'utf8').split('\n')) {
            const g = /^## (.+)$/.exec(line);
            if (g) group = g[1].trim().toLowerCase().replace(/[^a-z0-9]+/g, '-');
            const m = /^\* \[[^\]]*\]\(([^)]+\.md)\)$/.exec(line.trim());
            if (!m || /^https?:/.test(m[1])) continue;
            const file = m[1];
            const url = `https://docs.btcmigrationkit.com${space === 'guide' ? '' : `/${space}`}${group ? `/${group}` : ''}/${file.split('/').pop().replace(/^README\.md$/, 'readme.md')}`;
            const text = readFileSync(join(out, space, file), 'utf8').replace(/^---\n[\s\S]*?\n---\n/, '');
            const paragraphs = text.split(/\n\s*\n/).map(plain).filter(Boolean);
            const response = await fetch(url, { headers: { 'user-agent': UA } });
            const online = response.status === 200 ? plain(await response.text()) : '';
            pages[`${space}/${file}`] = { url, status: response.status, paragraphs: paragraphs.length, held: paragraphs.filter((p) => online.includes(p.slice(0, 60))).length };
            await sleep(1000);
        }
    }
    save('docs-online.json', pages);
}

function github() {
    const tryGh = (...args) => {
        const r = spawnSync('gh', args, { encoding: 'utf8' });
        return r.status === 0 ? JSON.parse(r.stdout) : { error: (r.stdout || r.stderr).trim().slice(0, 200) };
    };
    const repo = gh('api', `repos/${REPO}`);
    save('github.json', {
        recorded: 'GitHub API, ' + new Date().toISOString().slice(0, 10),
        repository: { visibility: repo.visibility, default_branch: repo.default_branch, security_and_analysis: repo.security_and_analysis },
        branches: gh('api', `repos/${REPO}/branches`).map((b) => ({ name: b.name, protected: b.protected })),
        tags: gh('api', `repos/${REPO}/tags`).map((t) => ({ name: t.name, sha: t.commit.sha })),
        main_protection: tryGh('api', `repos/${REPO}/branches/main/protection`),
        rulesets: tryGh('api', `repos/${REPO}/rulesets`),
        actions_permissions: tryGh('api', `repos/${REPO}/actions/permissions`),
        workflow_permissions: tryGh('api', `repos/${REPO}/actions/permissions/workflow`),
        collaborators: tryGh('api', `repos/${REPO}/collaborators`, '--jq', '[.[]|{login,role_name}]'),
        immutable_releases: tryGh('api', `repos/${REPO}/immutable-releases`),
        private_vulnerability_reporting: tryGh('api', `repos/${REPO}/private-vulnerability-reporting`),
        environments: tryGh('api', `repos/${REPO}/environments`, '--jq', '[.environments[]|{name,rules:[.protection_rules[]?.type],branches:.deployment_branch_policy}]'),
        pages: tryGh('api', `repos/${REPO}/pages`, '--jq', '{cname,https_enforced,build_type,source}'),
        organization: tryGh('api', 'orgs/btcmigrationkit', '--jq', '{two_factor_requirement_enabled,default_repository_permission}'),
        releases: tryGh('api', `repos/${REPO}/releases`, '--jq', '[.[]|{tag:.tag_name,draft,published_at,assets:[.assets[].name]}]'),
        secrets: tryGh('api', `repos/${REPO}/actions/secrets`, '--jq', '[.secrets[].name]'),
        variables: tryGh('api', `repos/${REPO}/actions/variables`, '--jq', '[.variables[].name]'),
        pages_branches: tryGh('api', `repos/${REPO}/environments/github-pages/deployment-branch-policies`, '--jq', '[.branch_policies[].name]'),
    });
}

/** A clone of the tag, with no hard link to this repository, in the scratch folder. */
function tagClone() {
    const dir = join(SCRATCH ?? '', 'tag-clone');
    if (!existsSync(join(dir, '.git'))) {
        freshDir('tag-clone');
        run('git', ['clone', '-q', '--no-hardlinks', '--depth', '1', '--branch', `v${VERSION}`, `file://${run('git', ['-C', ROOT, 'rev-parse', '--path-format=absolute', '--git-common-dir']).toString().trim()}`, dir]);
    }
    return dir;
}

/** Each crate packaged again from a clean clone of the tag, by this machine's cargo: the archive's SHA-256. */
function repackage() {
    const dir = tagClone();
    const env = { ...process.env, CARGO_TARGET_DIR: join(dir, 'target-own') };
    const file = join(DATA, 'crates.json');
    const data = JSON.parse(readFileSync(file, 'utf8'));
    data.repackaged = { cargo: run('cargo', ['--version'], { cwd: dir }).toString().trim(), commit: run('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim(), sha256: {} };
    for (const name of CRATES) {
        run('cargo', ['package', '-p', name, '--no-verify', '--locked'], { cwd: dir, env });
        data.repackaged.sha256[name] = sha256(readFileSync(join(dir, 'target-own', 'package', `${name}-${VERSION}.crate`)));
    }
    save('crates.json', data);
}

/** The module rebuilt from a clean clone of the tag with the pinned tools, compared with its manifest (heavy: it compiles). */
function wasm() {
    const dir = tagClone();
    const r = spawnSync('node', ['wasm/build.mjs', '--check'], { cwd: dir, encoding: 'utf8', env: { ...process.env, CARGO_TARGET_DIR: join(dir, 'target-own') } });
    const lines = `${r.stdout}${r.stderr}`.trim().split('\n');
    save('wasm-rebuild.json', {
        recorded: new Date().toISOString().slice(0, 10),
        commit: run('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim(),
        command: 'node wasm/build.mjs --check',
        status: r.status,
        last_line: lines[lines.length - 1],
        manifest: JSON.parse(readFileSync(join(dir, 'wasm', 'pkg', 'manifest.json'), 'utf8')).artifacts,
    });
}

/** bmk built again for this machine from a clean clone of the tag, as the release workflow builds it (heavy: it compiles). */
function rebuild() {
    const dir = tagClone();
    const target = 'aarch64-apple-darwin';
    const env = { ...process.env, CARGO_TARGET_DIR: join(dir, 'target-own') };
    run('cargo', ['build', '--locked', '--release', '--target', target, '-p', 'bmk-cli'], { cwd: dir, env });
    const built = readFileSync(join(dir, 'target-own', target, 'release', 'bmk'));
    const released = JSON.parse(readFileSync(join(DATA, 'binaries.json'), 'utf8')).programs[target].bmk.sha256;
    save('rebuild.json', {
        recorded: new Date().toISOString().slice(0, 10),
        commit: run('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim(),
        rustc: run('rustc', ['--version'], { cwd: dir }).toString().trim(),
        command: `cargo build --locked --release --target ${target} -p bmk-cli`,
        built_in: 'a clone of the tag in a scratch folder (not the path of the release runner)',
        program: 'bmk',
        rebuilt: { bytes: built.length, sha256: sha256(built) },
        released_sha256: released,
        same_bytes: sha256(built) === released,
    });
}

const strings = (file) => run('strings', ['-a', file]).toString('latin1');
/** What a program's text gives away: the home folders it names, and whether it names the maintainer or his machine. */
function leaks(file) {
    const text = strings(file);
    const homes = new Set();
    for (const m of text.matchAll(/\/Users\/[A-Za-z0-9_.-]+|\/home\/[A-Za-z0-9_.-]+|[A-Z]:\\Users\\[A-Za-z0-9_.-]+/g)) homes.add(m[0]);
    return { sha256: sha256(readFileSync(file)), homes: [...homes].sort(), personal: (text.match(/mounir|rquiba|fff\.fr|\/Users\/moon|MacBook|\.local\//gi) ?? []).length };
}
/** The size of a PE file's certificate table: 0 means no Authenticode signature. */
function authenticodeBytes(file) {
    const b = readFileSync(file);
    const pe = b.readUInt32LE(0x3c);
    const optional = pe + 24;
    const directories = optional + (b.readUInt16LE(optional) === 0x20b ? 112 : 96);
    return b.readUInt32LE(directories + 4 * 8 + 4);
}
function binaries() {
    const rel = process.env.AUDIT3_RELEASE_DIR;
    if (!rel) throw new Error('AUDIT3_RELEASE_DIR is not set');
    const out = { recorded: new Date().toISOString().slice(0, 10), version: VERSION, programs: {}, windows: {}, macos_app: {}, linux: {} };
    for (const [target, kind] of [['aarch64-apple-darwin', 'tar.gz'], ['x86_64-apple-darwin', 'tar.gz'], ['x86_64-unknown-linux-gnu', 'tar.gz'], ['x86_64-pc-windows-msvc', 'zip']]) {
        const dir = freshDir('bin', target);
        const archive = join(rel, `bmk-${VERSION}-${target}.${kind}`);
        if (kind === 'zip') run('unzip', ['-q', archive, '-d', dir]);
        else run('tar', ['-xzf', archive, '-C', dir]);
        const base = join(dir, `bmk-${VERSION}-${target}`);
        out.programs[target] = { files: readdirSync(base).sort() };
        for (const name of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api']) {
            const file = join(base, kind === 'zip' ? `${name}.exe` : name);
            out.programs[target][name] = leaks(file);
            if (kind === 'zip') out.programs[target][name].authenticode_bytes = authenticodeBytes(file);
        }
    }
    out.programs['aarch64-apple-darwin'].version_line = run(join(SCRATCH, 'bin', 'aarch64-apple-darwin', `bmk-${VERSION}-aarch64-apple-darwin`, 'bmk'), ['--version']).toString().trim();
    const setup = join(rel, `btc-migration-kit_${VERSION}_windows_x64-setup.exe`);
    out.windows = { setup: { ...leaks(setup), authenticode_bytes: authenticodeBytes(setup) } };
    const mount = freshDir('mnt');
    run('hdiutil', ['attach', '-nobrowse', '-readonly', '-noautoopen', '-mountpoint', mount, join(rel, `btc-migration-kit_${VERSION}_macos_universal.dmg`)]);
    try {
        const app = join(mount, readdirSync(mount).find((n) => n.endsWith('.app')));
        const sign = spawnSync('codesign', ['-dvv', '--entitlements', '-', app], { encoding: 'utf8' });
        const described = `${sign.stdout}${sign.stderr}`;
        const plist = JSON.parse(run('plutil', ['-convert', 'json', '-o', '-', join(app, 'Contents', 'Info.plist')]).toString());
        out.macos_app = {
            volume: readdirSync(mount).sort(),
            info_plist: plist,
            contents: Object.keys(walk(join(app, 'Contents'))).sort(),
            signature: (described.match(/^Signature=(.*)$/m) ?? [])[1] ?? null,
            flags: (described.match(/flags=(\S+)/) ?? [])[1] ?? null,
            team: (described.match(/^TeamIdentifier=(.*)$/m) ?? [])[1] ?? null,
            entitlements: /\[Dict\]|<dict>/.test(described),
            architectures: run('lipo', ['-archs', join(app, 'Contents', 'MacOS', plist.CFBundleExecutable)]).toString().trim(),
            program: leaks(join(app, 'Contents', 'MacOS', plist.CFBundleExecutable)),
        };
    } finally {
        spawnSync('hdiutil', ['detach', mount]);
    }
    const deb = freshDir('deb');
    run('ar', ['-x', join(rel, `btc-migration-kit_${VERSION}_linux_amd64.deb`)], { cwd: deb });
    const control = freshDir('deb-control');
    run('tar', ['-xf', join(deb, readdirSync(deb).find((n) => n.startsWith('control.tar'))), '-C', control]);
    out.linux = { deb_control: readFileSync(join(control, 'control'), 'utf8'), deb_scripts: readdirSync(control).sort(), deb_files: readFileSync(join(control, 'md5sums'), 'utf8').trim().split('\n').map((l) => l.replace(/^\S+\s+/, '')).sort(), appimage: leaks(join(rel, `btc-migration-kit_${VERSION}_linux_amd64.AppImage`)) };
    save('binaries.json', out);
}

/** The two lock files of code the kit ships: what runs at build time, and cargo-deny with its advisory base fetched now. */
function deps() {
    const deny = process.env.CARGO_DENY ?? 'cargo-deny';
    const out = { recorded: new Date().toISOString().slice(0, 10), commit: run('git', ['-C', ROOT, 'rev-parse', 'HEAD']).toString().trim(), cargo_deny: run(deny, ['--version']).toString().trim(), locks: {} };
    for (const [name, manifest, config] of [['workspace', 'Cargo.toml', 'deny.toml'], ['window', 'desktop/src-tauri/Cargo.toml', 'desktop/src-tauri/deny.toml']]) {
        const meta = JSON.parse(run('cargo', ['metadata', '--format-version', '1', '--locked', '--manifest-path', manifest], { cwd: ROOT }).toString());
        const external = meta.packages.filter((p) => p.source !== null);
        const kind = (k) => external.filter((p) => p.targets.some((t) => t.kind.includes(k))).map((p) => `${p.name} ${p.version}`).sort();
        const check = spawnSync(deny, ['--manifest-path', manifest, '--config', config, 'check'], { cwd: ROOT, encoding: 'utf8' });
        const lines = `${check.stdout}${check.stderr}`.trim().split('\n');
        // What the program links (normal dependencies, this machine's target) under a licence that
        // offers no Apache-2.0 choice and asks for its own notice in every copy.
        const root = name === 'workspace' ? 'bmk-cli' : 'bmk-desktop';
        const tree = run('cargo', ['tree', '--manifest-path', manifest, '-p', root, '-e', 'normal', '--prefix', 'none', '--format', '{p} | {l}', '--locked'], { cwd: ROOT }).toString();
        const linked = [...new Set(tree.split('\n').map((l) => l.replace(/ \(\*\)/, '')).filter((l) => l && !/\(proc-macro\)/.test(l) && !/^bmk-/.test(l)))].sort();
        out.locks[name] = {
            program: root,
            linked: linked.length,
            linked_needing_notice: linked.filter((l) => !/Apache-2\.0|CC0-1\.0|Unlicense|Zlib/.test(l.split(' | ')[1] ?? '')),
            lock_sha256: sha256(readFileSync(join(ROOT, dirname(manifest), 'Cargo.lock'))),
            packages: meta.packages.length,
            local: meta.packages.filter((p) => p.source === null).map((p) => p.name).sort(),
            sources: [...new Set(external.map((p) => p.source.replace(/#.*/, '')))],
            licenses: [...new Set(external.map((p) => p.license))].sort(),
            local_build_scripts: meta.packages.filter((p) => p.source === null && p.targets.some((t) => t.kind.includes('custom-build'))).map((p) => p.name).sort(),
            build_scripts: kind('custom-build'),
            proc_macros: kind('proc-macro'),
            deny: { status: check.status, summary: lines.find((l) => /^advisories /.test(l)) ?? null, errors: lines.filter((l) => /^error/.test(l)), warnings: lines.filter((l) => /^warning/.test(l)) },
        };
    }
    const db = join(process.env.CARGO_HOME ?? join(process.env.HOME, '.cargo'), 'advisory-dbs');
    out.advisory_db = readdirSync(db).filter((d) => statSync(join(db, d)).isDirectory()).map((d) => ({ head: run('git', ['-C', join(db, d), 'log', '-1', '--format=%H %cI']).toString().trim(), fetched: statSync(join(db, d, '.git', 'FETCH_HEAD')).mtime.toISOString() }));
    save('deps.json', out);
}

const steps = { crates, npm, release, site, docs, 'docs-online': docsOnline, github, repackage, wasm, rebuild, binaries, deps };
for (const word of process.argv.slice(2)) {
    if (!steps[word]) throw new Error(`unknown: ${word} (${Object.keys(steps).join(', ')})`);
    await steps[word]();
}
