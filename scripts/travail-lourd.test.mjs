// The heavy-job lock of pocs/lib/travail-lourd.sh, with its slots: five test classes, each run in a
// lock folder of its own (TRAVAIL_LOURD_LOCK), never the machine's.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', 'pocs', 'lib', 'travail-lourd.sh');
const fresh = () => join(mkdtempSync(join(tmpdir(), 'heavy-')), '.travail-lourd.lock.d');
const slot = (lock, k) => (k === 1 ? lock : lock.replace(/\.d$/, `.${k}.d`));
const env = (lock, more = {}) => ({ ...process.env, TRAVAIL_LOURD_LOCK: lock, TRAVAIL_LOURD_WAIT: '0.1', TRAVAIL_LOURD_HELD: '', ...more });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Every job started, so that a failed case leaves none behind (a job left waiting would keep the run open). */
const started = [];
after(() => { for (const p of started) p.kill('SIGKILL'); });

/** A job that takes a slot, says which, and holds it until its stdin closes. */
function job(lock, name, more) {
    const p = spawn('bash', ['-c', `source "${LIB}"; heavy_lock "${name}"; echo "$TRAVAIL_LOURD_DIR"; read _`], { env: env(lock, more), stdio: ['pipe', 'pipe', 'inherit'] });
    started.push(p);
    let out = '';
    p.stdout.on('data', (d) => { out += d; });
    return {
        held: async (ms = 1500) => { for (let t = 0; t < ms && !out.includes('\n'); t += 50) await sleep(50); return out.trim(); },
        end: () => new Promise((r) => { p.on('exit', r); p.stdin.end(); }),
    };
}

test('PASSING: three jobs hold three slots at once, each named in its own qui', async () => {
    const lock = fresh();
    const jobs = [job(lock, 'one'), job(lock, 'two'), job(lock, 'three')];
    const dirs = await Promise.all(jobs.map((j) => j.held()));
    assert.deepEqual([...dirs].sort(), [1, 2, 3].map((k) => slot(lock, k)).sort());
    for (const d of dirs) assert.match(readFileSync(join(d, 'qui'), 'utf8'), /^agent kit: (one|two|three), .* \[pid \d+\]\n$/);
    await Promise.all(jobs.map((j) => j.end()));
    for (const d of dirs) assert.equal(existsSync(d), false, 'released on exit');
});

test('BREAKING: a fourth job waits while three hold, and gets the slot the first one leaves; zsh is refused', async () => {
    const lock = fresh();
    const jobs = [job(lock, 'a'), job(lock, 'b'), job(lock, 'c')];
    const dirs = await Promise.all(jobs.map((j) => j.held()));
    const fourth = job(lock, 'd');
    assert.equal(await fourth.held(600), '', 'no slot while three are held');
    await jobs[0].end();
    assert.equal(await fourth.held(), dirs[0], 'takes the slot that was freed');
    await Promise.all([jobs[1].end(), jobs[2].end(), fourth.end()]);
    const zsh = spawnSync('zsh', ['-c', `source "${LIB}"; heavy_lock x; echo taken`], { env: env(lock), encoding: 'utf8' });
    if (zsh.error === undefined) {
        assert.equal(zsh.status, 2);
        assert.doesNotMatch(zsh.stdout, /taken/);
        assert.equal(existsSync(lock), false);
    }
});

test('NEUTRAL: with one slot the lock is the single directory it always was, and a holder of the one-slot version still counts', async () => {
    const lock = fresh();
    const first = job(lock, 'only', { TRAVAIL_LOURD_SLOTS: '1' });
    assert.equal(await first.held(), lock);
    const second = job(lock, 'waits', { TRAVAIL_LOURD_SLOTS: '1' });
    assert.equal(await second.held(600), '');
    assert.equal(existsSync(slot(lock, 2)), false, 'no second slot is made');
    await first.end();
    assert.equal(await second.held(), lock);
    await second.end();
    // A job of the one-slot version holds the old directory: the three-slot version takes the others.
    mkdirSync(lock);
    writeFileSync(join(lock, 'qui'), 'agent kit: old version, 01/01 00:00 [pid 1]\n');
    const next = job(lock, 'new');
    assert.equal(await next.held(), slot(lock, 2));
    await next.end();
    assert.equal(existsSync(lock), true, 'the old holder is left alone');
});

test('INVERSE: a job releases its own slot only, and not a slot another job took after its own was removed', async () => {
    const lock = fresh();
    const a = job(lock, 'a');
    const b = job(lock, 'b');
    const [da, db] = [await a.held(), await b.held()];
    assert.notEqual(da, db);
    await a.end();
    assert.equal(existsSync(da), false);
    assert.equal(existsSync(db), true, "the other job's slot stays");
    writeFileSync(join(db, 'qui'), 'agent kit: someone else, 01/01 00:00 [pid 1]\n');
    await b.end();
    assert.equal(existsSync(db), true, 'a slot that is no longer this job\'s is not removed');
});

test('DERIVED: the number of slots comes from the variable, then the file beside the lock, then 3, and a bad number falls back to 3', () => {
    const lock = fresh();
    const slots = (more, file) => {
        if (file !== undefined) writeFileSync(lock.replace(/\.lock\.d$/, '.slots'), file);
        return spawnSync('bash', ['-c', `source "${LIB}"; heavy_slots`], { env: env(lock, more), encoding: 'utf8' }).stdout.trim();
    };
    assert.equal(slots({}), '3');
    assert.equal(slots({}, '5\n'), '5');
    assert.equal(slots({ TRAVAIL_LOURD_SLOTS: '2' }), '2', 'the variable wins over the file');
    assert.equal(slots({}, 'many\n'), '3');
    assert.equal(slots({}, '0\n'), '3');
    assert.equal(slots({ TRAVAIL_LOURD_SLOTS: '-1' }), '3');
});
