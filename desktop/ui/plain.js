// Plain words for what the kit says, in the window: the levels named as the site names them, each
// refusal with what to do in this window, the checks after the move as sentences. The kit's own
// words are never lost: a refusal keeps them, with its code, for the details. Nothing here draws or
// calls anything: app.js and personal.js show what these functions return.

/** The four levels of BIP 362, as the site names them (web/i18n/en.json, levels): code, name, tone, meaning. Never "safe". */
export const LEVELS = [
  ['EXPOSED_AT_REST', 'Key already visible', 'bad', 'Its public key is on the chain now: move these coins.'],
  ['UNDETERMINED', 'Not known', 'warn', 'What was read does not show the key: a server sees only part of the history.'],
  ['EXPOSED_ON_SPEND', 'Visible when spent', 'good', 'No exposure found on chain: its key will show when it is spent.'],
  ['NOT_EXPOSED', 'Not exposed', '', 'Reserved: no Bitcoin address gets it today.'],
];

/** What each action of the report asks, in a person's words. */
export const ACTIONS = { MIGRATE: 'Move it', SWEEP_WHEN_SPENDING: 'Leave it; when you spend from it, spend all of it', NONE: 'Nothing to do' };

/** The name of a level for its code; the code itself when the window does not know it. */
export const levelName = (code) => LEVELS.find(([k]) => k === code)?.[1] ?? code;
export const levelTone = (code) => LEVELS.find(([k]) => k === code)?.[2] ?? '';

/** A text with every level code it names replaced by the level's name. */
export function namedLevels(text) {
  return String(text ?? '').replace(/\b(EXPOSED_AT_REST|EXPOSED_ON_SPEND|UNDETERMINED|NOT_EXPOSED)\b/g, (code) => levelName(code));
}

const n = (x) => Number(x).toLocaleString('en-US');
const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

/**
 * An amount, its digits in groups of three set apart by a narrow no-break space (U+202F): 50 000, never
 * 50,000 nor 50.000, which a reader whose language writes a decimal comma, or a decimal point, could
 * read as fifty. A space is the decimal separator of no language, so the amount reads the same under
 * every system, and the group never breaks across lines. Counts and block heights keep their commas:
 * none of them is an amount a reader could take for another.
 */
export const amount = (x) => Number(x).toLocaleString('en-US').replace(/,/g, '\u202f');

/** The planner's limit for the small outputs it keeps unless asked (bmk-plan SMALL_OUTPUT_SATS), and how the window writes it. */
export const SMALL_SATS = 10_000;
export const SMALL = `${amount(SMALL_SATS)} sats`;

/**
 * What a plan's lock time means (its context's `lock_time`, the nLockTime of each of its transactions):
 * the block of the chain's tip when its chain data was read, as wallets set it, so that its
 * transactions can be mined from the next block on, and a miner who mines that block again cannot take
 * them with it. Null without one (0).
 */
export function lockTimeNote(lockTime) {
  const h = Number(lockTime);
  if (!Number.isInteger(h) || h <= 0) return null;
  return `Its transactions can be mined from block ${n(h + 1)} on: their lock time is block ${n(h)}, the chain's tip when the chain data was read, as wallets set it, so that a miner who mines that block again cannot take them with it.`;
}

/**
 * What the window says when the plan's form changed after the plan was made (`changed`: the names of
 * the fields that changed), as `[title, text]`; null when nothing changed. The plan shown, and given to
 * the signer, stays the one made: it is made again only when asked.
 */
export function formChangedNote(changed) {
  if (!changed?.length) return null;
  const list = changed.length === 1 ? changed[0] : `${changed.slice(0, -1).join(', ')} and ${changed.at(-1)}`;
  return ['The form changed after this plan was made', `${cap(list)}: not what the plan below was made with. Make the plan again for the change to count; until then, it is the plan below that will be signed.`];
}
const shortId = (s) => (s && s.length > 21 ? `${s.slice(0, 10)}…${s.slice(-10)}` : s ?? '');

/** The kit's note on an input a signer finalized itself (bmk-finalize): its signatures taken out and checked, its scripts rebuilt. */
const FINALIZED_BY_SIGNER = /^answer (\d+), input (\d+): finalized by the signer: /;

/**
 * What the kit set aside from the signers' answers (the `ignored` of a finalization), as the window shows
 * it. Inputs a signer finalized itself, as Bitcoin Core does by default, are the normal case: their
 * signatures were taken out and checked like the others, and their final scriptSig and witness rebuilt;
 * they are said once, in `finalized`, counted by input. `rest` is what was really left out (a signature
 * of a key the script does not use, ...), in the kit's words.
 */
export function ignoredNotes(ignored = []) {
  const by = ignored.map((line) => FINALIZED_BY_SIGNER.exec(line));
  const answers = new Set(by.filter(Boolean).map((m) => m[1]));
  const inputs = new Set(by.filter(Boolean).map((m) => m[2]));
  const k = inputs.size;
  const finalized = !k ? null : answers.size > 1
    ? `The signers finalized ${n(k)} input${k === 1 ? '' : 's'} themselves: their signatures were taken out and checked, and the final scriptSig and witness rebuilt here.`
    : `The signer finalized ${n(k)} input${k === 1 ? '' : 's'} itself: ${k === 1 ? 'its signature was' : 'their signatures were'} taken out and checked, and the final scriptSig and witness rebuilt here.`;
  return { finalized, rest: ignored.filter((_, i) => !by[i]) };
}

/**
 * The notes of a report, as a person reads them: what a server's partial history means for the
 * levels, and what the server received. A note the window does not know keeps the kit's words, its
 * level codes named.
 */
export function reportNote(note, server = 'the server') {
  if (/^history is partial:/.test(note)) {
    return `Read through ${server}, which sees only part of the history: an address whose key was never seen reads Not known, not Visible when spent.`;
  }
  const remote = /^the facts come from a server on another machine \(([^,]+), ([^)]+)\): it received (\d+) script/.exec(note);
  if (remote) return `${server} received the ${n(remote[3])} addresses of this wallet, and the other forms of their keys, and can link them.`;
  const outside = /^(\d+) unspent output\(s\) of the facts belong to none of the scanned scripts/.exec(note);
  if (outside) return `${n(outside[1])} unspent ${Number(outside[1]) === 1 ? 'output' : 'outputs'} of what was read belong to no address of this wallet, and are not shown.`;
  return cap(namedLevels(note).replace(/\boutput\(s\)/g, 'outputs').replace(/\bscript\(s\)/g, 'addresses').replace(/\bhash-committed\b/g, 'hash-based'));
}

/** A check after the move, as a sentence that starts with a capital, its levels named. */
export function afterCheck(c) {
  const names = {
    'the second report was read at a later tip': 'The chain was read again, at a later block',
    'a spent output is gone': 'An old output is spent',
    'a planned output arrived, script and amount, confirmed enough': 'The coins arrived at the new address, the planned amount, confirmed enough',
    'a kept output did not move and kept its level': 'A kept output stayed where it was, at the same level',
    'a planned output was replaced': 'Another version of its transaction arrived in its place',
  };
  let detail = namedLevels(c.detail ?? '');
  const tips = /^(\d+) then (\d+)$/.exec(detail);
  if (tips) detail = `Block ${n(tips[1])}, then block ${n(tips[2])}`;
  const arrived = /^(\S+): (\d+) sats, (\d+) confirmation\(s\), (\d+) asked$/.exec(detail);
  if (arrived) detail = `${shortId(arrived[1].split(':')[0])}:${arrived[1].split(':')[1] ?? ''}: ${amount(arrived[2])} sats, ${n(arrived[3])} of ${n(arrived[4])} confirmations`;
  // A planned output that will not arrive, another version of its transaction or another transaction having
  // spent its inputs: its amount and its txids as the page writes them beside it (it read "17318 sats").
  const elsewhere = /^([0-9a-f]{64}):(\d+): (\d+) sats, will not arrive: (.+)$/.exec(detail);
  if (elsewhere) detail = `${shortId(elsewhere[1])}:${elsewhere[2]}: ${amount(elsewhere[3])} sats, will not arrive: ${elsewhere[4].replace(/\b[0-9a-f]{64}\b/g, shortId)}`;
  return { ...c, name: names[c.name] ?? cap(namedLevels(c.name)), detail };
}

/**
 * A refusal of the kit, in plain words: `{ title, message }` say what happened and what to do in this
 * window; `detail` keeps the kit's own words and code. `where` is the way through the window
 * ('personal' or 'custody'); `params` are the call's, to tell the window's own files apart.
 */
export function plainRefusal(method, e, params = {}, where = 'personal') {
  const said = String(e?.message ?? e ?? '');
  // The kit's words for the details, its options named as the window passed them (the API's
  // parameters): the window never shows an option of the command line.
  const asSent = said.replace(/--([a-z]+(?:-[a-z]+)*)/g, (_, o) => o.replace(/-/g, '_'));
  const detail = [asSent, e?.code ? `(code ${e.code})` : null, e?.detail].filter(Boolean).join(' ');
  const out = (title, message) => ({ ...e, title, message, detail, plain: true });
  let m;
  // The plan.
  if ((m = /transaction (\d+): a fee of (\d+) sats is above the cap of (\d+) sats/.exec(said))) {
    return out('No plan', `Transaction ${Number(m[1]) + 1} of the plan would pay ${amount(m[2])} sats of fee, more than your most of ${amount(m[3])} sats: lower the fee rate, or raise the most fee for one transaction.`);
  }
  if ((m = /fee.rate must be at least ([\d.]+) sat\/vB/.exec(said)) || /^fee_rate is required/.test(said)) {
    return out('No plan', `Give a fee rate of at least ${m?.[1] ?? '0.1'} sat/vB.`);
  }
  if (/fee.rate must be a/.test(said)) return out('No plan', 'Give the fee rate as a number of sat/vB: a whole number or a decimal of at most three places, such as 2 or 1.5.');
  if (/fee.rate is too large/.test(said)) return out('No plan', 'This fee rate is too large: give the rate in sat/vB, such as 2 or 1.5.');
  if (/^max_fee (is required|must be)/.test(said)) return out('No plan', 'Give the most fee for one transaction as a whole number of sats, such as 20000.');
  if ((m = /transaction (\d+): an output of (\d+) sats after the fee is below the dust threshold/.exec(said))) {
    return out('No plan', `After the fee, transaction ${Number(m[1]) + 1} would leave an output of ${amount(m[2])} sats, too small to be relayed: lower the fee rate.`);
  }
  if ((m = /transaction (\d+): a fee of (\d+) sats is more than its outputs can pay/.exec(said))) {
    return out('No plan', `Transaction ${Number(m[1]) + 1} would pay ${amount(m[2])} sats of fee, more than its coins can pay: lower the fee rate.`);
  }
  if ((m = /nothing to move: the (\d+) output\(s\) exposed at rest or undetermined are of 10,000 sats or less/.exec(said))) {
    const n = Number(m[1]);
    return out('Nothing to move', `${n === 1 ? 'The output' : `The ${n} outputs`} whose key is visible on chain or not known ${n === 1 ? 'is' : 'are'} ${SMALL} or less, and ${n === 1 ? 'stays' : 'stay'} unless you tick Move outputs of ${SMALL} or less too.`);
  }
  if (/nothing to move: no output is exposed at rest or undetermined/.test(said)) {
    return out('Nothing to move', params.keep_undetermined
      ? 'No output of this wallet has its key visible on chain. To move the Not known ones anyway, tick Also move the Not known outputs.'
      : `No output of this wallet has its key visible on chain, and the small ones stay unless you tick Move outputs of ${SMALL} or less too.`);
  }
  if (/the server was asked about the destination's first \d+ addresses only/.test(said)) {
    return out('No plan', 'The new addresses go past those the server was asked about: raise the gap limit on step 2 (Chain data), read the chain again, then make the plan.');
  }
  if (/^partial history refused:/.test(said)) {
    return out('No plan', 'These facts were read without the other forms of the wallet\'s keys, so the new address cannot be checked: read the chain in step 2 with Public server or My own server instead.');
  }
  // The transaction for the signer.
  if ((m = /transaction (\d+), input (\d+): its full previous transaction ([0-9a-f]{64}) is needed/.exec(said))) {
    return out('Not prepared', `Open the previous transactions (the card above): input ${Number(m[2]) + 1} of transaction ${Number(m[1]) + 1} needs its transaction ${shortId(m[3])}.`);
  }
  // The signer's answer.
  if ((m = /answer (\d+) is not the plan's transaction/.exec(said))) {
    return out('Not finalized', where === 'custody'
      ? `Answer ${Number(m[1]) + 1} is for another transaction: remove it (the cross beside it), give the signer this plan's transaction, and add what it gives back.`
      : 'This answer is for another transaction. Remove it in step 5, show your signer the code of this plan, and add what it gives back.');
  }
  if (/finalized by miniscript, every input checked by its interpreter/.test(said)) {
    const unsigned = (params.answers ?? []).some((a) => String(a).trim() === String(params.psbt ?? '').trim());
    return out('Not finalized', unsigned
      ? 'This answer carries no signature: it is the unsigned transaction itself. Sign it on your signer, then add what the signer gives back.'
      : 'This answer carries no signature, or not every one it needs: the signer did not sign, or a cosigner is missing. Sign it on your signer, then add what the signer gives back.');
  }
  if (/^not finalized: refused:/.test(said)) {
    return out('Not finalized', `The answer does not hold to the plan, so no transaction is shown: ${said.replace(/^not finalized: refused: /, '')}.`);
  }
  // The custodian's policy.
  if (method === 'custody_policy' || method === 'log_verify') {
    let format = null;
    try {
      format = JSON.parse(params.policy ?? '')?.format ?? null;
    } catch {
      format = null;
    }
    if (format === 'migration-plan/1') return out('Not a policy', 'This file is a plan, not a policy: open the policy file (custody-policy/1) here, and the plan in step 2.');
    if (format && format !== 'custody-policy/1') return out('Not a policy', `This file is ${format}, not a policy: open the policy file (custody-policy/1) here.`);
  }
  // The window's own refusals already speak plainly; any other keeps the kit's words, named.
  if (e?.kind) return { ...e, title: null, detail: e.detail ?? null };
  return out('Not done', cap(namedLevels(asSent)));
}

/**
 * A sentence of the plan's `warnings` (what the kit says before signing, kept out of the plan's file),
 * as `[title, text]` in a person's words; null for those the window says otherwise: the plan's own
 * warnings (its file's `warnings`, read by planWarning) and the link one transaction makes between the
 * addresses it spends (the window's own banner, from the plan). One the window does not know keeps the
 * kit's words.
 */
export function planNote(w, mine = []) {
  const said = String(w ?? '');
  let m;
  if ((m = /^transaction (\d+) spends (.+?), which ([0-9a-f]{64}), a transaction waiting in the mempool, already spends/.exec(said))) {
    // Whether this plan replaces it is the kit's word: it says so only when the raise is what Bitcoin Core asks.
    const own = /if it is this migration's own transaction, still waiting, (.+)$/.exec(said);
    // A transaction this migration sent, or planned before (`mine`): the window knows it is the person's own,
    // and says so instead of asking. What the kit says of the replacement stays its word.
    if (mine.includes(m[3])) {
      const outputs = m[2].split(', ');
      const replaces = own && /^this plan replaces it \(the fee bump\): /.test(own[1]);
      return [replaces ? 'This plan replaces your transaction' : 'Your transaction still waits',
        `Your transaction ${shortId(m[3])} still waits for a block, and transaction ${Number(m[1]) + 1} of this plan spends the same ${outputs.length > 1 ? 'outputs' : 'output'} (${m[2]}). ${own ? `${cap(own[1])}.` : 'Signed and sent, this plan replaces it only if it pays more, at a higher rate, as Bitcoin Core asks of a replacement.'}`,
        replaces ? 'info' : 'warn'];
    }
    return ['A transaction waiting already spends this', `Transaction ${Number(m[1]) + 1} of the plan spends ${m[2]}, which a transaction waiting in the mempool (${shortId(m[3])}) already spends, as the server said when the chain was read. If it is a payment you made, this plan would replace it at a higher fee and the payment would not happen: wait until it confirms, then read the chain again.${own ? ` If it is this migration's own transaction, still waiting, ${own[1]}.` : ''}`];
  }
  if (/^transaction \d+ spends \d+ addresses: /.test(said)) return null;
  if (/^transaction \d+ links the clusters |^transactions \d+ to \d+: one transaction for these outputs would (weigh|spend scripts holding)|^transaction \d+: the fee is large enough that the first sat|^transaction \d+: its fee of [\d,]+ sats is more than half|^transaction \d+ shows the key of the address that still holds /.test(said)) return null;
  return ['Read before signing', cap(namedLevels(said.replace(/--([a-z]+(?:-[a-z]+)*)/g, (_, o) => o.replace(/-/g, '_'))))];
}

/** A detail of the custodian's checks with its Unix times as UTC dates, its amounts grouped, its plurals right. */
export function custodyDetail(text) {
  return String(text ?? '')
    .replace(/Unix time (\d{9,11})/g, (_, t) => `${new Date(Number(t) * 1000).toISOString().replace('T', ' ').slice(0, 16)} UTC`)
    .replace(/\b(\d{4,})( sats\b)/g, (_, v, s) => `${amount(v)}${s}`)
    .replace(/\bat most (\d{4,})\b/g, (_, v) => `at most ${amount(v)}`)
    .replace(/\btransaction (\d+):/g, (_, t) => `transaction ${Number(t) + 1}:`)
    .replace(/\b1 transactions\b/g, '1 transaction')
    .replace(/\b1 outputs\b/g, '1 output');
}
