// The learn pages of the site (lot W3): the registry of the articles, the reader of their texts, and
// the checks every language's articles are held to.
//
// An article is written once per language in web/i18n/learn/<lang>.json, under its slug, with four
// members: `title` (the page's heading; its <title> adds the kit's name), `description` (the page's
// description), `lead` (the opening paragraph) and `body`, a list of blocks:
//
//   "## Heading"          a section heading
//   "- text"              an item of a list (consecutive items make one list)
//   "1. text"             an item of a numbered list
//   "$ command"           a command line, shown as it is written
//   "text"                a paragraph
//
// Inside a text: `code` (an address, a level, a command), **bold**, and [words](target), where the
// target is `learn:<slug>` (an article, in the page's own language), `learn:` (the list of articles),
// `tool` or `tool#<anchor>` (the address check, in the page's own language), `download` (the download
// page of the app, in the page's own language), `bip362` (the page on BIP 362, in the page's own
// language), or an https:// address.
//
// The English text is the master: every language has the same articles, the same members, the same
// blocks in the same order, the same targets and the same code in each block, and every command as
// it is. The registry below holds what does not depend on the language: the slugs, their dates (fixed
// here, never read from a clock), the part of the address check each article leads to, and the
// related articles each one lists.

import { FRENCH_SPACING, HEBREW_BREAKABLE_PREFIX, SAFETY, TYPOGRAPHY_BANNED, URGENCY, loadLearn } from './i18n/check.mjs';

export const BRAND = 'BTC Migration Kit';
/** Between an article's title and the kit's name, in the <title> of a learn page. */
export const SEPARATOR = ' | ';
/** The parts of the address check an article can lead to: ids of the home page. */
export const TOOL_ANCHORS = ['check', 'levels', 'move'];

const DATE = '2026-12-12';
const a = (slug, tool, related) => ({ slug, published: DATE, modified: DATE, tool, related });

/** The articles, in the order the list of articles shows them. */
export const ARTICLES = [
  a('what-is-btc-migration-kit', 'check', ['check-public-key-exposure', 'bip-362-explained', 'exposure-levels', 'move-bitcoin-to-new-address']),
  a('check-public-key-exposure', 'check', ['exposure-levels', 'public-key-vs-address', 'check-with-your-own-node', 'move-bitcoin-to-new-address']),
  { ...a('bip-362-explained', 'levels', ['exposure-levels', 'bip-360-p2mr', 'bip-360-361-362-compared', 'quantum-risk-bitcoin', 'what-is-btc-migration-kit']), modified: '2026-12-14' },
  a('exposure-levels', 'levels', ['bip-362-explained', 'when-public-key-revealed', 'check-public-key-exposure', 'move-bitcoin-to-new-address']),
  a('check-with-your-own-node', 'check', ['check-public-key-exposure', 'exposure-levels', 'what-is-btc-migration-kit', 'move-bitcoin-to-new-address']),
  a('public-key-vs-address', 'check', ['when-public-key-revealed', 'why-bc1q-not-bc1p', 'address-reuse', 'exposure-levels']),
  a('when-public-key-revealed', 'check', ['public-key-vs-address', 'address-reuse', 'exposure-levels', 'quantum-risk-bitcoin']),
  a('address-reuse', 'check', ['when-public-key-revealed', 'move-bitcoin-to-new-address', 'exposure-levels', 'public-key-vs-address']),
  { ...a('quantum-risk-bitcoin', 'check', ['when-public-key-revealed', 'bip-360-p2mr', 'bip-361-explained', 'bip-362-explained', 'why-bc1q-not-bc1p']), modified: '2026-12-14' },
  { ...a('bip-360-p2mr', 'check', ['p2mr-vs-taproot', 'bip-360-361-362-compared', 'wait-for-bip-360', 'bip-362-explained', 'quantum-risk-bitcoin']), modified: '2026-12-14' },
  { ...a('p2mr-vs-taproot', 'levels', ['bip-360-p2mr', 'why-bc1q-not-bc1p', 'bip-360-361-362-compared', 'public-key-vs-address']), published: '2026-12-14', modified: '2026-12-14' },
  { ...a('bip-361-explained', 'levels', ['bip-360-361-362-compared', 'bip-360-p2mr', 'bip-362-explained', 'quantum-risk-bitcoin']), published: '2026-12-14', modified: '2026-12-14' },
  { ...a('bip-360-361-362-compared', 'levels', ['bip-360-p2mr', 'bip-361-explained', 'bip-362-explained', 'wait-for-bip-360', 'quantum-risk-bitcoin']), published: '2026-12-14', modified: '2026-12-14' },
  { ...a('wait-for-bip-360', 'check', ['bip-360-p2mr', 'move-bitcoin-to-new-address', 'exposure-levels', 'address-reuse']), published: '2026-12-14', modified: '2026-12-14' },
  a('move-bitcoin-to-new-address', 'move', ['why-bc1q-not-bc1p', 'address-reuse', 'check-with-your-own-node', 'exposure-levels']),
  a('why-bc1q-not-bc1p', 'move', ['move-bitcoin-to-new-address', 'public-key-vs-address', 'bip-360-p2mr', 'exposure-levels']),
];

/** The articles the home page lists, under its last section. Their titles and descriptions appear on
 * the home page, which keeps the words the learn pages alone may use out (web/i18n/check.mjs). */
export const HOME_ARTICLES = ['what-is-btc-migration-kit', 'check-public-key-exposure', 'exposure-levels', 'public-key-vs-address', 'move-bitcoin-to-new-address', 'why-bc1q-not-bc1p'];

const MEMBERS = ['title', 'description', 'lead', 'body'];
const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/** What is wrong with a registry: unknown or repeated slugs, dates, anchors, related articles. */
export function checkRegistry(articles = ARTICLES, home = HOME_ARTICLES) {
  const faults = [];
  const slugs = articles.map((x) => x.slug);
  for (const x of articles) {
    if (!SLUG.test(x.slug)) faults.push(`registry: ${x.slug} is not a slug`);
    if (slugs.indexOf(x.slug) !== slugs.lastIndexOf(x.slug)) faults.push(`registry: ${x.slug} is listed twice`);
    if (!ISO_DATE.test(x.published) || !ISO_DATE.test(x.modified) || x.modified < x.published) faults.push(`registry: ${x.slug} has dates ${x.published} and ${x.modified}`);
    if (!TOOL_ANCHORS.includes(x.tool)) faults.push(`registry: ${x.slug} leads to #${x.tool}, which the home page does not hold`);
    if (x.related.length < 3 || x.related.length > 5) faults.push(`registry: ${x.slug} lists ${x.related.length} related articles (3 to 5)`);
    for (const r of x.related) {
      if (!slugs.includes(r)) faults.push(`registry: ${x.slug} lists ${r}, which is not an article`);
      if (r === x.slug) faults.push(`registry: ${x.slug} lists itself`);
    }
    if (new Set(x.related).size !== x.related.length) faults.push(`registry: ${x.slug} lists an article twice`);
  }
  for (const h of home) if (!slugs.includes(h)) faults.push(`registry: the home page lists ${h}, which is not an article`);
  return faults;
}

/** The blocks of a body: { kind: 'h' | 'p' | 'ul' | 'ol' | 'pre', text } or { kind, items } for lists. */
export function parseBody(body) {
  const out = [];
  for (const line of body) {
    let kind = 'p';
    let text = line;
    if (line.startsWith('## ')) [kind, text] = ['h', line.slice(3)];
    else if (line.startsWith('- ')) [kind, text] = ['ul', line.slice(2)];
    else if (/^\d+\. /.test(line)) [kind, text] = ['ol', line.replace(/^\d+\. /, '')];
    else if (line.startsWith('$ ')) [kind, text] = ['pre', line.slice(2)];
    if (kind === 'ul' || kind === 'ol') {
      const last = out[out.length - 1];
      if (last && last.kind === kind) last.items.push(text);
      else out.push({ kind, items: [text] });
    } else out.push({ kind, text });
  }
  return out;
}

const INLINE = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)\s]+)\)/g;

/** The parts of a text: { t: 'text' | 'code' | 'strong' | 'link', v, target }. */
export function inlineParts(text) {
  const parts = [];
  let at = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > at) parts.push({ t: 'text', v: text.slice(at, m.index) });
    if (m[1] !== undefined) parts.push({ t: 'code', v: m[1] });
    else if (m[2] !== undefined) parts.push({ t: 'strong', v: m[2] });
    else parts.push({ t: 'link', v: m[3], target: m[4] });
    at = m.index + m[0].length;
  }
  if (at < text.length) parts.push({ t: 'text', v: text.slice(at) });
  return parts;
}

/** The link targets of a text, sorted (a translation may order its words otherwise). */
export const targetsOf = (text) => inlineParts(text).filter((p) => p.t === 'link').map((p) => p.target).sort();
/** The code of a text (in its links' words too), sorted. */
export const codesOf = (text) =>
  inlineParts(text)
    .flatMap((p) => (p.t === 'code' ? [p.v] : p.t === 'link' ? inlineParts(p.v).filter((q) => q.t === 'code').map((q) => q.v) : []))
    .sort();
/** The text a reader sees, without the marks. */
export const plainOf = (text) => inlineParts(text).map((p) => (p.t === 'link' ? plainOf(p.v) : p.v)).join('');

/** Whether a target is one a page can resolve. */
export function knownTarget(target, slugs = ARTICLES.map((x) => x.slug)) {
  if (target === 'learn:' || target === 'tool' || target === 'download' || target === 'bip362') return true;
  if (target.startsWith('learn:')) return slugs.includes(target.slice(6));
  if (target.startsWith('tool#')) return TOOL_ANCHORS.includes(target.slice(5));
  return /^https:\/\/[^\s"<>]+$/.test(target);
}

/** The shape of an article in one block per line: what every language must keep from the master. */
export function shapeOf(article) {
  const fields = ['title', 'description', 'lead'].map((k) => `${k}: ${targetsOf(article[k]).join(' ')} | ${codesOf(article[k]).join(' ')}`);
  const blocks = parseBody(article.body).map((b) => {
    if (b.kind === 'pre') return `pre: ${b.text}`;
    if (b.items) return `${b.kind}[${b.items.length}]: ${b.items.map((i) => `${targetsOf(i).join(' ')} | ${codesOf(i).join(' ')}`).join(' / ')}`;
    return `${b.kind}: ${targetsOf(b.text).join(' ')} | ${codesOf(b.text).join(' ')}`;
  });
  return [...fields, ...blocks];
}

/** Every text of an article, as [where, text]: its members, then each block or item. */
export function articleTexts(slug, article) {
  const out = ['title', 'description', 'lead'].map((k) => [`${slug}.${k}`, article[k]]);
  parseBody(article.body).forEach((b, i) => {
    if (b.items) b.items.forEach((t, j) => out.push([`${slug}.body[${i}][${j}]`, t]));
    else if (b.kind !== 'pre') out.push([`${slug}.body[${i}]`, b.text]);
  });
  return out;
}

/** Display widths: a character of the Chinese, Japanese and Korean scripts counts two. */
const WIDE = /[ᄀ-ᇿ⺀-鿿가-힯豈-﫿＀-￯]/u;
export const widthOf = (s) => [...s].reduce((n, ch) => n + (WIDE.test(ch) ? 2 : 1), 0);
/** Bounds of a page's <title> (brand included) and description, in display width. */
export const TITLE_MAX = 75;
export const DESCRIPTION_MIN = 70;
export const DESCRIPTION_MAX = 160;
/** English descriptions stay under 155 characters, the length most results show whole. */
export const DESCRIPTION_MAX_EN = 155;

/** Names written the same way in every language. */
const KEEP = ['BTC Migration Kit', 'BIP 360', 'BIP 361', 'BIP 362', 'P2MR', 'Taproot', 'SegWit', 'Bitcoin Core'];
/** A year after the articles' own dates: a prediction, which the learn pages never make. */
const LATEST_YEAR = Math.max(...ARTICLES.map((x) => Number(x.modified.slice(0, 4))));
const YEARS = /(?<![\p{L}\p{N}])(\d{4})(?![\p{L}\p{N}])/gu;

/**
 * The faults of one language's articles. `own` and `master` default to the files of the language and
 * of English; the tests give altered copies.
 */
export function checkLearn(lang, own = loadLearn(lang), master = loadLearn('en'), articles = ARTICLES) {
  const faults = [];
  const slugs = articles.map((x) => x.slug);
  for (const s of slugs) if (!(s in own)) faults.push(`${lang}: the article ${s} is missing`);
  for (const s of Object.keys(own)) if (!slugs.includes(s)) faults.push(`${lang}: ${s} is not an article of the registry`);
  const titles = new Map();
  const descriptions = new Map();
  for (const s of slugs) {
    const art = own[s];
    const ref = master[s];
    if (!art || !ref) continue;
    for (const m of MEMBERS) if (!(m in art)) faults.push(`${lang}: ${s}.${m} is missing`);
    for (const m of Object.keys(art)) if (!MEMBERS.includes(m)) faults.push(`${lang}: ${s}.${m} is not a member of an article`);
    if (!MEMBERS.every((m) => m in art) || !Array.isArray(art.body)) continue;
    // The same blocks, targets, code and commands as the master.
    const shape = shapeOf(art);
    const want = shapeOf(ref);
    if (shape.length !== want.length) faults.push(`${lang}: ${s} has ${shape.length - 3} blocks, the master ${want.length - 3}`);
    else shape.forEach((line, i) => line !== want[i] && faults.push(`${lang}: ${s} ${i < 3 ? ['title', 'description', 'lead'][i] : `block ${i - 3}`} differs from the master (${line} instead of ${want[i]})`));
    for (const [where, text] of articleTexts(s, art)) {
      if (text.trim() === '') faults.push(`${lang}: ${where} is empty`);
      for (const target of targetsOf(text)) if (!knownTarget(target, slugs)) faults.push(`${lang}: ${where} links to ${target}, which no page holds`);
      const plain = plainOf(text);
      for (const word of [...TYPOGRAPHY_BANNED, ...SAFETY, ...URGENCY]) if (word.test(plain)) faults.push(`${lang}: ${where} holds ${word}`);
      if (lang === 'fr' && FRENCH_SPACING.test(plain)) faults.push(`${lang}: ${where} has a breakable space beside a sign`);
      if (lang === 'he' && HEBREW_BREAKABLE_PREFIX.test(plain)) faults.push(`${lang}: ${where} joins a prefix with a hyphen a line can break after`);
      // Years in the text a reader sees, outside code (an address or a command may hold digits).
      const prose = inlineParts(text).filter((p) => p.t !== 'code').map((p) => (p.t === 'link' ? plainOf(p.v) : p.v)).join(' ');
      for (const m of prose.matchAll(YEARS)) if (Number(m[1]) > LATEST_YEAR && Number(m[1]) < 2200) faults.push(`${lang}: ${where} names the year ${m[1]}, after the articles' dates`);
    }
    for (const [k, v] of [['title', art.title], ['description', art.description], ['lead', art.lead]]) {
      for (const name of KEEP) if (ref[k].includes(name) && !v.includes(name)) faults.push(`${lang}: ${s}.${k} drops "${name}"`);
    }
    // Words of the master's body that a translation must keep (names of standards and types).
    const refBody = ref.body.join('\n');
    const ownBody = art.body.join('\n');
    for (const name of KEEP) {
      const count = (t) => t.split(name).length - 1;
      if (count(ownBody) < count(refBody)) faults.push(`${lang}: ${s}.body names "${name}" ${count(ownBody)} times, the master ${count(refBody)}`);
    }
    for (const word of LEARN_BANNED) for (const [where, text] of articleTexts(s, art)) if (word.test(plainOf(text))) faults.push(`${lang}: ${where} holds ${word}`);
    // Each page's title and description are its own in its language.
    const title = `${art.title}${SEPARATOR}${BRAND}`;
    if (titles.has(title)) faults.push(`${lang}: ${s} has the title of ${titles.get(title)}`);
    titles.set(title, s);
    if (descriptions.has(art.description)) faults.push(`${lang}: ${s} has the description of ${descriptions.get(art.description)}`);
    descriptions.set(art.description, s);
    if (widthOf(title) > TITLE_MAX) faults.push(`${lang}: ${s}: the title is ${widthOf(title)} wide (at most ${TITLE_MAX})`);
    const dmax = lang === 'en' ? DESCRIPTION_MAX_EN : DESCRIPTION_MAX;
    const dw = widthOf(plainOf(art.description));
    if (dw < DESCRIPTION_MIN || dw > dmax) faults.push(`${lang}: ${s}: the description is ${dw} wide (${DESCRIPTION_MIN} to ${dmax})`);
  }
  return faults;
}

/**
 * Words the learn pages never use, in the forms the sixteen languages write them: the learn pages may
 * speak of quantum computing as a subject, never of a state that resists it, and never promise one.
 */
export const LEARN_BANNED = [
  /post[- ]?quantum|quantum[- ](safe|proof|resistant|resistance|secure|ready)/iu,
  /post-?quantique|résistante?s? (au|aux) (calcul )?quantiques?|à l'épreuve du quantique/iu,
  /pos-?cuántic|post-?cuántic|resistentes? (a la|al) (computación )?cuántic/iu,
  /pós-?quântic|resistentes? (à|ao) (computação )?quântic/iu,
  /Post-?Quanten|quantensicher|quantenresistent|quantenfest/iu,
  /post-?quantistic|resistent[ei] (ai|al) (computer )?quantistic/iu,
  /постквантов|пост-квантов|квантово-?устойчив|квантовоустойчив/iu,
  /kuantum sonras|kuantuma (dayanıklı|dirençli|karşı güvenli)|kuantum dirençli/iu,
  /pasca-?kuantum|tahan kuantum|aman kuantum/iu,
  /hậu lượng tử|kháng lượng tử|chống lượng tử/iu,
  /耐量子|ポスト量子|量子耐性|量子安全|后量子|後量子|抗量子|量子抗性/u,
  /양자\s?내성|포스트\s?양자|양자\s?저항|양자\s?안전/u,
  /ما بعد الكم|مقاوم(ة)? للكم|مضاد(ة)? للكم/u,
  /פוסט[- ]?קוונט|עמיד(ה|ים|ות)? (ל|בפני )?(מחשוב )?קוונט/u,
  /पोस्ट[- ]?क्वांटम|क्वांटम[- ]?(प्रतिरोधी|रोधी|सुरक्षित)/u,
];

