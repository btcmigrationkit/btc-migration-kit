// The exposure counters of the site: how many bitcoins sit behind a key the chain already shows, how
// many behind a key no reading found yet, and how many the standard cannot classify, at one block.
// They open every page: on the home page the three counters come first under the header, the first
// large (renderCensus); every other page opens with a band of the first one, its share, the block and
// its date, and the way to the home page's counters (renderBand).
//
// The figures come from one data file, web/data/exposure-census.json (schema exposure-census/1): the
// block, its time, the source with its licence and the SHA-256 of the file it was taken from, and,
// for each BIP 362 level and in total, satoshis, outputs and distinct output scripts. The build reads
// it, refuses it unless its levels add up to its total, and writes the figures into the pages in each
// language's own way of writing numbers; a later file, written at every block, replaces it without
// touching the pages. The first figure is a minimum and the second a maximum: a key shown off the
// chain is not counted, and every page says so under the figures.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { iconSvg } from './icons.js';

const DIR = dirname(fileURLToPath(import.meta.url));
export const CENSUS_FILE = join(DIR, 'data', 'exposure-census.json');
/** The levels, in the order the counters show them, with the words and the icon of the address check.
 * The third counts the output types the standard does not recognise: it has a name of its own
 * (census.unknown_label), as the address check's "Not known" says that a reading left the key open. */
export const LEVELS = [
  { key: 'visible', words: 'visible', icon: 'eye' },
  { key: 'spend', words: 'spend', icon: 'lock' },
  { key: 'unknown', words: 'unknown', icon: 'circle-help', label: 'unknown_label' },
];
/** The name of a counter in a language: the census's own, or the address check's short name. */
export const labelOf = (level, dict) => (level.label ? dict.census[level.label] : dict.levels[`${level.words}_short`]);
const COUNTS = ['sats', 'outputs', 'scripts'];
/** Licences under which the site may show a census as it is. */
export const OPEN_DATA = ['CC0-1.0'];

export const loadCensus = (file = CENSUS_FILE) => JSON.parse(readFileSync(file, 'utf8'));

/** What is wrong with a census: its shape, its block, its source, and levels that do not add up. */
export function checkCensus(c) {
  const faults = [];
  if (c?.schema !== 'exposure-census/1') faults.push(`census: the schema is ${c?.schema}, not exposure-census/1`);
  if (c?.network !== 'bitcoin') faults.push(`census: the network is ${c?.network}`);
  if (!Number.isSafeInteger(c?.height) || c.height <= 0) faults.push(`census: the height ${c?.height} is not a block`);
  if (!/^[0-9a-f]{64}$/.test(c?.block_hash ?? '')) faults.push('census: the block hash is not 32 bytes of hex');
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(c?.block_time ?? '') || Number.isNaN(Date.parse(c.block_time))) faults.push(`census: the block time ${c?.block_time} is not a UTC time`);
  const s = c?.source ?? {};
  if (!/^https:\/\/[^\s"<>]+$/.test(s.url ?? '')) faults.push('census: the source has no https address');
  if (!OPEN_DATA.includes(s.license)) faults.push(`census: the licence ${s.license} does not let the site show the figures`);
  if (!/^[0-9a-f]{64}$/.test(s.sha256 ?? '')) faults.push('census: the source file has no SHA-256');
  if (!s.name) faults.push('census: the source has no name');
  for (const part of [c?.total, ...LEVELS.map((l) => c?.levels?.[l.key])]) {
    for (const k of COUNTS) if (!Number.isSafeInteger(part?.[k]) || part[k] < 0) faults.push(`census: a count ${k} is not a whole number`);
  }
  if (faults.length) return faults;
  if (Object.keys(c.levels).sort().join() !== LEVELS.map((l) => l.key).sort().join()) faults.push(`census: the levels are ${Object.keys(c.levels).join(', ')}`);
  for (const k of COUNTS) {
    const sum = LEVELS.reduce((n, l) => n + c.levels[l.key][k], 0);
    if (sum !== c.total[k]) faults.push(`census: the levels add up to ${sum} ${k}, the total says ${c.total[k]}`);
  }
  if (c.total.sats > 21e6 * 1e8) faults.push('census: more than 21 million bitcoins');
  return faults;
}

/** A locale of the language: Arabic with the digits its other texts use. */
const localeOf = (lang) => (lang === 'ar' ? 'ar-u-nu-latn' : lang);

/** The figures of a census as a language writes them: whole bitcoins, the share with two decimals, the
 * number of addresses with three significant digits, the block and its date. */
export function figures(c, lang) {
  const loc = localeOf(lang);
  const whole = new Intl.NumberFormat(loc, { maximumFractionDigits: 0 });
  const share = new Intl.NumberFormat(loc, { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const many = new Intl.NumberFormat(loc, { notation: 'compact', compactDisplay: 'long', minimumSignificantDigits: 3, maximumSignificantDigits: 3 });
  const date = new Intl.DateTimeFormat(loc, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(c.block_time));
  const levels = Object.fromEntries(LEVELS.map((l) => {
    const x = c.levels[l.key];
    return [l.key, { btc: whole.format(Math.round(x.sats / 1e8)), share: share.format(x.sats / c.total.sats), addresses: many.format(x.scripts), sats: x.sats }];
  }));
  return { levels, height: whole.format(c.height), date };
}

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
/** A text escaped, its {placeholders} filled with HTML (already escaped or built here). */
const withHtml = (text, values) => esc(text).replace(/\{([a-z]+)\}/g, (m, k) => (k in values ? values[k] : m));

/** The block and its date, in the words of a language: `text` holds {height} and {date}. */
const atBlock = (text, c, f) => withHtml(text, { height: `<bdi>${esc(f.height)}</bdi>`, date: `<time datetime="${esc(c.block_time)}">${esc(f.date)}</time>` });

/**
 * The counters in one language, as HTML, at the head of the home page: the three levels with their
 * bitcoins, share and addresses, the first one large; above them the block and its date; under them the
 * method in a disclosure (what is counted, the sentence that says the first figure is a minimum and
 * the second a maximum, the source with its licence). The method's content carries the id `method`,
 * which the band of every other page links to: a browser opens the disclosure it is in.
 */
export function renderCensus(c, dict, lang, { method = 'census-method' } = {}) {
  const t = dict.census;
  const f = figures(c, lang);
  const tiles = LEVELS.map((l) => {
    const x = f.levels[l.key];
    return `<li class="tally lv-${l.key}"><span class="tally-label"><span class="badge">${iconSvg(l.icon, 16)}</span>${esc(labelOf(l, dict))}</span>`
      + `<b class="tally-btc"><data value="${x.sats}">${esc(x.btc)}</data> BTC</b>`
      + `<span class="tally-share">${withHtml(t.share, { p: `<bdi>${esc(x.share)}</bdi>` })}</span>`
      + `<span class="tally-addr">${withHtml(t.addresses, { n: `<bdi>${esc(x.addresses)}</bdi>` })}</span>`
      + `<span class="tally-text">${esc(t[`${l.key}_text`])}</span></li>`;
  }).join('');
  const link = `<a href="${esc(c.source.url)}">${esc(t.source_name)}</a>`;
  const source = withHtml(t.source, { height: `<bdi>${esc(f.height)}</bdi>`, date: `<time datetime="${esc(c.block_time)}">${esc(f.date)}</time>`, link });
  return `<div class="census-head"><p class="eyebrow">${esc(t.eyebrow)}</p><p class="census-at">${iconSvg('box', 15)}<span>${atBlock(t.at, c, f)}</span></p></div>
<ul class="census" data-height="${c.height}">${tiles}</ul>
<details class="census-method"><summary>${esc(t.method)} ${iconSvg('chevron-down', 16)}</summary>
<div class="census-more" id="${method}"><p class="census-text">${esc(t.text)}</p>
<p class="census-note">${iconSvg('triangle-alert', 15)} <span>${esc(t.note)}</span></p>
<p class="census-source">${source}</p></div></details>`;
}

/**
 * The band that opens every page but the home page, in one language: the bitcoins behind a key the
 * chain already shows and their share, under the address check's name for that level, the block and
 * its date, and the link `method` to the counters' method on the home page.
 */
export function renderBand(c, dict, lang, method) {
  const t = dict.census;
  const f = figures(c, lang);
  const x = f.levels.visible;
  const arrow = iconSvg('arrow-right', 14).replace('class="ic"', 'class="ic flip"');
  return `<section class="census-band lv-visible" aria-label="${esc(t.title)}"><div class="wrap">
<p class="band-figure"><span class="badge">${iconSvg('eye', 15)}</span><b class="band-btc"><data value="${x.sats}">${esc(x.btc)}</data> BTC</b><span class="band-share">${withHtml(t.share, { p: `<bdi>${esc(x.share)}</bdi>` })}</span><span class="band-label">${esc(dict.levels.visible_short)}</span></p>
<p class="band-meta"><span class="band-at" data-height="${c.height}">${atBlock(t.at, c, f)}</span><a class="band-method" href="${esc(method)}">${esc(t.method)} ${arrow}</a></p>
</div></section>
`;
}
