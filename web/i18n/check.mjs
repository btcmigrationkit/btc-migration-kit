// The site's sixteen languages, held to the English master (web/i18n/en.json):
//
//   node web/i18n/check.mjs
//
// Every language has the master's keys, no other; a counted text (a key of `dyn` ending in _one or
// _other) has, in each language, the plural forms that language uses (Intl.PluralRules) and keeps the
// master's placeholders; every other text keeps its placeholders too; the names that are never
// translated stay as they are; and no text holds an em dash, an emoji, or a word the kit keeps out of
// its pages (quantum and its translations, promises of safety, and words that press the reader to
// hurry, and words of fear: vulnerable, at risk); French keeps its spaces that cannot break beside ? ! ; : « », Hebrew its hyphens that
// cannot break after a prefix (ל‑Taproot). The articles of the learn pages
// (web/i18n/learn/<lang>.json) are held to their own master by web/learn.mjs (checkLearn): there,
// quantum computing may be a subject, and the states and promises built on it stay out; the rest
// holds there too. The home page's card text (meta.og_description, read by link previews and by the
// directories that list the kit) names the kit, describes it whole without the word free in any of the
// sixteen languages (FREE), and stays within OG_DESCRIPTION_MAX characters. Exit 1 with the list of
// faults of both.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
export const LANGUAGES = ['en', 'fr', 'es', 'pt', 'de', 'it', 'ru', 'tr', 'id', 'vi', 'ja', 'ko', 'zh', 'ar', 'he', 'hi'];
export const RTL = new Set(['ar', 'he']);
const KEEP = ['BIP 362', 'Taproot', 'WebAssembly', 'BTC Migration Kit'];
/** An em dash, an emoji: never in a text of the site. */
export const TYPOGRAPHY_BANNED = [/\u2014/u, /\p{Extended_Pictographic}/u];
/** Quantum, in the forms the sixteen languages write it: kept out of every page but the learn pages. */
export const QUANTUM = /quantum|quantique|cuántic|quântic|quantistic|Quanten|kuantum|kwant|квантов|量子|양자|קוונט|كمومي|كوانتي|lượng tử|क्वांटम/iu;
/** Promises of safety, as whole words in the Latin scripts, as written elsewhere: never on any page. */
export const SAFETY = [
  /(?<!\p{L})(safe|secure|guaranteed|unbreakable|protected|sécurisée?s?|protégée?s?|garantie?s?|inviolable|segur[oa]s?|garantizad[oa]s?|protegid[oa]s?|sicher|geschützt|garantiert|sicur[oa]|protett[oaie]|güvenli|garantili|aman|terjamin|an toàn|bảo đảm)(?!\p{L})/iu,
  /защищ|гарантир|безопасн|安全|保証|保證|保证|안전|보장|מאובטח|מוגן|מובטח|آمن|محمي|مضمون|सुरक्षित|गारंटी/u,
];
/** Words that press a reader to hurry (urgent, too late), in the sixteen languages: never on any page.
 * The site says what the chain shows; when to move is the reader's choice. "At once" and "immediately"
 * stay allowed: the pages use them for what a Taproot address shows from its first payment. */
export const URGENCY = [
  /(?<!\p{L})(urgen(t|cy)|hurry|too late|urgente?s?|urgences?|ne presse|trop tard|urgencia|urgência|urgenza|demasiado tarde|tarde demais|troppo tardi|dringend|Eile|zu spät|acil|çok geç|mendesak|terlambat|gấp|khẩn cấp|quá muộn)(?!\p{L})/iu,
  /срочн|слишком поздно|急ぐ|急い|緊急|手遅れ|급한|급할|긴급|紧迫|紧急|不急|太晚|عاجل|فوات الأوان|דחוף|מאוחר מדי|अत्यावश्यक|जल्दबाज़ी/u,
];
/** Words of fear (vulnerable, at risk, in danger), in the sixteen languages: never in the site's own
 * texts. The counters and the check say what the chain shows, not what may befall the coins. */
export const FEAR = [
  /(?<!\p{L})(vulnerab\p{L}*|vulnérab\p{L}*|at risk|in danger|à risque|en danger|en riesgo|em risco|a rischio|in pericolo|verwundbar|gefährdet|savunmasız|risk altında|rentan|berisiko|dễ bị tấn công|có nguy cơ)(?!\p{L})/iu,
  /уязвим|под угрозой|脆弱|危険|危险|リスク|有风险|취약|위험|פגיע|בסיכון|عرضة للخطر|معرّض للخطر|असुरक्षित|जोखिम/u,
];
/** Free (of charge), in the sixteen languages: never in the home page's card text (meta.og_description),
 * which the directories copy into their listing of the kit. */
export const FREE = [
  /(?<!\p{L})(free|gratuit[eoa]?s?|gratuitamente|gratuitement|kostenlos\p{L}*|gratis|ücretsiz|miễn phí)(?!\p{L})/iu,
  /бесплатн|無料|免费|免費|무료|مجان|חינם|חינמי|मुफ़्त|मुफ्त|निःशुल्क/iu,
];
/** The most characters of meta.og_description in any language: a link preview cuts beyond. */
export const OG_DESCRIPTION_MAX = 200;
/** French sets a space that cannot break before ? ! ; : and inside « » (U+202F or U+00A0). */
export const FRENCH_SPACING = /[ ][?!;:»]|«[ ]/;
/** Hebrew joins a one-letter prefix to a Latin word or a number with a hyphen (ל-Taproot, ב-2026):
 * Chrome breaks a line after a hyphen-minus there and leaves the prefix alone at the end of the line,
 * so the texts write the hyphen that cannot break (U+2011). */
export const HEBREW_BREAKABLE_PREFIX = /\p{Script=Hebrew}-(?=[^\p{Script=Hebrew}\s])/u;
const BANNED = [...TYPOGRAPHY_BANNED, QUANTUM, ...SAFETY, ...URGENCY, ...FEAR];

export function load(lang) {
  return JSON.parse(readFileSync(join(DIR, `${lang}.json`), 'utf8'));
}

/** A language's articles (web/i18n/learn/<lang>.json). */
export function loadLearn(lang) {
  return JSON.parse(readFileSync(join(DIR, 'learn', `${lang}.json`), 'utf8'));
}

/** Every text of a dictionary, as [dotted key, text]. */
export function texts(dict, prefix = '') {
  return Object.entries(dict).flatMap(([k, v]) => (typeof v === 'string' ? [[prefix + k, v]] : texts(v, `${prefix}${k}.`)));
}

const placeholders = (s) => [...s.matchAll(/\{[a-z]+\}/g)].map((m) => m[0]).sort().join(' ');
const counted = (key) => /^dyn\.[a-z_]+_(zero|one|two|few|many|other)$/.test(key);
const base = (key) => key.replace(/_(zero|one|two|few|many|other)$/, '');

/** Whether a plural form covers exactly one whole number in a language (checked up to 1000). */
export function single(lang, form) {
  const rules = new Intl.PluralRules(lang);
  let count = 0;
  for (let n = 0; n <= 1000 && count < 2; n++) if (rules.select(n) === form) count++;
  return count === 1;
}

/** The plural categories a language uses, as Intl.PluralRules reports them. */
export function pluralForms(lang) {
  return new Intl.PluralRules(lang).resolvedOptions().pluralCategories;
}

/** The faults of one language's texts; `dict` defaults to its file (the tests give altered copies). */
export function check(lang, dict = load(lang)) {
  const faults = [];
  const master = new Map(texts(load('en')));
  const own = new Map(texts(dict));
  const masterPlain = [...master.keys()].filter((k) => !counted(k));
  const ownPlain = [...own.keys()].filter((k) => !counted(k));
  for (const k of masterPlain) if (!own.has(k)) faults.push(`${lang}: ${k} is missing`);
  for (const k of ownPlain) if (!master.has(k)) faults.push(`${lang}: ${k} is not in the master`);
  const countedBases = new Set([...master.keys()].filter(counted).map(base));
  for (const b of countedBases) {
    const want = placeholders(master.get(`${b}_other`));
    for (const form of pluralForms(lang)) {
      const k = `${b}_${form}`;
      if (!own.has(k)) faults.push(`${lang}: ${k} is missing (${lang} uses the form ${form})`);
    }
    for (const [k, v] of own) {
      if (base(k) !== b || !counted(k)) continue;
      const form = k.slice(b.length + 1);
      if (!pluralForms(lang).includes(form) && form !== 'other') faults.push(`${lang}: ${k}: ${lang} has no form ${form}`);
      // A form that names one number only in this language (Arabic's one and two) may write the
      // number as a word and leave {n} out; any other placeholder stays.
      const got = placeholders(v);
      const wordForm = single(lang, form) && got === placeholders(want.replace('{n}', ''));
      if (got !== want && !wordForm) faults.push(`${lang}: ${k} changes the placeholders`);
    }
  }
  for (const [k, v] of own) {
    if (!counted(k) && master.has(k) && placeholders(v) !== placeholders(master.get(k))) faults.push(`${lang}: ${k} changes the placeholders`);
    for (const name of KEEP) if (master.has(k) && master.get(k).includes(name) && !v.includes(name)) faults.push(`${lang}: ${k} drops "${name}"`);
    for (const word of BANNED) if (word.test(v)) faults.push(`${lang}: ${k} holds ${word}`);
    if (v.trim() === '') faults.push(`${lang}: ${k} is empty`);
    // French: a sign never starts a line. Hebrew: a prefix never ends one.
    if (lang === 'fr' && FRENCH_SPACING.test(v)) faults.push(`${lang}: ${k} has a breakable space beside a sign`);
    if (lang === 'he' && HEBREW_BREAKABLE_PREFIX.test(v)) faults.push(`${lang}: ${k} joins a prefix with a hyphen a line can break after`);
  }
  const og = own.get('meta.og_description');
  if (og !== undefined) {
    if (!og.includes('BTC Migration Kit')) faults.push(`${lang}: meta.og_description does not name BTC Migration Kit`);
    for (const word of FREE) if (word.test(og)) faults.push(`${lang}: meta.og_description says free (${word})`);
    if ([...og].length > OG_DESCRIPTION_MAX) faults.push(`${lang}: meta.og_description is longer than ${OG_DESCRIPTION_MAX} characters`);
  }
  return faults;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // Imported once this module is evaluated (web/learn.mjs imports it): no top-level await here.
  import('../learn.mjs').then(({ checkLearn, checkRegistry }) => {
    const faults = [...checkRegistry(), ...LANGUAGES.flatMap((l) => {
      try {
        return [...check(l), ...checkLearn(l)];
      } catch (e) {
        return [`${l}: ${e.message}`];
      }
    })];
    for (const f of faults) console.error(f);
    console.log(`i18n: ${LANGUAGES.length} languages, pages and articles, ${faults.length} fault(s)`);
    process.exit(faults.length ? 1 : 0);
  });
}
