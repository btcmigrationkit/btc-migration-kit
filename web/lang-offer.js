// The offer of the visitor's own language, as lockerprotocol.com makes it: one card under the header, written
// in THEIR language, leading to this same page in it. Nothing redirects, and nothing is kept on the device:
// the offer is made to whoever arrives on the site, never from one of its pages to the next (the referrer,
// which the pages send to their own origin only). Closing it closes it.
import { iconSvg } from './icons.js';

/** The words of the offer, each in its own language (lang-offer.test.mjs holds the list to the site's). */
export const TEXTS = {
  en: { question: 'View this page in English?', yes: 'Yes, in English', no: 'No, thanks', close: 'Close' },
  fr: { question: 'Voir cette page en français ?', yes: 'Oui, en français', no: 'Non, merci', close: 'Fermer' },
  es: { question: '¿Ver esta página en español?', yes: 'Sí, en español', no: 'No, gracias', close: 'Cerrar' },
  pt: { question: 'Ver esta página em português?', yes: 'Sim, em português', no: 'Não, obrigado', close: 'Fechar' },
  de: { question: 'Diese Seite auf Deutsch ansehen?', yes: 'Ja, auf Deutsch', no: 'Nein, danke', close: 'Schließen' },
  it: { question: 'Vuoi vedere questa pagina in italiano?', yes: 'Sì, in italiano', no: 'No, grazie', close: 'Chiudi' },
  ru: { question: 'Показать эту страницу на русском?', yes: 'Да, на русском', no: 'Нет, спасибо', close: 'Закрыть' },
  tr: { question: 'Bu sayfayı Türkçe görmek ister misiniz?', yes: 'Evet, Türkçe', no: 'Hayır, teşekkürler', close: 'Kapat' },
  id: { question: 'Lihat halaman ini dalam bahasa Indonesia?', yes: 'Ya, bahasa Indonesia', no: 'Tidak, terima kasih', close: 'Tutup' },
  vi: { question: 'Xem trang này bằng tiếng Việt?', yes: 'Có, tiếng Việt', no: 'Không, cảm ơn', close: 'Đóng' },
  ja: { question: 'このページを日本語で表示しますか？', yes: 'はい、日本語で', no: 'いいえ、結構です', close: '閉じる' },
  ko: { question: '이 페이지를 한국어로 보시겠어요?', yes: '네, 한국어로', no: '아니요, 괜찮습니다', close: '닫기' },
  zh: { question: '要用中文查看此页面吗？', yes: '好的，用中文', no: '不用了，谢谢', close: '关闭' },
  ar: { question: 'هل تريد عرض هذه الصفحة بالعربية؟', yes: 'نعم، بالعربية', no: 'لا، شكرًا', close: 'إغلاق' },
  he: { question: 'להציג את הדף הזה בעברית?', yes: 'כן, בעברית', no: 'לא, תודה', close: 'סגירה' },
  hi: { question: 'यह पेज हिन्दी में देखें?', yes: 'हाँ, हिन्दी में', no: 'नहीं, धन्यवाद', close: 'बंद करें' },
};
const RIGHT_TO_LEFT = ['ar', 'he'];
/** Codes browsers still send for languages renamed since. */
const LEGACY = { iw: 'he', in: 'id' };

/** `fr-CA` gives `fr`, `zh-Hant-TW` gives `zh`, `iw` gives `he`; anything unreadable gives ''. */
export function primaryLanguage(tag) {
  if (typeof tag !== 'string') return '';
  const primary = tag.trim().toLowerCase().split(/[-_]/)[0] ?? '';
  return /^[a-z]{2,3}$/.test(primary) ? LEGACY[primary] ?? primary : '';
}

/**
 * The language to offer, or null. The browser lists its languages by preference: the first one the site serves
 * decides, and if it is the page's own there is nothing to offer. A visitor who comes from a page of the site
 * (`referrer` of this `origin`) has been offered it on the way in, or has chosen: nothing again.
 */
export function offeredLanguage(browserLanguages, pageLang, referrer = '', origin = '') {
  if (referrer && (referrer === origin || referrer.startsWith(`${origin}/`))) return null;
  for (const tag of browserLanguages ?? []) {
    const lang = primaryLanguage(tag);
    if (Object.hasOwn(TEXTS, lang)) return lang === pageLang ? null : lang;
  }
  return null;
}

/** Draws the offer of `lang`, its Yes leading to `href`. */
export function drawOffer(doc, lang, href) {
  const text = TEXTS[lang];
  const make = (tag, attributes, content) => {
    const node = doc.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    if (content !== undefined) node.textContent = content;
    return node;
  };
  const card = make('aside', { class: 'lang-offer', lang, dir: RIGHT_TO_LEFT.includes(lang) ? 'rtl' : 'ltr', 'aria-labelledby': 'lang-offer-question' });
  const close = make('button', { type: 'button', class: 'lang-offer-close', 'aria-label': text.close });
  close.innerHTML = iconSvg('x', 18);
  const yes = make('a', { class: 'lang-offer-yes', href, hreflang: lang }, text.yes);
  const no = make('button', { type: 'button', class: 'lang-offer-no' }, text.no);
  const answers = make('div', { class: 'lang-offer-answers' });
  answers.append(yes, no);
  card.append(make('p', { id: 'lang-offer-question' }, text.question), answers, close);
  for (const button of [close, no]) button.addEventListener('click', () => card.remove());
  doc.body.append(card);
  return card;
}

if (typeof document !== 'undefined') {
  const languages = navigator.languages?.length ? navigator.languages : [navigator.language];
  const lang = offeredLanguage(languages, document.documentElement.lang, document.referrer, location.origin);
  // The page's own language menu knows where this page is in each language.
  const link = lang && document.querySelector(`.langs a[hreflang="${lang}"]`);
  if (link) drawOffer(document, lang, link.getAttribute('href') + location.hash);
}
