//! Detection of secrets given where public data is expected, so that they are
//! refused before any parsing and never repeated.
//!
//! Recognized by their form:
//!
//! * private key material: an extended private key (BIP 32 and SLIP-132
//!   versions), a WIF private key, a Casascius mini private key, or a BIP 38
//!   encrypted private key (`6P...`); an extended private key or a BIP 38 key
//!   written in pieces across white space (cut by a line break, as a wrapped
//!   line leaves it) is one too, when its pieces joined are a key whose
//!   checksum holds;
//! * a recovery phrase: 12 or more words in a row, whatever separates them
//!   (spaces, commas, line breaks, numbering, brackets). A word is a run of
//!   letters, in any script: 3 to 12 letters of a script with case (Latin,
//!   Greek, Cyrillic), written in lowercase, in capitals or with a capital
//!   first letter; 1 to 12 letters of a script without case (Japanese kana,
//!   Korean Hangul); and every Han character alone (the two Chinese lists),
//!   spaces between them or not. Accents count whether composed or decomposed
//!   (NFC or NFKD). Every word of the ten BIP 39 lists, and of the list of
//!   Electrum's seeds before 2.0, has that form. A run of letters and digits
//!   together (an address, a key, a hash) is no word and breaks the sequence,
//!   so that no address, descriptor or extended key holds twelve words; the
//!   end of a JSON member's name (`":`) breaks it too, so that the members of
//!   a wallet export never add up to twelve; a run of digits alone (numbering)
//!   is passed over. In a file read line by line, a phrase written across its
//!   lines (one word per line, numbered or not, or a few per line) is one too:
//!   [`lines_hold_recovery_phrase`];
//! * where an address or an extended key is expected, 64 hexadecimal digits,
//!   with or without `0x`: the form of a private key written in hexadecimal
//!   ([`is_hex_key`], [`HEX_KEY_REFUSAL`]). Inside a descriptor the same
//!   digits are an x-only public key (`tr()`, `rawtr()`), so [`find_secret`]
//!   does not name them.
//!
//! Error messages elsewhere in this crate are fixed texts: no parser's own
//! message is shown, since it may quote the input.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::PrivateKey;

use crate::xpub::EXTENDED_KEY_BYTES;

/// Version prefixes of BIP 32 and SLIP-132 extended private keys.
const XPRV_PREFIXES: [&str; 10] = ["xprv", "tprv", "yprv", "zprv", "uprv", "vprv", "Yprv", "Zprv", "Uprv", "Vprv"];

/// Fewest words in a row that count as a recovery phrase (BIP 39 phrases have
/// 12 to 24 words).
pub const PHRASE_WORDS: usize = 12;

/// Most letters a word has: the longest words of Electrum's seeds before 2.0
/// have 12; the BIP 39 lists have at most 9 (Italian), and 11 once decomposed
/// (Korean in NFKD).
const MOST_LETTERS: usize = 12;

/// Fewest letters a word of a script with case has: the BIP 39 lists and
/// Electrum's old list have no shorter word.
const FEWEST_CASED_LETTERS: usize = 3;

/// The refusal of 64 hexadecimal digits where an address or an extended key
/// is expected ([`is_hex_key`]): a fixed text, like [`Secret::refusal`].
pub const HEX_KEY_REFUSAL: &str =
    "holds 64 hexadecimal digits, the form of a private key written in hexadecimal; only \
                                   public data are accepted, nothing was parsed, and the text is not repeated here";

/// A secret found in an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Secret {
    /// An extended private key, a WIF private key or a mini private key.
    PrivateKey,
    /// What looks like a recovery phrase.
    RecoveryPhrase,
}

impl Secret {
    /// A fixed description, to complete an error message.
    pub fn refusal(self) -> &'static str {
        match self {
            Secret::PrivateKey => {
                "contains private key material; only public data are accepted, nothing was parsed, and the text is \
                 not repeated here"
            }
            Secret::RecoveryPhrase => {
                "looks like a recovery phrase (12 or more words); only public data are accepted, nothing was parsed, \
                 and the text is not repeated here"
            }
        }
    }
}

fn is_base58(character: char) -> bool {
    character.is_ascii_alphanumeric() && !matches!(character, '0' | 'O' | 'I' | 'l')
}

/// Whether `token` is a Casascius mini private key: `S` and 21, 25 or 29 more
/// base58 characters, whose SHA-256 with `?` appended starts with a zero byte
/// (the format's own check).
fn is_mini_key(token: &str) -> bool {
    matches!(token.len(), 22 | 26 | 30)
        && token.starts_with('S')
        && token.chars().all(is_base58)
        && sha256::Hash::hash(format!("{token}?").as_bytes()).to_byte_array()[0] == 0
}

/// Fewest base58 characters an extended private key is looked for in: its 78 bytes and checksum
/// take 111, and a shorter run is no key.
const SHORTEST_EXTENDED_KEY_CHARS: usize = 100;

/// Base58 characters of a WIF private key: 51 for an uncompressed key, 52 for a compressed one.
const WIF_CHARS: core::ops::RangeInclusive<usize> = 51..=52;

/// Whether `text` contains an extended private key, a WIF private key, a
/// mini private key or a BIP 38 encrypted private key.
///
/// The check looks at every run of base58 characters: a run that starts with
/// an extended private key prefix, or that decodes as a WIF private key, is
/// private key material. A mini key is looked for in the runs of letters and
/// digits that stand apart (base64's `+`, `/` and `=` do not set them apart,
/// so that a signature or an address is never cut into one). A BIP 38 key,
/// and an extended private key written in pieces across white space, are
/// found by [`holds_key_in_pieces`].
pub fn contains_private_key(text: &str) -> bool {
    let is_extended_private_key = |token: &str| {
        token.len() >= SHORTEST_EXTENDED_KEY_CHARS && XPRV_PREFIXES.iter().any(|prefix| token.starts_with(prefix))
    };
    let is_wif = |token: &str| WIF_CHARS.contains(&token.len()) && PrivateKey::from_wif(token).is_ok();
    let base58_runs_hold_a_key = text
        .split(|character: char| !is_base58(character))
        .any(|token| is_extended_private_key(token) || is_wif(token));
    let stands_apart = |character: char| !(character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '='));
    base58_runs_hold_a_key || text.split(stands_apart).any(is_mini_key) || holds_key_in_pieces(text)
}

/// Characters of an extended key in base58check: 78 bytes and a checksum of
/// 4, for every version of [`XPRV_PREFIXES`].
const EXTENDED_KEY_CHARS: usize = 111;

/// Characters of a BIP 38 encrypted private key in base58check: 39 bytes and
/// a checksum of 4, always starting `6P`.
const BIP38_CHARS: usize = 58;

/// The length in base58 characters of the key `start` begins, if it begins
/// one: a BIP 38 key (`6P`) or an extended private key.
fn key_chars(start: &str) -> Option<usize> {
    if start.starts_with(BIP38_START) {
        Some(BIP38_CHARS)
    } else if XPRV_PREFIXES.iter().any(|prefix| start.starts_with(prefix)) {
        Some(EXTENDED_KEY_CHARS)
    } else {
        None
    }
}

/// Whether more characters after `start` may still begin a key ([`key_chars`]).
fn may_begin_key(start: &str) -> bool {
    BIP38_START.starts_with(start) || XPRV_PREFIXES.iter().any(|prefix| prefix.starts_with(start))
}

/// The text every BIP 38 encrypted private key starts with.
const BIP38_START: &str = "6P";

/// Bytes of a BIP 38 encrypted private key once decoded, its checksum aside.
const BIP38_BYTES: usize = 39;

/// The first byte of every BIP 38 key.
const BIP38_PREFIX: u8 = 0x01;

/// The second byte of a BIP 38 key: 0x42 when it is not made by EC multiplication, 0x43 when it is.
const BIP38_KINDS: [u8; 2] = [0x42, 0x43];

/// Whether `candidate` is, in base58check, a key of its prefix whose checksum
/// holds: a BIP 38 key or an extended key.
fn is_key_text(candidate: &str) -> bool {
    let Ok(payload) = bitcoin::base58::decode_check(candidate) else {
        return false;
    };
    if !candidate.starts_with(BIP38_START) {
        return payload.len() == EXTENDED_KEY_BYTES;
    }
    match payload.as_slice() {
        [prefix, kind, ..] => payload.len() == BIP38_BYTES && *prefix == BIP38_PREFIX && BIP38_KINDS.contains(kind),
        _ => false,
    }
}

/// Whether a key begins at byte `start` of `text`, where a run of base58
/// characters begins: its characters are read on across white space, so that
/// a key cut by a line break or a space, its pieces joined, is found.
fn key_at(text: &str, start: usize) -> bool {
    let mut key = String::new();
    let mut length = None;
    for character in text[start..].chars() {
        if is_base58(character) {
            key.push(character);
            if length.is_none() {
                if !may_begin_key(&key) {
                    return false;
                }
                length = key_chars(&key);
            }
            if length == Some(key.len()) {
                return is_key_text(&key);
            }
        } else if !character.is_whitespace() {
            return false;
        }
    }
    false
}

/// Whether `text` holds a BIP 38 encrypted private key, or an extended private
/// key or a BIP 38 key written in pieces across white space (a key wrapped at
/// a line's end, or pasted in parts): from the start of each run of base58
/// characters, the runs that follow it past white space only are joined, and
/// their first 58 or 111 characters, when they start with `6P` or with the
/// prefix of an extended private key, must be such a key in base58check whose
/// checksum holds. The checksum keeps every address, descriptor and extended
/// public key out: none is named.
pub fn holds_key_in_pieces(text: &str) -> bool {
    let mut after_base58 = false;
    for (at, character) in text.char_indices() {
        let base58 = is_base58(character);
        if base58 && !after_base58 && key_at(text, at) {
            return true;
        }
        after_base58 = base58;
    }
    false
}

/// Whether a path holds, in one of its components (a folder's or the file's
/// name), private key material or what looks like a recovery phrase
/// ([`find_secret`]): such a text was typed where a path is expected, and the
/// kit's programs make no file or folder of it. Each component is read alone,
/// so that a deep path of plain words is no phrase.
pub fn path_holds_secret(path: &std::path::Path) -> bool {
    path.components().any(|component| match component {
        std::path::Component::Normal(name) => find_secret(&name.to_string_lossy()).is_some(),
        _ => false,
    })
}

/// Hexadecimal digits of a private key (32 bytes).
const PRIVATE_KEY_HEX_DIGITS: usize = 64;

/// Whether `text`, white space around it aside, is 64 hexadecimal digits,
/// with or without `0x`: the form of a private key written in hexadecimal.
/// The parsers refuse it where an address or an extended key is expected,
/// with [`HEX_KEY_REFUSAL`]; [`find_secret`] does not name it, since inside a
/// descriptor the same digits are an x-only public key.
pub fn is_hex_key(text: &str) -> bool {
    let trimmed = text.trim();
    let digits = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    digits.len() == PRIVATE_KEY_HEX_DIGITS && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `character` is a combining mark of a decomposed (NFKD) word: the combining
/// diacritical marks (the accents of the French and Spanish lists) and the
/// voiced sound marks of kana (Japanese). A mark belongs to the letter before
/// it and is not counted as a letter.
fn is_mark(character: char) -> bool {
    matches!(
        character,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
            | '\u{3099}'..='\u{309A}'
    )
}

/// Whether `character` is a Han character (CJK unified and compatibility ideographs):
/// each word of the two Chinese lists is one, and is a word alone.
fn is_han(character: char) -> bool {
    matches!(
        character,
        '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{20000}'..='\u{2FA1F}'
            | '\u{30000}'..='\u{323AF}'
    )
}

/// Whether `character` belongs to a token: a letter, a digit or a combining mark.
fn in_token(character: char) -> bool {
    character.is_alphanumeric() || is_mark(character)
}

/// What a text is cut into: its tokens, runs of letters, digits and marks (a
/// Han character always a token of its own), and the ends of JSON member
/// names. Everything else separates the tokens.
enum Piece<'a> {
    /// A token.
    Token(&'a str),
    /// A double quote then a colon (`":`, white space between them allowed):
    /// the end of a JSON member's name. It breaks the sequence, so that the
    /// names of the members of a wallet export (Bitcoin Core's
    /// `listdescriptors`: timestamp, active, internal, range, next) never add
    /// up to a phrase; the words of a phrase in one JSON string still do.
    MemberEnd,
}

struct Pieces<'a> {
    text: &'a str,
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        let mut quote = false;
        for (start, first) in self.text.char_indices() {
            if in_token(first) {
                let mut end = start + first.len_utf8();
                if !is_han(first) {
                    for character in self.text[end..].chars() {
                        if !in_token(character) || is_han(character) {
                            break;
                        }
                        end += character.len_utf8();
                    }
                }
                let token = &self.text[start..end];
                self.text = &self.text[end..];
                return Some(Piece::Token(token));
            }
            if first == ':' && quote {
                self.text = &self.text[start + 1..];
                return Some(Piece::MemberEnd);
            }
            quote = first == '"' || (quote && first.is_whitespace());
        }
        self.text = "";
        None
    }
}

/// What a piece is to a phrase.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Digits alone (numbering): passed over.
    Number,
    /// A word ([`is_phrase_word`]): counted.
    Word,
    /// Anything else: breaks the sequence.
    Other,
}

/// The kinds of the pieces of `text`, in order.
fn kinds(text: &str) -> impl Iterator<Item = Kind> + '_ {
    Pieces { text }.map(|piece| match piece {
        Piece::MemberEnd => Kind::Other,
        Piece::Token(token) if token.chars().all(char::is_numeric) => Kind::Number,
        Piece::Token(token) if is_phrase_word(token) => Kind::Word,
        Piece::Token(_) => Kind::Other,
    })
}

/// Whether `token` has the form of a word of a recovery phrase: letters only,
/// in any script, combining marks aside; 3 to 12 letters when the script has
/// case, all lowercase, all capitals, or a capital and then lowercase; 1 to 12
/// letters when it has none; one Han character alone.
pub fn is_phrase_word(token: &str) -> bool {
    let Some(first) = token.chars().next() else {
        return false;
    };
    if is_han(first) {
        return token.len() == first.len_utf8();
    }
    let (mut letters, mut lower, mut upper) = (0usize, 0usize, 0usize);
    for character in token.chars() {
        if is_mark(character) && letters > 0 {
            continue;
        }
        if !character.is_alphabetic() || is_han(character) {
            return false;
        }
        letters += 1;
        if character.is_lowercase() {
            lower += 1;
        } else if character.is_uppercase() {
            upper += 1;
        }
    }
    if lower + upper == 0 {
        return letters <= MOST_LETTERS;
    }
    (FEWEST_CASED_LETTERS..=MOST_LETTERS).contains(&letters)
        && (upper == 0 || lower == 0 || (upper == 1 && first.is_uppercase()))
}

/// Whether `text` contains what looks like a recovery phrase: [`PHRASE_WORDS`]
/// or more words ([`is_phrase_word`]) in a row. A run of letters of another
/// form (too short, too long, mixed case) or of letters and digits together
/// breaks the sequence, and so does the end of a JSON member's name (`":`);
/// digits alone are passed over; anything else that is not a letter or a
/// digit separates.
pub fn contains_recovery_phrase(text: &str) -> bool {
    let mut words = 0usize;
    for kind in kinds(text) {
        match kind {
            Kind::Number => {}
            Kind::Word => {
                words += 1;
                if words >= PHRASE_WORDS {
                    return true;
                }
            }
            Kind::Other => words = 0,
        }
    }
    false
}

/// Whether `lines` hold a recovery phrase written across them, as a phrase is
/// most often written down: one word per line, numbered or not, or a few
/// words per line. A line whose every token is a word ([`is_phrase_word`]) or
/// a number adds its words; a line with a token of another form, or with the
/// end of a JSON member's name, breaks the sequence; a line without a word
/// (blank, or a number alone) is passed over.
/// [`PHRASE_WORDS`] or more words on lines in a row are a phrase. Give the
/// lines without their comments: comments are prose.
///
/// No line of an address list or of a descriptor file passes: each holds a
/// token of another form (an address, a key or a hash mixes letters and
/// digits; a key's letters mix their case; a single letter is too short).
pub fn lines_hold_recovery_phrase<'a>(lines: impl IntoIterator<Item = &'a str>) -> bool {
    let mut words = 0usize;
    for line in lines {
        let mut on_line = 0usize;
        let mut broken = false;
        for kind in kinds(line) {
            match kind {
                Kind::Number => {}
                Kind::Word => on_line += 1,
                Kind::Other => {
                    broken = true;
                    break;
                }
            }
        }
        if broken {
            words = 0;
            continue;
        }
        words += on_line;
        if words >= PHRASE_WORDS {
            return true;
        }
    }
    false
}

/// The first kind of secret found in `text`, private key material first.
pub fn find_secret(text: &str) -> Option<Secret> {
    if contains_private_key(text) {
        Some(Secret::PrivateKey)
    } else if contains_recovery_phrase(text) {
        Some(Secret::RecoveryPhrase)
    } else {
        None
    }
}

/// Whether a list of separate arguments holds a secret: one argument that
/// does, or [`PHRASE_WORDS`] or more arguments in a row that are each one
/// phrase word (a phrase typed without quotes).
pub fn arguments_hold_secret<S: AsRef<str>>(arguments: &[S]) -> bool {
    let mut words = 0usize;
    for argument in arguments {
        let text = argument.as_ref();
        if find_secret(text).is_some() {
            return true;
        }
        if is_phrase_word(text) {
            words += 1;
            if words >= PHRASE_WORDS {
                return true;
            }
        } else {
            words = 0;
        }
    }
    false
}
