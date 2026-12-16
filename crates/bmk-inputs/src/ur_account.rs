//! Bitcoin accounts exported as a UR code, `ur:crypto-account` (BCR-2020-015), read into the
//! descriptors of their outputs, each with its origin. It is the form in which Locker Vault shows an
//! account to a watch-only wallet ("Bitcoin watch-only (Sparrow / Nunchuk)", on the account's page):
//! an animated code beside the account's two descriptors. NGRAVE's codes, `ur:detailed-account` and
//! `ur:portfolio` (NBCR-2023-002, the ones an NGRAVE ZERO shows), are read the same way, under the
//! same bounds: [`account_code_descriptors`].
//!
//! The text is the code's parts, one per line, as a QR reader gives them, in either case (blank lines
//! and lines that start with `#` aside): one part (`ur:crypto-account/...`), or parts of an animated
//! code, in any order: its pure parts (`ur:crypto-account/1-3/...` to `3-3`, the ones Locker Vault
//! shows in a loop) and the mixed parts of its fountain code (a number above the count, the ones a
//! Keystone shows once its pure parts went by). The pure parts, all given, are the message; else the
//! message is rebuilt from whatever parts suffice, pure or mixed, by the fountain decoder of
//! BCR-2020-005, as the wallets that read these codes do; parts that do not suffice are refused, with
//! what to give. Each part's CRC-32 and the message's length and CRC-32 are checked; the message is
//! read as deterministic CBOR (definite lengths, each number in its shortest form), its depth and its
//! items bounded, and every allocation is bounded before it is made.
//!
//! Each output (behind its tag 308, as BCR-2020-015 writes it, or without it, as Locker Vault's
//! encoder writes it) is one extended public key (`crypto-hdkey`, BCR-2020-007) under `wpkh`, `tr`,
//! `sh(wpkh)` or `pkh` (BCR-2020-010), with its origin: the master key's fingerprint (the one the
//! key's origin names, else the account's, as BCR-2020-015 resolves it) and the path to the account.
//! It is read as the account's receive and change chains (`/<0;1>/*`), as an extended public key with
//! its origin is ([`crate::xpub`]): the children path a key may name is the receive chain's (`0/*`),
//! the one Locker Vault and a Keystone write (the Keystone with the path's depth, a `uint8` of
//! BCR-2020-007), and any other is refused. A multisig cosigner's key (`cosigner`)
//! derives no script, as BCR-2020-015 says: it is passed over, and an account of such keys only is
//! refused. Any other output (multisig, a key alone, a script) is refused: the wallet's descriptor
//! says what it is. A private key is refused as a secret, and no error repeats anything of the code.

use bitcoin::bip32::{ChainCode, ChildNumber, Fingerprint, Xpub};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Network, NetworkKind};

use crate::descriptors::{parse_descriptor, ParsedDescriptor};
use crate::secrets::Secret;
use crate::InputError;

/// The UR types of the account codes read here: Blockchain Commons' account (BCR-2020-015) and
/// NGRAVE's account and portfolio (NBCR-2023-002).
const CRYPTO_ACCOUNT: &str = "crypto-account";
const DETAILED_ACCOUNT: &str = "detailed-account";
const PORTFOLIO: &str = "portfolio";
const CODE_TYPES: [&str; 3] = [CRYPTO_ACCOUNT, DETAILED_ACCOUNT, PORTFOLIO];

/// The 256 bytewords in their minimal form (BCR-2020-012: a word's first and last letters), the
/// word of byte 0x00 first.
const MINIMAL: &[u8; 512] = b"aeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmemomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyuoutueurvtvyvovlvevwvavdvswlwdwmwpwewywswtwnwzwfwkykynylyaytzszoztzczezm";

/// The most parts a code may have here: an account of a few keys takes one to three.
const MAX_PARTS: usize = 1_000;

/// The largest message a code may announce: an account of a few keys takes a few hundred bytes.
const MAX_MESSAGE: usize = 65_536;

/// What the mixed parts kept while a code is rebuilt may weigh at least: they weigh at most four
/// times the message they announce, and never less than this (1 MiB: the parts of [`MAX_PARTS`]
/// lines of small fragments all fit). A part past it is set aside, as a lost one, and the parts
/// after it make up for it.
const MIXED_FLOOR: usize = 1 << 20;

/// The most missing parts an error names.
const MISSING_PARTS_NAMED: usize = 10;

/// Bytes a part may carry beside its fragment: the CBOR of its number, count, length and checksum,
/// and the CRC-32 of its words, with room to spare.
const PART_OVERHEAD_BYTES: usize = 64;

/// Characters of minimal bytewords per byte (BCR-2020-012: two letters a byte).
const CHARS_PER_BYTE: usize = 2;

/// The most characters the words of one part are read with: a whole message and its overhead.
const MAX_PART_WORDS_CHARS: usize = CHARS_PER_BYTE * (MAX_MESSAGE + PART_OVERHEAD_BYTES);

/// The most CBOR items, and the deepest nesting, a message is read with.
const MAX_ITEMS: usize = 4_096;
const MAX_DEPTH: usize = 16;

/// The most outputs an account may list.
const MAX_OUTPUTS: usize = 32;

/// The CBOR tags this reader knows (BCR-2020-007, 010 and 015).
const TAG_ACCOUNT: u64 = 311;
const TAG_OUTPUT: u64 = 308;
const TAG_COSIGNER: u64 = 410;

/// The tags of an extended key and of what it holds: Blockchain Commons' first ones (BCR-2020-007,
/// in a `crypto-account`) or the ones of its current registry (`hdkey` 40303, `keypath` 40304,
/// `coin-info` 40305: BCR-2020-006), the same structures, in NGRAVE's codes.
#[derive(Clone, Copy)]
struct Tags {
    hdkey: u64,
    keypath: u64,
    coin_info: u64,
}

const V1: Tags = Tags { hdkey: 303, keypath: 304, coin_info: 305 };
const V2: Tags = Tags { hdkey: 40303, keypath: 40304, coin_info: 40305 };

/// The type of the account code `text` holds: its first line that is neither blank nor a comment
/// starts with `ur:crypto-account/`, `ur:detailed-account/` or `ur:portfolio/`, in either case.
fn code_type(text: &str) -> Option<&'static str> {
    let (_, line) = lines(text).next()?;
    CODE_TYPES.into_iter().find(|code| {
        let prefix = format!("ur:{code}/");
        line.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(&prefix))
    })
}

/// Whether `text` is the parts of a `ur:crypto-account` code: its first line that is neither blank
/// nor a comment starts with `ur:crypto-account/`, in either case.
pub fn is_crypto_account(text: &str) -> bool {
    code_type(text) == Some(CRYPTO_ACCOUNT)
}

/// Whether `text` is the parts of an account's code: a `ur:crypto-account` (BCR-2020-015), or one of
/// NGRAVE's, a `ur:detailed-account` or a `ur:portfolio` (NBCR-2023-002, as an NGRAVE ZERO shows its
/// accounts).
pub fn is_account_code(text: &str) -> bool {
    code_type(text).is_some()
}

/// The descriptors of the account a `ur:crypto-account` code carries, as text, one per output, in
/// the code's order: `wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)`. `network` is the one chosen: an
/// account of the other kind (the main network, or a test network) is refused with the one to choose.
pub fn crypto_account_descriptors(text: &str, network: Network, label: &str) -> Result<Vec<String>, InputError> {
    let message = message(text, CRYPTO_ACCOUNT, label)?;
    let account = Cbor::read(&message)
        .ok_or_else(|| InputError::new(label, "the code's content is not the CBOR of an account"))?;
    account_descriptors(&account, NetworkKind::from(network), label)
}

/// The descriptors of the accounts an account's code carries ([`is_account_code`]), as text, in the
/// code's order. A `crypto-account` is read as [`crypto_account_descriptors`] reads it. NGRAVE's
/// codes, as NBCR-2023-002 writes them:
///
/// * a `detailed-account`: its account is an output descriptor of one extended public key
///   (`#6.40308`, `wpkh(@0)`, `sh(wpkh(@0))`, `pkh(@0)` or `tr(@0)`), read as that descriptor, or an
///   extended public key alone (`#6.40303(hdkey)`), read as an extended public key with its origin is
///   ([`crate::xpub::parse_xpub`]): the script type the purpose of its origin names, else the four
///   single-key types; its token ids are passed over;
/// * a `portfolio`: the detailed accounts of its Bitcoin coins (coin identity: curve secp256k1,
///   SLIP-44 type 0, or 1 for the test networks), each key's master fingerprint the one its origin
///   names, else its coin's, else the one the portfolio's metadata gives as NBCR-2023-002's example
///   writes it; the coins of other blockchains are passed over, and a portfolio without a Bitcoin
///   account is refused.
///
/// Each key needs its origin and the master fingerprint (a signer finds its keys by them), and is
/// read on its receive and change chains, as a `crypto-account`'s.
pub fn account_code_descriptors(text: &str, network: Network, label: &str) -> Result<Vec<String>, InputError> {
    let code = code_type(text).ok_or_else(|| {
        InputError::new(
            label,
            "not the parts of an account's code (ur:crypto-account, ur:detailed-account or ur:portfolio)",
        )
    })?;
    let message = message(text, code, label)?;
    let item = Cbor::read(&message)
        .ok_or_else(|| InputError::new(label, "the code's content is not the CBOR of an account"))?;
    let kind = NetworkKind::from(network);
    match code {
        CRYPTO_ACCOUNT => account_descriptors(&item, kind, label),
        DETAILED_ACCOUNT => detailed_account(&item, None, None, kind, label),
        _ => portfolio(&item, kind, label),
    }
}

/// [`account_code_descriptors`], each descriptor read as [`parse_descriptor`] reads one.
pub fn parse_account_code(text: &str, network: Network, label: &str) -> Result<Vec<ParsedDescriptor>, InputError> {
    account_code_descriptors(text, network, label)?
        .iter()
        .enumerate()
        .map(|(position, text)| parse_descriptor(text, network, &format!("{label}, output {}", position + 1)))
        .collect()
}

/// [`crypto_account_descriptors`], each descriptor read as [`parse_descriptor`] reads one.
pub fn parse_crypto_account(text: &str, network: Network, label: &str) -> Result<Vec<ParsedDescriptor>, InputError> {
    crypto_account_descriptors(text, network, label)?
        .iter()
        .enumerate()
        .map(|(position, text)| parse_descriptor(text, network, &format!("{label}, output {}", position + 1)))
        .collect()
}

/// The lines of `text` that are not blank nor comments, trimmed, with their index.
fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

// ---- The code's parts (BCR-2020-005, BCR-2020-012) ------------------------------------------------

/// One part of a code, read.
enum Frame {
    /// The whole message, in a code of one part.
    Single(Vec<u8>),
    /// A part of an animated code.
    Part(Part),
}

/// A fountain part: `[number, count, message length, message CRC-32, fragment]`.
struct Part {
    number: usize,
    count: usize,
    length: usize,
    checksum: u32,
    data: Vec<u8>,
}

/// The message the parts of `text` carry, its length and CRC-32 checked.
fn message(text: &str, code: &str, label: &str) -> Result<Vec<u8>, InputError> {
    let mut single: Option<Vec<u8>> = None;
    let mut read = 0usize;
    // The shape every part of one animated code shares: count, length, CRC-32, fragment length.
    let mut shape: Option<(usize, usize, u32, usize)> = None;
    let mut fragments: Vec<Option<Vec<u8>>> = Vec::new();
    // Every part also goes to the fountain decoder, which rebuilds the message when the pure parts
    // are not all given.
    let mut fountain: Option<Fountain> = None;
    let mut mixed = 0usize;
    for (line_index, line) in lines(text) {
        let at = |message: &str| InputError::new(format!("{label}, line {}", line_index + 1), message);
        read += 1;
        if read > MAX_PARTS {
            return Err(InputError::new(label, "more than 1,000 parts: not the code of an account"));
        }
        match frame(line, code).map_err(|message| at(&message))? {
            Frame::Single(bytes) => {
                if single.is_some() || shape.is_some() {
                    return Err(at("a code of one part given with other parts: give one code"));
                }
                single = Some(bytes);
            }
            Frame::Part(part) => {
                if single.is_some() {
                    return Err(at("a code of one part given with other parts: give one code"));
                }
                let this = (part.count, part.length, part.checksum, part.data.len());
                match shape {
                    None => {
                        shape = Some(this);
                        fragments = vec![None; part.count];
                    }
                    Some(known) if known != this => return Err(at("a part of another code than the parts before it")),
                    Some(_) => {}
                }
                fountain.get_or_insert_with(|| Fountain::new(part.count, part.length, part.checksum)).receive(&part);
                // A pure part fills its fragment; a mixed one (a number above the count) is the fountain's.
                match part.number.checked_sub(1).and_then(|fragment_index| fragments.get_mut(fragment_index)) {
                    Some(slot) => match slot {
                        None => *slot = Some(part.data),
                        Some(known) if *known == part.data => {}
                        Some(_) => return Err(at("a part given twice with two different contents")),
                    },
                    None => mixed += 1,
                }
            }
        }
    }
    if let Some(bytes) = single {
        return Ok(bytes);
    }
    let Some((count, length, checksum, _)) = shape else {
        return Err(InputError::new(label, format!("no part of a ur:{code} code")));
    };
    let missing: Vec<String> = fragments
        .iter()
        .enumerate()
        .filter(|(_, fragment)| fragment.is_none())
        .map(|(fragment_index, _)| (fragment_index + 1).to_string())
        .take(MISSING_PARTS_NAMED)
        .collect();
    let fragments = match fountain {
        // The pure parts, all given, are the message, whatever the mixed parts say.
        _ if missing.is_empty() => fragments,
        Some(fountain) if fountain.complete() => fountain.fragments,
        _ if mixed == 0 => {
            return Err(InputError::new(
                label,
                format!("part {} of {count} missing: give every part the code shows, one per line", missing.join(", ")),
            ))
        }
        Some(fountain) => {
            return Err(InputError::new(
                label,
                format!(
                    "the parts given rebuild {} of the code's {count} fragments, not the whole message: let the \
                     animated code run and give more of its parts, one per line",
                    fountain.known
                ),
            ))
        }
        None => return Err(InputError::new(label, format!("no part of a ur:{code} code"))),
    };
    let mut message: Vec<u8> = fragments.into_iter().flatten().flatten().collect();
    if message.get(length..).is_some_and(|padding| padding.iter().any(|&byte| byte != 0)) {
        return Err(InputError::new(label, "the parts do not add up to the message they announce"));
    }
    message.truncate(length);
    if crc32(&message) != checksum {
        return Err(InputError::new(label, "the parts do not add up to the message they announce"));
    }
    Ok(message)
}

/// One part, read: its words and their CRC-32, then, for a part of an animated code, its number
/// held to the one its content gives.
fn frame(line: &str, code: &str) -> Result<Frame, String> {
    let lower = line.to_ascii_lowercase();
    let rest = lower.strip_prefix(&format!("ur:{code}/")).ok_or_else(|| format!("not a part of a ur:{code} code"))?;
    let (number, body) = match rest.split_once('/') {
        Some((number, body)) => (Some(number), body),
        None => (None, rest),
    };
    if body.len() > MAX_PART_WORDS_CHARS {
        return Err("a part longer than the code of an account".to_string());
    }
    let bytes = bytewords(body).ok_or("a part whose words or checksum do not read: copy it again")?;
    let Some(number) = number else { return Ok(Frame::Single(bytes)) };
    let (number, count) = number.split_once('-').ok_or("a part whose number is not N-M")?;
    let (Some(number), Some(count)) = (decimal(number), decimal(count)) else {
        return Err("a part whose number is not N-M".to_string());
    };
    let part = fountain_part(&bytes)?;
    if (part.number, part.count) != (number, count) {
        return Err("a part whose number is not the one its content gives".to_string());
    }
    Ok(Frame::Part(part))
}

/// The most digits a part's number is read with: more than any count within [`MAX_PARTS`] needs.
const MAX_PART_NUMBER_DIGITS: usize = 9;

/// A number written in decimal digits only, as an encoder writes a part's number.
fn decimal(digits: &str) -> Option<usize> {
    if digits.is_empty() || digits.len() > MAX_PART_NUMBER_DIGITS || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The bytes of minimal bytewords, their last four (a CRC-32 of the others, big-endian) checked
/// and taken off.
fn bytewords(body: &str) -> Option<Vec<u8>> {
    let letters = body.as_bytes();
    if !letters.len().is_multiple_of(2) || letters.len() < 10 {
        return None;
    }
    let mut bytes = letters.chunks_exact(CHARS_PER_BYTE).map(word_byte).collect::<Option<Vec<u8>>>()?;
    let sum = bytes.split_off(bytes.len() - 4);
    (crc32(&bytes).to_be_bytes()[..] == sum[..]).then_some(bytes)
}

/// The byte a minimal byteword stands for.
fn word_byte(pair: &[u8]) -> Option<u8> {
    MINIMAL.chunks_exact(CHARS_PER_BYTE).position(|word| word == pair).and_then(|byte| u8::try_from(byte).ok())
}

/// CRC-32 (ISO-HDLC, the one of BCR-2020-005 and BCR-2020-012).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// A fountain part, held to what an encoder writes: a number and a count from 1, a count and a
/// message within the bounds, and a fragment that splits the message as BCR-2020-005 does (`count`
/// fragments of `ceil(length / count)` bytes, the last one padded with zeros).
fn fountain_part(bytes: &[u8]) -> Result<Part, &'static str> {
    const BAD: &str = "a part whose content is not a part of an animated code";
    let Some(Cbor::Array(items)) = Cbor::read(bytes) else { return Err(BAD) };
    let [Cbor::Uint(number), Cbor::Uint(count), Cbor::Uint(length), Cbor::Uint(checksum), Cbor::Bytes(data)] =
        items.as_slice()
    else {
        return Err(BAD);
    };
    let small = |value: u64| usize::try_from(value).ok().filter(|converted| *converted > 0);
    let (Some(number), Some(count), Some(length)) = (small(*number), small(*count), small(*length)) else {
        return Err(BAD);
    };
    let checksum = u32::try_from(*checksum).map_err(|_| BAD)?;
    if count > MAX_PARTS {
        return Err("a code that announces more than 1,000 parts");
    }
    if length > MAX_MESSAGE {
        return Err("a code that announces a message larger than an account's");
    }
    if data.len() != length.div_ceil(count) {
        return Err("a part whose fragment does not split the message it announces");
    }
    Ok(Part { number, count, length, checksum, data: data.clone() })
}

// ---- The fountain code (BCR-2020-005) ----------------------------------------------------------------

/// The generator a mixed part's fragments are drawn with: Xoshiro256** seeded with the SHA-256 of the
/// part's number and the message's CRC-32, both big-endian, the digest read as four big-endian words
/// (BCR-2020-005, as the `ur` crate 0.5.2 writes it in `xoshiro.rs`).
struct Xoshiro256([u64; 4]);

impl Xoshiro256 {
    fn new(number: u32, checksum: u32) -> Self {
        let mut seed = [0u8; 8];
        seed[..4].copy_from_slice(&number.to_be_bytes());
        seed[4..].copy_from_slice(&checksum.to_be_bytes());
        let digest = sha256::Hash::hash(&seed).to_byte_array();
        let mut state = [0u64; 4];
        // The 32 bytes of the digest are the four 8-byte words of the state, none left over.
        let (words, _) = digest.as_chunks::<8>();
        for (word, bytes) in state.iter_mut().zip(words) {
            *word = u64::from_be_bytes(*bytes);
        }
        Xoshiro256(state)
    }

    fn next(&mut self) -> u64 {
        // Xoshiro256** as its authors write it (Blackman and Vigna), state words s[0] to s[3].
        let state = &mut self.0;
        let result = state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let shifted = state[1] << 17;
        state[2] ^= state[0];
        state[3] ^= state[1];
        state[1] ^= state[2];
        state[0] ^= state[3];
        state[2] ^= shifted;
        state[3] = state[3].rotate_left(45);
        result
    }

    /// A number in [0, 1): the top 53 bits of the next word.
    fn next_double(&mut self) -> f64 {
        const SCALE: f64 = 1.0 / ((1_u64 << 53) as f64);
        ((self.next() >> 11) as f64) * SCALE
    }

    /// A whole number from `low` to `high`, both included.
    fn next_int(&mut self, low: usize, high: usize) -> usize {
        (self.next_double() * ((high - low + 1) as f64)) as usize + low
    }
}

/// How many fragments a mixed part combines, from 1 to the count, drawn with the weights 1, 1/2, ...,
/// 1/count by the alias method (BCR-2020-005; the `ur` crate's `sampler.rs`): one table per code.
struct Degrees {
    probabilities: Vec<f64>,
    aliases: Vec<usize>,
}

impl Degrees {
    fn new(count: usize) -> Self {
        let mut weights: Vec<f64> = (1..=count).map(|degree| 1.0 / degree as f64).collect();
        let summed = weights.iter().sum::<f64>();
        for weight in &mut weights {
            *weight *= count as f64 / summed;
        }
        let (mut small, mut large): (Vec<usize>, Vec<usize>) =
            (1..=count).map(|from_end| count - from_end).partition(|&degree| weights[degree] < 1.0);
        let mut probabilities = vec![0.0; count];
        let mut aliases = vec![0; count];
        while let (Some(lesser), Some(greater)) = (small.last().copied(), large.last().copied()) {
            small.pop();
            large.pop();
            probabilities[lesser] = weights[lesser];
            aliases[lesser] = greater;
            weights[greater] += weights[lesser] - 1.0;
            if weights[greater] < 1.0 {
                small.push(greater);
            } else {
                large.push(greater);
            }
        }
        while let Some(greater) = large.pop() {
            probabilities[greater] = 1.0;
        }
        while let Some(lesser) = small.pop() {
            probabilities[lesser] = 1.0;
        }
        Degrees { probabilities, aliases }
    }

    fn next(&self, rng: &mut Xoshiro256) -> usize {
        // Vose's alias method, as the reference encoder draws it: one draw picks a column, the next
        // picks between the column and its alias.
        let column_draw = rng.next_double();
        let alias_draw = rng.next_double();
        let column = (self.probabilities.len() as f64 * column_draw) as usize;
        let chosen = if alias_draw < self.probabilities[column] { column } else { self.aliases[column] };
        1 + chosen
    }
}

/// The fragments (from 0) part `number` of a code of `count` fragments combines: its own for a pure
/// part (a number up to the count), else as many as its degree, the first ones of the fragments
/// shuffled by the same generator.
fn combined(number: u32, count: usize, checksum: u32, degrees: &Degrees) -> Vec<usize> {
    let number_index = number as usize;
    if number_index <= count {
        return vec![number_index - 1];
    }
    let mut rng = Xoshiro256::new(number, checksum);
    let degree = degrees.next(&mut rng);
    let mut left: Vec<usize> = (0..count).collect();
    let mut chosen = Vec::with_capacity(degree);
    while chosen.len() < degree {
        let index = rng.next_int(0, left.len() - 1);
        chosen.push(left.remove(index));
    }
    chosen
}

/// A set of fragments, one bit each.
type Fragments = Vec<u64>;

/// Fragments one word of a [`Fragments`] set holds.
const FRAGMENTS_PER_WORD: usize = 64;

/// An empty set for a code of `count` fragments.
fn no_fragments(count: usize) -> Fragments {
    vec![0; count.div_ceil(FRAGMENTS_PER_WORD)]
}

/// The word of a set that holds fragment `fragment_index`, and its bit in it.
fn bit_of(fragment_index: usize) -> (usize, u64) {
    let word = fragment_index / FRAGMENTS_PER_WORD;
    let bit = 1 << (fragment_index % FRAGMENTS_PER_WORD);
    (word, bit)
}

fn holds(set: &Fragments, fragment_index: usize) -> bool {
    let (word, bit) = bit_of(fragment_index);
    set[word] & bit != 0
}

fn insert(set: &mut Fragments, fragment_index: usize) {
    let (word, bit) = bit_of(fragment_index);
    set[word] |= bit;
}

fn remove(set: &mut Fragments, fragment_index: usize) {
    let (word, bit) = bit_of(fragment_index);
    set[word] &= !bit;
}

/// How many fragments a set holds.
fn size(set: &Fragments) -> u32 {
    set.iter().map(|word| word.count_ones()).sum()
}

/// Whether `part` is a part of `whole` and not the whole of it.
fn strictly_within(part: &Fragments, whole: &Fragments) -> bool {
    part != whole && part.iter().zip(whole).all(|(part_word, whole_word)| part_word & !whole_word == 0)
}

fn without(set: &mut Fragments, other: &Fragments) {
    for (word, other_word) in set.iter_mut().zip(other) {
        *word &= !other_word;
    }
}

fn xor_into(data: &mut [u8], other: &[u8]) {
    for (byte, other_byte) in data.iter_mut().zip(other) {
        *byte ^= other_byte;
    }
}

/// Bytes of one word of a [`Fragments`] set.
const WORD_BYTES: usize = 8;

/// Bytes counted for the entry of one mixed part kept, beside its data and its set: the two vectors'
/// headers and the room the list gives them, rounded up.
const ENTRY_BYTES: usize = 64;

/// What the mixed parts kept may weigh, as a multiple of the message they announce.
const MIXED_ROOM_PER_MESSAGE: usize = 4;

/// What a mixed part kept weighs: its data, its set and its entry.
fn weight(set: &Fragments, data: &[u8]) -> usize {
    data.len() + WORD_BYTES * set.len() + ENTRY_BYTES
}

/// The fountain decoder of BCR-2020-005, as the readers of UR codes run it: a pure part gives its
/// fragment; a mixed part is reduced by the fragments known and by the mixed parts kept that it
/// holds, and reduces in turn the mixed parts kept that hold it, until fragments come out. What it
/// keeps of the mixed parts weighs at most four times the message they announce ([`MIXED_FLOOR`] at
/// least); a part past it is set aside as a lost one. Every part has passed [`fountain_part`] first:
/// a count, a message and a fragment within the bounds.
struct Fountain {
    count: usize,
    length: usize,
    checksum: u32,
    degrees: Option<Degrees>,
    fragments: Vec<Option<Vec<u8>>>,
    known: usize,
    mixed: Vec<(Fragments, Vec<u8>)>,
    held: usize,
}

impl Fountain {
    fn new(count: usize, length: usize, checksum: u32) -> Self {
        Fountain {
            count,
            length,
            checksum,
            degrees: None,
            fragments: vec![None; count],
            known: 0,
            mixed: Vec::new(),
            held: 0,
        }
    }

    fn complete(&self) -> bool {
        self.known == self.count
    }

    fn receive(&mut self, part: &Part) {
        let Ok(number) = u32::try_from(part.number) else { return };
        if self.complete() {
            return;
        }
        let count = self.count;
        let degrees = self.degrees.get_or_insert_with(|| Degrees::new(count));
        let mut set = no_fragments(count);
        for fragment_index in combined(number, count, self.checksum, degrees) {
            insert(&mut set, fragment_index);
        }
        self.add(set, part.data.clone());
    }

    /// Takes a part and every part it frees in turn, until none is left or the code is complete.
    fn add(&mut self, set: Fragments, data: Vec<u8>) {
        let mut queue = vec![(set, data)];
        while let Some((set, data)) = queue.pop() {
            if self.complete() {
                return;
            }
            let (set, data) = self.reduce(set, data);
            if size(&set) == 1 {
                self.learn_fragment(&set, data, &mut queue);
            } else if size(&set) > 1 {
                self.keep_mixed(set, data, &mut queue);
            }
        }
    }

    /// A part without the fragments known and without the mixed parts kept that it holds.
    fn reduce(&self, mut set: Fragments, mut data: Vec<u8>) -> (Fragments, Vec<u8>) {
        for (fragment_index, fragment) in self.fragments.iter().enumerate() {
            let Some(fragment) = fragment else { continue };
            if holds(&set, fragment_index) {
                xor_into(&mut data, fragment);
                remove(&mut set, fragment_index);
            }
        }
        for (kept, kept_data) in &self.mixed {
            if strictly_within(kept, &set) {
                xor_into(&mut data, kept_data);
                without(&mut set, kept);
            }
        }
        (set, data)
    }

    /// A part reduced to one fragment: that fragment is known, and the mixed parts kept that hold it
    /// go back through the queue, to be reduced.
    fn learn_fragment(&mut self, set: &Fragments, data: Vec<u8>, queue: &mut Vec<(Fragments, Vec<u8>)>) {
        // A set of size one holds exactly one of the fragments below the count.
        let Some(fragment_index) = (0..self.count).find(|&candidate| holds(set, candidate)) else {
            return;
        };
        self.fragments[fragment_index] = Some(data);
        self.known += 1;
        for (kept, kept_data) in std::mem::take(&mut self.mixed) {
            if holds(&kept, fragment_index) {
                self.held -= weight(&kept, &kept_data);
                queue.push((kept, kept_data));
            } else {
                self.mixed.push((kept, kept_data));
            }
        }
    }

    /// A part still mixed after its reduction: the mixed parts kept that hold it are reduced by it, and
    /// it is kept, if it is new and there is room for it.
    fn keep_mixed(&mut self, set: Fragments, data: Vec<u8>, queue: &mut Vec<(Fragments, Vec<u8>)>) {
        let already_kept = self.mixed.iter().any(|(kept, _)| *kept == set);
        if already_kept {
            return;
        }
        for (mut kept, mut kept_data) in std::mem::take(&mut self.mixed) {
            if strictly_within(&set, &kept) {
                self.held -= weight(&kept, &kept_data);
                without(&mut kept, &set);
                xor_into(&mut kept_data, &data);
                queue.push((kept, kept_data));
            } else {
                self.mixed.push((kept, kept_data));
            }
        }
        let room = (MIXED_ROOM_PER_MESSAGE * self.length).max(MIXED_FLOOR);
        let kept_weight = weight(&set, &data);
        if self.held + kept_weight <= room {
            self.held += kept_weight;
            self.mixed.push((set, data));
        }
    }
}

// ---- CBOR (RFC 8949), as these codes write it ------------------------------------------------------

/// A CBOR item of the kinds an account's code holds: no negative integer, float or null.
enum Cbor {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Tag(u64, Box<Cbor>),
    Bool(bool),
}

impl Cbor {
    /// The one item `bytes` holds, with nothing after it; `None` for anything else.
    fn read(bytes: &[u8]) -> Option<Cbor> {
        let mut reader = CborReader { rest: bytes, items: 0 };
        let item = reader.item(0)?;
        reader.rest.is_empty().then_some(item)
    }
}

struct CborReader<'a> {
    rest: &'a [u8],
    items: usize,
}

impl<'a> CborReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.rest.len() < n {
            return None;
        }
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        Some(head)
    }

    /// The argument of an item's head, in its shortest form only (deterministic CBOR).
    fn argument(&mut self, info: u8) -> Option<u64> {
        let (value, least) = match info {
            0..=23 => return Some(u64::from(info)),
            24 => (u64::from(*self.take(1)?.first()?), 24),
            25 => (u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.take(8)?.try_into().ok()?), 0x1_0000_0000),
            _ => return None,
        };
        (value >= least).then_some(value)
    }

    /// A count of items, each of at least `bytes` bytes: never more than what is left to read.
    fn count(&self, argument: u64, bytes: usize) -> Option<usize> {
        let items = usize::try_from(argument).ok()?;
        (items.checked_mul(bytes)? <= self.rest.len()).then_some(items)
    }

    fn item(&mut self, depth: usize) -> Option<Cbor> {
        self.items += 1;
        if depth > MAX_DEPTH || self.items > MAX_ITEMS {
            return None;
        }
        let first = *self.take(1)?.first()?;
        let (major, info) = (first >> 5, first & 0x1f);
        if major == 7 {
            return match info {
                20 => Some(Cbor::Bool(false)),
                21 => Some(Cbor::Bool(true)),
                _ => None,
            };
        }
        let argument = self.argument(info)?;
        match major {
            0 => Some(Cbor::Uint(argument)),
            2 => Some(Cbor::Bytes(self.take(usize::try_from(argument).ok()?)?.to_vec())),
            3 => core::str::from_utf8(self.take(usize::try_from(argument).ok()?)?)
                .ok()
                .map(|text| Cbor::Text(text.to_string())),
            4 => {
                let items = self.count(argument, 1)?;
                (0..items).map(|_| self.item(depth + 1)).collect::<Option<Vec<_>>>().map(Cbor::Array)
            }
            5 => {
                let pairs = self.count(argument, 2)?;
                (0..pairs)
                    .map(|_| Some((self.item(depth + 1)?, self.item(depth + 1)?)))
                    .collect::<Option<Vec<_>>>()
                    .map(Cbor::Map)
            }
            6 => Some(Cbor::Tag(argument, Box::new(self.item(depth + 1)?))),
            _ => None,
        }
    }
}

/// The members of a map whose keys are unsigned integers, each key once; `None` for anything else.
fn members(item: &Cbor) -> Option<Vec<(u64, &Cbor)>> {
    let Cbor::Map(pairs) = item else { return None };
    let mut out: Vec<(u64, &Cbor)> = Vec::with_capacity(pairs.len());
    for (key, value) in pairs {
        let Cbor::Uint(key) = key else { return None };
        if out.iter().any(|(known, _)| known == key) {
            return None;
        }
        out.push((*key, value));
    }
    Some(out)
}

/// The value of `key` among `members`.
fn member<'a>(members: &[(u64, &'a Cbor)], key: u64) -> Option<&'a Cbor> {
    members.iter().find(|(member_key, _)| *member_key == key).map(|(_, value)| *value)
}

/// Whether every key of `members` is within `keys`.
fn only(members: &[(u64, &Cbor)], keys: core::ops::RangeInclusive<u64>) -> bool {
    members.iter().all(|(member_key, _)| keys.contains(member_key))
}

// ---- The account (BCR-2020-015) --------------------------------------------------------------------

/// The descriptor of each output of an account: `{1: master fingerprint, 2: [outputs]}`, untagged as a
/// UR carries it, or behind its tag.
fn account_descriptors(account: &Cbor, network: NetworkKind, label: &str) -> Result<Vec<String>, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let account = match account {
        Cbor::Tag(TAG_ACCOUNT, inner) => inner.as_ref(),
        other => other,
    };
    let fields = members(account).ok_or_else(|| refused("the code's content is not an account (crypto-account)"))?;
    if !only(&fields, 1..=2) {
        return Err(refused("the account carries a field this version of the kit does not read"));
    }
    let master = match member(&fields, 1) {
        Some(Cbor::Uint(fingerprint)) => {
            u32::try_from(*fingerprint).map_err(|_| refused("the account's master fingerprint is not 4 bytes"))?
        }
        _ => return Err(refused("the account names no master fingerprint")),
    };
    let Some(Cbor::Array(outputs)) = member(&fields, 2) else {
        return Err(refused("the account lists no output"));
    };
    if outputs.is_empty() || outputs.len() > MAX_OUTPUTS {
        return Err(refused("the account lists no output, or more than 32"));
    }
    let mut descriptors = Vec::new();
    for (position, output) in outputs.iter().enumerate() {
        let at = format!("{label}, output {}", position + 1);
        if let Some(descriptor) = output_descriptor(output, master, network, &at)? {
            descriptors.push(descriptor);
        }
    }
    if descriptors.is_empty() {
        return Err(refused("the account lists multisig cosigner keys only: give the multisig wallet's descriptor"));
    }
    Ok(descriptors)
}

/// The descriptor of one output (crypto-output, behind its tag 308 as BCR-2020-015 writes it, or
/// without it as Locker Vault's encoder writes it): its script expressions (tags), from the outside
/// in, then its key. `None` for a multisig cosigner's key (`cosigner`, tag 410), which BCR-2020-015
/// says derives no script: a multisig wallet is given by its descriptor.
fn output_descriptor(
    output: &Cbor,
    master: u32,
    network: NetworkKind,
    label: &str,
) -> Result<Option<String>, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let mut scripts: Vec<u64> = Vec::new();
    let mut item = match output {
        Cbor::Tag(TAG_OUTPUT, inner) => inner.as_ref(),
        other => other,
    };
    while let Cbor::Tag(tag, inner) = item {
        if *tag == V1.hdkey || scripts.len() == 4 {
            break;
        }
        scripts.push(*tag);
        item = inner.as_ref();
    }
    if scripts.contains(&TAG_COSIGNER) {
        return Ok(None);
    }
    let key = match item {
        Cbor::Tag(tag, key) if *tag == V1.hdkey => key,
        _ => {
            return Err(refused(
                "an output whose key is not an extended public key (crypto-hdkey): give the wallet's descriptor",
            ))
        }
    };
    let (open, close) = match scripts.as_slice() {
        [404] => ("wpkh(", ")"),
        [409] => ("tr(", ")"),
        [400, 404] => ("sh(wpkh(", "))"),
        [403] => ("pkh(", ")"),
        _ => {
            return Err(refused(
                "an output of another kind than wpkh, tr, sh(wpkh) or pkh of one key: give the wallet's descriptor",
            ))
        }
    };
    let key = account_key(key, Some(master), None, network, V1, label)?;
    Ok(Some(format!("{open}{key}/<0;1>/*{close}")))
}

/// An account's extended public key (crypto-hdkey, or hdkey in NGRAVE's codes) with its origin, as a
/// descriptor writes it: `[d34db33f/84h/0h/0h]xpub...`. `master` is the master fingerprint the code
/// names beside the key, if any; `coin` the network of the coin the key is listed under, if any (a
/// key's own use-info, when it has one, must agree with it).
fn account_key(
    key: &Cbor,
    master: Option<u32>,
    coin: Option<NetworkKind>,
    network: NetworkKind,
    tags: Tags,
    label: &str,
) -> Result<String, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let fields = members(key).ok_or_else(|| refused("its key is not the map of an extended key"))?;
    if !only(&fields, 1..=10) {
        return Err(refused("its key carries a field this version of the kit does not read"));
    }
    // A private key is refused as a secret first, whatever else the key says.
    let key_data = match member(&fields, 3) {
        Some(Cbor::Bytes(bytes)) => bytes.as_slice(),
        _ => return Err(refused("its key carries no key data")),
    };
    if matches!(member(&fields, 2), Some(Cbor::Bool(true))) || key_data.first() == Some(&0) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    if !matches!(member(&fields, 2), None | Some(Cbor::Bool(false))) {
        return Err(refused("its key is not the map of an extended key"));
    }
    match member(&fields, 1) {
        None | Some(Cbor::Bool(false)) => {}
        Some(Cbor::Bool(true)) => {
            return Err(refused("its key is a master key, not an account's: give the account's export or descriptor"))
        }
        Some(_) => return Err(refused("its key is not the map of an extended key")),
    }
    let public_key = match key_data.len() {
        33 => PublicKey::from_slice(key_data).map_err(|_| refused("its key data is not a public key"))?,
        _ => return Err(refused("its key data is not a compressed public key")),
    };
    let chain_code: [u8; 32] = match member(&fields, 4) {
        Some(Cbor::Bytes(bytes)) => {
            bytes.as_slice().try_into().map_err(|_| refused("its chain code is not 32 bytes"))?
        }
        _ => return Err(refused("its key carries no chain code: the account's addresses cannot be derived")),
    };
    let kind = match (member(&fields, 5), coin) {
        (None, coin) => coin.unwrap_or(NetworkKind::Main),
        (Some(info), coin) => {
            let kind = coin_network(info, tags)
                .ok_or_else(|| refused("its key is of another coin than Bitcoin, or of no known network"))?;
            if coin.is_some_and(|listed| listed != kind) {
                return Err(refused("its key is of another network than the coin it is listed under"));
            }
            kind
        }
    };
    if kind != network {
        return Err(refused(match kind {
            NetworkKind::Main => "the account is of Bitcoin, the real network: choose Bitcoin",
            NetworkKind::Test => "the account is of a test network: choose Testnet4, Testnet3, Signet or Regtest",
        }));
    }
    let origin = member(&fields, 6)
        .ok_or_else(|| refused("its key has no origin: a signer would find no key of its own and sign nothing"))?;
    let (source, path) =
        keypath(origin, tags).ok_or_else(|| refused("its key's origin is not a path from a master key"))?;
    // BCR-2020-015: the fingerprint the key's origin names, when it names one, is the key's; else the
    // account's (NBCR-2023-002: the coin's).
    let fingerprint = source.or(master).ok_or_else(|| {
        refused("its key's origin names no master fingerprint: a signer would find no key of its own and sign nothing")
    })?;
    if fingerprint == 0 {
        return Err(refused("the account's master fingerprint is zero: a signer would find no key of its own"));
    }
    let (Some(&child_number), Ok(depth)) = (path.last(), u8::try_from(path.len())) else {
        return Err(refused("its key's origin is not a path from a master key"));
    };
    if let Some(children) = member(&fields, 7) {
        if !receive_chain(children, tags) {
            return Err(refused(
                "its key names other children than the receive chain (0/*): give the wallet's descriptor",
            ));
        }
    }
    let parent = match member(&fields, 8) {
        None => [0; 4],
        Some(Cbor::Uint(parent)) => {
            u32::try_from(*parent).map_err(|_| refused("its parent fingerprint is not 4 bytes"))?.to_be_bytes()
        }
        Some(_) => return Err(refused("its parent fingerprint is not 4 bytes")),
    };
    for text in [9, 10] {
        if member(&fields, text).is_some_and(|value| !matches!(value, Cbor::Text(_))) {
            return Err(refused("its key's name or note is not a text"));
        }
    }
    let xpub = Xpub {
        network: kind,
        depth,
        parent_fingerprint: Fingerprint::from(parent),
        child_number,
        public_key,
        chain_code: ChainCode::from(chain_code),
    };
    let steps: Vec<String> = path
        .iter()
        .map(|step| match step {
            ChildNumber::Hardened { index } => format!("{index}h"),
            ChildNumber::Normal { index } => index.to_string(),
        })
        .collect();
    Ok(format!("[{}/{}]{xpub}", Fingerprint::from(fingerprint.to_be_bytes()), steps.join("/")))
}

/// The network of a key's use-info (crypto-coin-info, tag 305): Bitcoin (type 0, or none), its main
/// network (0, or none) or a test network (1); `None` for another coin or network.
fn coin_network(info: &Cbor, tags: Tags) -> Option<NetworkKind> {
    let Cbor::Tag(tag, inner) = info else { return None };
    if *tag != tags.coin_info {
        return None;
    }
    let fields = members(inner)?;
    if !only(&fields, 1..=2) {
        return None;
    }
    match member(&fields, 1) {
        None | Some(Cbor::Uint(0)) => {}
        Some(_) => return None,
    }
    match member(&fields, 2) {
        None | Some(Cbor::Uint(0)) => Some(NetworkKind::Main),
        Some(Cbor::Uint(1)) => Some(NetworkKind::Test),
        Some(_) => None,
    }
}

/// A key's origin (crypto-keypath, tag 304): the fingerprint it names, if any, and its steps; `None`
/// for a path with a wildcard or a range, an index BIP 32 does not have, no step at all, or a depth
/// that is not the number of its steps.
fn keypath(item: &Cbor, tags: Tags) -> Option<(Option<u32>, Vec<ChildNumber>)> {
    let Cbor::Tag(tag, inner) = item else { return None };
    if *tag != tags.keypath {
        return None;
    }
    let fields = members(inner)?;
    if !only(&fields, 1..=3) {
        return None;
    }
    let Some(Cbor::Array(components)) = member(&fields, 1) else { return None };
    if components.is_empty() || components.len() % 2 != 0 {
        return None;
    }
    let mut path = Vec::with_capacity(components.len() / 2);
    for pair in components.chunks_exact(2) {
        let [Cbor::Uint(index), Cbor::Bool(hardened)] = pair else { return None };
        let index = u32::try_from(*index).ok()?;
        let step = if *hardened { ChildNumber::from_hardened_idx(index) } else { ChildNumber::from_normal_idx(index) };
        path.push(step.ok()?);
    }
    let source = match member(&fields, 2) {
        None => None,
        Some(Cbor::Uint(fingerprint)) => Some(u32::try_from(*fingerprint).ok()?),
        Some(_) => return None,
    };
    match member(&fields, 3) {
        None => {}
        Some(Cbor::Uint(depth)) if usize::try_from(*depth).ok()? == path.len() => {}
        Some(_) => return None,
    }
    Some((source, path))
}

/// Whether a key's children (crypto-keypath) are the receive chain of an account, `0/*`: the step 0,
/// then a wildcard, both unhardened, with or without the path's depth (BCR-2020-007: a `uint8`; a
/// Keystone writes 0).
fn receive_chain(item: &Cbor, tags: Tags) -> bool {
    let Cbor::Tag(tag, inner) = item else { return false };
    if *tag != tags.keypath {
        return false;
    }
    let Some(fields) = members(inner) else { return false };
    if fields.iter().any(|(key, _)| *key != 1 && *key != 3) {
        return false;
    }
    if member(&fields, 3).is_some_and(|depth| !matches!(depth, Cbor::Uint(0..=255))) {
        return false;
    }
    let Some(Cbor::Array(components)) = member(&fields, 1) else { return false };
    matches!(
        components.as_slice(),
        [Cbor::Uint(0), Cbor::Bool(false), Cbor::Array(wildcard), Cbor::Bool(false)] if wildcard.is_empty()
    )
}

// ---- NGRAVE's account and portfolio (NBCR-2023-002) -------------------------------------------------

const TAG_OUTPUT_DESCRIPTOR: u64 = 40308;
const TAG_COIN_IDENTITY: u64 = 41401;
const TAG_DETAILED_ACCOUNT: u64 = 41402;
const TAG_PORTFOLIO_COIN: u64 = 41403;
const TAG_PORTFOLIO_METADATA: u64 = 41404;
const TAG_PORTFOLIO: u64 = 41405;
const TAG_HEX_STRING: u64 = 263;

/// The descriptors of a `detailed-account`, `{1: account, ? 2: [token ids]}`, untagged as a UR
/// carries it or behind its tag 41402: its account an output descriptor of one extended public key
/// (`#6.40308`) or an extended public key alone (`#6.40303`). Its token ids, texts or hex strings,
/// are passed over.
fn detailed_account(
    item: &Cbor,
    master: Option<u32>,
    coin: Option<NetworkKind>,
    network: NetworkKind,
    label: &str,
) -> Result<Vec<String>, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let item = match item {
        Cbor::Tag(TAG_DETAILED_ACCOUNT, inner) => inner.as_ref(),
        other => other,
    };
    let fields = members(item)
        .filter(|fields| only(fields, 1..=2))
        .ok_or_else(|| refused("the code's content is not an account (detailed-account)"))?;
    if let Some(tokens) = member(&fields, 2) {
        let token = |item: &Cbor| match item {
            Cbor::Text(_) => true,
            Cbor::Tag(TAG_HEX_STRING, bytes) => matches!(bytes.as_ref(), Cbor::Bytes(_)),
            _ => false,
        };
        if !matches!(tokens, Cbor::Array(ids) if !ids.is_empty() && ids.iter().all(token)) {
            return Err(refused("the account's token ids are not a list of texts"));
        }
    }
    match member(&fields, 1) {
        Some(Cbor::Tag(TAG_OUTPUT_DESCRIPTOR, descriptor)) => {
            Ok(vec![output_descriptor_of_one_key(descriptor, master, coin, network, label)?])
        }
        Some(Cbor::Tag(tag, key)) if *tag == V2.hdkey => {
            let key = account_key(key, master, coin, network, V2, label)?;
            // Read as `--xpub` reads the same key with its origin.
            let chosen = if network == NetworkKind::Main { Network::Bitcoin } else { Network::Testnet };
            crate::xpub::descriptor_texts(&key, chosen, label)
        }
        _ => Err(refused(
            "the account is neither an extended public key (hdkey) nor an output descriptor: give the wallet's \
             descriptor",
        )),
    }
}

/// The descriptor of an output descriptor (BCR-2023-010, tag 40308) of one key:
/// `{1: source, 2: [#6.40303(hdkey)], ? 3: name, ? 4: note}`, its source `wpkh(@0)`, `sh(wpkh(@0))`,
/// `pkh(@0)` or `tr(@0)`.
fn output_descriptor_of_one_key(
    item: &Cbor,
    master: Option<u32>,
    coin: Option<NetworkKind>,
    network: NetworkKind,
    label: &str,
) -> Result<String, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let fields = members(item)
        .filter(|fields| only(fields, 1..=4))
        .ok_or_else(|| refused("its output descriptor is not the map of one (output-descriptor)"))?;
    let (open, close) = match member(&fields, 1) {
        Some(Cbor::Text(source)) => match source.as_str() {
            "wpkh(@0)" => ("wpkh(", ")"),
            "tr(@0)" => ("tr(", ")"),
            "sh(wpkh(@0))" => ("sh(wpkh(", "))"),
            "pkh(@0)" => ("pkh(", ")"),
            _ => {
                return Err(refused(
                    "an output of another kind than wpkh, tr, sh(wpkh) or pkh of one key: give the wallet's \
                     descriptor",
                ))
            }
        },
        _ => return Err(refused("its output descriptor has no source text")),
    };
    for text in [3, 4] {
        if member(&fields, text).is_some_and(|value| !matches!(value, Cbor::Text(_))) {
            return Err(refused("its output descriptor's name or note is not a text"));
        }
    }
    let key = match member(&fields, 2) {
        Some(Cbor::Array(keys)) => match keys.as_slice() {
            [Cbor::Tag(tag, key)] if *tag == V2.hdkey => key.as_ref(),
            [_] => {
                return Err(refused(
                    "an output whose key is not an extended public key (hdkey): give the wallet's descriptor",
                ))
            }
            _ => return Err(refused("its output descriptor holds not one key: give the wallet's descriptor")),
        },
        _ => return Err(refused("its output descriptor holds no key")),
    };
    let key = account_key(key, master, coin, network, V2, label)?;
    Ok(format!("{open}{key}/<0;1>/*{close}"))
}

/// The network of a coin identity (NBCR-2023-001, tag 41401) that is Bitcoin's: the curve secp256k1
/// (8) and the SLIP-44 type 0 (the main network) or 1 (the test networks); `None` for another coin.
fn bitcoin_kind(identity: &Cbor) -> Option<NetworkKind> {
    let fields = members(identity)?;
    match (member(&fields, 1), member(&fields, 2)) {
        (Some(Cbor::Uint(8)), Some(Cbor::Uint(0))) => Some(NetworkKind::Main),
        (Some(Cbor::Uint(8)), Some(Cbor::Uint(1))) => Some(NetworkKind::Test),
        _ => None,
    }
}

/// The descriptors of the Bitcoin accounts of a `portfolio`:
/// `{1: [#6.41403(portfolio-coin)], ? 2: #6.41404(portfolio-metadata)}`, each coin
/// `{1: #6.41401(coin-identity), 2: [#6.41402(detailed-account)], ? 3: master fingerprint}`. A key's
/// master fingerprint is the one its origin names, else its coin's, else the metadata's.
fn portfolio(item: &Cbor, network: NetworkKind, label: &str) -> Result<Vec<String>, InputError> {
    let refused = |message: &str| InputError::new(label, message);
    let item = match item {
        Cbor::Tag(TAG_PORTFOLIO, inner) => inner.as_ref(),
        other => other,
    };
    let fields = members(item)
        .filter(|fields| only(fields, 1..=2))
        .ok_or_else(|| refused("the code's content is not a portfolio (portfolio)"))?;
    // NBCR-2023-002's metadata: `{? 1: sync id, ? 2: language, ? 3: firmware, ? 4: device}`. Its own
    // example writes the master fingerprint as the first field: read as the coins' when they name
    // none, and when it is a number of 32 bits (a sync id is 16 bytes).
    let mut metadata_master = None;
    if let Some(metadata) = member(&fields, 2) {
        let meta = match metadata {
            Cbor::Tag(TAG_PORTFOLIO_METADATA, inner) => members(inner).filter(|fields| only(fields, 1..=4)),
            _ => None,
        };
        let meta = meta.ok_or_else(|| refused("the portfolio's metadata is not a portfolio-metadata"))?;
        if let Some(Cbor::Uint(f)) = member(&meta, 1) {
            metadata_master = u32::try_from(*f).ok();
        }
    }
    let Some(Cbor::Array(coins)) = member(&fields, 1) else {
        return Err(refused("the portfolio lists no coin"));
    };
    let mut descriptors = Vec::new();
    let mut bitcoin = false;
    for (coin_position, coin) in coins.iter().enumerate() {
        let at = format!("{label}, coin {}", coin_position + 1);
        let not_a_coin = || InputError::new(&at, "not a coin of a portfolio (portfolio-coin)");
        let Cbor::Tag(TAG_PORTFOLIO_COIN, coin) = coin else { return Err(not_a_coin()) };
        let coin = members(coin).filter(|fields| only(fields, 1..=3)).ok_or_else(not_a_coin)?;
        let Some(Cbor::Tag(TAG_COIN_IDENTITY, identity)) = member(&coin, 1) else { return Err(not_a_coin()) };
        // A coin of another blockchain is passed over.
        let Some(kind) = bitcoin_kind(identity) else { continue };
        bitcoin = true;
        let master = match member(&coin, 3) {
            None => metadata_master,
            Some(Cbor::Uint(f)) => {
                Some(u32::try_from(*f).map_err(|_| InputError::new(&at, "its master fingerprint is not 4 bytes"))?)
            }
            Some(_) => return Err(InputError::new(&at, "its master fingerprint is not 4 bytes")),
        };
        let accounts = match member(&coin, 2) {
            Some(Cbor::Array(accounts)) if !accounts.is_empty() => accounts,
            _ => return Err(InputError::new(&at, "the coin lists no account")),
        };
        for (account_position, account) in accounts.iter().enumerate() {
            if !matches!(account, Cbor::Tag(TAG_DETAILED_ACCOUNT, _)) {
                return Err(InputError::new(&at, "an account of the coin is not a detailed-account"));
            }
            descriptors.extend(detailed_account(
                account,
                master,
                Some(kind),
                network,
                &format!("{at}, account {}", account_position + 1),
            )?);
        }
    }
    if !bitcoin {
        return Err(refused("the portfolio holds no Bitcoin account"));
    }
    if descriptors.len() > MAX_OUTPUTS {
        return Err(refused(
            "the portfolio's Bitcoin accounts give more than 32 descriptors: give the wallet's descriptors",
        ));
    }
    Ok(descriptors)
}
