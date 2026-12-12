// Addresses of other networks (lot W3). A text the kit does not read as a Bitcoin address may be the
// address of another network, pasted by mistake; when it clearly is one, the page names that network
// instead of saying only that the text is not a Bitcoin address. Only the network's name: no link, no
// advice. Recognition is conservative: a format is named only when the whole text has its shape and,
// where the format carries a checksum, the checksum is right. Anything else stays "not a Bitcoin
// address".
//
//   Ethereum and the networks that share its addresses   0x and 40 hex digits; mixed case only with
//                                                         a valid EIP-55 checksum
//   Tron            T..., Base58Check, version 0x41
//   Litecoin        L... and M... (Base58Check, versions 0x30 and 0x32), ltc1... (bech32, bech32m)
//   Dogecoin        D..., 9... and A... (Base58Check, versions 0x1e and 0x16)
//   XRP Ledger      r..., Base58Check in the XRP Ledger's own alphabet, version 0x00
//   Stellar         G... and 55 Base32 letters, with its CRC16
//   Cosmos chains   bech32 under a prefix of COSMOS, 20 or 32 bytes
//   Monero          4... or 8..., Monero's Base58, with its Keccak-256 checksum
//   Zcash           t1... and t3... (Base58Check), zs1... (bech32), u1... (bech32m)
//   Solana          a Base58 text of exactly 32 bytes; it has no checksum, so it is tried last
//
// A Bitcoin address never reaches this file: the kit's parser reads it first. Plain functions with no
// dependency, so that the page and the tests (web/page.test.mjs) run the same code.

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const XRP58 = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Prefixes of Cosmos chains, and the name of each chain. */
export const COSMOS = {
  cosmos: 'Cosmos Hub', osmo: 'Osmosis', celestia: 'Celestia', inj: 'Injective', juno: 'Juno', akash: 'Akash', axelar: 'Axelar',
  noble: 'Noble', stars: 'Stargaze', kava: 'Kava', dydx: 'dYdX', sei: 'Sei', neutron: 'Neutron', stride: 'Stride', terra: 'Terra',
};

/** The network names this file can give, by chain. */
export const NAMES = {
  evm: 'Ethereum/EVM', tron: 'Tron', litecoin: 'Litecoin', dogecoin: 'Dogecoin', xrp: 'XRP Ledger', stellar: 'Stellar',
  monero: 'Monero', zcash: 'Zcash', solana: 'Solana',
};

// SHA-256 (FIPS 180-4), for Base58Check.
const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256(bytes) {
  const n = Math.ceil((bytes.length + 9) / 64) * 64;
  const m = new Uint8Array(n);
  m.set(bytes);
  m[bytes.length] = 0x80;
  const view = new DataView(m.buffer);
  view.setUint32(n - 8, Math.floor((bytes.length * 8) / 0x100000000));
  view.setUint32(n - 4, (bytes.length * 8) >>> 0);
  const h = [...H0];
  const w = new Uint32Array(64);
  for (let at = 0; at < n; at += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(at + 4 * t);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let t = 0; t < 64; t++) {
      const t1 = (k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      [k, g, f, e, d, c, b, a] = [g, f, e, (d + t1) >>> 0, c, b, a, (t1 + t2) >>> 0];
    }
    [a, b, c, d, e, f, g, k].forEach((x, i) => { h[i] = (h[i] + x) >>> 0; });
  }
  const out = new Uint8Array(32);
  h.forEach((x, i) => new DataView(out.buffer).setUint32(4 * i, x));
  return out;
}

// Keccak-256 (the original padding, as Ethereum and Monero use it), for EIP-55 and Monero.
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const MASK = (1n << 64n) - 1n;
const rotl = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK;

function keccakF(s) {
  const c = new Array(5);
  const b = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x + 5 * y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 25; y += 5) s[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & b[((x + 2) % 5) + y]);
    s[0] ^= RC[round];
  }
}

export function keccak256(bytes) {
  const rate = 136;
  const padded = new Uint8Array((Math.floor(bytes.length / rate) + 1) * rate);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const s = new Array(25).fill(0n);
  for (let at = 0; at < padded.length; at += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let k = 7; k >= 0; k--) lane = (lane << 8n) | BigInt(padded[at + 8 * i + k]);
      s[i] ^= lane;
    }
    keccakF(s);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) for (let k = 0; k < 8; k++) out[8 * i + k] = Number((s[i] >> BigInt(8 * k)) & 0xffn);
  return out;
}

/** CRC16-XModem, Stellar's checksum. */
export function crc16(bytes) {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The bytes of a Base58 text in `alphabet`, or null. */
export function base58Decode(text, alphabet = B58) {
  const out = [];
  for (const ch of text) {
    let carry = alphabet.indexOf(ch);
    if (carry < 0) return null;
    for (let i = 0; i < out.length; i++) {
      carry += out[i] * 58;
      out[i] = carry & 0xff;
      carry >>= 8;
    }
    for (; carry > 0; carry >>= 8) out.push(carry & 0xff);
  }
  let zeros = 0;
  while (zeros < text.length && text[zeros] === alphabet[0]) zeros += 1;
  return Uint8Array.from([...new Array(zeros).fill(0), ...out.reverse()]);
}

/** The payload of a Base58Check text (its checksum verified), or null. */
function base58Check(text, alphabet = B58) {
  const bytes = base58Decode(text, alphabet);
  if (!bytes || bytes.length < 5) return null;
  const payload = bytes.subarray(0, bytes.length - 4);
  return same([...sha256(sha256(payload)).subarray(0, 4)], [...bytes.subarray(bytes.length - 4)]) ? payload : null;
}

function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

/** A bech32 or bech32m text (BIP 173, BIP 350): { hrp, words, spec }, or null. No length limit: Zcash's unified addresses pass 90. */
export function bech32Decode(text) {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) return null;
  const s = text.toLowerCase();
  const sep = s.lastIndexOf('1');
  if (sep < 1 || sep + 7 > s.length || s.length > 1023) return null;
  const hrp = s.slice(0, sep);
  if ([...hrp].some((ch) => ch.charCodeAt(0) < 33 || ch.charCodeAt(0) > 126)) return null;
  const words = [...s.slice(sep + 1)].map((ch) => BECH32.indexOf(ch));
  if (words.some((w) => w < 0)) return null;
  const expanded = [...[...hrp].map((ch) => ch.charCodeAt(0) >> 5), 0, ...[...hrp].map((ch) => ch.charCodeAt(0) & 31), ...words];
  const check = polymod(expanded);
  const spec = check === 1 ? 'bech32' : check === 0x2bc830a3 ? 'bech32m' : null;
  return spec ? { hrp, words: words.slice(0, -6), spec } : null;
}

/** 5-bit words to bytes, with no padding left over, or null. */
function wordsToBytes(words) {
  let acc = 0;
  let bits = 0;
  const out = [];
  for (const w of words) {
    acc = (acc << 5) | w;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  return bits >= 5 || acc !== 0 ? null : Uint8Array.from(out);
}

/** Monero's Base58: blocks of 8 bytes as 11 letters, the last block shorter. */
const MONERO_BLOCK = [0, 2, 3, 5, 6, 7, 9, 10, 11];
function moneroDecode(text) {
  const out = [];
  for (let at = 0; at < text.length; at += 11) {
    const chunk = text.slice(at, at + 11);
    const n = MONERO_BLOCK.indexOf(chunk.length);
    if (n < 1) return null;
    let v = 0n;
    for (const ch of chunk) {
      const d = B58.indexOf(ch);
      if (d < 0) return null;
      v = v * 58n + BigInt(d);
    }
    if (v >= 1n << BigInt(8 * n)) return null;
    for (let k = n - 1; k >= 0; k--) out.push(Number((v >> BigInt(8 * k)) & 0xffn));
  }
  return Uint8Array.from(out);
}

function evm(text) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(text)) return false;
  const hex = text.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  // Mixed case is an EIP-55 checksum: each letter is upper case when its nibble of the hash is 8 or more.
  const hash = keccak256(new TextEncoder().encode(hex.toLowerCase()));
  return [...hex].every((ch, i) => {
    if (!/[a-fA-F]/.test(ch)) return true;
    const nibble = (hash[i >> 1] >> (i % 2 === 0 ? 4 : 0)) & 0xf;
    return (ch === ch.toUpperCase()) === nibble >= 8;
  });
}

function base58Network(text) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{25,40}$/.test(text)) return null;
  const p = base58Check(text);
  if (p && p.length === 21) {
    if (p[0] === 0x41 && text.startsWith('T')) return 'tron';
    if (p[0] === 0x30 || p[0] === 0x32) return 'litecoin';
    if (p[0] === 0x1e || p[0] === 0x16) return 'dogecoin';
  }
  if (p && p.length === 22 && p[0] === 0x1c && (p[1] === 0xb8 || p[1] === 0xbd)) return 'zcash';
  if (text.startsWith('r')) {
    const x = base58Check(text, XRP58);
    if (x && x.length === 21 && x[0] === 0x00) return 'xrp';
  }
  return null;
}

function bech32Network(text) {
  const d = bech32Decode(text);
  if (!d) return null;
  if (d.hrp === 'ltc' && d.words.length > 0) {
    const [version, ...rest] = d.words;
    const program = wordsToBytes(rest);
    if (!program || version > 16) return null;
    if (version === 0 && d.spec === 'bech32' && (program.length === 20 || program.length === 32)) return { chain: 'litecoin' };
    if (version > 0 && d.spec === 'bech32m' && program.length >= 2 && program.length <= 40) return { chain: 'litecoin' };
    return null;
  }
  const bytes = wordsToBytes(d.words);
  if (!bytes) return null;
  if (d.hrp === 'zs' && d.spec === 'bech32' && bytes.length === 43) return { chain: 'zcash' };
  if (d.hrp === 'u' && d.spec === 'bech32m' && bytes.length >= 48) return { chain: 'zcash' };
  if (Object.hasOwn(COSMOS, d.hrp) && d.spec === 'bech32' && (bytes.length === 20 || bytes.length === 32)) return { chain: 'cosmos', name: COSMOS[d.hrp] };
  return null;
}

function stellar(text) {
  if (!/^G[A-Z2-7]{55}$/.test(text)) return false;
  const bytes = [];
  let acc = 0;
  let bits = 0;
  for (const ch of text) {
    acc = (acc << 5) | BASE32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  if (bytes.length !== 35 || bytes[0] !== 0x30) return false;
  const crc = crc16(bytes.slice(0, 33));
  return bytes[33] === (crc & 0xff) && bytes[34] === crc >> 8;
}

function monero(text) {
  if (!/^[48][1-9A-HJ-NP-Za-km-z]{94}$|^4[1-9A-HJ-NP-Za-km-z]{105}$/.test(text)) return false;
  const bytes = moneroDecode(text);
  if (!bytes) return false;
  const prefix = bytes[0];
  if (!((bytes.length === 69 && (prefix === 0x12 || prefix === 0x2a)) || (bytes.length === 77 && prefix === 0x13))) return false;
  const body = bytes.subarray(0, bytes.length - 4);
  return same([...keccak256(body).subarray(0, 4)], [...bytes.subarray(bytes.length - 4)]);
}

function solana(text) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(text)) return false;
  return base58Decode(text)?.length === 32;
}

/**
 * The network of an address of another network than Bitcoin: { chain, name }, or null when the text
 * is not clearly one (then the page keeps its "not a Bitcoin address").
 */
export function otherChainOf(input) {
  const text = String(input).trim();
  if (text === '' || /\s/.test(text) || text.length > 200) return null;
  const named = (chain, name = NAMES[chain]) => ({ chain, name });
  if (evm(text)) return named('evm');
  const b58 = base58Network(text);
  if (b58) return named(b58);
  const b32 = bech32Network(text);
  if (b32) return named(b32.chain, b32.name);
  if (stellar(text)) return named('stellar');
  if (monero(text)) return named('monero');
  if (solana(text)) return named('solana');
  return null;
}
