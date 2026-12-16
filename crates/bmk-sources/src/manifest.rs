//! The signed manifest of a compact filter set (lot K2): the list of the files a publisher
//! offers, a base and its updates, each with its range, the hash of its last block, its size and
//! its SHA-256; signed with the publisher's key, so that a person who downloads the files from
//! anywhere can check that they are the publisher's.
//!
//! The manifest is a JSON document of fixed members (unknown or repeated members are refused):
//!
//! ```text
//! {"format": "bmk-filter-manifest/1", "network": "bitcoin",
//!  "files": [{"name": "base.bmkbf", "first": 0, "last": 975019, "last_hash": "<64 hex>",
//!             "bytes": 2100000000, "sha256": "<64 hex>"}, ...]}
//! ```
//!
//! Its signature, in the file next to it named after it with `.sig` added, is a BIP 340 Schnorr
//! signature (128 hex characters) of the tagged hash `SHA256(T || T || manifest bytes)`, where
//! `T = SHA256("bmk/filter-manifest/1")`, by the publisher's x-only key. The checker is given that
//! key; the manifest names no key of its own, so a manifest cannot vouch for itself.
//!
//! Loading checks, in this order: the signature over the exact bytes read, then each file's size
//! and SHA-256 before it is parsed, then that each file's header says what the manifest says, then
//! that the files form one chain ([`FilterSet::new`]).

use std::path::Path;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{BlockHash, Network};
use bmk_core::facts_json::{network_name, parse_network};
use bmk_core::hashes::sha256;
use serde_json::{json, Map, Value};

use crate::filter::{FilterFile, FilterSet};

pub const FORMAT: &str = "bmk-filter-manifest/1";
const TAG: &[u8] = b"bmk/filter-manifest/1";
/// A manifest is small: a base and a few hundred updates.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// The longest file name a manifest lists, in bytes (the common limit of file systems).
const MAX_FILE_NAME_BYTES: usize = 255;
/// The longest unknown member named in an error, in bytes: a longer one is not repeated.
const MAX_NAMED_MEMBER_BYTES: usize = 32;
/// The members of a manifest, and of each of its files.
const MANIFEST_MEMBERS: [&str; 3] = ["format", "network", "files"];
const FILE_MEMBERS: [&str; 6] = ["name", "first", "last", "last_hash", "bytes", "sha256"];
/// Bytes of a BIP 340 tagged hash's preimage before the message: the tag's hash, twice.
const TAG_PREFIX_BYTES: usize = 64;

/// One file of a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    pub name: String,
    pub first: u32,
    pub last: u32,
    pub last_hash: BlockHash,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network: Network,
    pub files: Vec<ManifestFile>,
}

/// The tagged hash a manifest's signature commits to (BIP 340's tagged hash).
#[must_use]
pub fn message(manifest_bytes: &[u8]) -> [u8; 32] {
    let tag = sha256(TAG);
    let mut preimage = Vec::with_capacity(TAG_PREFIX_BYTES + manifest_bytes.len());
    preimage.extend_from_slice(&tag);
    preimage.extend_from_slice(&tag);
    preimage.extend_from_slice(manifest_bytes);
    sha256(&preimage)
}

/// Signs the bytes of a manifest with the publisher's secret key.
#[must_use]
pub fn sign(manifest_bytes: &[u8], secret: &SecretKey) -> [u8; 64] {
    let secp = Secp256k1::new();
    let mut keypair = Keypair::from_secret_key(&secp, secret);
    let digest = Message::from_digest(message(manifest_bytes));
    let signature = secp.sign_schnorr_no_aux_rand(&digest, &keypair).serialize();
    // The key pair holds a copy of the secret key: wiped before it is dropped.
    keypair.non_secure_erase();
    signature
}

/// Checks a manifest's signature by `publisher`.
///
/// # Errors
///
/// When the signature is malformed or is not the publisher's signature of these bytes.
pub fn verify(manifest_bytes: &[u8], signature: &[u8; 64], publisher: &XOnlyPublicKey) -> Result<(), String> {
    let secp = Secp256k1::verification_only();
    let parsed_signature =
        schnorr::Signature::from_slice(signature).map_err(|_| "manifest signature: malformed".to_string())?;
    let digest = Message::from_digest(message(manifest_bytes));
    secp.verify_schnorr(&parsed_signature, &digest, publisher)
        .map_err(|_| "manifest signature: not the publisher's signature of this manifest".to_string())
}

/// Whether `name` is a plain file name, read next to the manifest.
fn plain_name(name: &str) -> bool {
    let has_plain_bytes = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    !name.is_empty() && name.len() <= MAX_FILE_NAME_BYTES && name != "." && name != ".." && has_plain_bytes
}

impl ManifestFile {
    /// Describes a filter file.
    ///
    /// # Errors
    ///
    /// When `name` is not a plain file name, or the file covers no block.
    pub fn of(name: &str, bytes: &[u8], file: &FilterFile) -> Result<ManifestFile, String> {
        if !plain_name(name) {
            return Err(format!("{name}: a manifest lists plain file names (letters, digits, '.', '-', '_')"));
        }
        let last_hash = *file.hashes.last().ok_or("a filter file covers at least one block")?;
        Ok(ManifestFile {
            name: name.to_string(),
            first: file.first,
            last: file.last,
            last_hash,
            bytes: bytes.len() as u64,
            sha256: sha256(bytes),
        })
    }

    /// The file's entry in a manifest, its members in the signed order.
    fn to_json(&self) -> Value {
        json!({
            "name": self.name, "first": self.first, "last": self.last, "last_hash": self.last_hash.to_string(),
            "bytes": self.bytes, "sha256": self.sha256.to_lower_hex_string()
        })
    }

    /// Reads the entry `entry` of a manifest's `files`, named `at` in errors.
    fn parse(entry: &Value, at: &str) -> Result<ManifestFile, String> {
        let members = entry.as_object().ok_or_else(|| format!("{at}: not an object"))?;
        only(members, &FILE_MEMBERS, at)?;
        let name = members.get("name").and_then(Value::as_str).ok_or_else(|| format!("{at}.name"))?;
        if !plain_name(name) {
            return Err(format!("{at}.name: not a plain file name"));
        }
        let integer =
            |member: &str| members.get(member).and_then(Value::as_u64).ok_or_else(|| format!("{at}.{member}"));
        let height =
            |member: &str| integer(member).and_then(|value| u32::try_from(value).map_err(|_| format!("{at}.{member}")));
        let digest = |member: &str| -> Result<[u8; 32], String> {
            let text = members.get(member).and_then(Value::as_str).ok_or_else(|| format!("{at}.{member}"))?;
            <[u8; 32]>::from_hex(text).map_err(|_| format!("{at}.{member}: not 32 bytes of hex"))
        };
        // Read in this order, so that a file with several faults is refused for the same one as before.
        let last_hash = members
            .get("last_hash")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<BlockHash>().ok())
            .ok_or_else(|| format!("{at}.last_hash"))?;
        let first = height("first")?;
        let last = height("last")?;
        let bytes = integer("bytes")?;
        let sha256 = digest("sha256")?;
        Ok(ManifestFile { name: name.to_string(), first, last, last_hash, bytes, sha256 })
    }
}

impl Manifest {
    /// The manifest's bytes: the one form that is signed, a line of JSON in a fixed member order.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let files: Vec<Value> = self.files.iter().map(ManifestFile::to_json).collect();
        let document = json!({"format": FORMAT, "network": network_name(self.network), "files": files});
        // A JSON value made of strings and numbers always serializes: the text is its display.
        let mut bytes = document.to_string().into_bytes();
        bytes.push(b'\n');
        bytes
    }

    /// Reads a manifest. Unknown, missing or mistyped members are refused.
    ///
    /// # Errors
    ///
    /// When the bytes are not a manifest of this format, with known members only, of a known
    /// network, listing at least one file.
    pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "manifest: not UTF-8")?;
        let document: Value = serde_json::from_str(text).map_err(|error| format!("manifest: not JSON ({error})"))?;
        let members = document.as_object().ok_or("manifest: not an object")?;
        only(members, &MANIFEST_MEMBERS, "manifest")?;
        if members.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(format!("manifest: the format is not {FORMAT}"));
        }
        let network = members
            .get("network")
            .and_then(Value::as_str)
            .and_then(parse_network)
            .ok_or("manifest: unknown network")?;
        let entries = members.get("files").and_then(Value::as_array).ok_or("manifest: files is not a list")?;
        let mut files = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            files.push(ManifestFile::parse(entry, &format!("manifest: files[{index}]"))?);
        }
        if files.is_empty() {
            return Err("manifest: no file".into());
        }
        Ok(Manifest { network, files })
    }
}

/// Refuses an object with a member outside `allowed`, naming it when it is a short plain name.
fn only(members: &Map<String, Value>, allowed: &[&str], at: &str) -> Result<(), String> {
    let Some(unknown) = members.keys().find(|member| !allowed.contains(&member.as_str())) else {
        return Ok(());
    };
    let is_plain = unknown.len() <= MAX_NAMED_MEMBER_BYTES
        && unknown.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if is_plain {
        return Err(format!("{at}: unknown member {unknown}"));
    }
    Err(format!("{at}: an unknown member"))
}

/// The bytes of the manifest at `manifest_path` and its signature, read from the file next to it.
fn read_signed(manifest_path: &Path) -> Result<(Vec<u8>, [u8; 64]), String> {
    let path_error = |error: std::io::Error| format!("{}: {error}", manifest_path.display());
    let length = std::fs::metadata(manifest_path).map_err(path_error)?.len();
    if length > MAX_MANIFEST_BYTES {
        return Err("manifest: larger than 1 MiB".into());
    }
    let bytes = std::fs::read(manifest_path).map_err(path_error)?;
    let file_name =
        manifest_path.file_name().and_then(|name| name.to_str()).ok_or("manifest: a file name is needed")?;
    // The signature is the file of the same name, `.sig` added.
    let signature_path = manifest_path.with_file_name(format!("{file_name}.sig"));
    let signature_text =
        std::fs::read_to_string(&signature_path).map_err(|error| format!("{}: {error}", signature_path.display()))?;
    let signature =
        <[u8; 64]>::from_hex(signature_text.trim()).map_err(|_| "manifest signature: not 64 bytes of hex")?;
    Ok((bytes, signature))
}

/// Reads the filter file `listed` from `dir`, checked against what the manifest says of it: its size,
/// its SHA-256, then its header.
fn read_listed_file(dir: &Path, listed: &ManifestFile, network: Network) -> Result<FilterFile, String> {
    let path = dir.join(&listed.name);
    let path_error = |error: std::io::Error| format!("{}: {error}", path.display());
    let size = std::fs::metadata(&path).map_err(path_error)?.len();
    if size != listed.bytes {
        return Err(format!("{}: {size} bytes, the manifest says {}", listed.name, listed.bytes));
    }
    let data = std::fs::read(&path).map_err(path_error)?;
    if sha256(&data) != listed.sha256 {
        return Err(format!("{}: its SHA-256 is not the manifest's; the file is refused", listed.name));
    }
    let file = FilterFile::from_bytes(&data).map_err(|error| format!("{}: {error}", listed.name))?;
    let says_what_the_manifest_says = file.network == network
        && file.first == listed.first
        && file.last == listed.last
        && file.hashes.last() == Some(&listed.last_hash);
    if !says_what_the_manifest_says {
        return Err(format!("{}: its header does not say what the manifest says", listed.name));
    }
    Ok(file)
}

/// Loads the filter set a signed manifest lists, checking the signature by `publisher`, then each
/// file, then the chain. The files are read from the manifest's directory.
///
/// # Errors
///
/// When the manifest is too large, unreadable, not signed by `publisher` or malformed, or a file it
/// lists is missing or differs from what it says, or the files do not form one chain.
pub fn load_set(manifest_path: &Path, publisher: &XOnlyPublicKey) -> Result<FilterSet, String> {
    let (bytes, signature) = read_signed(manifest_path)?;
    verify(&bytes, &signature, publisher)?;
    let manifest = Manifest::parse(&bytes)?;
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut files = Vec::with_capacity(manifest.files.len());
    for listed in &manifest.files {
        files.push(read_listed_file(dir, listed, manifest.network)?);
    }
    FilterSet::new(files)
}

/// A key file holds 64 hex characters and a line end: anything above this is no key.
const MAX_KEY_FILE: usize = 1 << 10;
/// The permission bits of the group and of the others (`chmod 600` leaves none).
#[cfg(unix)]
const GROUP_AND_OTHERS_PERMISSIONS: u32 = 0o077;

/// Reads a publisher's secret key: 64 hex characters in a file that only its owner can read. The
/// file's bytes and the 32 bytes decoded from them are wiped once read; the caller wipes the key
/// (`SecretKey::non_secure_erase`) once it has signed.
///
/// # Errors
///
/// When the file is readable by others, unreadable, too large, or does not hold a valid key.
pub fn read_secret_key(path: &Path) -> Result<SecretKey, String> {
    use std::io::Read as _;
    let path_error = |error: std::io::Error| format!("{}: {error}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(path_error)?.permissions().mode();
        if mode & GROUP_AND_OTHERS_PERMISSIONS != 0 {
            return Err(format!("{}: readable by others than its owner (chmod 600)", path.display()));
        }
    }
    let file = std::fs::File::open(path).map_err(path_error)?;
    // Sized once: no reallocation leaves a copy of the key behind.
    let mut text = zeroize::Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE + 1));
    file.take(MAX_KEY_FILE as u64 + 1).read_to_end(&mut text).map_err(path_error)?;
    if text.len() > MAX_KEY_FILE {
        return Err(format!("the secret key file is larger than {MAX_KEY_FILE} bytes: not a key"));
    }
    let not_a_key = || "the secret key file: not 32 bytes of hex".to_string();
    let hex = std::str::from_utf8(text.trim_ascii()).map_err(|_| not_a_key())?;
    let bytes = zeroize::Zeroizing::new(<[u8; 32]>::from_hex(hex).map_err(|_| not_a_key())?);
    SecretKey::from_slice(&bytes[..]).map_err(|_| "the secret key file: not a valid secret key".to_string())
}

/// The x-only public key of a secret key.
#[must_use]
pub fn public_key(secret: &SecretKey) -> XOnlyPublicKey {
    let mut keypair = Keypair::from_secret_key(&Secp256k1::signing_only(), secret);
    let (key, _parity) = keypair.x_only_public_key();
    keypair.non_secure_erase();
    key
}

/// Parses a publisher key given as 64 hex characters.
///
/// # Errors
///
/// When the text is not 32 bytes of hex or not a valid x-only key.
pub fn parse_publisher_key(hex: &str) -> Result<XOnlyPublicKey, String> {
    let bytes = <[u8; 32]>::from_hex(hex).map_err(|_| "the publisher key: not 32 bytes of hex".to_string())?;
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| "the publisher key: not a valid x-only key".to_string())
}
