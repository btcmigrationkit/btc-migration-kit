//! The scan (`bmk scan`): the unspent outputs of descriptors, extended public keys or address
//! lists, classified under BIP 362 from a facts document.

use bitcoin::hex::DisplayHex as _;
use bitcoin::Network;
use bmk_core::facts_json::{parse_facts, parse_network};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::xpub::parse_xpub;
use bmk_scan::report::Report;
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions, MAX_GAP_LIMIT};

use crate::{fail, input_error, Failure, EXIT_FACTS, EXIT_INTERNAL, EXIT_USAGE};

/// What a scan reads. Files are given as their texts (bytes for the facts, whose SHA-256 the report
/// records).
#[derive(Clone, Debug, Default)]
pub struct ScanRequest {
    /// `bitcoin`, `testnet`, `testnet4`, `signet` or `regtest`.
    pub network: String,
    /// Output descriptors, one per entry (BIP 380 to 386, multipath included).
    pub descriptors: Vec<String>,
    /// Texts of descriptor files (one descriptor per line, or Bitcoin Core's listdescriptors).
    pub descriptor_files: Vec<String>,
    /// Extended public keys (BIP 32, or the SLIP-132 forms).
    pub xpubs: Vec<String>,
    /// Texts of address lists.
    pub address_lists: Vec<String>,
    /// Unused consecutive scripts after the last used one, per ranged descriptor: from 1 to
    /// [`MAX_GAP_LIMIT`] (`bmk` uses 20 unless told otherwise).
    pub gap_limit: u32,
    /// Extended public keys given to a third party: an off-chain disclosure, reported apart.
    pub disclosed_xpubs: Vec<String>,
    /// Armored BIP 137 signed messages.
    pub signed_messages: Vec<String>,
    /// The facts file's bytes.
    pub facts: Vec<u8>,
}

/// The network a request names, or the usage error `bmk` gives.
pub fn network(name: &str) -> Result<Network, Failure> {
    parse_network(name)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))
}

/// Checks what needs no input file: the network, the gap limit, at least one input.
pub fn precheck(r: &ScanRequest) -> Result<Network, Failure> {
    let network = network(&r.network)?;
    if r.gap_limit == 0 || r.gap_limit > MAX_GAP_LIMIT {
        return Err(fail(EXIT_USAGE, format!("--gap-limit must be from 1 to {MAX_GAP_LIMIT}")));
    }
    if r.descriptors.is_empty() && r.descriptor_files.is_empty() && r.xpubs.is_empty() && r.address_lists.is_empty() {
        return Err(fail(EXIT_USAGE, "give at least one --descriptor, --descriptor-file, --xpub or --addresses"));
    }
    Ok(network)
}

/// A descriptor a scan reads, as the kit writes it: the input it came from and its place there.
#[derive(Clone, Debug)]
pub struct DescriptorRead {
    /// Where it came from: `descriptor 1`, `descriptor file 2, descriptor 1`, `extended public key 3 (wpkh)`.
    pub label: String,
    /// The descriptor in its public form, its checksum after `#`: what `bmk plan --descriptor` and
    /// `--destination` read back to the same descriptor.
    pub text: String,
    /// For a descriptor of several chains (`<0;1>`, BIP 389): each chain, its last step and its text,
    /// its checksum after `#`, the receive chain `/0/*` first.
    pub chains: Vec<(u32, String)>,
}

/// The descriptors a scan of `r` reads, in its order, each as the kit writes it: the descriptors
/// given, every descriptor of each descriptor file (a line, an export, the parts of an account's
/// code), and the descriptors of each extended public key. A device's export shows neither its
/// keys nor its descriptors: `bmk scan` writes these, so that a person can give one of them, or one
/// of its chains, to `bmk plan` (`--destination`). Refused as [`run`] refuses.
pub fn descriptors_read(r: &ScanRequest) -> Result<Vec<DescriptorRead>, Failure> {
    let network = precheck(r)?;
    let mut parsed = Vec::new();
    let mut inputs = 0;
    for d in &r.descriptors {
        inputs += 1;
        let label = format!("descriptor {inputs}");
        parsed.push((label.clone(), parse_descriptor(d, network, &label).map_err(input_error)?));
    }
    let first_file = inputs + 1;
    for (k, text) in r.descriptor_files.iter().enumerate() {
        let label = format!("descriptor file {}", first_file + k);
        let file = parse_descriptor_file_noting(text, network, &label).map_err(input_error)?;
        for (j, d) in file.descriptors.into_iter().enumerate() {
            parsed.push((format!("{label}, descriptor {}", j + 1), d));
        }
    }
    inputs += r.descriptor_files.len();
    for x in &r.xpubs {
        inputs += 1;
        let label = format!("extended public key {inputs}");
        for (name, d) in parse_xpub(x, network, &label).map_err(input_error)?.descriptors {
            parsed.push((format!("{label} ({name})"), d));
        }
    }
    Ok(parsed
        .into_iter()
        .map(|(label, d)| {
            let chains = if d.singles.len() > 1 { chains_of(&d.singles) } else { Vec::new() };
            DescriptorRead { label, text: d.text, chains }
        })
        .collect())
}

/// Each chain of a descriptor of several, by the last step of its keys' derivation path (0 for the
/// receive chain, 1 for the change chain), as `miniscript` writes it with its checksum.
fn chains_of(singles: &[bmk_inputs::descriptors::SingleDescriptor]) -> Vec<(u32, String)> {
    use bmk_inputs::descriptors::SingleForm;
    use miniscript::descriptor::DescriptorPublicKey;
    use miniscript::ForEachKey as _;
    let mut out: Vec<(u32, String)> = singles
        .iter()
        .filter_map(|s| match &s.form {
            SingleForm::Miniscript(d) => {
                let mut step = None;
                d.for_each_key(|k| {
                    if let DescriptorPublicKey::XPub(x) = k {
                        step = step.or_else(|| x.derivation_path.into_iter().last().map(|c| u32::from(*c)));
                    }
                    true
                });
                Some((step?, d.to_string()))
            }
            _ => None,
        })
        .collect();
    out.sort_by_key(|(step, _)| *step);
    out
}

/// Runs the scan.
pub fn run(r: &ScanRequest) -> Result<Report, Failure> {
    let network = precheck(r)?;
    let mut inputs = Vec::new();
    for d in &r.descriptors {
        let label = format!("descriptor {}", inputs.len() + 1);
        let parsed = parse_descriptor(d, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Descriptor { parsed });
    }
    // Descriptor files are read together: a Coldcard multisig setup file covers the multisig
    // sections of a Coldcard export given with it, and must agree with them.
    let mut files = Vec::new();
    let mut labels = Vec::new();
    let mut digests = Vec::new();
    for (k, text) in r.descriptor_files.iter().enumerate() {
        let label = format!("descriptor file {}", inputs.len() + k + 1);
        files.push(parse_descriptor_file_noting(text, network, &label).map_err(input_error)?);
        labels.push(label);
        digests.push(bmk_core::hashes::sha256(text.as_bytes()).to_lower_hex_string());
    }
    let uncovered = resolve_cosigner_sections(&files, &labels).map_err(input_error)?;
    for ((file, file_sha256), left_out) in files.into_iter().zip(digests).zip(uncovered) {
        inputs.push(ScanInput::DescriptorFile { parsed: file.descriptors, file_sha256, left_out });
    }
    for x in &r.xpubs {
        let label = format!("extended public key {}", inputs.len() + 1);
        let parsed = parse_xpub(x, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Xpub { parsed });
    }
    for text in &r.address_lists {
        let label = format!("address list {}", inputs.len() + 1);
        let entries = parse_address_list(text, network, &label).map_err(input_error)?;
        let file_sha256 = bmk_core::hashes::sha256(text.as_bytes()).to_lower_hex_string();
        inputs.push(ScanInput::Addresses { entries, file_sha256 });
    }

    let mut declarations = Declarations::default();
    for (i, x) in r.disclosed_xpubs.iter().enumerate() {
        let d = parse_disclosed_xpub(x, network, &format!("disclosed extended public key {}", i + 1))
            .map_err(input_error)?;
        declarations.xpubs.push(d);
    }
    for (i, text) in r.signed_messages.iter().enumerate() {
        let m = parse_signed_message(text, network, &format!("signed message {}", i + 1)).map_err(input_error)?;
        declarations.signed_messages.push(m);
    }

    let sha256 = bmk_core::hashes::sha256(&r.facts).to_lower_hex_string();
    let text = std::str::from_utf8(&r.facts).map_err(|_| fail(EXIT_FACTS, "the facts file is not UTF-8 text"))?;
    let parsed = parse_facts(text).map_err(|e| fail(EXIT_FACTS, format!("facts refused: {e}")))?;
    let info = FactsInfo::new(parsed.meta.clone(), sha256);
    let options = ScanOptions::new(network, r.gap_limit);
    scan(&inputs, &declarations, &parsed.index, &info, &options).map_err(|e| match e {
        bmk_scan::ScanError::NetworkMismatch { .. } => fail(EXIT_FACTS, format!("facts refused: {e}")),
        bmk_scan::ScanError::GapLimitZero | bmk_scan::ScanError::GapLimitTooLarge => fail(EXIT_USAGE, e.to_string()),
        bmk_scan::ScanError::Input(e) => input_error(e),
        // ScanError is non-exhaustive: a refusal this version does not know is an internal error.
        other => fail(EXIT_INTERNAL, other.to_string()),
    })
}
