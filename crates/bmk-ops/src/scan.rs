//! The scan (`bmk scan`): the unspent outputs of descriptors, extended public keys or address
//! lists, classified under BIP 362 from a facts document.

use bitcoin::bip32::DerivationPath;
use bitcoin::hex::DisplayHex as _;
use bitcoin::Network;
use bmk_core::facts_json::{parse_facts, parse_network};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{
    parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections, ParsedDescriptor, SingleDescriptor,
    SingleForm,
};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::xpub::parse_xpub;
use bmk_scan::report::Report;
use bmk_scan::{scan, Declarations, FactsInfo, ScanError, ScanInput, ScanOptions, MAX_GAP_LIMIT};
use miniscript::descriptor::DescriptorPublicKey;
use miniscript::ForEachKey as _;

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
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn network(name: &str) -> Result<Network, Failure> {
    parse_network(name)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))
}

/// Checks what needs no input file: the network, the gap limit, at least one input.
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn precheck(request: &ScanRequest) -> Result<Network, Failure> {
    let network = network(&request.network)?;
    if request.gap_limit == 0 || request.gap_limit > MAX_GAP_LIMIT {
        return Err(fail(EXIT_USAGE, format!("--gap-limit must be from 1 to {MAX_GAP_LIMIT}")));
    }
    let no_input = request.descriptors.is_empty()
        && request.descriptor_files.is_empty()
        && request.xpubs.is_empty()
        && request.address_lists.is_empty();
    if no_input {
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

/// The descriptors a scan of `request` reads, in its order, each as the kit writes it: the
/// descriptors given, every descriptor of each descriptor file (a line, an export, the parts of an
/// account's code), and the descriptors of each extended public key. A device's export shows neither
/// its keys nor its descriptors: `bmk scan` writes these, so that a person can give one of them, or
/// one of its chains, to `bmk plan` (`--destination`). Refused as [`run`] refuses.
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn descriptors_read(request: &ScanRequest) -> Result<Vec<DescriptorRead>, Failure> {
    let network = precheck(request)?;
    let mut parsed = Vec::new();
    let mut inputs = 0;
    for descriptor in &request.descriptors {
        inputs += 1;
        let label = format!("descriptor {inputs}");
        let descriptor = parse_descriptor(descriptor, network, &label).map_err(input_error)?;
        parsed.push((label, descriptor));
    }
    let first_file = inputs + 1;
    for (file_position, text) in request.descriptor_files.iter().enumerate() {
        let label = format!("descriptor file {}", first_file + file_position);
        let file = parse_descriptor_file_noting(text, network, &label).map_err(input_error)?;
        for (descriptor_position, descriptor) in file.descriptors.into_iter().enumerate() {
            parsed.push((format!("{label}, descriptor {}", descriptor_position + 1), descriptor));
        }
    }
    inputs += request.descriptor_files.len();
    for xpub in &request.xpubs {
        inputs += 1;
        let label = format!("extended public key {inputs}");
        let xpub_input = parse_xpub(xpub, network, &label).map_err(input_error)?;
        for (type_name, descriptor) in xpub_input.descriptors {
            parsed.push((format!("{label} ({type_name})"), descriptor));
        }
    }
    Ok(parsed.into_iter().map(|(label, descriptor)| descriptor_read(label, descriptor)).collect())
}

/// One descriptor as [`descriptors_read`] gives it: its chains listed only when it has several.
fn descriptor_read(label: String, descriptor: ParsedDescriptor) -> DescriptorRead {
    let chains = if descriptor.singles.len() > 1 { chains_of(&descriptor.singles) } else { Vec::new() };
    DescriptorRead { label, text: descriptor.text, chains }
}

/// Each chain of a descriptor of several, by the last step of its keys' derivation path (0 for the
/// receive chain, 1 for the change chain), as `miniscript` writes it with its checksum.
fn chains_of(singles: &[SingleDescriptor]) -> Vec<(u32, String)> {
    let mut chains: Vec<(u32, String)> = singles.iter().filter_map(chain_of).collect();
    chains.sort_by_key(|(step, _)| *step);
    chains
}

/// One chain of a descriptor of several: the last step of the first extended key's path that has
/// one, and the chain's text; none for a single descriptor `miniscript` does not read, or whose keys
/// name no step.
fn chain_of(single: &SingleDescriptor) -> Option<(u32, String)> {
    let SingleForm::Miniscript(descriptor) = &single.form else {
        return None;
    };
    let mut step = None;
    descriptor.for_each_key(|key| {
        if let DescriptorPublicKey::XPub(xpub) = key {
            step = step.or_else(|| last_step(&xpub.derivation_path));
        }
        true
    });
    Some((step?, descriptor.to_string()))
}

/// The last step of a derivation path, as a number (a hardened step with its high bit set).
fn last_step(path: &DerivationPath) -> Option<u32> {
    let last = path.into_iter().last()?;
    Some(u32::from(*last))
}

/// Runs the scan.
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn run(request: &ScanRequest) -> Result<Report, Failure> {
    let network = precheck(request)?;
    let inputs = scan_inputs(request, network)?;
    let declarations = declarations(request, network)?;
    let facts_sha256 = bmk_core::hashes::sha256(&request.facts).to_lower_hex_string();
    let text = std::str::from_utf8(&request.facts).map_err(|_| fail(EXIT_FACTS, "the facts file is not UTF-8 text"))?;
    let parsed = parse_facts(text).map_err(|refusal| fail(EXIT_FACTS, format!("facts refused: {refusal}")))?;
    let info = FactsInfo::new(parsed.meta.clone(), facts_sha256);
    let options = ScanOptions::new(network, request.gap_limit);
    scan(&inputs, &declarations, &parsed.index, &info, &options).map_err(scan_refused)
}

/// The inputs of the scan in their order, each labelled by its place among all of them: the
/// descriptors, the descriptor files, the extended public keys, then the address lists.
fn scan_inputs(request: &ScanRequest, network: Network) -> Result<Vec<ScanInput>, Failure> {
    let mut inputs = Vec::new();
    for descriptor in &request.descriptors {
        let label = format!("descriptor {}", inputs.len() + 1);
        let parsed = parse_descriptor(descriptor, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Descriptor { parsed });
    }
    inputs.extend(descriptor_file_inputs(request, network, inputs.len())?);
    for xpub in &request.xpubs {
        let label = format!("extended public key {}", inputs.len() + 1);
        let parsed = parse_xpub(xpub, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Xpub { parsed });
    }
    for text in &request.address_lists {
        let label = format!("address list {}", inputs.len() + 1);
        let entries = parse_address_list(text, network, &label).map_err(input_error)?;
        let file_sha256 = bmk_core::hashes::sha256(text.as_bytes()).to_lower_hex_string();
        inputs.push(ScanInput::Addresses { entries, file_sha256 });
    }
    Ok(inputs)
}

/// The descriptor files as inputs of the scan, numbered after the `inputs_before` given first.
/// They are read together: a Coldcard multisig setup file covers the multisig sections of a
/// Coldcard export given with it, and must agree with them.
fn descriptor_file_inputs(
    request: &ScanRequest,
    network: Network,
    inputs_before: usize,
) -> Result<Vec<ScanInput>, Failure> {
    let mut files = Vec::new();
    let mut labels = Vec::new();
    let mut digests = Vec::new();
    for (file_position, text) in request.descriptor_files.iter().enumerate() {
        let label = format!("descriptor file {}", inputs_before + file_position + 1);
        files.push(parse_descriptor_file_noting(text, network, &label).map_err(input_error)?);
        labels.push(label);
        digests.push(bmk_core::hashes::sha256(text.as_bytes()).to_lower_hex_string());
    }
    let uncovered = resolve_cosigner_sections(&files, &labels).map_err(input_error)?;
    let inputs = files
        .into_iter()
        .zip(digests)
        .zip(uncovered)
        .map(|((file, file_sha256), left_out)| ScanInput::DescriptorFile {
            parsed: file.descriptors,
            file_sha256,
            left_out,
        })
        .collect();
    Ok(inputs)
}

/// What the person declared given away off-chain: the extended public keys disclosed, and the
/// signed messages.
fn declarations(request: &ScanRequest, network: Network) -> Result<Declarations, Failure> {
    let mut declarations = Declarations::default();
    for (position, xpub) in request.disclosed_xpubs.iter().enumerate() {
        let label = format!("disclosed extended public key {}", position + 1);
        let disclosed = parse_disclosed_xpub(xpub, network, &label).map_err(input_error)?;
        declarations.xpubs.push(disclosed);
    }
    for (position, text) in request.signed_messages.iter().enumerate() {
        let label = format!("signed message {}", position + 1);
        let message = parse_signed_message(text, network, &label).map_err(input_error)?;
        declarations.signed_messages.push(message);
    }
    Ok(declarations)
}

/// The refusal of a scan, with the exit code `bmk` gives it.
fn scan_refused(refusal: ScanError) -> Failure {
    match refusal {
        ScanError::NetworkMismatch { .. } => fail(EXIT_FACTS, format!("facts refused: {refusal}")),
        ScanError::GapLimitZero | ScanError::GapLimitTooLarge => fail(EXIT_USAGE, refusal.to_string()),
        ScanError::Input(input) => input_error(input),
        // ScanError is non-exhaustive: a refusal this version does not know is an internal error.
        other => fail(EXIT_INTERNAL, other.to_string()),
    }
}
