//! From the signers' answers to a transaction that can be broadcast.
//!
//! Nothing of a signer's PSBT is trusted but its signatures, and each one only once verified:
//!
//! * **at each answer**: the answer is the plan's transaction byte for byte (version 0: the
//!   unsigned transaction, and one input and one output map for each of its inputs and outputs);
//!   each signature is by a key of the input's descriptor, of sighash type `ALL` (`DEFAULT` or
//!   `ALL` for Taproot; a script-path signature for a leaf of the descriptor's tree), and verifies
//!   against a sighash recomputed here from the plan's previous outputs (BIP 143 for segwit v0,
//!   the legacy algorithm otherwise, BIP 341 and 342 for Taproot). Verified signatures are copied
//!   into the kit's own unsigned PSBT, which carries the derivations and scripts; miniscript then
//!   finalizes it, its interpreter checking every input again, and refuses an input whose
//!   threshold is not met;
//! * **the kit's own PSBT** is read from a file like the answers: its signatures and final fields
//!   are set aside before anything else, then checked exactly like an answer's, so that a signed
//!   PSBT given in its place adds only signatures that pass every check above;
//! * **an answer the signer finalized** (Bitcoin Core does unless told not to): its BIP 174
//!   finalizer kept no partial signature, only a final scriptSig and witness. Their signatures are
//!   taken out (the pushes that parse as signatures; the key, the script and the control block
//!   are left), each matched to the key of the input's script it verifies under, then checked as
//!   above; the final scriptSig and witness themselves are never used: miniscript rebuilds them
//!   from the kit's PSBT. A signature that verifies under no key of the script is refused;
//! * **a transaction the signer finalized** (Coldcard gives it back once its signatures are
//!   complete, Passport on microSD and Sparrow too): [`answer_from_transaction`] makes it the answer
//!   above, its scriptSigs and witnesses as final fields, and it goes through the same checks: the
//!   transaction without them must be the plan's byte for byte, and only its verified signatures
//!   are kept;
//! * **before any broadcast**: the finalized transaction has the plan's inputs, sequences,
//!   outputs (scripts and amounts), version and lock time; once its scriptSigs and witnesses are set
//!   aside it is the plan's unsigned transaction; when every input is segwit, its txid is the one
//!   the plan fixed before signing (a legacy input's scriptSig holds its signature, so no txid is
//!   fixed then); and its fee is the plan's and under the cap. Any difference blocks.
//!
//! The plan itself is held to its own transaction: one input listed for each input of the
//! transaction, each descriptor giving the script of the output it spends. A plan that is not is
//! refused, never a panic.
//!
//! The previous outputs given here must be proven by the caller: read again from the person's own
//! node, or carried by the full previous transaction, which this crate checks against the txid
//! when the PSBT holds it. A legacy input's signature does not commit to the amount it spends
//! (BIP 143 and 341 do, for segwit and Taproot): the kit's PSBT must then carry its full previous
//! transaction, or a plan that understates the amount would pass every check here and send the
//! difference to the miners as fee.

use core::fmt;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::{Input as PsbtInput, Output as PsbtOutput, Psbt};
use bitcoin::script::Instruction;
use bitcoin::secp256k1::{Message, Secp256k1, VerifyOnly, XOnlyPublicKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, TapLeafHash};
use bitcoin::{Amount, Script, ScriptBuf, Transaction, TxOut, Witness};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType};
use miniscript::psbt::PsbtExt as _;
use miniscript::{Descriptor, ForEachKey as _};

/// What the plan says of one input.
#[derive(Clone, Debug)]
pub struct ExpectedInput {
    /// The output it spends, proven by the caller.
    pub prevout: TxOut,
    /// The descriptor, at its index, that produces the output's script.
    pub descriptor: Descriptor<DefiniteDescriptorKey>,
}

/// What the plan says of the transaction.
#[derive(Clone, Debug)]
pub struct Expected {
    /// The unsigned transaction of the plan.
    pub unsigned_tx: Transaction,
    /// Its inputs, in order.
    pub inputs: Vec<ExpectedInput>,
    /// The plan's fee.
    pub fee: Amount,
    /// The cap.
    pub max_fee: Amount,
}

/// One check, as the report lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// For which input or output, and with what value.
    pub detail: String,
}

/// A verified signature and who made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The input.
    pub input: usize,
    /// The key, serialized (33 bytes for ECDSA, 32 for Schnorr: the output key of a key-path
    /// signature).
    pub key: Vec<u8>,
    /// The fingerprint of the key's origin, when the kit's PSBT records it (for a key-path
    /// signature, the origin of the internal key).
    pub fingerprint: Option<String>,
}

/// The finalized transaction and the record of how it was checked.
#[derive(Clone, Debug)]
pub struct Finalized {
    /// The transaction, ready for `testmempoolaccept` then broadcast.
    pub tx: Transaction,
    /// Every check, in order.
    pub checks: Vec<Check>,
    /// Every signature kept.
    pub signed: Vec<Signed>,
    /// What the answers carried that was not used (signatures by other keys, final fields).
    pub ignored: Vec<String>,
}

/// Why no transaction comes out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FinalizeError {
    /// An answer, or the kit's own PSBT, is not the plan's transaction.
    OtherTransaction {
        /// Which PSBT: `None` for the kit's own, else the answer's position.
        answer: Option<usize>,
    },
    /// A check failed; every check made is listed.
    Refused {
        /// The checks, the failed ones among them.
        checks: Vec<Check>,
    },
}

impl fmt::Display for FinalizeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherTransaction { answer: None } => {
                write!(formatter, "the kit's PSBT is not the plan's transaction")
            }
            Self::OtherTransaction { answer: Some(position) } => write!(
                formatter,
                "answer {position} is not the plan's transaction: the signer returned another transaction"
            ),
            Self::Refused { checks } => {
                let failed: Vec<String> = checks
                    .iter()
                    .filter(|check| !check.ok)
                    .map(|check| format!("{} ({})", check.name, check.detail))
                    .collect();
                write!(formatter, "refused: {}", failed.join("; "))
            }
        }
    }
}

impl std::error::Error for FinalizeError {}

// ---- The names of the checks, as the report lists them ------------------------------------------

const CHECK_PLAN_INPUTS: &str = "the plan lists one input for each input of its transaction";
const CHECK_DESCRIPTOR_GIVES_SCRIPT: &str = "the descriptor gives the script of the output spent";
const CHECK_PREVIOUS_OUTPUT_CARRIED: &str = "the kit's PSBT carries the plan's previous output";
const CHECK_PREVIOUS_TRANSACTION: &str =
    "the full previous transaction hashes to the outpoint's txid and holds the amount";
const CHECK_INPUT_TYPE: &str = "input type supported";
const CHECK_SIGHASH_ALL: &str = "sighash type ALL";
const CHECK_ECDSA_SIGNATURE: &str = "ECDSA signature valid for the plan's sighash";
const CHECK_FINAL_FIELD_SIGNATURE: &str = "a signature of the signer's finalization verifies under a key of the script";
const CHECK_KEY_PATH_SIGNATURE: &str = "Schnorr key-path signature valid for the plan's sighash";
const CHECK_SCRIPT_PATH_SIGNATURE: &str = "Schnorr script-path signature valid for the plan's sighash";
const CHECK_MINISCRIPT: &str = "finalized by miniscript, every input checked by its interpreter";
const CHECK_UNSIGNED_TRANSACTION: &str =
    "the transaction is the plan's once its scriptSigs and witnesses are set aside";
const CHECK_FIXED_TXID: &str = "txid equals the one the plan fixed before signing";
const CHECK_VERSION_AND_LOCK_TIME: &str = "version and lock time are the plan's";
const CHECK_INPUTS: &str = "inputs are the plan's (outpoints and sequences)";
const CHECK_OUTPUTS: &str = "outputs are the plan's (scripts and amounts), no output added";
const CHECK_FEE: &str = "fee equals the plan's and is under its cap";

/// BIP 341, "Script validation rules": with two witness elements or more, a last one whose first
/// byte is 0x50 is the annex.
const TAPROOT_ANNEX_TAG: u8 = 0x50;

// ---- An answer of a signer that finalized the transaction ---------------------------------------

/// A transaction a signer finalized, as an answer [`finalize`] reads: a version 0 PSBT whose unsigned
/// transaction is `tx` with its scriptSigs and witnesses set aside, and whose inputs carry them as
/// their final scriptSig and witness. Coldcard gives back the transaction itself once its
/// signatures are complete (a QR code of hex or a `BBQr` code of type `T` on a Coldcard Q,
/// `-final.txn` on microSD), and so do Passport on microSD and Sparrow.
///
/// Nothing of it is trusted here: [`finalize`] refuses it unless the transaction without its
/// scriptSigs and witnesses is the plan's byte for byte (inputs, sequences, outputs, version and lock
/// time), takes the signatures out of the final fields and verifies each one (a key of the input's
/// descriptor, the sighash recomputed from the plan, type `ALL`, or `DEFAULT` for Taproot), and
/// rebuilds the scriptSigs and witnesses from the kit's own PSBT; the fee is then held to the plan
/// and its cap.
#[must_use]
pub fn answer_from_transaction(tx: &Transaction) -> Psbt {
    let mut unsigned_tx = tx.clone();
    let inputs = unsigned_tx.input.iter_mut().map(input_of_final_fields).collect();
    let outputs = vec![PsbtOutput::default(); unsigned_tx.output.len()];
    Psbt {
        unsigned_tx,
        version: 0,
        xpub: std::collections::BTreeMap::default(),
        proprietary: std::collections::BTreeMap::default(),
        unknown: std::collections::BTreeMap::default(),
        inputs,
        outputs,
    }
}

/// The PSBT input of a transaction's input: its scriptSig and witness, taken out of it, as the
/// final fields.
fn input_of_final_fields(txin: &mut bitcoin::TxIn) -> PsbtInput {
    let script_sig = core::mem::take(&mut txin.script_sig);
    let witness = core::mem::take(&mut txin.witness);
    let mut input = PsbtInput::default();
    if !script_sig.is_empty() {
        input.final_script_sig = Some(script_sig);
    }
    if !witness.is_empty() {
        input.final_script_witness = Some(witness);
    }
    input
}

// ---- Finalization -------------------------------------------------------------------------------

/// Verifies the signatures of the answers and of the kit's own PSBT `base`, finalizes `base` with
/// the verified ones only, and holds the result to the plan.
///
/// # Errors
///
/// [`FinalizeError::OtherTransaction`] when `base` or an answer is not the plan's transaction;
/// [`FinalizeError::Refused`], with every check made, when any check fails.
pub fn finalize(base: &Psbt, answers: &[Psbt], expected: &Expected) -> Result<Finalized, FinalizeError> {
    check_same_transaction(base, &expected.unsigned_tx, None)?;
    for (position, answer) in answers.iter().enumerate() {
        check_same_transaction(answer, &expected.unsigned_tx, Some(position))?;
    }
    let mut report = Report::default();
    let plan_input_count = expected.unsigned_tx.input.len();
    let lists_every_input = expected.inputs.len() == plan_input_count;
    report.record(
        CHECK_PLAN_INPUTS,
        lists_every_input,
        format!("{} listed for {plan_input_count}", expected.inputs.len()),
    );
    if !lists_every_input {
        return Err(report.refusal());
    }
    let mut finalizer = Finalizer::new(base, expected, report);
    let sources = signature_sources(base, answers);
    for (index, planned) in expected.inputs.iter().enumerate() {
        finalizer.check_input(index, planned, base, &sources);
    }
    finalizer.finish(expected)
}

/// Every PSBT whose signatures are checked, and how the report names it: the answers, in their
/// order, then the kit's own PSBT, whose signatures are checked like theirs.
fn signature_sources<'psbt>(base: &'psbt Psbt, answers: &'psbt [Psbt]) -> Vec<(SignatureSource, &'psbt Psbt)> {
    let mut sources: Vec<(SignatureSource, &Psbt)> =
        answers.iter().enumerate().map(|(position, answer)| (SignatureSource::Answer(position), answer)).collect();
    sources.push((SignatureSource::KitPsbt, base));
    sources
}

/// `psbt` is the plan's transaction: its unsigned transaction byte for byte, and one input and one
/// output map for each input and output of it.
fn check_same_transaction(psbt: &Psbt, plan: &Transaction, position: Option<usize>) -> Result<(), FinalizeError> {
    let is_same_transaction = serialize(&psbt.unsigned_tx) == serialize(plan)
        && psbt.inputs.len() == plan.input.len()
        && psbt.outputs.len() == plan.output.len();
    if is_same_transaction {
        Ok(())
    } else {
        Err(FinalizeError::OtherTransaction { answer: position })
    }
}

/// The kit's PSBT without any signature or final field: only the signatures verified here enter it.
fn without_signatures(base: &Psbt) -> Psbt {
    let mut stripped = base.clone();
    for input in &mut stripped.inputs {
        input.partial_sigs.clear();
        input.tap_key_sig = None;
        input.tap_script_sigs.clear();
        input.final_script_sig = None;
        input.final_script_witness = None;
    }
    stripped
}

/// Where a signature came from, as the report names it.
#[derive(Clone, Copy, Debug)]
enum SignatureSource {
    /// The kit's own PSBT, read from a file like the answers.
    KitPsbt,
    /// An answer, by its position.
    Answer(usize),
}

impl fmt::Display for SignatureSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KitPsbt => write!(formatter, "the kit's PSBT"),
            Self::Answer(position) => write!(formatter, "answer {position}"),
        }
    }
}

/// The checks made, the signatures kept and what was set aside.
#[derive(Default)]
struct Report {
    checks: Vec<Check>,
    signed: Vec<Signed>,
    ignored: Vec<String>,
}

impl Report {
    fn record(&mut self, name: &'static str, ok: bool, detail: String) {
        self.checks.push(Check { name, ok, detail });
    }

    fn has_failed_check(&self) -> bool {
        self.checks.iter().any(|check| !check.ok)
    }

    fn refusal(self) -> FinalizeError {
        FinalizeError::Refused { checks: self.checks }
    }
}

/// What a Taproot descriptor gives of the output it spends: the output key a key-path signature
/// verifies under, the internal key whose origin names its signer, and the hashes of its leaves.
struct TaprootSpend {
    output_key: XOnlyPublicKey,
    internal_key: XOnlyPublicKey,
    leaf_hashes: Vec<TapLeafHash>,
}

/// One input of the plan, as its signatures are checked.
struct InputUnderCheck<'plan> {
    index: usize,
    planned: &'plan ExpectedInput,
    /// The keys of the input's descriptor, at its index.
    keys: Vec<bitcoin::PublicKey>,
    /// For a Taproot input, what its descriptor gives.
    taproot: Option<TaprootSpend>,
}

impl InputUnderCheck<'_> {
    fn x_only_keys(&self) -> Vec<XOnlyPublicKey> {
        self.keys.iter().map(|key| XOnlyPublicKey::from(key.inner)).collect()
    }

    /// A legacy input: its signature commits to no amount, and its scriptSig holds it.
    fn is_legacy(&self) -> bool {
        self.planned.descriptor.desc_type().segwit_version().is_none()
    }
}

/// The verification of every signature, and the kit's PSBT they are copied into.
struct Finalizer<'plan> {
    secp: Secp256k1<VerifyOnly>,
    plan: &'plan Transaction,
    sighashes: SighashCache<&'plan Transaction>,
    prevouts: Vec<TxOut>,
    /// The kit's PSBT, without the signatures it came with: the verified ones are copied here.
    kept: Psbt,
    report: Report,
}

impl<'plan> Finalizer<'plan> {
    fn new(base: &Psbt, expected: &'plan Expected, report: Report) -> Self {
        Self {
            secp: Secp256k1::verification_only(),
            plan: &expected.unsigned_tx,
            sighashes: SighashCache::new(&expected.unsigned_tx),
            prevouts: expected.inputs.iter().map(|input| input.prevout.clone()).collect(),
            kept: without_signatures(base),
            report,
        }
    }

    /// The checks of input `index`: the descriptor and the proof of the output it spends, then the
    /// signatures every source carries for it.
    fn check_input(
        &mut self,
        index: usize,
        planned: &'plan ExpectedInput,
        base: &Psbt,
        sources: &[(SignatureSource, &Psbt)],
    ) {
        let gives_script = planned.descriptor.script_pubkey() == planned.prevout.script_pubkey;
        self.report.record(CHECK_DESCRIPTOR_GIVES_SCRIPT, gives_script, format!("input {index}"));
        if !gives_script {
            return;
        }
        let input = self.input_under_check(index, planned);
        self.check_previous_output_proof(&input, base);
        for (source, psbt) in sources {
            if let Some(their_input) = psbt.inputs.get(index) {
                self.check_signatures_of(&input, *source, their_input);
            }
        }
    }

    fn input_under_check(&self, index: usize, planned: &'plan ExpectedInput) -> InputUnderCheck<'plan> {
        let derived = planned.descriptor.derived_descriptor(&self.secp);
        let mut keys = Vec::new();
        derived.for_each_key(|key| {
            keys.push(*key);
            true
        });
        InputUnderCheck { index, planned, keys, taproot: taproot_spend(&derived) }
    }

    /// The kit's PSBT carries the output the input spends: its full previous transaction, checked
    /// against the outpoint's txid and the plan's amount, or for a segwit input the output itself.
    fn check_previous_output_proof(&mut self, input: &InputUnderCheck, base: &Psbt) {
        let Some(base_input) = base.inputs.get(input.index) else {
            return;
        };
        let previous_transaction = base_input.non_witness_utxo.as_ref();
        let carries_spent_output = base_input.witness_utxo.as_ref() == Some(&input.planned.prevout);
        let is_carried = if input.is_legacy() {
            previous_transaction.is_some()
        } else {
            carries_spent_output || previous_transaction.is_some()
        };
        let detail = if input.is_legacy() && !is_carried {
            format!("input {}: a legacy input, whose amount only its full previous transaction proves", input.index)
        } else {
            format!("input {}", input.index)
        };
        self.report.record(CHECK_PREVIOUS_OUTPUT_CARRIED, is_carried, detail);
        if let Some(previous) = previous_transaction {
            let holds = self.previous_transaction_holds(input, previous);
            self.report.record(CHECK_PREVIOUS_TRANSACTION, holds, format!("input {}", input.index));
        }
    }

    fn previous_transaction_holds(&self, input: &InputUnderCheck, previous: &Transaction) -> bool {
        let Some(txin) = self.plan.input.get(input.index) else {
            return false;
        };
        let outpoint = txin.previous_output;
        let Ok(output_position) = usize::try_from(outpoint.vout) else {
            return false;
        };
        previous.compute_txid() == outpoint.txid && previous.output.get(output_position) == Some(&input.planned.prevout)
    }

    /// The signatures one source carries for an input: its partial signatures, and those of its
    /// final fields when it finalized the input.
    fn check_signatures_of(&mut self, input: &InputUnderCheck, source: SignatureSource, their_input: &PsbtInput) {
        let is_finalized = their_input.final_script_witness.is_some() || their_input.final_script_sig.is_some();
        let from_final_fields = if is_finalized {
            self.report.ignored.push(format!(
                "{source}, input {}: finalized by the signer: its signatures taken out and checked like the \
                 others, its final scriptSig and witness rebuilt here",
                input.index
            ));
            Some(self.signatures_of_final_fields(input, their_input))
        } else {
            None
        };
        self.check_signature_fields(input, source, their_input);
        if let Some(fields) = from_final_fields {
            self.check_signature_fields(input, source, &fields);
        }
    }

    fn check_signature_fields(&mut self, input: &InputUnderCheck, source: SignatureSource, fields: &PsbtInput) {
        if input.taproot.is_some() {
            self.check_taproot_signatures(input, source, fields);
        } else {
            self.check_ecdsa_signatures(input, source, fields);
        }
    }

    // ---- ECDSA ----------------------------------------------------------------------------------

    /// The checks of a source's ECDSA signatures for an input, the verified ones kept.
    fn check_ecdsa_signatures(&mut self, input: &InputUnderCheck, source: SignatureSource, fields: &PsbtInput) {
        let Ok(script_code) = input.planned.descriptor.script_code() else {
            self.report.record(CHECK_INPUT_TYPE, false, format!("input {}", input.index));
            return;
        };
        for (public_key, signature) in &fields.partial_sigs {
            if !input.keys.contains(public_key) {
                self.report
                    .ignored
                    .push(format!("{source}, input {}: a signature by a key the script does not use", input.index));
                continue;
            }
            let is_sighash_all = signature.sighash_type == EcdsaSighashType::All;
            let sighash_detail = format!("input {}: {}", input.index, signature.sighash_type);
            self.report.record(CHECK_SIGHASH_ALL, is_sighash_all, sighash_detail);
            let is_valid = is_sighash_all && self.ecdsa_signature_verifies(input, &script_code, public_key, signature);
            self.report.record(CHECK_ECDSA_SIGNATURE, is_valid, format!("input {}", input.index));
            if is_valid {
                self.keep_ecdsa_signature(input.index, *public_key, *signature);
            }
        }
    }

    /// The sighash of an input for `sighash_type`: BIP 143 for segwit v0, the legacy algorithm
    /// otherwise.
    fn ecdsa_sighash(
        &mut self,
        input: &InputUnderCheck,
        script_code: &Script,
        sighash_type: EcdsaSighashType,
    ) -> Option<Message> {
        let digest = if input.is_legacy() {
            let sighash = self.sighashes.legacy_signature_hash(input.index, script_code, sighash_type.to_u32());
            sighash.ok()?.to_byte_array()
        } else {
            let amount = input.planned.prevout.value;
            let sighash = self.sighashes.p2wsh_signature_hash(input.index, script_code, amount, sighash_type);
            sighash.ok()?.to_byte_array()
        };
        Some(Message::from_digest(digest))
    }

    fn ecdsa_signature_verifies(
        &mut self,
        input: &InputUnderCheck,
        script_code: &Script,
        public_key: &bitcoin::PublicKey,
        signature: &bitcoin::ecdsa::Signature,
    ) -> bool {
        let Some(message) = self.ecdsa_sighash(input, script_code, signature.sighash_type) else {
            return false;
        };
        self.secp.verify_ecdsa(&message, &signature.signature, &public_key.inner).is_ok()
    }

    fn keep_ecdsa_signature(
        &mut self,
        index: usize,
        public_key: bitcoin::PublicKey,
        signature: bitcoin::ecdsa::Signature,
    ) {
        let Some(kept_input) = self.kept.inputs.get_mut(index) else {
            return;
        };
        let is_new = kept_input.partial_sigs.insert(public_key, signature).is_none();
        if is_new {
            let fingerprint = kept_input.bip32_derivation.get(&public_key.inner).map(|(origin, _)| origin.to_string());
            self.report.signed.push(Signed { input: index, key: public_key.to_bytes(), fingerprint });
        }
    }

    // ---- Taproot --------------------------------------------------------------------------------

    /// The checks of a source's Schnorr signatures for a Taproot input, the verified ones kept.
    fn check_taproot_signatures(&mut self, input: &InputUnderCheck, source: SignatureSource, fields: &PsbtInput) {
        let Some(taproot) = &input.taproot else {
            return;
        };
        if let Some(signature) = fields.tap_key_sig {
            let is_valid = is_accepted_taproot_sighash_type(signature.sighash_type)
                && self.key_path_signature_verifies(input.index, taproot.output_key, &signature);
            let detail = format!("input {}: {}", input.index, signature.sighash_type);
            self.report.record(CHECK_KEY_PATH_SIGNATURE, is_valid, detail);
            if is_valid {
                self.keep_key_path_signature(input.index, taproot, signature);
            }
        }
        let x_only_keys = input.x_only_keys();
        for (&(key, leaf_hash), signature) in &fields.tap_script_sigs {
            if !x_only_keys.contains(&key) {
                self.report.ignored.push(format!(
                    "{source}, input {}: a script-path signature by a key the tree does not use",
                    input.index
                ));
                continue;
            }
            if !taproot.leaf_hashes.contains(&leaf_hash) {
                self.report.ignored.push(format!(
                    "{source}, input {}: a script-path signature for a leaf the descriptor does not have",
                    input.index
                ));
                continue;
            }
            let is_valid = is_accepted_taproot_sighash_type(signature.sighash_type)
                && self.script_path_signature_verifies(input.index, key, leaf_hash, signature);
            let detail = format!("input {}: {}", input.index, signature.sighash_type);
            self.report.record(CHECK_SCRIPT_PATH_SIGNATURE, is_valid, detail);
            if is_valid {
                self.keep_script_path_signature(input.index, key, leaf_hash, *signature);
            }
        }
    }

    fn key_path_signature_verifies(
        &mut self,
        index: usize,
        output_key: XOnlyPublicKey,
        signature: &bitcoin::taproot::Signature,
    ) -> bool {
        let prevouts = Prevouts::All(&self.prevouts);
        let Ok(sighash) = self.sighashes.taproot_key_spend_signature_hash(index, &prevouts, signature.sighash_type)
        else {
            return false;
        };
        let message = Message::from_digest(sighash.to_byte_array());
        self.secp.verify_schnorr(&signature.signature, &message, &output_key).is_ok()
    }

    fn script_path_signature_verifies(
        &mut self,
        index: usize,
        key: XOnlyPublicKey,
        leaf_hash: TapLeafHash,
        signature: &bitcoin::taproot::Signature,
    ) -> bool {
        let prevouts = Prevouts::All(&self.prevouts);
        let sighash =
            self.sighashes.taproot_script_spend_signature_hash(index, &prevouts, leaf_hash, signature.sighash_type);
        let Ok(sighash) = sighash else {
            return false;
        };
        let message = Message::from_digest(sighash.to_byte_array());
        self.secp.verify_schnorr(&signature.signature, &message, &key).is_ok()
    }

    fn keep_key_path_signature(
        &mut self,
        index: usize,
        taproot: &TaprootSpend,
        signature: bitcoin::taproot::Signature,
    ) {
        let Some(kept_input) = self.kept.inputs.get_mut(index) else {
            return;
        };
        let is_new = kept_input.tap_key_sig.replace(signature).is_none();
        if is_new {
            let fingerprint = kept_input
                .tap_key_origins
                .get(&taproot.internal_key)
                .map(|(_leaf_hashes, (origin, _path))| origin.to_string());
            let key = taproot.output_key.serialize().to_vec();
            self.report.signed.push(Signed { input: index, key, fingerprint });
        }
    }

    fn keep_script_path_signature(
        &mut self,
        index: usize,
        key: XOnlyPublicKey,
        leaf_hash: TapLeafHash,
        signature: bitcoin::taproot::Signature,
    ) {
        let Some(kept_input) = self.kept.inputs.get_mut(index) else {
            return;
        };
        let is_new = kept_input.tap_script_sigs.insert((key, leaf_hash), signature).is_none();
        if is_new {
            let fingerprint =
                kept_input.tap_key_origins.get(&key).map(|(_leaf_hashes, (origin, _path))| origin.to_string());
            self.report.signed.push(Signed { input: index, key: key.serialize().to_vec(), fingerprint });
        }
    }

    // ---- The signatures of a signer's finalization ----------------------------------------------

    /// The signatures of an input a signer finalized, as the fields of an input it had not: each
    /// signature of its final scriptSig and witness under the key of the script it verifies with,
    /// for the sighash type it carries (the checks that follow refuse any type but `ALL`). Only the
    /// pushes that can be signatures are read: the last push (the key, or the redeem or witness
    /// script) and a Taproot script and control block are left, an annex too. A signature that
    /// verifies under no key of the script is a failed check. Nothing else of the final fields is
    /// kept.
    fn signatures_of_final_fields(&mut self, input: &InputUnderCheck, their_input: &PsbtInput) -> PsbtInput {
        let witness: Vec<&[u8]> =
            their_input.final_script_witness.as_ref().map_or_else(Vec::new, |w| w.iter().collect());
        if input.taproot.is_some() {
            return self.taproot_signatures_of_final_witness(input, &witness_without_annex(witness));
        }
        let script_sig_pushes = signature_candidates_of_script_sig(input, their_input.final_script_sig.as_deref());
        let witness_candidates = witness.split_last().map_or(&[][..], |(_last, before)| before);
        let candidates = script_sig_pushes.iter().map(Vec::as_slice).chain(witness_candidates.iter().copied());
        self.ecdsa_signatures_of_candidates(input, candidates)
    }

    fn ecdsa_signatures_of_candidates<'bytes>(
        &mut self,
        input: &InputUnderCheck,
        candidates: impl Iterator<Item = &'bytes [u8]>,
    ) -> PsbtInput {
        let mut found = PsbtInput::default();
        let Ok(script_code) = input.planned.descriptor.script_code() else {
            return found;
        };
        for candidate in candidates {
            let Ok(signature) = bitcoin::ecdsa::Signature::from_slice(candidate) else {
                continue;
            };
            let signer = input
                .keys
                .iter()
                .find(|key| self.ecdsa_signature_verifies(input, &script_code, key, &signature))
                .copied();
            match signer {
                Some(key) => {
                    found.partial_sigs.insert(key, signature);
                }
                None => self.record_unmatched_final_signature(input.index),
            }
        }
        found
    }

    fn taproot_signatures_of_final_witness(&mut self, input: &InputUnderCheck, witness: &[&[u8]]) -> PsbtInput {
        let mut found = PsbtInput::default();
        let Some(taproot) = &input.taproot else {
            return found;
        };
        match witness {
            [] => {}
            [key_path_signature] => {
                let Ok(signature) = bitcoin::taproot::Signature::from_slice(key_path_signature) else {
                    return found;
                };
                if self.key_path_signature_verifies(input.index, taproot.output_key, &signature) {
                    found.tap_key_sig = Some(signature);
                } else {
                    self.record_unmatched_final_signature(input.index);
                }
            }
            [stack @ .., script, control_block] => {
                let Ok(control_block) = ControlBlock::decode(control_block) else {
                    return found;
                };
                let leaf_hash =
                    TapLeafHash::from_script(&ScriptBuf::from_bytes(script.to_vec()), control_block.leaf_version);
                self.script_path_signatures_of_stack(input, leaf_hash, stack, &mut found);
            }
        }
        found
    }

    fn script_path_signatures_of_stack(
        &mut self,
        input: &InputUnderCheck,
        leaf_hash: TapLeafHash,
        stack: &[&[u8]],
        found: &mut PsbtInput,
    ) {
        let x_only_keys = input.x_only_keys();
        for element in stack {
            let Ok(signature) = bitcoin::taproot::Signature::from_slice(element) else {
                continue;
            };
            let signer = x_only_keys
                .iter()
                .find(|key| self.script_path_signature_verifies(input.index, **key, leaf_hash, &signature))
                .copied();
            match signer {
                Some(key) => {
                    found.tap_script_sigs.insert((key, leaf_hash), signature);
                }
                None => self.record_unmatched_final_signature(input.index),
            }
        }
    }

    fn record_unmatched_final_signature(&mut self, index: usize) {
        self.report.record(CHECK_FINAL_FIELD_SIGNATURE, false, format!("input {index}"));
    }

    // ---- Once every signature is checked --------------------------------------------------------

    /// Miniscript finalizes the kit's PSBT from the verified signatures, then the transaction is
    /// held to the plan.
    fn finish(mut self, expected: &Expected) -> Result<Finalized, FinalizeError> {
        if self.report.has_failed_check() {
            return Err(self.report.refusal());
        }
        if let Err(errors) = self.kept.finalize_mut(&self.secp) {
            let detail = missing_signatures_detail(&self.kept, &errors);
            self.report.record(CHECK_MINISCRIPT, false, detail);
            return Err(self.report.refusal());
        }
        self.report.record(CHECK_MINISCRIPT, true, String::new());
        let final_tx = self.kept.extract_tx_unchecked_fee_rate();
        hold_to_plan(&final_tx, expected, &self.prevouts, &mut self.report);
        if self.report.has_failed_check() {
            return Err(self.report.refusal());
        }
        let Report { checks, signed, ignored } = self.report;
        Ok(Finalized { tx: final_tx, checks, signed, ignored })
    }
}

/// The type of a Schnorr signature the kit accepts: `DEFAULT`, or `ALL` written out (BIP 341).
fn is_accepted_taproot_sighash_type(sighash_type: TapSighashType) -> bool {
    matches!(sighash_type, TapSighashType::Default | TapSighashType::All)
}

/// What a Taproot descriptor gives of its output; `None` for any other descriptor.
fn taproot_spend(derived: &Descriptor<bitcoin::PublicKey>) -> Option<TaprootSpend> {
    let Descriptor::Tr(taproot) = derived else {
        return None;
    };
    let spend_info = taproot.spend_info();
    Some(TaprootSpend {
        output_key: spend_info.output_key().to_x_only_public_key(),
        internal_key: spend_info.internal_key(),
        leaf_hashes: spend_info.leaves().map(|leaf| leaf.leaf_hash()).collect(),
    })
}

/// A Taproot witness without its annex (BIP 341), which no signature of the kit's commits to.
fn witness_without_annex(mut witness: Vec<&[u8]>) -> Vec<&[u8]> {
    let ends_with_annex =
        witness.len() >= 2 && witness.last().and_then(|element| element.first()) == Some(&TAPROOT_ANNEX_TAG);
    if ends_with_annex {
        witness.pop();
    }
    witness
}

/// The pushes of a final scriptSig that may be signatures: every push but the last, which is the
/// key or the redeem script, except in a bare script, which has neither.
fn signature_candidates_of_script_sig(input: &InputUnderCheck, script_sig: Option<&Script>) -> Vec<Vec<u8>> {
    let Some(script_sig) = script_sig else {
        return Vec::new();
    };
    let mut pushes: Vec<Vec<u8>> = script_sig
        .instructions()
        .map_while(Result::ok)
        .filter_map(|instruction| match instruction {
            Instruction::PushBytes(bytes) => Some(bytes.as_bytes().to_vec()),
            Instruction::Op(_) => None,
        })
        .collect();
    let is_bare = input.planned.descriptor.desc_type() == DescriptorType::Bare;
    if !is_bare {
        pushes.pop();
    }
    pushes
}

/// Why miniscript could not finalize: which inputs lack the signatures their scripts need, and
/// miniscript's own words.
fn missing_signatures_detail(kept: &Psbt, errors: &[miniscript::psbt::Error]) -> String {
    let unfinalized: Vec<String> = kept
        .inputs
        .iter()
        .enumerate()
        .filter(|(_index, input)| input.final_script_witness.is_none() && input.final_script_sig.is_none())
        .map(|(index, _input)| index.to_string())
        .collect();
    let which = match unfinalized.as_slice() {
        [] => "an input: the answers do not carry the valid signatures its script needs".to_string(),
        [index] => format!("input {index}: the answers do not carry the valid signatures its script needs"),
        indexes => {
            format!("inputs {}: the answers do not carry the valid signatures their scripts need", indexes.join(", "))
        }
    };
    let miniscript_words: Vec<String> = errors.iter().map(ToString::to_string).collect();
    format!("{which}; give the answer of each signer and cosigner (miniscript: {})", miniscript_words.join("; "))
}

// ---- Before any broadcast -----------------------------------------------------------------------

/// Before any broadcast: the finalized transaction is the plan's.
fn hold_to_plan(final_tx: &Transaction, expected: &Expected, prevouts: &[TxOut], report: &mut Report) {
    let plan = &expected.unsigned_tx;
    let unsigned_txid = without_scripts_and_witnesses(final_tx).compute_txid();
    report.record(CHECK_UNSIGNED_TRANSACTION, unsigned_txid == plan.compute_txid(), unsigned_txid.to_string());
    // The txid the plan fixed before signing, when every input is segwit: a P2SH-wrapped input
    // counted with the push of its redeem script. A legacy input's scriptSig holds its signature.
    let is_all_segwit = expected.inputs.iter().all(|input| input.descriptor.desc_type().segwit_version().is_some());
    if is_all_segwit {
        let final_txid = final_tx.compute_txid();
        report.record(CHECK_FIXED_TXID, final_txid == txid_fixed_before_signing(expected), final_txid.to_string());
    }
    let same_version_and_lock_time = final_tx.version == plan.version && final_tx.lock_time == plan.lock_time;
    report.record(CHECK_VERSION_AND_LOCK_TIME, same_version_and_lock_time, String::new());
    report.record(CHECK_INPUTS, same_inputs(final_tx, plan), format!("{} inputs", final_tx.input.len()));
    report.record(CHECK_OUTPUTS, final_tx.output == plan.output, format!("{} outputs", final_tx.output.len()));
    check_fee(final_tx, expected, prevouts, report);
}

fn without_scripts_and_witnesses(tx: &Transaction) -> Transaction {
    let mut bare = tx.clone();
    for txin in &mut bare.input {
        txin.script_sig = ScriptBuf::new();
        txin.witness = Witness::new();
    }
    bare
}

fn txid_fixed_before_signing(expected: &Expected) -> bitcoin::Txid {
    let mut shape = expected.unsigned_tx.clone();
    for (txin, input) in shape.input.iter_mut().zip(&expected.inputs) {
        txin.script_sig = input.descriptor.unsigned_script_sig();
    }
    shape.compute_txid()
}

fn same_inputs(final_tx: &Transaction, plan: &Transaction) -> bool {
    let same_count = final_tx.input.len() == plan.input.len();
    let same_each = final_tx.input.iter().zip(&plan.input).all(|(final_input, plan_input)| {
        final_input.previous_output == plan_input.previous_output && final_input.sequence == plan_input.sequence
    });
    same_count && same_each
}

/// The fee, from the plan's proven amounts, is the plan's and under its cap. Sums that cannot
/// overflow: amounts read from a file are added with a check, and a sum past what 64 bits hold is
/// no fee.
fn check_fee(final_tx: &Transaction, expected: &Expected, prevouts: &[TxOut], report: &mut Report) {
    let sum_in = checked_sum(prevouts.iter().map(|prevout| prevout.value));
    let sum_out = checked_sum(final_tx.output.iter().map(|output| output.value));
    let (fee, detail) = match (sum_in, sum_out) {
        (Some(sum_in), Some(sum_out)) if sum_in >= sum_out => {
            let fee = sum_in - sum_out;
            (Some(fee), format!("{} sats", fee.to_sat()))
        }
        (Some(sum_in), Some(sum_out)) => {
            let excess = sum_out - sum_in;
            (None, format!("outputs exceed the inputs by {} sats", excess.to_sat()))
        }
        _ => (None, "amounts that add up past what 64 bits hold".to_string()),
    };
    let is_plan_fee = fee == Some(expected.fee) && expected.fee <= expected.max_fee;
    report.record(CHECK_FEE, is_plan_fee, detail);
}

fn checked_sum(mut amounts: impl Iterator<Item = Amount>) -> Option<Amount> {
    amounts.try_fold(Amount::ZERO, Amount::checked_add)
}
