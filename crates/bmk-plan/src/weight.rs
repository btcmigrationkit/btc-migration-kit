//! The weight of a transaction once signed, bounded from above before anything is signed, and the
//! signature operations of the scripts it spends, as a node counts them before it relays it.

use bitcoin::opcodes::all::{
    OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_PUSHNUM_1, OP_PUSHNUM_16,
};
use bitcoin::script::Instruction;
use bitcoin::{Script, Transaction, Weight};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType, ShInner};
use miniscript::Descriptor;

/// What Bitcoin Core counts for an `OP_CHECKMULTISIG(VERIFY)` whose key count it cannot read
/// (`MAX_PUBKEYS_PER_MULTISIG`, src/script/script.h).
const MAX_PUBKEYS_PER_MULTISIG: usize = 20;

/// The number `OP_1` to `OP_16` pushes, if `opcode` is one of them.
fn small_number(opcode: bitcoin::Opcode) -> Option<usize> {
    let code = opcode.to_u8();
    let (first, last) = (OP_PUSHNUM_1.to_u8(), OP_PUSHNUM_16.to_u8());
    (first..=last).contains(&code).then(|| usize::from(code - first) + 1)
}

/// The signature operations of `script` counted as Bitcoin Core counts them accurately
/// (`CScript::GetSigOpCount(true)`, src/script/script.cpp:159 at the tag v32.1): one for each
/// `OP_CHECKSIG` or `OP_CHECKSIGVERIFY`; for `OP_CHECKMULTISIG(VERIFY)`, the number the opcode just
/// before it pushes when that is `OP_1` to `OP_16`, and 20 otherwise. A push that does not decode
/// ends the count, as there.
fn sigops(script: &Script) -> usize {
    let mut count = 0;
    let mut previous_opcode = None;
    for instruction in script.instructions() {
        let Ok(instruction) = instruction else { break };
        let opcode = match instruction {
            Instruction::Op(opcode) => Some(opcode),
            Instruction::PushBytes(_) => None,
        };
        match opcode {
            Some(OP_CHECKSIG | OP_CHECKSIGVERIFY) => count += 1,
            Some(OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY) => {
                count += previous_opcode.and_then(small_number).unwrap_or(MAX_PUBKEYS_PER_MULTISIG);
            }
            _ => {}
        }
        previous_opcode = opcode;
    }
    count
}

/// The legacy signature operations an input spending an output of `descriptor` adds, as BIP 54 counts them
/// and Bitcoin Core 32.1 holds a transaction to before it relays it (`CheckSigopsBIP54`,
/// src/policy/policy.cpp:170 at the tag v32.1): those of its scriptSig, none for the pushes the kit's
/// inputs carry, and those of the spent script, its redeem script for a P2SH output. A witness
/// program, P2SH-wrapped or not, counts none.
pub(crate) fn legacy_sigops(descriptor: &Descriptor<DefiniteDescriptorKey>) -> usize {
    match descriptor {
        Descriptor::Sh(sh) => match sh.as_inner() {
            ShInner::Wsh(_) | ShInner::Wpkh(_) => 0,
            ShInner::SortedMulti(_) | ShInner::Ms(_) => sigops(&sh.inner_script()),
        },
        Descriptor::Bare(_) | Descriptor::Pkh(_) => sigops(&descriptor.script_pubkey()),
        Descriptor::Wpkh(_) | Descriptor::Wsh(_) | Descriptor::Tr(_) => 0,
    }
}

/// Whether spending an output of `descriptor` puts a witness in the input (and so its txid is fixed by the
/// unsigned transaction).
pub(crate) fn is_segwit(descriptor: &Descriptor<DefiniteDescriptorKey>) -> bool {
    !matches!(
        descriptor.desc_type(),
        DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
    )
}

/// The weight of the segwit marker and flag bytes of a transaction with a witness (BIP 144).
const MARKER_AND_FLAG: Weight = Weight::from_wu(2);

/// The weight of one input's witness item count when its witness is empty, as it stays for a
/// non-segwit input of a segwit transaction (one byte, BIP 144). A segwit input's count is in its
/// satisfaction bound beyond this byte.
const EMPTY_WITNESS_COUNT: Weight = Weight::from_wu(1);

/// An upper bound of the weight once signed: the unsigned transaction's weight, each input's
/// satisfaction bound (miniscript `max_weight_to_satisfy`, the growth of the input once satisfied),
/// and, when any input is segwit, the marker and the flag (2 weight units) and the witness item
/// count of every input (1 weight unit each, an empty witness included).
pub(crate) fn signed_weight(
    unsigned: &Transaction,
    satisfactions: impl Iterator<Item = Weight>,
    any_segwit: bool,
) -> Weight {
    let satisfied: Weight = satisfactions.fold(Weight::ZERO, |sum, weight| sum + weight);
    let witness_overhead = if any_segwit {
        MARKER_AND_FLAG + Weight::from_wu_usize(unsigned.input.len()) * EMPTY_WITNESS_COUNT.to_wu()
    } else {
        Weight::ZERO
    };
    unsigned.weight() + satisfied + witness_overhead
}
