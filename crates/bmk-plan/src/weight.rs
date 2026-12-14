//! The weight of a transaction once signed, bounded from above before anything is signed, and the
//! signature operations of the scripts it spends, as a node counts them before it relays it.

use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY};
use bitcoin::script::Instruction;
use bitcoin::{Script, Transaction, Weight};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType, ShInner};
use miniscript::Descriptor;

/// The signature operations of `script` counted as Bitcoin Core counts them accurately
/// (`CScript::GetSigOpCount(true)`, src/script/script.cpp:159 at the tag v32.1): one for each
/// `OP_CHECKSIG` or `OP_CHECKSIGVERIFY`; for `OP_CHECKMULTISIG(VERIFY)`, the number the opcode just
/// before it pushes when that is `OP_1` to `OP_16`, and 20 otherwise. A push that does not decode
/// ends the count, as there.
fn sigops(script: &Script) -> usize {
    let mut n = 0;
    let mut last = None;
    for instruction in script.instructions() {
        let Ok(instruction) = instruction else { break };
        let op = match instruction {
            Instruction::Op(op) => Some(op),
            Instruction::PushBytes(_) => None,
        };
        match op {
            Some(OP_CHECKSIG | OP_CHECKSIGVERIFY) => n += 1,
            Some(OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY) => {
                // OP_1 to OP_16 are 0x51 to 0x60.
                n += match last.map(bitcoin::Opcode::to_u8) {
                    Some(code @ 0x51..=0x60) => usize::from(code - 0x50),
                    _ => 20,
                };
            }
            _ => {}
        }
        last = op;
    }
    n
}

/// The legacy signature operations an input spending an output of `d` adds, as BIP 54 counts them
/// and Bitcoin Core 32.1 holds a transaction to before it relays it (`CheckSigopsBIP54`,
/// src/policy/policy.cpp:170 at the tag v32.1): those of its scriptSig, none for the pushes the kit's
/// inputs carry, and those of the spent script, its redeem script for a P2SH output. A witness
/// program, P2SH-wrapped or not, counts none.
pub(crate) fn legacy_sigops(d: &Descriptor<DefiniteDescriptorKey>) -> usize {
    match d {
        Descriptor::Sh(sh) => match sh.as_inner() {
            ShInner::Wsh(_) | ShInner::Wpkh(_) => 0,
            ShInner::SortedMulti(_) | ShInner::Ms(_) => sigops(&sh.inner_script()),
        },
        Descriptor::Bare(_) | Descriptor::Pkh(_) => sigops(&d.script_pubkey()),
        Descriptor::Wpkh(_) | Descriptor::Wsh(_) | Descriptor::Tr(_) => 0,
    }
}

/// Whether spending an output of `d` puts a witness in the input (and so its txid is fixed by the
/// unsigned transaction).
pub(crate) fn is_segwit(d: &Descriptor<DefiniteDescriptorKey>) -> bool {
    !matches!(
        d.desc_type(),
        DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
    )
}

/// An upper bound of the weight once signed: the unsigned transaction's weight, each input's
/// satisfaction bound (miniscript `max_weight_to_satisfy`, the growth of the input once satisfied),
/// and, when any input is segwit, the marker and the flag (2 weight units) and the witness item
/// count of every input (1 weight unit each, an empty witness included).
pub(crate) fn signed_weight(
    unsigned: &Transaction,
    satisfactions: impl Iterator<Item = Weight>,
    any_segwit: bool,
) -> Weight {
    let satisfied: Weight = satisfactions.fold(Weight::ZERO, |a, w| a + w);
    let witness_overhead = if any_segwit { Weight::from_wu(2 + unsigned.input.len() as u64) } else { Weight::ZERO };
    unsigned.weight() + satisfied + witness_overhead
}
