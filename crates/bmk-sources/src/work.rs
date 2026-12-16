//! The work a header of the main network must carry, so that a server cannot make up a block for
//! nothing.
//!
//! A light-mode source checks every block it relies on against a header the server gives. On the
//! main network ([`crate::script_scan`] calls this module there only) a header is refused unless its
//! hash meets its own target (`Header::validate_pow`) and that target is no easier than the network
//! can have at the height the server gives it ([`easiest_target`]). The floor starts from a
//! checkpoint pinned in the kit: the target of retarget period 486 (blocks 979,776 to 981,791,
//! December 2026), which every block of that period carries. At each retarget the network's rule
//! lets the target rise at most fourfold (Bitcoin Core, `pow.cpp`, `CalculateNextWorkRequired`): the
//! floor follows that rule for two periods after the checkpoint's and then stays put, so a header
//! that asks less than a sixteenth of the checkpoint's difficulty is refused at any later height,
//! and a server cannot ask less work by naming a higher height. If the network's difficulty ever
//! fell that low (its deepest fall from a peak, May to July 2021, was to about 55%), the kit would
//! refuse every reading until a release with a newer checkpoint.
//!
//! Going back from the checkpoint the floor falls fourfold per period (one period more for the
//! rounding of the compact target), down to the network's minimum some 23 periods before it: an old
//! block carried that little work, and a server with mining hardware can still make one up. That is
//! the limit `THREAT-MODEL.md` states: such a block can add an output that does not exist, which any
//! transaction spending it shows (every node refuses it), or show a spend, never hide an output (a
//! server can do that by leaving a transaction out anyway). A block from the checkpoint on counts only
//! with the five blocks above it linked to it ([`LINKED`]), and the tip's height is read from its
//! first transaction (BIP 34, [`check_coinbase_height`]).

use bitcoin::block::Header;
use bitcoin::script::Instruction;
use bitcoin::{CompactTarget, Network, Target, Transaction, Txid};

use crate::merkle::is_64_byte_transaction;

/// The first block of the retarget period whose target the kit pins (period 486).
pub const CHECKPOINT_HEIGHT: u32 = 979_776;
/// The target of that period, in the header's compact form: the bits of every block of it, as
/// mempool.space, blockstream.info, Fulcrum and `ElectrumX` served them on 2026-12-14 (block 980,032,
/// 00000000000000000001ff143102d2a902de4e2cdb7259d467b7a51ae44b443d, among others).
pub const CHECKPOINT_BITS: u32 = 0x1702_1709;
/// Blocks per retarget period.
pub const RETARGET_PERIOD: u32 = 2016;
/// Retargets after the checkpoint's period the floor follows: two, a sixteenth of its difficulty.
pub const FLOOR_PERIODS: u32 = 2;
/// Headers that must link, by `prev_blockhash`, from a listed block at or above the checkpoint: the
/// block and the five above it, or up to the tip. Up to six confirmations are counted along work.
pub const LINKED: u32 = 6;

/// The easiest target a main-network header at `height` may have.
#[must_use]
pub fn easiest_target(height: u32) -> Target {
    let period = height / RETARGET_PERIOD;
    let pinned_period = CHECKPOINT_HEIGHT / RETARGET_PERIOD;
    // After the checkpoint, fourfold per retarget, two at most. Before it, fourfold per retarget
    // back, and once more: Core rounds each new target down to its compact form (by less than one
    // part in 2^15), so k periods back the target may have been a little more than 4^k times the
    // checkpoint's, but less than twice that while k stays under 22,000.
    let rises =
        if period >= pinned_period { (period - pinned_period).min(FLOOR_PERIODS) } else { pinned_period - period + 1 };
    let mut target = Target::from_compact(CompactTarget::from_consensus(CHECKPOINT_BITS));
    for _ in 0..rises {
        let next = target.max_transition_threshold(Network::Bitcoin);
        if next == target {
            break;
        }
        target = next;
    }
    target
}

/// Refuses a main-network header that asks less work than the floor at `height`, or whose hash does
/// not meet its own target.
///
/// # Errors
///
/// When the header asks less work than the floor, or its hash does not meet its target.
pub fn check_header(height: u32, header: &Header) -> Result<(), String> {
    let target = header.target();
    let floor = easiest_target(height);
    if target > floor {
        return Err(format!(
            "block {height}: its header asks less work than the main network can at that height (difficulty {:.0}, \
             where the kit's floor is {:.0}): the server made it up, or this kit's checkpoint is older than a fall \
             of the network's difficulty below a sixteenth of it",
            target.difficulty_float(),
            floor.difficulty_float()
        ));
    }
    header.validate_pow(target).map(|_| ()).map_err(|_| {
        format!("block {height}: its header does not carry the work its own target asks: no work was done for it")
    })
}

/// The first transaction of block `height`, as the server gives it for `txid`: a coinbase whose
/// txid is `txid` (64 bytes without its witness refused, as for any listed transaction).
///
/// # Errors
///
/// When `raw` is not a transaction, is another one, is not a coinbase, or is 64 bytes without its
/// witness.
pub fn first_transaction(raw: &[u8], txid: &Txid, height: u32) -> Result<Transaction, String> {
    let transaction: Transaction = bitcoin::consensus::deserialize(raw)
        .map_err(|_| format!("the first transaction of block {height} the server gives is not a transaction"))?;
    if transaction.compute_txid() != *txid {
        return Err(format!("the server returned another transaction for {txid}, the first of block {height}"));
    }
    if !transaction.is_coinbase() {
        return Err(format!(
            "{txid}, which the server gives as the first transaction of block {height}, is not a coinbase"
        ));
    }
    if is_64_byte_transaction(&transaction) {
        return Err(format!("{txid} is 64 bytes without its witness; a Merkle proof cannot vouch for it"));
    }
    Ok(transaction)
}

/// Refuses, on the main network, a block below the first whose coinbase states its height (BIP 34,
/// block 227,931, Bitcoin Core's `BIP34Height`): the kit holds a server to the height it names by
/// that statement, and before it nothing in the block does (BMK-PQX-02). The refusal says what to
/// do instead: read at that block or later, or from a node of one's own, which no server can lie to.
///
/// # Errors
///
/// When `height` is below the main network's BIP 34 height.
pub fn check_height_stated(height: u32) -> Result<(), String> {
    let first_stated = bitcoin::params::Params::MAINNET.bip34_height;
    if height >= first_stated {
        return Ok(());
    }
    Err(format!(
        "block {height} is older than block {first_stated}, the first whose first transaction states its height \
         (BIP 34): a server could name any block of the chain as block {height}, and nothing in it would say \
         otherwise. Read at block {first_stated} or later, or from your own node (bmk-facts full, or wallet with a \
         birthday), whose blocks no server chooses"
    ))
}

/// Refuses a block whose first transaction does not start its `scriptSig` with `height`, as BIP 34
/// asks and Bitcoin Core checks (`CScript() << nHeight`, then a prefix comparison).
///
/// # Errors
///
/// When the first push of the coinbase's `scriptSig` is not `height`.
pub fn check_coinbase_height(coinbase: &Transaction, height: u32) -> Result<(), String> {
    let expected = bitcoin::script::Builder::new().push_int(i64::from(height)).into_script();
    let script_sig = coinbase.input.first().map(|input| input.script_sig.clone()).unwrap_or_default();
    if script_sig.as_bytes().starts_with(expected.as_bytes()) {
        return Ok(());
    }
    // A height the first push states otherwise, to name it in the error.
    let stated_height = match script_sig.instructions().next() {
        Some(Ok(Instruction::PushBytes(push))) => bitcoin::script::read_scriptint_non_minimal(push.as_bytes()).ok(),
        _ => None,
    };
    Err(match stated_height {
        Some(stated_height) => format!(
            "the server names its tip block {height}, and that block's first transaction says block {stated_height} (BIP 34): \
             the height is the server's word, refused"
        ),
        None => format!(
            "the server names its tip block {height}, and that block's first transaction does not state it (BIP 34): \
             the height is the server's word, refused"
        ),
    })
}
