//! The wallet's scripts, derived with the kit's own `Deriver` and the scan's own
//! derivation rule ([`bmk_scan::derivation_reach`]: the gap limit, then room for
//! a migration plan's new addresses), so that the facts a source writes cover
//! exactly the scripts the scan will look up. The source answers "used? holding
//! unspent outputs?" for a batch of scripts at a time.

use bitcoin::ScriptBuf;
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::{six_encodings, XCoord};
use bmk_inputs::descriptors::{Deriver, ParsedDescriptor, SingleDescriptor, SingleForm};
use bmk_scan::{derivation_reach, ScriptUse, MAX_DERIVATION_INDEX};
use miniscript::descriptor::DescriptorType;

pub struct WalletScript {
    pub script: ScriptBuf,
    /// x-coordinates of the keys the script uses.
    pub keys: Vec<XCoord>,
    /// The redeem or witness script of a script-hash output.
    pub inner: Option<ScriptBuf>,
    /// For a ranged descriptor: its position among the wallet's single descriptors, and the index.
    pub chain: Option<(usize, u32)>,
}

fn derive_one(deriver: &Deriver, single: &SingleDescriptor, index: u32) -> Result<WalletScript, String> {
    let d = deriver.derive(single, index, "descriptor").map_err(|e| e.to_string())?;
    let inner = match &single.form {
        SingleForm::Miniscript(desc) => {
            let derived = desc.derived_descriptor(deriver.secp(), index).map_err(|e| e.to_string())?;
            match derived.desc_type() {
                DescriptorType::Sh
                | DescriptorType::Wsh
                | DescriptorType::ShWsh
                | DescriptorType::ShSortedMulti
                | DescriptorType::WshSortedMulti
                | DescriptorType::ShWshSortedMulti => derived.explicit_script().ok(),
                _ => None,
            }
        }
        _ => None,
    };
    Ok(WalletScript { script: d.script_pubkey, keys: d.keys, inner, chain: None })
}

/// The source's answer for a batch of scripts, one per script: whether it was used, and whether it
/// holds unspent outputs.
pub type UsedScripts<'a> = dyn FnMut(&[ScriptBuf]) -> Result<Vec<ScriptUse>, String> + 'a;

/// Derives every script of the descriptors, by the scan's rule ([`bmk_scan::derivation_reach`]): a
/// ranged descriptor until `gap_limit` consecutive scripts after the last used one are unused, then
/// every ranged descriptor at least up to the wallet's highest used index, plus one, plus one per
/// script holding unspent outputs (the room a migration plan needs for its new addresses). The
/// scripts come out descriptor by descriptor, in index order.
pub fn derive_wallet(
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    used: &mut UsedScripts<'_>,
) -> Result<Vec<WalletScript>, String> {
    let deriver = Deriver::default();
    let singles: Vec<&SingleDescriptor> = parsed.iter().flat_map(|p| p.singles.iter()).collect();
    let ranged: Vec<bool> = singles.iter().map(|s| s.ranged).collect();
    let mut derived: Vec<Vec<WalletScript>> = singles.iter().map(|_| Vec::<WalletScript>::new()).collect();
    derivation_reach(&ranged, gap_limit, MAX_DERIVATION_INDEX, &mut |k, start, end| {
        let batch: Vec<WalletScript> = (start..end)
            .map(|i| {
                let mut w = derive_one(&deriver, singles[k], i)?;
                w.chain = singles[k].ranged.then_some((k, i));
                Ok::<_, String>(w)
            })
            .collect::<Result<_, _>>()?;
        let scripts: Vec<ScriptBuf> = batch.iter().map(|w| w.script.clone()).collect();
        let uses = used(&scripts)?;
        if uses.len() != scripts.len() {
            return Err("the source's answer misses a script".to_string());
        }
        derived[k].extend(batch);
        Ok(uses)
    })?;
    Ok(derived.into_iter().flatten().collect())
}

fn p2pkh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(h);
    s.extend_from_slice(&[0x88, 0xac]);
    ScriptBuf::from_bytes(s)
}

fn p2wpkh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(h);
    ScriptBuf::from_bytes(s)
}

fn p2sh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(h);
    s.push(0x87);
    ScriptBuf::from_bytes(s)
}

fn p2wsh(h: &[u8; 32]) -> ScriptBuf {
    let mut s = vec![0x00, 0x20];
    s.extend_from_slice(h);
    ScriptBuf::from_bytes(s)
}

/// The scripts in which the key `x` would be published or committed to by
/// hash, other than through a revealed script: P2PK and P2PKH under each of the
/// six SEC encodings, P2WPKH and P2SH-P2WPKH under the two compressed ones,
/// and a P2TR output whose output key is `x` itself.
pub fn key_neighbours(x: &XCoord) -> Vec<ScriptBuf> {
    let mut out = Vec::new();
    if let Some(encodings) = six_encodings(x) {
        for (_, e) in encodings.iter() {
            let kh = hash160(e);
            out.push(p2pkh(&kh));
            let mut pk = vec![e.len() as u8];
            pk.extend_from_slice(e);
            pk.push(0xac);
            out.push(ScriptBuf::from_bytes(pk));
            if e.len() == 33 {
                out.push(p2wpkh(&kh));
                out.push(p2sh(&p2sh_p2wpkh_hash(&kh)));
            }
        }
    }
    let mut tr = vec![0x51, 0x20];
    tr.extend_from_slice(x);
    out.push(ScriptBuf::from_bytes(tr));
    out
}

/// The three outputs that commit to the script `s`: P2SH, P2WSH and P2SH-P2WSH.
pub fn script_neighbours(s: &ScriptBuf) -> Vec<ScriptBuf> {
    let bytes = s.as_bytes();
    vec![p2sh(&hash160(bytes)), p2wsh(&sha256(bytes)), p2sh(&p2sh_p2wsh_hash(bytes))]
}
