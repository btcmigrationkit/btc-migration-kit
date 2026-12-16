//! An approver's secret key, held for its signatures and wiped from memory when dropped.
//!
//! `bmk-custody` reads it from a file only its owner can read, signs an approval or a checkpoint,
//! and exits. A [`SecretKey`] is a plain array: the memory it leaves keeps the key until it is used
//! again, where a swap file, a core dump or a later read of freed memory can find it. Here the key
//! and every copy the kit makes of it (the hex text, the 32 bytes read from it, the key pair a
//! signature needs) are overwritten when they are no longer needed. The compiler may still have
//! copied the bytes elsewhere while moving them, which no safe code can rule out: this lowers the
//! exposure, it does not make memory secret.

use core::fmt;

use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::approval::{Approval, Subject};

/// An approver's secret key (BIP 340), never a wallet's; wiped when dropped.
pub struct ApproverKey {
    secret: SecretKey,
}

/// The value of one hexadecimal digit, written in either case.
fn hex_digit(character: u8) -> Option<u8> {
    /// The value of the digit `a`.
    const TEN: u8 = 10;
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + TEN),
        b'A'..=b'F' => Some(character - b'A' + TEN),
        _ => None,
    }
}

impl ApproverKey {
    /// The key of a key file's text: 64 hex characters, white space around them allowed. The
    /// 32 bytes are decoded into a buffer that is wiped; the error never repeats the text.
    ///
    /// # Errors
    ///
    /// The refusal, in words: what was refused and why, never the secret or the path it was given.
    pub fn from_hex(text: &[u8]) -> Result<ApproverKey, String> {
        let trimmed = text.trim_ascii();
        if trimmed.len() != 64 {
            return Err("not 32 bytes of hex".to_string());
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        for (index, pair) in trimmed.chunks_exact(2).enumerate() {
            match (hex_digit(pair[0]), hex_digit(pair[1])) {
                (Some(high), Some(low)) => bytes[index] = (high << 4) | low,
                _ => return Err("not 32 bytes of hex".to_string()),
            }
        }
        let secret = SecretKey::from_slice(&bytes[..]).map_err(|_| "not a valid secret key".to_string())?;
        Ok(ApproverKey { secret })
    }

    /// The approver's x-only public key, as the policy lists it.
    #[must_use]
    pub fn public_key(&self) -> XOnlyPublicKey {
        let mut keypair = Keypair::from_secret_key(&Secp256k1::signing_only(), &self.secret);
        let key = keypair.x_only_public_key().0;
        keypair.non_secure_erase();
        key
    }

    /// The approval of `subject` by this approver ([`Approval::sign`]).
    #[must_use]
    pub fn approve(&self, subject: Subject) -> Approval {
        Approval::sign(subject, &self.secret)
    }

    /// The event of a checkpoint of the log whose head is `prev` ([`crate::log::checkpoint_event`]).
    #[must_use]
    pub fn checkpoint(&self, prev: &[u8; 32]) -> Value {
        crate::log::checkpoint_event(prev, &self.secret)
    }

    /// Wipes the key now. It is then the scalar whose 32 bytes are all 1, the value the secp256k1
    /// library writes over a key it erases: no approver's.
    pub fn erase(&mut self) {
        self.secret.non_secure_erase();
    }
}

impl Drop for ApproverKey {
    fn drop(&mut self) {
        self.erase();
    }
}

impl fmt::Debug for ApproverKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApproverKey(..)")
    }
}
