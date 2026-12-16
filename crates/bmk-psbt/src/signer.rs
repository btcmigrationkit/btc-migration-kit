//! What each signer of the test bench reads, as far as known on 2026-12-08.
//!
//! Every row says where its facts come from. Rows without a verified source keep the safe default
//! (PSBT version 0, the deprecated `crypto-psbt` UR type that older firmware reads), until the
//! bench measures them on the device.

use crate::PsbtVersion;

/// A signer the kit prepares a PSBT for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// Coldcard Q: a camera, `BBQr`, a microSD slot.
    ColdcardQ,
    /// Coldcard Mk4 or Mk5: no camera; microSD or NFC.
    ColdcardMk4,
    /// Keystone 3 Pro.
    Keystone3Pro,
    /// Foundation Passport.
    Passport,
    /// Blockstream Jade or Jade Plus.
    Jade,
    /// `SeedSigner`.
    SeedSigner,
    /// Krux.
    Krux,
    /// NGRAVE ZERO: a camera, no file. It signs by NGRAVE's signing protocol (NBCR-2023-003): the PSBT
    /// in a `sign-request`, the answer in a `sign-response`. Not tried on the device.
    NgraveZero,
    /// Sparrow Wallet (software).
    Sparrow,
    /// Bitcoin Core 32 (software).
    BitcoinCore,
    /// Locker Vault, an offline wallet (software, kept offline on a phone or in a browser): a camera,
    /// no file. It signs on Bitcoin's main network, for the accounts m/84'/0'/0' (P2WPKH) and
    /// m/86'/0'/0' (P2TR) of its recovery phrase: their first address by its address, any other of
    /// their receive and change chains (below index 1,000) when the PSBT carries its derivation, as
    /// the kit's does.
    LockerVault,
}

/// How a signer best receives a PSBT by camera.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrPreference {
    /// Animated UR of type `crypto-psbt` (deprecated, read by older firmware).
    UrCryptoPsbt,
    /// Animated `BBQr`.
    Bbqr,
    /// Animated UR of type `sign-request` (NGRAVE's signing protocol, NBCR-2023-003), the PSBT as its
    /// sign-data.
    UrSignRequest,
    /// No camera: a file only.
    FileOnly,
}

/// Where a row's facts come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerSource {
    /// Read in the signer's source or release notes.
    Source,
    /// Read on the signer's or a format's public page.
    Page,
    /// Not verified: the safe default until the bench measures it.
    Unverified,
}

impl Signer {
    /// Every signer of the bench.
    pub const ALL: [Signer; 11] = [
        Signer::ColdcardQ,
        Signer::ColdcardMk4,
        Signer::Keystone3Pro,
        Signer::Passport,
        Signer::Jade,
        Signer::SeedSigner,
        Signer::Krux,
        Signer::NgraveZero,
        Signer::Sparrow,
        Signer::BitcoinCore,
        Signer::LockerVault,
    ];

    /// The name the command line takes.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ColdcardQ => "coldcard-q",
            Self::ColdcardMk4 => "coldcard-mk4",
            Self::Keystone3Pro => "keystone-3-pro",
            Self::Passport => "passport",
            Self::Jade => "jade",
            Self::SeedSigner => "seedsigner",
            Self::Krux => "krux",
            Self::NgraveZero => "ngrave-zero",
            Self::Sparrow => "sparrow",
            Self::BitcoinCore => "bitcoin-core",
            Self::LockerVault => "locker-vault",
        }
    }

    /// The signer of a command line name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Signer> {
        Self::ALL.into_iter().find(|signer| signer.name() == name)
    }

    /// The PSBT version written for this signer: version 0 for every one. Coldcard reads version 2
    /// (release notes) and Bitcoin Core 32 both, but version 0 loses nothing for a migration plan
    /// (no per-input lock time) and is what every other signer reads.
    #[must_use]
    pub fn psbt_version(self) -> PsbtVersion {
        PsbtVersion::V0
    }

    /// How the PSBT travels by camera to this signer.
    #[must_use]
    pub fn qr(self) -> QrPreference {
        match self {
            Self::ColdcardQ | Self::Krux => QrPreference::Bbqr,
            Self::ColdcardMk4 | Self::BitcoinCore => QrPreference::FileOnly,
            // NBCR-2023-003, section III-1: a Bitcoin PSBT is signed in a `sign-request`, the coin
            // identity secp256k1 and SLIP-44 type 0, and comes back in a `sign-response`.
            Self::NgraveZero => QrPreference::UrSignRequest,
            // Locker Vault routes `crypto-psbt` and no other PSBT type (not `psbt`), and reads a
            // version 0 PSBT only (its parser requires the global unsigned transaction).
            Self::Keystone3Pro | Self::Passport | Self::Jade | Self::SeedSigner | Self::Sparrow | Self::LockerVault => {
                QrPreference::UrCryptoPsbt
            }
        }
    }

    /// Where the facts of [`Self::qr`] come from.
    #[must_use]
    // Each row keeps its own source in its own comment, even when two rows give the same answer.
    #[allow(clippy::match_same_arms)]
    pub fn source(self) -> SignerSource {
        match self {
            // bbqr.org lists Coldcard Q and Krux (display and read) and SeedSigner (read only).
            Self::ColdcardQ | Self::Krux => SignerSource::Page,
            // Coldcard's release notes; Bitcoin Core's PSBT RPCs.
            Self::ColdcardMk4 | Self::BitcoinCore => SignerSource::Source,
            Self::Sparrow => SignerSource::Page,
            // NGRAVE's published specification and libraries (github.com/ngraveio/Research,
            // nbcr-2023-003-sign.md; github.com/ngraveio/ur-registry, MIT), read on 2026-12-14; the
            // device's firmware is not published, and no emulator of it is.
            Self::NgraveZero => SignerSource::Page,
            // Locker Vault's own code (not published), read on 2026-12-14 by the kit's authors.
            Self::LockerVault => SignerSource::Source,
            Self::Keystone3Pro | Self::Passport | Self::Jade | Self::SeedSigner => SignerSource::Unverified,
        }
    }
}
