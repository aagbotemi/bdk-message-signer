//! BIP-322 message signing for [`bdk_wallet`], built on the [`bip322`] crate.
//!
//! [`MessageSigner::sign_message`] builds the BIP-322 PSBT with
//! [`bip322::create_bip322_psbt_with_options`], signs it with the keys you pass,
//! finalizes it with the wallet, and encodes the result.
//!
//! Verification needs no wallet: use [`verify_message`], or [`verify_simple`],
//! [`verify_full`], [`verify_pof`] and [`verify_legacy`] for a single format.
//! [`verify_funds`] also checks a proof of funds against the chain.
//!
//! [`finalize_bip322_psbt`] is bip322's own finalizer. It handles the standard
//! script types and returns a full or proof of funds [`Proof`]. For other
//! descriptors, or for the simple format, finalize with
//! [`MessageSigner::sign_message_psbt`] instead.
//!
//! The rest of [`bip322`] is re-exported as a module.

pub use bip322::{
    self, Bip322Psbt, FULL_SIGNATURE_PREFIX, LockParams, POF_SIGNATURE_PREFIX, Proof,
    SIMPLE_SIGNATURE_PREFIX, Verification, detect_bip322_psbt, finalize_bip322_psbt, verify_full,
    verify_legacy, verify_pof, verify_simple,
};

mod error;
mod sign;
mod verify;
pub use error::*;
pub use sign::*;
pub use verify::*;

use bdk_wallet::{
    bitcoin::{Address, OutPoint, Psbt},
    keys::KeyMap,
};

/// BIP-322 signature format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureFormat {
    /// Witness only, prefixed `smp`. Native segwit addresses only, no timelocks.
    Simple,
    /// The full `to_sign` transaction, prefixed `ful`.
    Full(LockParams),
    /// A finalized PSBT proving control of wallet UTXOs, prefixed `pof`.
    ProofOfFunds {
        /// Wallet UTXOs to prove. At least one, at most
        /// [`MAX_PROOF_INPUTS`](bip322::MAX_PROOF_INPUTS) minus one.
        utxos: Vec<OutPoint>,
        /// Timelocks of `to_sign`.
        locks: LockParams,
    },
}

/// Result of [`MessageSigner::sign_message`].
#[derive(Debug, Clone)]
pub enum MessageProof {
    /// The encoded signature.
    ///
    /// It is never invalid, but [`verify_message`] may report it as [`Verification::Inconclusive`]
    /// if bip322 cannot fully check the script, for example with timelocks or a Taproot `multi_a`.
    Signature(String),

    /// The PSBT could not be finalized: it needs more signatures, or no keys were given.
    ///
    /// Pass it to the other signers, for example with
    /// [`MessageSigner::sign_message_psbt`]. If the script has a timelocked path,
    /// it may instead need [`SignatureFormat::Full`] with those [`LockParams`].
    Psbt(Psbt),
}

/// BIP-322 message signing for a [`Wallet`](bdk_wallet::Wallet).
pub trait MessageSigner {
    /// Signs `message` for `address`, which must belong to the wallet.
    ///
    /// `keys` must cover every keychain involved: for a change address or a
    /// change UTXO, include the change descriptor's keys. Pass an empty `keys`
    /// to get the unsigned PSBT, for example for a hardware signer. Returns
    /// [`MessageProof::Psbt`] if the PSBT could not be finalized.
    ///
    /// Returns [`Error::TimelockNeeded`] if the address always needs a timelock
    /// that `format` does not set.
    fn sign_message(
        &self,
        address: &Address,
        message: &str,
        format: SignatureFormat,
        keys: &KeyMap,
    ) -> Result<MessageProof, Error>;

    /// Signs a BIP-322 PSBT from another party, for example a multisig cosigner,
    /// or finalizes one a hardware signer has signed (pass no `keys`).
    ///
    /// Refuses any PSBT that is not a BIP-322 signing request for a wallet
    /// address, so it cannot sign a transaction. Before calling it, show the
    /// user the message and address from [`bip322::detect_bip322_psbt`].
    ///
    /// `format` is what the user agreed to sign. Refuses the PSBT if its
    /// timelocks or proof UTXOs differ. Take `format` from the user or the
    /// request, not from the PSBT, or the check proves nothing.
    ///
    /// Every proof UTXO must be an unspent output of this wallet, so sync first.
    /// List them in the same order as the PSBT.
    ///
    /// The wallet must know the address. If it is past the lookahead, reveal up
    /// to it first, or this returns [`Error::AddressNotInWallet`].
    ///
    /// Returns [`Error::TimelockNeeded`] if the address always needs a timelock
    /// that `format` does not set.
    fn sign_message_psbt(
        &self,
        psbt: Psbt,
        format: &SignatureFormat,
        keys: &KeyMap,
    ) -> Result<MessageProof, Error>;
}
