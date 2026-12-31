use bdk_wallet::{
    bitcoin::{OutPoint, psbt::SigningErrors},
    miniscript::{self, psbt::UtxoUpdateError},
};
use bip322::LockParams;
use core::fmt;

/// Errors from [`MessageSigner`](crate::MessageSigner) and [`encode_signature`](crate::encode_signature).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The address does not belong to the wallet, or is past its lookahead.
    AddressNotInWallet,
    /// The UTXO is not an unspent output of the wallet.
    UtxoNotInWallet(OutPoint),
    /// The simple format requires a native segwit address and no timelocks.
    SimpleNotSupported,
    /// The PSBT is not a BIP-322 signing request.
    NotBip322Psbt,
    /// A proof input's prevout in the PSBT is missing or does not match the wallet's UTXO.
    ProofUtxoMismatch(OutPoint),
    /// The format does not match the PSBT's number of inputs.
    FormatMismatch,
    /// A proof of funds needs at least one UTXO.
    NoProofUtxos,
    /// The PSBT has inputs without final scripts.
    NotFinalized,
    /// The wallet descriptor could not produce a script.
    Descriptor(miniscript::Error),
    /// The BIP-322 PSBT could not be built.
    Bip322(bip322::Error),
    /// The produced signature failed verification.
    InvalidSignature(bip322::Error),
    /// The PSBT spends the same proof outpoint twice.
    DuplicateProofInput(OutPoint),
    /// The PSBT's version or timelocks do not match the format.
    LocksMismatch,
    /// The PSBT's proof inputs do not match the format's UTXOs.
    ProofInputsMismatch,
    /// Signing failed, by input index.
    Sign(SigningErrors),
    /// The input asks for a sighash type other than `ALL` or `DEFAULT`.
    NonStandardSighash(usize),
    /// The wallet descriptor could not update the PSBT input.
    UpdatePsbt(UtxoUpdateError),
    /// Keys were given, but none of them added a signature.
    NoSignatureAdded,
    /// bip322 could not fully check the signature, so it proves nothing.
    Inconclusive,
    /// A claimed UTXO is spent, missing, or differs from the output on chain.
    UtxoNotOnChain(OutPoint),
    /// The address always needs a timelock that is not set. Sign with these
    /// timelocks, or later ones, in the full format.
    TimelockNeeded(LockParams),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressNotInWallet => {
                write!(f, "address is not in the wallet, or is past its lookahead")
            }
            Self::UtxoNotInWallet(outpoint) => write!(f, "{outpoint} is not a wallet UTXO"),
            Self::SimpleNotSupported => {
                write!(
                    f,
                    "simple format requires a native segwit address and no timelocks"
                )
            }
            Self::NotBip322Psbt => write!(f, "PSBT is not a BIP-322 signing request"),
            Self::FormatMismatch => write!(f, "format does not match the PSBT"),
            Self::ProofUtxoMismatch(outpoint) => {
                write!(
                    f,
                    "prevout of {outpoint} is missing or does not match the wallet"
                )
            }
            Self::NoProofUtxos => write!(f, "proof of funds needs at least one UTXO"),
            Self::NotFinalized => write!(f, "PSBT is not finalized"),
            Self::Descriptor(error) => write!(f, "descriptor: {error}"),
            Self::Bip322(error) => write!(f, "bip322: {error}"),
            Self::InvalidSignature(error) => write!(f, "signature failed verification: {error}"),
            Self::DuplicateProofInput(outpoint) => {
                write!(f, "{outpoint} is a duplicate proof input")
            }
            Self::LocksMismatch => write!(f, "PSBT timelocks do not match the format"),
            Self::ProofInputsMismatch => {
                write!(f, "PSBT proof inputs do not match the format's UTXOs")
            }
            Self::Sign(errors) => write!(f, "signing failed: {errors:?}"),
            Self::NonStandardSighash(index) => {
                write!(
                    f,
                    "input {index} asks for a sighash other than ALL or DEFAULT"
                )
            }
            Self::UpdatePsbt(error) => write!(f, "PSBT update: {error}"),
            Self::NoSignatureAdded => write!(f, "none of the keys added a signature"),
            Self::Inconclusive => write!(f, "signature could not be fully checked"),
            Self::UtxoNotOnChain(outpoint) => {
                write!(f, "{outpoint} is spent, missing or different on chain")
            }
            Self::TimelockNeeded(locks) => write!(
                f,
                "address needs a timelock: lock_time {}, sequence {}",
                locks.lock_time, locks.sequence
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Descriptor(error) => Some(error),
            Self::Bip322(error) | Self::InvalidSignature(error) => Some(error),
            Self::UpdatePsbt(error) => Some(error),
            _ => None,
        }
    }
}

impl From<miniscript::Error> for Error {
    fn from(error: miniscript::Error) -> Self {
        Self::Descriptor(error)
    }
}

impl From<bip322::Error> for Error {
    fn from(error: bip322::Error) -> Self {
        Self::Bip322(error)
    }
}
