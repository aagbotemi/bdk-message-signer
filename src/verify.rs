use bdk_wallet::bitcoin::{Address, Amount, OutPoint, TxOut};
use bip322::{Verification, VerifyError};

use crate::Error;

/// Verifies a BIP-322 signature of `message` for `address`.
///
/// The prefix picks the format: `smp`, `ful` or `pof`. A signature without a
/// prefix, such as a legacy (BIP-137) one, is detected from its content.
pub fn verify_message(address: &Address, message: &str, signature: &str) -> Verification {
    let (_, verification) = bip322::verify(address, message, signature);
    verification
}

/// Verifies a proof of funds and checks each UTXO it claims against the chain.
///
/// `get_unspent` returns the output at an outpoint if it is unspent on chain,
/// for example from Bitcoin Core's `gettxout`. Do not answer it from the proof.
///
/// Returns the total value of the proven UTXOs. It holds only at the time of the
/// check, because the prover can spend them afterwards.
///
/// # Errors
///
/// - [`Error::InvalidSignature`] if the signature is invalid or has a timelock.
/// - [`Error::Inconclusive`] if bip322 cannot fully check a script.
/// - [`Error::NoProofUtxos`] if the signature is not a proof of funds.
/// - [`Error::UtxoNotOnChain`] if `get_unspent` returns `None` or another output.
pub fn verify_funds(
    address: &Address,
    message: &str,
    signature: &str,
    mut get_unspent: impl FnMut(OutPoint) -> Option<TxOut>,
) -> Result<Amount, Error> {
    let report = bip322::verify_detailed(address, message, signature);
    report
        .verification
        .into_unconstrained_result()
        .map_err(|error| match error {
            VerifyError::Invalid { source } => Error::InvalidSignature(source),
            VerifyError::Inconclusive => Error::Inconclusive,
        })?;

    if report.claimed_utxos.is_empty() {
        return Err(Error::NoProofUtxos);
    }

    // bip322 rejects duplicate outpoints and totals above the money supply.
    let mut total = Amount::ZERO;
    for utxo in report.claimed_utxos {
        if get_unspent(utxo.outpoint).as_ref() != Some(&utxo.prevout) {
            return Err(Error::UtxoNotOnChain(utxo.outpoint));
        }
        total += utxo.prevout.value;
    }
    Ok(total)
}

/// Checks a signature before it is returned.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the signature is invalid.
pub(crate) fn check_signature(
    address: &Address,
    message: &str,
    signature: &str,
) -> Result<(), Error> {
    match verify_message(address, message, signature) {
        Verification::Invalid(error) => Err(Error::InvalidSignature(error)),
        // BIP-322 does not treat Inconclusive as invalid.
        _ => Ok(()),
    }
}
