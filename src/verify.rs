use bdk_wallet::bitcoin::Address;
use bip322::Verification;

use crate::Error;

/// Verifies a BIP-322 signature of `message` for `address`.
///
/// The prefix picks the format: `smp`, `ful` or `pof`. A signature without a
/// prefix, such as a legacy (BIP-137) one, is detected from its content.
pub fn verify_message(address: &Address, message: &str, signature: &str) -> Verification {
    let (_, verification) = bip322::verify(address, message, signature);
    verification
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
