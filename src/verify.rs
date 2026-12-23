use bdk_wallet::bitcoin::{Address, Sequence, absolute::LockTime};
use bip322::{FULL_SIGNATURE_PREFIX, POF_SIGNATURE_PREFIX, SIMPLE_SIGNATURE_PREFIX, Verification};

use crate::Error;

/// Verifies a BIP-322 signature of `message` for `address`.
///
/// The prefix picks the format: `smp`, `ful` or `pof`. A signature without a
/// prefix is read as legacy (BIP-137) for a P2PKH address and simple
/// otherwise, then as full if that fails.
pub fn verify_message(address: &Address, message: &str, signature: &str) -> Verification {
    let encoded_address = address.to_string();
    let address_str = encoded_address.as_str();

    if signature.starts_with(FULL_SIGNATURE_PREFIX) {
        bip322::verify_full_encoded(address_str, message, signature)
    } else if signature.starts_with(POF_SIGNATURE_PREFIX) {
        bip322::verify_pof_encoded(address_str, message, signature)
    } else if signature.starts_with(SIMPLE_SIGNATURE_PREFIX) {
        bip322::verify_simple_encoded(address_str, message, signature)
    } else {
        verify_unprefixed(address, message, signature)
    }
}

/// Verifies a signature of `message` for `address` that has no prefix.
///
/// A signature made before BIP-322 added prefixes has none. It is read as
/// legacy (BIP-137) for a P2PKH address and simple otherwise, then as full if
/// that fails. If both fail, the first error is returned.
///
/// Use [`verify_message`] when the signature may have a prefix.
fn verify_unprefixed(address: &Address, message: &str, signature: &str) -> Verification {
    let encoded_address = address.to_string();
    let address_str = encoded_address.as_str();

    let verification = if address.script_pubkey().is_p2pkh() {
        match bip322::verify_legacy_encoded(address_str, message, signature) {
            Ok(()) => Verification::Valid {
                time: LockTime::ZERO,
                age: Sequence::ZERO,
            },
            Err(error) => Verification::Invalid(error),
        }
    } else {
        bip322::verify_simple_encoded(address_str, message, signature)
    };

    if !verification.is_invalid() {
        return verification;
    }
    match bip322::verify_full_encoded(address_str, message, signature) {
        Verification::Invalid(_) => verification,
        full => full,
    }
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
