use std::collections::HashSet;

use base64::{Engine, engine::general_purpose::STANDARD};
use bdk_wallet::{
    KeychainKind, LocalOutput, Wallet,
    bitcoin::{
        Address, EcdsaSighashType, Network, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType,
        absolute::LockTime,
        consensus,
        psbt::{PsbtSighashType, SigningKeys},
        relative,
    },
    keys::KeyMap,
    miniscript::{
        descriptor::{DescriptorType, KeyMapWrapper},
        policy::Liftable,
        psbt::PsbtExt,
    },
};
use bip322::{
    FULL_SIGNATURE_PREFIX, LockParams, POF_SIGNATURE_PREFIX, ProofInput, SIMPLE_SIGNATURE_PREFIX,
    SignOptions,
};

use crate::{Error, MessageProof, MessageSigner, SignatureFormat, check_signature};

impl MessageSigner for Wallet {
    fn sign_message(
        &self,
        address: &Address,
        message: &str,
        format: SignatureFormat,
        keys: &KeyMap,
    ) -> Result<MessageProof, Error> {
        let script_pubkey = address.script_pubkey();
        let (keychain, index) = self
            .derivation_of_spk(script_pubkey)
            .ok_or(Error::AddressNotInWallet)?;

        let (utxos, locks): (&[OutPoint], LockParams) = match &format {
            SignatureFormat::Simple => (&[], LockParams::default()),
            SignatureFormat::Full(locks) => (&[], *locks),
            SignatureFormat::ProofOfFunds { utxos, .. } if utxos.is_empty() => {
                return Err(Error::NoProofUtxos);
            }
            SignatureFormat::ProofOfFunds { utxos, locks } => (utxos.as_slice(), *locks),
        };

        let inputs = utxos
            .iter()
            .map(|outpoint| proof_input(self, *outpoint))
            .collect::<Result<Vec<_>, _>>()?;
        let script = witness_or_redeem_script(self, keychain, index)?;
        let options = SignOptions {
            locks,
            witness_script: script.as_ref(),
        };
        let psbt = bip322::create_bip322_psbt_with_options(address, message, &inputs, options)?;

        self.sign_message_psbt(psbt, &format, keys)
    }

    fn sign_message_psbt(
        &self,
        mut psbt: Psbt,
        format: &SignatureFormat,
        keys: &KeyMap,
    ) -> Result<MessageProof, Error> {
        let (challenge, _) = check_request(&psbt, format)?;

        let (keychain, index) = self
            .derivation_of_spk(challenge)
            .ok_or(Error::AddressNotInWallet)?;

        check_timelocks(self, &psbt, keychain, index)?;

        // The proof inputs are the claim being signed.
        let proofs = (1..psbt.inputs.len())
            .map(|index| check_proof_input(self, &psbt, index))
            .collect::<Result<Vec<_>, _>>()?;

        // Signatures commit to the virtual challenge input only under SIGHASH_ALL
        // or DEFAULT, so `to_sign` can never be broadcast. Another sighash could
        // let a coordinator spend a proof UTXO.
        check_sighashes(&psbt)?;

        // `Psbt::sign` finds keys through the key origins, which bip322 does not set.
        add_key_origins(self, &mut psbt, 0, keychain, index)?;
        for (input, utxo) in proofs.iter().enumerate() {
            add_key_origins(
                self,
                &mut psbt,
                input + 1,
                utxo.keychain,
                utxo.derivation_index,
            )?;
        }

        let signer = KeyMapWrapper::from(keys.clone());
        let used_keys = psbt
            .sign(&signer, self.secp_ctx())
            .map_err(|(_, errors)| Error::Sign(errors))?;
        let finalized = self
            .try_finalize_psbt(&mut psbt)
            .map_err(|_| Error::NotBip322Psbt)?
            .is_finalized();
        if !finalized {
            let signed = used_keys.values().any(|used| match used {
                SigningKeys::Ecdsa(input_keys) => !input_keys.is_empty(),
                SigningKeys::Schnorr(input_keys) => !input_keys.is_empty(),
            });

            if !keys.is_empty() && !signed {
                return Err(Error::NoSignatureAdded);
            }
            return Ok(MessageProof::Psbt(psbt));
        }

        encode_signature(&psbt, format, self.network()).map(MessageProof::Signature)
    }
}

/// Encodes a finalized BIP-322 PSBT as a signature in `format`, then verifies it.
///
/// It is verified against the address of the PSBT's challenge on `network`. A signature
/// that verifies as [`Inconclusive`](crate::Verification::Inconclusive) is returned.
///
/// # Errors
///
/// - [`Error::NotBip322Psbt`] if the PSBT is not a BIP-322 signing request.
/// - [`Error::FormatMismatch`], [`Error::SimpleNotSupported`], [`Error::LocksMismatch`],
///   [`Error::ProofInputsMismatch`] or [`Error::DuplicateProofInput`] if `format`
///   does not match the PSBT.
/// - [`Error::NotFinalized`] if an input has no final script.
/// - [`Error::InvalidSignature`] if the signature fails verification.
pub fn encode_signature(
    psbt: &Psbt,
    format: &SignatureFormat,
    network: Network,
) -> Result<String, Error> {
    let (challenge, message) = check_request(psbt, format)?;

    let finalized = psbt
        .inputs
        .iter()
        .all(|input| input.final_script_sig.is_some() || input.final_script_witness.is_some());

    if !finalized {
        return Err(Error::NotFinalized);
    }

    let (prefix, bytes) = match format {
        SignatureFormat::ProofOfFunds { .. } => (POF_SIGNATURE_PREFIX, psbt.serialize()),
        SignatureFormat::Simple | SignatureFormat::Full(_) => {
            // `to_sign` has no fee, so the fee rate check does not apply.
            let to_sign = psbt.clone().extract_tx_unchecked_fee_rate();
            match format {
                SignatureFormat::Simple => (
                    SIMPLE_SIGNATURE_PREFIX,
                    consensus::serialize(&to_sign.input[0].witness),
                ),
                _ => (FULL_SIGNATURE_PREFIX, consensus::serialize(&to_sign)),
            }
        }
    };
    let signature = format!("{prefix}{}", STANDARD.encode(bytes));

    // bip322 binds the script, not the network, so any network works here.
    let address = Address::from_script(&challenge, network).map_err(|_| Error::NotBip322Psbt)?;
    check_signature(&address, &message, &signature)?;

    Ok(signature)
}

/// Checks that proof input `index` spends a wallet UTXO and that the
/// PSBT's prevout data matches the wallet's record.
///
/// # Errors
///
/// - [`Error::UtxoNotInWallet`] if the outpoint is not an unspent wallet output.
/// - [`Error::ProofUtxoMismatch`] if the PSBT's prevout data is missing or differs from the wallet's record.
fn check_proof_input(wallet: &Wallet, psbt: &Psbt, index: usize) -> Result<LocalOutput, Error> {
    let outpoint = psbt.unsigned_tx.input[index].previous_output;
    let utxo = wallet
        .get_utxo(outpoint)
        .ok_or(Error::UtxoNotInWallet(outpoint))?;

    let input = &psbt.inputs[index];
    // A verifier needs the prevout of every proof input.
    let has_prevout = input.witness_utxo.is_some() || input.non_witness_utxo.is_some();
    let witness_matches = input
        .witness_utxo
        .as_ref()
        .is_none_or(|txout| *txout == utxo.txout);
    let legacy_matches = input.non_witness_utxo.as_ref().is_none_or(|tx| {
        tx.compute_txid() == outpoint.txid
            && tx.output.get(outpoint.vout as usize) == Some(&utxo.txout)
    });

    if has_prevout && witness_matches && legacy_matches {
        Ok(utxo)
    } else {
        Err(Error::ProofUtxoMismatch(outpoint))
    }
}

/// Refuses sighash types other than `ALL` and `DEFAULT`.
fn check_sighashes(psbt: &Psbt) -> Result<(), Error> {
    let allowed: [PsbtSighashType; 2] = [
        EcdsaSighashType::All.into(), // same value as `TapSighashType::All`
        TapSighashType::Default.into(),
    ];
    match psbt
        .inputs
        .iter()
        .position(|input| input.sighash_type.is_some_and(|ty| !allowed.contains(&ty)))
    {
        Some(index) => Err(Error::NonStandardSighash(index)),
        None => Ok(()),
    }
}

/// Adds the key origins and scripts of the wallet descriptor at `keychain`
/// and `index` to input `input`.
fn add_key_origins(
    wallet: &Wallet,
    psbt: &mut Psbt,
    input: usize,
    keychain: KeychainKind,
    index: u32,
) -> Result<(), Error> {
    // A finalized input needs no keys, and a `pof` signature would publish them.
    let psbt_input = &psbt.inputs[input];
    if psbt_input.final_script_sig.is_some() || psbt_input.final_script_witness.is_some() {
        return Ok(());
    }

    let descriptor = wallet
        .public_descriptor(keychain)
        .at_derivation_index(index)
        .expect("wallet descriptors have no hardened wildcard");
    psbt.update_input_with_descriptor(input, &descriptor)
        .map_err(Error::UpdatePsbt)
}

/// Returns the script that the wallet address at `keychain` and `index` hashes.
///
/// # Errors
///
/// [`Error::Descriptor`] if the descriptor cannot produce the script.
fn witness_or_redeem_script(
    wallet: &Wallet,
    keychain: KeychainKind,
    index: u32,
) -> Result<Option<ScriptBuf>, Error> {
    let descriptor = wallet
        .public_descriptor(keychain)
        .at_derivation_index(index)
        .expect("wallet descriptors have no hardened wildcard");

    match descriptor.desc_type() {
        DescriptorType::Sh
        | DescriptorType::ShSortedMulti
        | DescriptorType::Wsh
        | DescriptorType::WshSortedMulti
        | DescriptorType::ShWsh
        | DescriptorType::ShWshSortedMulti => Ok(Some(descriptor.explicit_script()?)),
        _ => Ok(None),
    }
}

/// Builds the proof input for the wallet UTXO at `outpoint`.
///
/// # Errors
///
/// [`Error::UtxoNotInWallet`] if `outpoint` is not an unspent wallet output.
fn proof_input(wallet: &Wallet, outpoint: OutPoint) -> Result<ProofInput, Error> {
    let utxo = wallet
        .get_utxo(outpoint)
        .ok_or(Error::UtxoNotInWallet(outpoint))?;

    Ok(ProofInput {
        outpoint,
        prevout: utxo.txout,
        // bip322 only uses it for legacy inputs, checked against the outpoint.
        prev_tx: wallet
            .get_tx(outpoint.txid)
            .map(|tx| tx.tx_node.tx.as_ref().clone()),
        private_keys: Vec::new(),
        witness_script: witness_or_redeem_script(wallet, utxo.keychain, utxo.derivation_index)?,
    })
}

/// Checks that `psbt` is a BIP-322 signing request in `format`.
///
/// Returns the challenge script and the message.
fn check_request(psbt: &Psbt, format: &SignatureFormat) -> Result<(ScriptBuf, String), Error> {
    let request = bip322::detect_bip322_psbt(psbt).ok_or(Error::NotBip322Psbt)?;
    let message = request.message;
    let challenge = request.message_challenge;
    let to_sign = &psbt.unsigned_tx;

    // `bip322` reports a larger proof as Inconclusive.
    let count = to_sign.input.len();
    if count > bip322::MAX_PROOF_INPUTS {
        let max = bip322::MAX_PROOF_INPUTS;
        return Err(bip322::Error::TooManyProofInputs { count, max }.into());
    }

    // Only `pof` carries more than one input.
    let proof_of_funds = to_sign.input.len() > 1;
    if proof_of_funds != matches!(format, SignatureFormat::ProofOfFunds { .. }) {
        return Err(Error::FormatMismatch);
    }

    let (locks, utxos): (&LockParams, &[OutPoint]) = match format {
        SignatureFormat::Simple => {
            let no_locks = to_sign.version.0 == 0
                && to_sign.lock_time == LockTime::ZERO
                && to_sign.input[0].sequence == Sequence::ZERO;
            if !challenge.is_witness_program() || !no_locks {
                return Err(Error::SimpleNotSupported);
            }
            return Ok((challenge, message));
        }
        SignatureFormat::Full(locks) => (locks, &[]),
        SignatureFormat::ProofOfFunds { utxos, locks } => (locks, utxos.as_slice()),
    };

    // BIP-322 allows version 0 or 2.
    if !matches!(to_sign.version.0, 0 | 2)
        || to_sign.lock_time != locks.lock_time
        || to_sign.input[0].sequence != locks.sequence
    {
        return Err(Error::LocksMismatch);
    }

    // Inputs 1 and later must be `utxos`, in order.
    let claimed = to_sign.input[1..].iter().map(|input| input.previous_output);
    if !claimed.eq(utxos.iter().copied()) {
        return Err(Error::ProofInputsMismatch);
    }

    // `utxos` now equals the proof inputs. Each may appear once.
    let mut seen = HashSet::with_capacity(utxos.len());
    if let Some(outpoint) = utxos.iter().find(|outpoint| !seen.insert(**outpoint)) {
        return Err(Error::DuplicateProofInput(*outpoint));
    }
    Ok((challenge, message))
}

/// Checks that `psbt` sets the timelocks that the wallet address at `keychain`
/// and `index` always needs.
///
/// A script that can also be satisfied without a timelock passes, because the
/// PSBT may only be waiting for other signers.
///
/// # Errors
///
/// [`Error::TimelockNeeded`] if no set of signatures is enough.
fn check_timelocks(
    wallet: &Wallet,
    psbt: &Psbt,
    keychain: KeychainKind,
    index: u32,
) -> Result<(), Error> {
    let descriptor = wallet
        .public_descriptor(keychain)
        .at_derivation_index(index)
        .expect("wallet descriptors have no hardened wildcard");
    let Ok(policy) = descriptor.lift() else {
        return Ok(());
    };

    let to_sign = &psbt.unsigned_tx;
    let age = to_sign.input[0].sequence.to_relative_lock_time();
    let satisfiable = policy
        .clone()
        .at_lock_time(to_sign.lock_time)
        .at_age(age.unwrap_or(relative::LockTime::ZERO))
        .minimum_n_keys()
        .is_some();
    if satisfiable {
        return Ok(());
    }

    // With several timelocked paths, this may ask for more than one of them needs.
    let lock_time = policy.absolute_timelocks().pop().unwrap_or_default();
    let sequence = policy.relative_timelocks().pop().unwrap_or_default();
    Err(Error::TimelockNeeded(LockParams {
        lock_time: LockTime::from_consensus(lock_time),
        sequence: Sequence::from_consensus(sequence),
    }))
}
