use bdk_message_signer::{
    Error, MessageProof, MessageSigner, SignatureFormat,
    bip322::{self, LockParams},
    encode_signature,
};
use bdk_wallet::{
    KeychainKind,
    bitcoin::{
        Amount, EcdsaSighashType, OutPoint, PrivateKey, ScriptBuf, ScriptHash, Sequence,
        absolute::LockTime, hashes::Hash,
    },
    keys::KeyMap,
    miniscript::descriptor::KeyMapWrapper,
    test_utils::*,
};

mod common;
use common::*;

#[test]
fn simple_and_full_for_native_segwit() {
    let multi = format!("wsh(multi(2,{TPRV_A}/0/*,{TPRV_B}/0/*))");
    for descriptor in [
        get_test_wpkh(),
        get_test_tr_single_sig(),
        // Script path: the internal key has no private key.
        get_test_tr_with_taptree(),
        multi.as_str(),
    ] {
        let (wallet, address, keys) = wallet(descriptor);
        assert_valid(
            &wallet,
            &address,
            &keys,
            SignatureFormat::Simple,
            bip322::SIMPLE_SIGNATURE_PREFIX,
        );
        let full = SignatureFormat::Full(LockParams::default());
        assert_valid(
            &wallet,
            &address,
            &keys,
            full,
            bip322::FULL_SIGNATURE_PREFIX,
        );
    }
}

#[test]
fn full_for_legacy_and_nested() {
    let descriptors = [
        get_test_pkh().to_string(),
        format!("sh(wpkh({TPRV_A}/0/*))"),
        format!("sh(multi(1,{TPRV_A}/0/*))"),
        format!("sh(wsh(sortedmulti(2,{TPRV_A}/0/*,{TPRV_B}/0/*)))"),
    ];
    for descriptor in &descriptors {
        let (wallet, address, keys) = wallet(descriptor);
        let full = SignatureFormat::Full(LockParams::default());
        assert_valid(
            &wallet,
            &address,
            &keys,
            full,
            bip322::FULL_SIGNATURE_PREFIX,
        );
        assert!(matches!(
            wallet.sign_message(&address, MESSAGE, SignatureFormat::Simple, &keys),
            Err(Error::SimpleNotSupported)
        ));
    }
}

#[test]
fn proof_of_funds() {
    for descriptor in [get_test_wpkh(), get_test_tr_single_sig(), get_test_pkh()] {
        let (mut wallet, _) = get_funded_wallet_single(descriptor);
        let address = wallet.reveal_next_address(KeychainKind::External).address;
        let keys = keys(&wallet, descriptor);
        let utxos: Vec<OutPoint> = wallet.list_unspent().map(|utxo| utxo.outpoint).collect();
        assert!(!utxos.is_empty());

        let format = SignatureFormat::ProofOfFunds {
            utxos,
            locks: LockParams::default(),
        };
        assert_valid(
            &wallet,
            &address,
            &keys,
            format,
            bip322::POF_SIGNATURE_PREFIX,
        );
    }
}

#[test]
fn timelocked_descriptor() {
    // wsh(and_v(v:pk(..),older(6))): BDK finalizes it, and bip322's
    // interpreter fallback reports it as Inconclusive, not Invalid.
    let (wallet, address, keys) = wallet(get_test_single_sig_csv());
    let locks = LockParams {
        lock_time: LockTime::ZERO,
        sequence: Sequence(6),
    };
    let signed = wallet
        .sign_message(&address, MESSAGE, SignatureFormat::Full(locks), &keys)
        .unwrap();
    assert!(verify(&address, &signature(signed)).is_inconclusive());
}

#[test]
fn no_signers_returns_bip322_psbt() {
    let (wallet, address, _) = wallet(get_test_wpkh());
    let MessageProof::Psbt(psbt) = wallet
        .sign_message(&address, MESSAGE, SignatureFormat::Simple, &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };
    // A hardware signer can detect it and show it as a message.
    let detected = bip322::detect_bip322_psbt(&psbt).unwrap();
    assert_eq!(detected.message, MESSAGE);
}

#[test]
fn multisig_cosigner_signs_bip322_psbt() {
    let (a, address, a_keys) = wallet(&format!("wsh(multi(2,{TPRV_A}/0/*,{}/0/*))", tpub(TPRV_B)));
    let (b, _, b_keys) = wallet(&format!("wsh(multi(2,{}/0/*,{TPRV_B}/0/*))", tpub(TPRV_A)));

    let format = SignatureFormat::Full(LockParams::default());
    let signed = a
        .sign_message(&address, MESSAGE, format.clone(), &a_keys)
        .unwrap();
    let MessageProof::Psbt(psbt) = signed else {
        panic!("one key cannot finalize a 2-of-2");
    };
    assert!(matches!(
        encode_signature(&psbt, &format, a.network()),
        Err(Error::NotFinalized)
    ));

    // The cosigner shows the request, then signs, finalizes and encodes.
    let request = bip322::detect_bip322_psbt(&psbt).unwrap();
    assert_eq!(request.message, MESSAGE);
    assert_eq!(request.message_challenge, address.script_pubkey());

    let signed = b.sign_message_psbt(psbt, &format, &b_keys).unwrap();
    assert!(verify(&address, &signature(signed)).is_valid());
}

#[test]
fn hardware_signer_then_wallet_finalizes() {
    let (wallet, address, _) = wallet(get_test_wpkh());
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, SignatureFormat::Simple, &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // Stand-in for a hardware signer: adds a partial signature only.
    let key = PrivateKey::from_wif("cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW").unwrap();
    bip322::sign_bip322_psbt_input(&mut psbt, &key, 0).unwrap();

    let signed = wallet
        .sign_message_psbt(psbt, &SignatureFormat::Simple, &KeyMap::new())
        .unwrap();
    assert!(verify(&address, &signature(signed)).is_valid());
}

#[test]
fn sign_message_psbt_checks_format() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxos: Vec<OutPoint> = wallet.list_unspent().map(|utxo| utxo.outpoint).collect();
    let format = SignatureFormat::ProofOfFunds {
        utxos,
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(psbt) = wallet
        .sign_message(&address, MESSAGE, format, &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    assert!(matches!(
        wallet.sign_message_psbt(
            psbt,
            &SignatureFormat::Full(LockParams::default()),
            &KeyMap::new()
        ),
        Err(Error::FormatMismatch)
    ));
}

#[test]
fn sign_message_psbt_refuses_false_proofs() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxo = wallet.list_unspent().next().unwrap().outpoint;
    let format = SignatureFormat::ProofOfFunds {
        utxos: vec![utxo],
        locks: LockParams::default(),
    };
    let unsigned = || match wallet
        .sign_message(&address, MESSAGE, format.clone(), &KeyMap::new())
        .unwrap()
    {
        MessageProof::Psbt(psbt) => psbt,
        MessageProof::Signature(_) => panic!("nothing signed, nothing to finalize"),
    };

    // A coordinator inflates the amount of a wallet UTXO.
    let mut inflated = unsigned();
    inflated.inputs[1].witness_utxo.as_mut().unwrap().value = Amount::MAX_MONEY;
    assert!(matches!(
        wallet.sign_message_psbt(inflated, &format, &keys),
        Err(Error::ProofUtxoMismatch(outpoint)) if outpoint == utxo
    ));

    // A coordinator leaves out the prevout, which a verifier needs.
    let mut missing = unsigned();
    missing.inputs[1].witness_utxo = None;
    assert!(matches!(
        wallet.sign_message_psbt(missing, &format, &keys),
        Err(Error::ProofUtxoMismatch(outpoint)) if outpoint == utxo
    ));

    // A coordinator claims an outpoint the wallet does not hold, paid to it.
    let mut made_up = unsigned();
    let fake = OutPoint::new(Hash::all_zeros(), 9);
    made_up.unsigned_tx.input[1].previous_output = fake;
    let claimed = SignatureFormat::ProofOfFunds {
        utxos: vec![fake],
        locks: LockParams::default(),
    };
    assert!(matches!(
        wallet.sign_message_psbt(made_up, &claimed, &keys),
        Err(Error::UtxoNotInWallet(outpoint)) if outpoint == fake
    ));
}

#[test]
fn sign_message_psbt_checks_simple_rules() {
    let (wallet, address, keys) = wallet(get_test_wpkh());
    let locks = LockParams {
        lock_time: LockTime::from_height(100).unwrap(),
        sequence: Sequence::ZERO,
    };
    let MessageProof::Psbt(psbt) = wallet
        .sign_message(
            &address,
            MESSAGE,
            SignatureFormat::Full(locks),
            &KeyMap::new(),
        )
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };
    assert!(matches!(
        wallet.sign_message_psbt(psbt, &SignatureFormat::Simple, &keys),
        Err(Error::SimpleNotSupported)
    ));
}

#[test]
fn bip322_finalizer_for_standard_scripts() {
    let (wallet, address, _) = wallet(get_test_wpkh());
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(
            &address,
            MESSAGE,
            SignatureFormat::Full(LockParams::default()),
            &KeyMap::new(),
        )
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // An external signer adds a partial signature, then bip322 finalizes.
    let key = PrivateKey::from_wif("cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW").unwrap();
    bip322::sign_bip322_psbt_input(&mut psbt, &key, 0).unwrap();
    let signature = bdk_message_signer::finalize_bip322_psbt(psbt)
        .unwrap()
        .to_string();
    assert!(signature.starts_with(bdk_message_signer::FULL_SIGNATURE_PREFIX));
    assert!(verify(&address, &signature).is_valid());
}

#[test]
fn sign_message_psbt_refuses_transactions() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let recipient = wallet.reveal_next_address(KeychainKind::External).address;

    let mut builder = wallet.build_tx();
    builder.add_recipient(recipient.script_pubkey(), Amount::from_sat(10_000));
    let spend = builder.finish().unwrap();

    let format = SignatureFormat::Full(LockParams::default());
    assert!(matches!(
        wallet.sign_message_psbt(spend, &format, &keys),
        Err(Error::NotBip322Psbt)
    ));
}

#[test]
fn sign_message_psbt_checks_locks() {
    let (wallet, address, keys) = wallet(get_test_wpkh());
    let locks = LockParams {
        lock_time: LockTime::from_height(800_000).unwrap(),
        sequence: Sequence::ZERO,
    };
    let MessageProof::Psbt(psbt) = wallet
        .sign_message(
            &address,
            MESSAGE,
            SignatureFormat::Full(locks),
            &KeyMap::new(),
        )
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // The cosigner asked for no timelocks.
    assert!(matches!(
        wallet.sign_message_psbt(
            psbt.clone(),
            &SignatureFormat::Full(LockParams::default()),
            &keys
        ),
        Err(Error::LocksMismatch)
    ));
    assert!(matches!(
        wallet.sign_message_psbt(psbt, &SignatureFormat::Full(locks), &keys),
        Ok(MessageProof::Signature(_))
    ));
}

#[test]
fn sign_message_psbt_checks_proof_utxos() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxo = wallet.list_unspent().next().unwrap().outpoint;
    let format = |utxos| SignatureFormat::ProofOfFunds {
        utxos,
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(psbt) = wallet
        .sign_message(&address, MESSAGE, format(vec![utxo]), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // A missing or repeated UTXO is not what the PSBT proves.
    for utxos in [vec![], vec![utxo, utxo]] {
        assert!(matches!(
            wallet.sign_message_psbt(psbt.clone(), &format(utxos), &keys),
            Err(Error::ProofInputsMismatch)
        ));
    }

    // A PSBT that spends the same UTXO twice is refused before signing.
    let mut repeated = psbt.clone();
    let input = repeated.unsigned_tx.input[1].clone();
    repeated.unsigned_tx.input.push(input);
    let input = repeated.inputs[1].clone();
    repeated.inputs.push(input);
    assert!(matches!(
        wallet.sign_message_psbt(repeated, &format(vec![utxo, utxo]), &keys),
        Err(Error::DuplicateProofInput(outpoint)) if outpoint == utxo
    ));

    assert!(matches!(
        wallet.sign_message_psbt(psbt, &format(vec![utxo]), &keys),
        Ok(MessageProof::Signature(_))
    ));
}

#[test]
fn encode_signature_checks_format() {
    let (wallet, address, keys) = wallet(get_test_pkh());
    let full = SignatureFormat::Full(LockParams::default());
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, full.clone(), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // The wallet added key origins, so any signer can sign it.
    psbt.sign(&KeyMapWrapper::from(keys), wallet.secp_ctx())
        .unwrap();
    assert!(wallet.try_finalize_psbt(&mut psbt).unwrap().is_finalized());

    // A P2PKH PSBT has no witness to encode as simple.
    assert!(matches!(
        encode_signature(&psbt, &SignatureFormat::Simple, wallet.network()),
        Err(Error::SimpleNotSupported)
    ));
    let locks = LockParams {
        lock_time: LockTime::from_height(100).unwrap(),
        sequence: Sequence::ZERO,
    };

    assert!(matches!(
        encode_signature(&psbt, &SignatureFormat::Full(locks), wallet.network()),
        Err(Error::LocksMismatch)
    ));
    let signature = encode_signature(&psbt, &full, wallet.network()).unwrap();
    assert!(verify(&address, &signature).is_valid());
}

#[test]
fn sign_message_psbt_refuses_too_many_inputs() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxo = wallet.list_unspent().next().unwrap().outpoint;
    let format = SignatureFormat::ProofOfFunds {
        utxos: vec![utxo],
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, format.clone(), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // bip322 would report this proof as Inconclusive, so refuse it first.
    while psbt.unsigned_tx.input.len() <= bip322::MAX_PROOF_INPUTS {
        let input = psbt.unsigned_tx.input[1].clone();
        psbt.unsigned_tx.input.push(input);
        let input = psbt.inputs[1].clone();
        psbt.inputs.push(input);
    }
    assert!(matches!(
        wallet.sign_message_psbt(psbt, &format, &keys),
        Err(Error::Bip322(bip322::Error::TooManyProofInputs { .. }))
    ));
}

#[test]
fn sign_message_psbt_refuses_non_standard_sighash() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxo = wallet.list_unspent().next().unwrap().outpoint;
    let format = SignatureFormat::ProofOfFunds {
        utxos: vec![utxo],
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, format.clone(), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // NONE|ANYONECANPAY would let a coordinator spend the UTXO.
    psbt.inputs[1].sighash_type = Some(EcdsaSighashType::NonePlusAnyoneCanPay.into());
    assert!(matches!(
        wallet.sign_message_psbt(psbt, &format, &keys),
        Err(Error::NonStandardSighash(1))
    ));
}

#[test]
fn change_utxo_needs_change_keys() {
    let (external, change) = get_test_wpkh_and_change_desc();
    let (mut wallet, _) = get_funded_wallet(external, change);
    let change_address = wallet.reveal_next_address(KeychainKind::Internal).address;
    let utxo = receive_output_to_address(
        &mut wallet,
        change_address,
        Amount::from_sat(10_000),
        ReceiveTo::Mempool(1),
    );
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let format = SignatureFormat::ProofOfFunds {
        utxos: vec![utxo],
        locks: LockParams::default(),
    };

    // The external keys alone cannot sign for the change UTXO.
    let mut keymap = keys(&wallet, external);
    assert!(matches!(
        wallet.sign_message(&address, MESSAGE, format.clone(), &keymap),
        Ok(MessageProof::Psbt(_))
    ));

    // With the change keys merged in, the wallet finalizes.
    keymap.extend(keys(&wallet, change));
    let signed = wallet
        .sign_message(&address, MESSAGE, format, &keymap)
        .unwrap();
    assert!(verify(&address, &signature(signed)).is_valid());
}

#[test]
fn sign_message_psbt_refuses_disguised_proof_input() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    let keys = keys(&wallet, get_test_wpkh());
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let utxo = wallet.list_unspent().next().unwrap().outpoint;
    let format = |outpoint| SignatureFormat::ProofOfFunds {
        utxos: vec![outpoint],
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, format(utxo), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };

    // A coordinator claims a made-up outpoint and hides that it pays the
    // wallet: the prevout names another script, and the wallet's own script
    // moves to `redeem_script`, which is what a segwit v0 signature commits to.
    let fake = OutPoint::new(Hash::all_zeros(), 9);
    psbt.unsigned_tx.input[1].previous_output = fake;
    let input = &mut psbt.inputs[1];
    let prevout = input.witness_utxo.as_mut().unwrap();
    input.redeem_script = Some(prevout.script_pubkey.clone());
    prevout.script_pubkey = ScriptBuf::new_p2sh(&ScriptHash::all_zeros());

    assert!(matches!(
        wallet.sign_message_psbt(psbt, &format(fake), &keys),
        Err(Error::UtxoNotInWallet(outpoint)) if outpoint == fake
    ));
}

#[test]
fn finalized_proof_does_not_leak_key_origins() {
    let descriptor = format!("wpkh({TPRV_A}/0/*)");
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let keys = keys(&wallet, &descriptor);
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let format = SignatureFormat::ProofOfFunds {
        utxos: wallet.list_unspent().map(|utxo| utxo.outpoint).collect(),
        locks: LockParams::default(),
    };
    let MessageProof::Psbt(mut psbt) = wallet
        .sign_message(&address, MESSAGE, format.clone(), &KeyMap::new())
        .unwrap()
    else {
        panic!("nothing signed, nothing to finalize");
    };
    psbt.sign(&KeyMapWrapper::from(keys.clone()), wallet.secp_ctx())
        .unwrap();
    assert!(wallet.try_finalize_psbt(&mut psbt).unwrap().is_finalized());
    let expected = encode_signature(&psbt, &format, wallet.network()).unwrap();

    // Passing a finalized PSBT through the wallet must not add anything to it.
    let signed = wallet.sign_message_psbt(psbt, &format, &keys).unwrap();
    assert_eq!(signature(signed), expected);
}

#[test]
fn missing_timelock_is_reported() {
    let (wallet, address, keys) = wallet(get_test_single_sig_csv());
    let Err(Error::TimelockNeeded(locks)) =
        wallet.sign_message(&address, MESSAGE, SignatureFormat::Simple, &keys)
    else {
        panic!("the script needs older(6)");
    };
    assert_eq!(locks.sequence, Sequence(6));

    // The reported timelocks are the ones to sign with.
    let signed = wallet.sign_message(&address, MESSAGE, SignatureFormat::Full(locks), &keys);
    assert!(matches!(signed, Ok(MessageProof::Signature(_))));
}

#[test]
fn optional_timelock_is_not_an_error() {
    let (wallet, address, _) = wallet(get_test_a_or_b_plus_csv());
    let signed = wallet.sign_message(&address, MESSAGE, SignatureFormat::Simple, &KeyMap::new());
    assert!(matches!(signed, Ok(MessageProof::Psbt(_))));
}
