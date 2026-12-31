use bdk_message_signer::{
    Error, MessageSigner, SignatureFormat,
    bip322::{self, LockParams},
    verify_funds, verify_message,
};
use bdk_wallet::{
    KeychainKind,
    bitcoin::{Address, Amount, OutPoint, PrivateKey, hashes::Hash},
    test_utils::*,
};
use bip322::verify_detailed;
use std::str::FromStr;

mod common;
pub use common::*;

#[test]
fn verify_message_accepts_legacy() {
    // Legacy signing is not offered, but legacy signatures still verify.
    let (_, address, _) = wallet(get_test_pkh());
    let wif = get_test_pkh()
        .trim_start_matches("pkh(")
        .trim_end_matches(')');
    let key = PrivateKey::from_wif(wif).unwrap();
    let signature = bip322::sign_legacy(&address, MESSAGE, &key).unwrap();
    assert!(verify(&address, &signature.to_string()).is_valid());
}

#[test]
fn verify_message_picks_the_format() {
    let (wallet, address, keys) = wallet(get_test_wpkh());
    let signed = wallet
        .sign_message(&address, MESSAGE, SignatureFormat::Simple, &keys)
        .unwrap();
    let signature = signature(signed);

    // Signatures made before prefixes are read as simple.
    let unprefixed = signature
        .strip_prefix(bip322::SIMPLE_SIGNATURE_PREFIX)
        .unwrap();
    assert!(verify(&address, unprefixed).is_valid());

    assert!(verify_message(&address, "another message", &signature).is_invalid());
}

#[test]
fn errors() {
    let (wallet, address, keys) = wallet(get_test_wpkh());
    let (_, foreign, _) = self::wallet(get_test_tr_single_sig());

    assert!(matches!(
        wallet.sign_message(&foreign, MESSAGE, SignatureFormat::Simple, &keys),
        Err(Error::AddressNotInWallet)
    ));

    let empty = SignatureFormat::ProofOfFunds {
        utxos: vec![],
        locks: LockParams::default(),
    };
    assert!(matches!(
        wallet.sign_message(&address, MESSAGE, empty, &keys),
        Err(Error::NoProofUtxos)
    ));

    let missing = OutPoint::new(Hash::all_zeros(), 7);
    let format = SignatureFormat::ProofOfFunds {
        utxos: vec![missing],
        locks: LockParams::default(),
    };
    assert!(matches!(
        wallet.sign_message(&address, MESSAGE, format, &keys),
        Err(Error::UtxoNotInWallet(outpoint)) if outpoint == missing
    ));
}

#[test]
fn verify_message_accepts_unprefixed_full() {
    // `full` vectors from bip-0322/generated-test-vectors.json.
    let vectors = [
        // p2pkh
        (
            "1MZPxUBqc5DS3RTC8WTh1VYxJp65AHG5X",
            "MBC2L6KNBD7UQABVPAHQ3E7JLJ",
            "fulAgAAAAE4Q2BTvhQOFbtSdO5Vb3uYV3uo5EGqEo8ORW8gd8mRRQAAAABrSDBFAiEAgp8LwYzt8GrCj+wlIbFsTi7fJCRSFrPWeh/X1AyC5+YCIG1Ea+fmGcnC/h5rqhcVeRQBfdbg5gkFmScXr7jlppIYASEDI7cMtsm1/aN6H5bLakkfn8M5xB4RQLmKxlEEfXm8Ew3gBwAAAQAAAAAAAAAAAWrgBwAA",
        ),
        // p2wpkh
        (
            "bc1qyct9q2dt33fwp36ndctl9qjxp2wyp4lkxyrrke",
            "IFCSDWSHR5YUM6ATSTZN4A37UB",
            "fulAgAAAAABARhcUa+co2TTcV3YFt0xVCeiy0tPngbuOXz2TidvIxgjAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEA5qoIVPxw4+ZL3AtJZnxb0gkMrxnqPrV+Cbw3GlYy570CIAjjCRmP9/mJG0iPMCq9ZCzHdl3tQZ6CL8qpCn/hirKqASEDP5mOTnq5psmfip3kCAI6oCpgvKGeom3Sd9MJrSyU3orgBwAA",
        ),
        // p2tr
        (
            "bc1pwge6ts0a5dpnzaz6cedk88scrga0q4udaz6ad0u0402atng3y0pq8r7qtw",
            "7CTUGAM2KLQPVZJ3IJXOFC7WMZ",
            "fulAgAAAAABAb17jzVmxvgSiVm+dn6Ob1/rXWESvf7WHX7eOcbxJrgWAAAAAADgBwAAAQAAAAAAAAAAAWoBQMKitvm0qbmmios5ZoVUzv3C4vErEwScValAySAgGQ/N5coNRFVmVdbfyEF85DUN2EyynJBEAM1JQsCjEZsIOU7gBwAA",
        ),
        // p2sh-p2wpkh
        (
            "34Rpaf7qKjEFtSa5cgjFV65Gesn1MG6RRj",
            "SYSIUK3F5ECJCVY7STPPSY7BZG",
            "fulAgAAAAABAQMtwtqA+ZStiSLrfJX3ec/a4pLdlUfuTSt9abma5PL/AAAAABcWABS9SnOwd4tfU/UhvE0+TWxou2gO/+AHAAABAAAAAAAAAAABagJHMEQCICWcT45/nNjC/SPQBfk+Mh4nWutH1AIGaeOdGadrd2M3AiB8odieK9o74A+BANgOX8XUkZw+tGRu2DBLfheVoDzaQAEhA05byjCvMoykHQ4XgePcWqeVNUMH+fpK8dPKl1ct//EJ4AcAAA==",
        ),
    ];

    for (address, message, signature) in vectors {
        let address = Address::from_str(address).unwrap().assume_checked();
        let unprefixed = signature
            .strip_prefix(bip322::FULL_SIGNATURE_PREFIX)
            .unwrap();
        assert!(verify_message(&address, message, signature).is_valid());
        assert!(verify_message(&address, message, unprefixed).is_valid());
        assert!(verify_message(&address, "another message", unprefixed).is_invalid());
    }
}

#[test]
fn claimed_utxos_lists_the_proof_inputs() {
    for descriptor in [get_test_wpkh(), get_test_tr_single_sig(), get_test_pkh()] {
        let (mut wallet, _) = get_funded_wallet_single(descriptor);
        let address = wallet.reveal_next_address(KeychainKind::External).address;
        let keys = keys(&wallet, descriptor);
        let expected: Vec<_> = wallet
            .list_unspent()
            .map(|utxo| (utxo.outpoint, utxo.txout))
            .collect();
        let format = SignatureFormat::ProofOfFunds {
            utxos: expected.iter().map(|(outpoint, _)| *outpoint).collect(),
            locks: LockParams::default(),
        };
        let signed = wallet
            .sign_message(&address, MESSAGE, format, &keys)
            .unwrap();
        let signature = signature(signed);

        let report = verify_detailed(&address, MESSAGE, &signature);
        assert!(report.is_valid());
        let claimed = report.claimed_utxos.into_iter();
        assert!(
            claimed
                .map(|utxo| (utxo.outpoint, utxo.prevout))
                .eq(expected)
        );

        // An invalid proof claims nothing.
        let report = verify_detailed(&address, "another message", &signature);
        assert!(report.is_invalid() && report.claimed_utxos.is_empty());
    }
}

#[test]
fn verify_funds_checks_the_chain() {
    let (mut wallet, _) = get_funded_wallet_single(get_test_wpkh());
    receive_output_in_latest_block(&mut wallet, Amount::from_sat(10_000));
    let address = wallet.reveal_next_address(KeychainKind::External).address;
    let keys = keys(&wallet, get_test_wpkh());
    let utxos: Vec<_> = wallet.list_unspent().map(|utxo| utxo.outpoint).collect();
    let format = SignatureFormat::ProofOfFunds {
        utxos: utxos.clone(),
        locks: LockParams::default(),
    };
    let signed = wallet.sign_message(&address, MESSAGE, format, &keys);
    let proof = signature(signed.unwrap());
    // Stands in for a node: it knows only what is unspent.
    let on_chain = |outpoint| wallet.get_utxo(outpoint).map(|utxo| utxo.txout);

    let total = verify_funds(&address, MESSAGE, &proof, on_chain).unwrap();
    assert_eq!(total, wallet.balance().total());

    // One of the UTXOs is spent.
    let spent = utxos[1];
    let result = verify_funds(&address, MESSAGE, &proof, |outpoint| {
        on_chain(outpoint).filter(|_| outpoint != spent)
    });
    assert!(matches!(result, Err(Error::UtxoNotOnChain(outpoint)) if outpoint == spent));

    // An invalid proof never reaches the chain.
    let result = verify_funds(&address, "another message", &proof, |_| unreachable!());
    assert!(matches!(result, Err(Error::InvalidSignature(_))));
}
