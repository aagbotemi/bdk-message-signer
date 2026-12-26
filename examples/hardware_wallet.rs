//! Signs a BIP-322 message with a Ledger, through bhwi.
//!
//! The wallet is watch-only and the private key never leaves the device. Needs
//! the Bitcoin Testnet app, version 2.6.0 or newer, open on the device. Tested
//! with Ledger's emulator. It does not sign requests with timelocks.

use bdk_message_signer::{MessageProof, MessageSigner, SignatureFormat, verify_message};
use bdk_wallet::{
    KeychainKind, Wallet,
    bitcoin::{Network, bip32::DerivationPath},
    keys::KeyMap,
};
use bhwi_async::{psbt::merge_psbt_signatures, signing::sign_psbt};
use bhwi_async_transport::{DeviceManager, DeviceSelector, NativeSource};

const NETWORK: Network = Network::Testnet;
const ACCOUNT: &str = "84'/1'/0'";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let message = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "Hello Bitcoin".to_string());

    // Uses the first device found. Set `device_type` to pick a brand.
    let selector = DeviceSelector {
        network: NETWORK,
        include_emulators: true,
        ..Default::default()
    };
    let mut device = DeviceManager::new(NativeSource::default(), selector)
        .get_device_with_fingerprint()
        .await?
        .ok_or("no hardware wallet found: connect and unlock one, or start an emulator")?;
    println!("Device: {}", device.device_type());

    // Build a watch-only wallet from the device's account key.
    let fingerprint = device.device().get_master_fingerprint().await?;
    let path: DerivationPath = ACCOUNT.parse()?;
    let xpub = device.device().get_extended_pubkey(path, false).await?;
    let descriptor = format!("wpkh([{fingerprint}/{ACCOUNT}]{xpub}/0/*)");
    let mut wallet = Wallet::create_single(descriptor)
        .network(NETWORK)
        .create_wallet_no_persist()?;
    let address = wallet.reveal_next_address(KeychainKind::External).address;

    // With no keys, the wallet returns the unsigned BIP-322 PSBT.
    let format = SignatureFormat::Simple;
    let no_keys = KeyMap::new();
    let unsigned = wallet.sign_message(&address, &message, format.clone(), &no_keys)?;
    let MessageProof::Psbt(mut psbt) = unsigned else {
        return Err("expected an unsigned PSBT".into());
    };

    println!("Approve on the device:\n  Message: {message}\n  Address: {address}");
    let signed = sign_psbt(&mut device, psbt.clone(), NETWORK).await?;

    // Take only the signatures, so the device cannot change the request.
    merge_psbt_signatures(&mut psbt, signed.psbt);

    // The wallet finalizes the PSBT, checks the signature and encodes it.
    let proof = wallet.sign_message_psbt(psbt, &format, &no_keys)?;
    let MessageProof::Signature(signature) = proof else {
        return Err("the device did not sign".into());
    };
    println!("Signature: {signature}");

    let verification = verify_message(&address, &message, &signature);
    println!("Valid: {}", verification.is_valid());
    assert!(verification.is_valid());

    Ok(())
}
