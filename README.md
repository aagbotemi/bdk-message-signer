# `bdk_message_signer`

**Note:** This crate is experimental.

[BIP-322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki) message signing for [`bdk_wallet`](https://docs.rs/bdk_wallet). It adds a `MessageSigner` method to `Wallet` and builds on the [`bip322`](https://github.com/rust-bitcoin/bip322) crate for the BIP-322 transactions, PSBT fields and verification.

You pass your own keys as a `KeyMap`, for example the one `into_wallet_descriptor` returns. This crate signs only with those keys, never with keys the wallet holds. For change addresses or change UTXOs, include the change descriptor's keys too.

## SignatureFormat

| Format | Prefix | Addresses |
|---|---|---|
| `SignatureFormat::Simple` | `smp` | Native segwit (P2WPKH, P2WSH, P2TR), no timelocks |
| `SignatureFormat::Full(locks)` | `ful` | Any wallet address |
| `SignatureFormat::ProofOfFunds { utxos, locks }` | `pof` | Any wallet address, plus wallet UTXOs to prove |

Legacy (BIP-137) signing is left out: it has no PSBT, so it would need the raw private key. `verify_message` still verifies legacy signatures.

## Usage

### Signing

```rust,ignore
use bdk_message_signer::{Error, MessageProof, MessageSigner, SignatureFormat};
use bdk_wallet::{KeychainKind, Wallet, keys::KeyMap};

fn sign(wallet: &mut Wallet, keys: &KeyMap) -> Result<(), Error> {
    let address = wallet.reveal_next_address(KeychainKind::External).address;

    match wallet.sign_message(&address, "Hello Bitcoin", SignatureFormat::Simple, keys)? {
        MessageProof::Signature(signature) => println!("{signature}"),
        // Not finalized, for example a multisig.
        MessageProof::Psbt(psbt) => println!("pass to the other signers: {psbt}"),
    }
    Ok(())
}
```

Every signature is checked with bip322 before it is returned. An invalid one is an error. One that bip322 cannot fully check, such as for a timelocked script, is still returned, and `verify_message` reports it as `Inconclusive`.

### Hardware signers and multisig

When the PSBT cannot be finalized, `sign_message` returns it. Pass an empty `KeyMap` to get it unsigned. It carries the BIP-322 message field, so hardware signers can show it as a message.

A cosigner's wallet signs it with `sign_message_psbt`. That refuses any PSBT that is not a BIP-322 signing request for one of its addresses, so it cannot be tricked into signing a transaction. Show the user the request first:

```rust,ignore
let request = bdk_message_signer::detect_bip322_psbt(&psbt).ok_or("not BIP-322")?;
// Show request.message and the address of request.message_challenge, then:
let signed = cosigner.sign_message_psbt(psbt, &format, &keys)?;
```

If the PSBT was finalized elsewhere, `encode_signature(&psbt, &format, network)` encodes it.

### Verifying

Verification does not need a wallet. `verify_message` reads the format from the signature's prefix, so it handles every format:

```rust,ignore
let verification = bdk_message_signer::verify_message(&address, "Hello Bitcoin", &signature);
assert!(verification.is_valid());
```

An unprefixed signature is read as legacy for a P2PKH address and as simple otherwise, then as full if that fails. `bip322` returns `Inconclusive` for scripts outside its templates, such as timelocked descriptors, Taproot `multi_a` and other custom scripts; see its README for which script types can return `Valid`. A proof of funds is checked offline only, so confirm its UTXOs exist and are unspent before trusting the amount it claims. `claimed_utxos` lists them.

## Examples

| Example | Shows |
|---|---|
| `sign_and_verify` | Single-key signing and verification |
| `proof_of_funds` | Proving control of wallet UTXOs |
| `multisig` | A 2-of-2 where each cosigner signs with its own wallet |
| `external_signer` | A watch-only wallet with a hardware or other external signer |
| `hardware_wallet` | Signing with a Ledger through bhwi |

Run one with `cargo run --example sign_and_verify`.

## Minimum Supported Rust Version (MSRV)

Rust 1.89.0 or newer.

## License

Licensed under either of

 * Apache License, Version 2.0
   ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license
   ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contributing
Found a bug or have a feature request? [Open an issue](https://github.com/bitcoindevkit/bdk-message-signer/issues).
