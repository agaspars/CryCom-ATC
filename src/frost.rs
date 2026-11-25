// Two party FROST using the Zcash Foundation library, reference example:
// https://github.com/ZcashFoundation/frost/blob/main/frost-secp256k1-tr/README.md

use frost_secp256k1_tr as frost;
use std::collections::BTreeMap;

fn main() {
    let mut random_generator = rand::rng();
    let message = b"This is our FROST for ATC Course";

    // Generate key shares
    let (shares, public_keys) = frost::keys::generate_with_dealer(
        2, 2, frost::keys::IdentifierList::Default, &mut random_generator,
    ).unwrap();

    let keys: BTreeMap<_, _> = shares.into_iter()
        .map(|(id, share)| {
            (id, frost::keys::KeyPackage::try_from(share).unwrap())
        })
        .collect();

    // Round 1: nonces and commitments
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();

    for (id, key) in &keys {
        let (nonce, commitment) =
            frost::round1::commit(key.signing_share(), &mut random_generator);

        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }

    let signing_package = frost::SigningPackage::new(commitments, message);

    // Round 2: signature shares
    let mut signature_shares = BTreeMap::new();

    for (id, key) in &keys {
        let share = frost::round2::sign(
            &signing_package, nonces.get(id).unwrap(), key,
        ).unwrap();

        signature_shares.insert(*id, share);
    }

    // Aggregate and verify
    let signature = frost::aggregate(
        &signing_package, &signature_shares, &public_keys,
    ).unwrap();

    let public_key = public_keys.verifying_key();
    public_key.verify(message, &signature).unwrap();

    println!("FROST signing successful");
    println!("Participants: Alice and Bob");
    println!("Threshold: 2 of 2");
    println!("Signature verified: true");
    println!("Message: {}", String::from_utf8_lossy(message));
    println!("Public key: {}", hex::encode(public_key.serialize().unwrap()));
    println!("Signature: {}", hex::encode(signature.serialize().unwrap()));
}
