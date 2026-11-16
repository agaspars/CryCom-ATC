use frost_secp256k1_tr as frost;
use std::collections::BTreeMap;

fn main() {
    let mut rng = rand::rng();
    let message = b"This is our FROST for ATC Course";

    // Dealer generates the private key shares.
    let (shares, public_keys) = frost::keys::generate_with_dealer(
        2, 2, frost::keys::IdentifierList::Default, &mut rng,
    ).unwrap();

    let mut keys = BTreeMap::new();

    for (id, share) in shares {
        keys.insert(id, frost::keys::KeyPackage::try_from(share).unwrap());
    }

    // Round 1: each participant generates two nonces and commitments.
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();

    for (id, key) in &keys {
        let (nonce, commitment) =
            frost::round1::commit(key.signing_share(), &mut rng);

        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }

    let signing_package = frost::SigningPackage::new(commitments, message);

    // Round 2: each participant computes a signature share.
    let mut signature_shares = BTreeMap::new();

    for (id, key) in &keys {
        let share = frost::round2::sign(
            &signing_package, nonces.get(id).unwrap(), key,
        ).unwrap();

        signature_shares.insert(*id, share);
    }

    // Combine the shares and verify the final signature.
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
