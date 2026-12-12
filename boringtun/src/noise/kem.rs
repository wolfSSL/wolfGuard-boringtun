// Copyright (c) 2026 wolfSSL Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The key-encapsulation mechanisms a suite can name.
//!
//! A KEM is the post-quantum half of a hybrid key exchange, and it joins a
//! suite through a `+` in the key-exchange name, for example
//! `P-256+ML-KEM-512`. It is a KEM, not a Diffie-Hellman, and that difference
//! is the whole reason it is a separate type from [`super::dh::Dh`]: a DH is
//! symmetric, both ends deriving one shared secret from their own private key
//! and the other's public key, while a KEM is asymmetric. One end publishes an
//! encapsulation key; the other encapsulates to it, producing a ciphertext and
//! a shared secret; only the holder of the matching decapsulation key recovers
//! that secret from the ciphertext. The encapsulation key and the ciphertext
//! differ in size and in role, so a KEM cannot be driven through `Dh::shared`.
//!
//! A KEM is used only in the ephemeral exchange of a hybrid suite. It never
//! carries identity: the authenticated static operations stay a classical key
//! exchange, because a KEM in that role would change authentication, not just
//! its sizes. See DESIGN-2026-pq-hybrid-mlkem.md in the WOLFGUARD-AGILITY
//! project.

use zeroize::Zeroizing;

use wolfssl_wolfcrypt::mlkem::MlKem;
use wolfssl_wolfcrypt::random::RNG;

use crate::noise::errors::WireGuardError;

/// ML-KEM-512 wire and secret sizes, from FIPS 203. The wire layout is built
/// from these before any key exists, so they are constants; a test asserts
/// them against wolfCrypt's own reported sizes.
pub const ML_KEM_512_ENCAP_KEY_LEN: usize = 800;
pub const ML_KEM_512_CIPHERTEXT_LEN: usize = 768;
pub const ML_KEM_512_SHARED_SECRET_LEN: usize = 32;
pub const ML_KEM_512_DECAP_KEY_LEN: usize = 1632;

/// Generates an ephemeral keypair: the decapsulation key (kept off the wire,
/// wiped on drop) and the encapsulation key (sent). Aliased so the [`Kem`]
/// field below does not trip `clippy::type_complexity`.
pub(crate) type KemGenerateFn = fn() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), WireGuardError>;
/// Produces a ciphertext and shared secret for a peer's encapsulation key.
pub(crate) type KemEncapsulateFn = fn(&[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), WireGuardError>;
/// Recovers the shared secret from a ciphertext and the decapsulation key.
pub(crate) type KemDecapsulateFn = fn(&[u8], &[u8]) -> Result<Zeroizing<Vec<u8>>, WireGuardError>;

/// A suite's key-encapsulation mechanism.
///
/// Function pointers rather than a trait object, for the same reason [`Dh`]
/// uses them: a suite is a value chosen at runtime, which a type parameter
/// cannot express.
///
/// [`Dh`]: super::dh::Dh
pub struct Kem {
    /// Wire length of the encapsulation key an initiator sends.
    pub encapsulation_key_len: usize,
    /// Wire length of the ciphertext a responder sends back. Not equal to the
    /// encapsulation key length.
    pub ciphertext_len: usize,
    /// Length of the shared secret both ends derive.
    pub shared_secret_len: usize,
    /// Generates an ephemeral keypair; see [`KemGenerateFn`].
    pub(crate) generate: KemGenerateFn,
    /// Produces a ciphertext and shared secret; see [`KemEncapsulateFn`].
    pub(crate) encapsulate: KemEncapsulateFn,
    /// Recovers the shared secret; see [`KemDecapsulateFn`].
    pub(crate) decapsulate: KemDecapsulateFn,
}

/// ML-KEM-512, the post-quantum half of the hybrid `P-256+ML-KEM-512`.
pub static ML_KEM_512: Kem = Kem {
    encapsulation_key_len: ML_KEM_512_ENCAP_KEY_LEN,
    ciphertext_len: ML_KEM_512_CIPHERTEXT_LEN,
    shared_secret_len: ML_KEM_512_SHARED_SECRET_LEN,
    generate: mlkem512_generate,
    encapsulate: mlkem512_encapsulate,
    decapsulate: mlkem512_decapsulate,
};

/// Turns a wolfCrypt error code into the one error this layer reports, matching
/// `dh.rs`: the code cannot be acted on and `WireGuardError` is what the noise
/// layer speaks.
fn wc(_code: i32) -> WireGuardError {
    WireGuardError::WrongKey
}

fn mlkem512_generate() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), WireGuardError> {
    let r = RNG::new().map_err(wc)?;
    let key = MlKem::generate(MlKem::TYPE_512, &r).map_err(wc)?;
    let mut ek = vec![0u8; ML_KEM_512_ENCAP_KEY_LEN];
    let mut dk = Zeroizing::new(vec![0u8; ML_KEM_512_DECAP_KEY_LEN]);
    key.encode_public_key(ek.as_mut_slice()).map_err(wc)?;
    key.encode_private_key(dk.as_mut_slice()).map_err(wc)?;
    Ok((dk, ek))
}

fn mlkem512_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), WireGuardError> {
    if ek.len() != ML_KEM_512_ENCAP_KEY_LEN {
        return Err(WireGuardError::WrongKey);
    }
    let mut key = MlKem::new(MlKem::TYPE_512).map_err(wc)?;
    key.decode_public_key(ek).map_err(wc)?;
    let r = RNG::new().map_err(wc)?;
    let mut ct = vec![0u8; ML_KEM_512_CIPHERTEXT_LEN];
    let mut ss = Zeroizing::new(vec![0u8; ML_KEM_512_SHARED_SECRET_LEN]);
    key.encapsulate(ct.as_mut_slice(), ss.as_mut_slice(), &r)
        .map_err(wc)?;
    Ok((ct, ss))
}

fn mlkem512_decapsulate(dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, WireGuardError> {
    if dk.len() != ML_KEM_512_DECAP_KEY_LEN || ct.len() != ML_KEM_512_CIPHERTEXT_LEN {
        return Err(WireGuardError::WrongKey);
    }
    let mut key = MlKem::new(MlKem::TYPE_512).map_err(wc)?;
    key.decode_private_key(dk).map_err(wc)?;
    let mut ss = Zeroizing::new(vec![0u8; ML_KEM_512_SHARED_SECRET_LEN]);
    key.decapsulate(ss.as_mut_slice(), ct).map_err(wc)?;
    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The FIPS-203 constants this module reports must equal wolfCrypt's own
    // reported sizes for a real ML-KEM-512 key, or the wire layout built from
    // them would be wrong.
    #[test]
    fn sizes_match_wolfcrypt() {
        let r = RNG::new().unwrap();
        let key = MlKem::generate(MlKem::TYPE_512, &r).unwrap();
        assert_eq!(key.public_key_size().unwrap(), ML_KEM_512_ENCAP_KEY_LEN);
        assert_eq!(key.private_key_size().unwrap(), ML_KEM_512_DECAP_KEY_LEN);
        assert_eq!(key.cipher_text_size().unwrap(), ML_KEM_512_CIPHERTEXT_LEN);
        assert_eq!(MlKem::SHARED_SECRET_SIZE, ML_KEM_512_SHARED_SECRET_LEN);
    }

    // A secret encapsulated to a fresh key decapsulates, with the kept private
    // key, to the same secret. Binding check, not the independent oracle.
    #[test]
    fn round_trip() {
        let (dk, ek) = mlkem512_generate().unwrap();
        let (ct, ss_enc) = mlkem512_encapsulate(&ek).unwrap();
        let ss_dec = mlkem512_decapsulate(&dk, &ct).unwrap();
        assert_eq!(&ss_enc[..], &ss_dec[..]);
        assert!(ss_enc.iter().any(|&b| b != 0));
        // Fresh randomness per encapsulation.
        let (ct2, ss2) = mlkem512_encapsulate(&ek).unwrap();
        assert_ne!(ct, ct2);
        assert_ne!(&ss_enc[..], &ss2[..]);
    }

    // wolfCrypt's ML-KEM-512 decapsulation against NIST ACVP FIPS 203
    // known-answer vectors. This is the independent oracle the round trip
    // above is not: the decapsulation keys, ciphertexts and expected shared
    // secrets are NIST's, not wolfCrypt's, so agreement shows wolfCrypt matches
    // the standard rather than merely agreeing with its own encapsulation.
    //
    // It matters because nothing else here is independent of wolfCrypt. The
    // round trip runs wolfCrypt both ways, and the Go<->Rust interop runs the
    // SAME wolfCrypt on both ends (go-wolfssl and wolfssl-wolfcrypt both bind
    // the one C library), so a non-conformant-but-self-consistent ML-KEM would
    // pass every one of those and still break interop with a NIST-conformant
    // peer (the kernel, a future stock peer). Only an external vector catches
    // that. The fixture is byte-identical to the Go tree's
    // suitewolf/testdata/mlkem512_decap_acvp.json (same SHA-256).
    //
    // Decapsulation is the deterministic direction, so it is the one a
    // key-answer vector can pin; keygen and encapsulation draw randomness and
    // are left to the round trip and the full handshake.
    #[test]
    fn decapsulation_matches_nist_acvp() {
        let raw = include_str!("testdata/mlkem512_decap_acvp.json");
        let file: serde_json::Value = serde_json::from_str(raw).expect("parse ACVP vectors");
        let vectors = file["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty(), "no vectors loaded");

        for v in vectors {
            let tc = v["tcId"].as_u64().expect("tcId");
            let dk = hex::decode(v["dk"].as_str().expect("dk")).expect("dk hex");
            let ct = hex::decode(v["c"].as_str().expect("c")).expect("c hex");
            let want = hex::decode(v["k"].as_str().expect("k")).expect("k hex");

            // Explicit args, not inline captures: a SINGLE-argument panic! (or
            // assert!) in edition 2018 takes its string as a literal payload,
            // not a format string, so `panic!("tcId {tc}")` would print the
            // braces verbatim. Giving it arguments makes it format. (The
            // assert_eq! messages below may use inline captures freely: their
            // message goes through format_args!, which interpolates captures in
            // every edition since Rust 1.58.)
            let got = mlkem512_decapsulate(&dk, &ct)
                .unwrap_or_else(|e| panic!("tcId {}: decapsulate: {:?}", tc, e));
            assert_eq!(&got[..], &want[..], "tcId {tc}: shared secret");
        }

        // A tampered ciphertext must not decapsulate to the vector's secret.
        // ML-KEM decapsulation never errors (a bad ciphertext is implicitly
        // rejected to a pseudo-random secret), so the check is that the result
        // DIFFERS from k, not that it fails: this shows the KAT binds the exact
        // ciphertext rather than passing for any input.
        let v0 = &vectors[0];
        let dk = hex::decode(v0["dk"].as_str().unwrap()).unwrap();
        let mut ct = hex::decode(v0["c"].as_str().unwrap()).unwrap();
        let want = hex::decode(v0["k"].as_str().unwrap()).unwrap();
        ct[0] ^= 0x01;
        let got = mlkem512_decapsulate(&dk, &ct).expect("decapsulate tampered");
        assert_ne!(
            &got[..],
            &want[..],
            "a tampered ciphertext decapsulated to the expected secret"
        );
    }

    // wolfCrypt's ML-KEM-512 ENCAPSULATION against NIST ACVP FIPS 203 AFT
    // known-answer vectors. This pins the direction decapsulation_matches_nist_acvp
    // cannot: our responder encapsulates to a peer's encapsulation key, so a
    // non-conformant-but-self-consistent encapsulation (wrong domain separation,
    // hash or encoding) would produce a ciphertext and shared secret a
    // NIST-conformant peer would not agree with. The same reason the decap KAT
    // above is the only independent oracle for its direction applies here (the
    // round trip and Go<->Rust interop both run the one wolfCrypt); see its
    // comment.
    //
    // Encapsulation is randomized, so a key-answer vector can pin it only when
    // the randomness is supplied: encapsulate_with_random feeds the vector's
    // 32-byte m as the ACVP coins, making the output deterministic, and both the
    // ciphertext c and the shared secret k are then NIST's expected answers.
    // The expected values are byte-identical to the ACVP
    // ML-KEM-encapDecap-FIPS203 expectedResults.json (tgId 1), independent of
    // wolfCrypt.
    #[test]
    fn encapsulation_matches_nist_acvp() {
        let raw = include_str!("testdata/mlkem512_encap_acvp.json");
        let file: serde_json::Value =
            serde_json::from_str(raw).expect("parse ACVP encaps vectors");
        let vectors = file["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty(), "no vectors loaded");

        for v in vectors {
            let tc = v["tcId"].as_u64().expect("tcId");
            let ek = hex::decode(v["ek"].as_str().expect("ek")).expect("ek hex");
            let m = hex::decode(v["m"].as_str().expect("m")).expect("m hex");
            let want_c = hex::decode(v["c"].as_str().expect("c")).expect("c hex");
            let want_k = hex::decode(v["k"].as_str().expect("k")).expect("k hex");

            let mut key = MlKem::new(MlKem::TYPE_512)
                .unwrap_or_else(|e| panic!("tcId {}: new: {:?}", tc, e));
            key.decode_public_key(&ek)
                .unwrap_or_else(|e| panic!("tcId {}: decode ek: {:?}", tc, e));
            let mut ct = vec![0u8; ML_KEM_512_CIPHERTEXT_LEN];
            let mut ss = Zeroizing::new(vec![0u8; ML_KEM_512_SHARED_SECRET_LEN]);
            key.encapsulate_with_random(&mut ct, ss.as_mut_slice(), &m)
                .unwrap_or_else(|e| panic!("tcId {}: encapsulate_with_random: {:?}", tc, e));

            assert_eq!(ct, want_c, "tcId {tc}: ciphertext");
            assert_eq!(&ss[..], &want_k[..], "tcId {tc}: shared secret");
        }
    }
}
