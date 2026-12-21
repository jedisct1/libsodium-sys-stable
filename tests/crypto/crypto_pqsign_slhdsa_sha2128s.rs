// crypto_pqsign_slhdsa_sha2128s.h

use libsodium_sys::*;

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_bytes() {
    assert!(
        unsafe { crypto_pqsign_slhdsa_sha2128s_bytes() }
            == crypto_pqsign_slhdsa_sha2128s_BYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_publickeybytes() {
    assert!(
        unsafe { crypto_pqsign_slhdsa_sha2128s_publickeybytes() }
            == crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_secretkeybytes() {
    assert!(
        unsafe { crypto_pqsign_slhdsa_sha2128s_secretkeybytes() }
            == crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_seedbytes() {
    assert!(
        unsafe { crypto_pqsign_slhdsa_sha2128s_seedbytes() }
            == crypto_pqsign_slhdsa_sha2128s_SEEDBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_contextbytes_max() {
    assert!(
        unsafe { crypto_pqsign_slhdsa_sha2128s_contextbytes_max() }
            == crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX as usize
    )
}

#[test]
fn test_crypto_pqsign_slhdsa_sha2128s_sign_and_verify_with_context() {
    let seed = [0x2au8; crypto_pqsign_slhdsa_sha2128s_SEEDBYTES as usize];
    let mut pk = [0u8; crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES as usize];
    let mut sk = [0u8; crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES as usize];
    let mut sig = [0u8; crypto_pqsign_slhdsa_sha2128s_BYTES as usize];
    let mut sig_len = 0;
    let message = b"message";
    let context = b"context";
    unsafe {
        assert!(sodium_init() >= 0);
        assert_eq!(
            crypto_pqsign_slhdsa_sha2128s_seed_keypair(
                pk.as_mut_ptr(),
                sk.as_mut_ptr(),
                seed.as_ptr()
            ),
            0
        );
        assert_eq!(
            crypto_pqsign_slhdsa_sha2128s_detached_ctx(
                sig.as_mut_ptr(),
                &mut sig_len,
                message.as_ptr(),
                message.len() as u64,
                context.as_ptr(),
                context.len(),
                sk.as_ptr(),
            ),
            0
        );
    }
    let verify = |sig: &[u8], context: &[u8]| unsafe {
        crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(
            sig.as_ptr(),
            message.as_ptr(),
            message.len() as u64,
            context.as_ptr(),
            context.len(),
            pk.as_ptr(),
        )
    };
    assert_eq!(sig_len, sig.len() as u64);
    assert_eq!(verify(&sig, context), 0);
    assert_eq!(verify(&sig, b"other"), -1);
    sig[0] ^= 1;
    assert_eq!(verify(&sig, context), -1);
}
