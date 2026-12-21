// crypto_pqsign_mldsa44.h

use libsodium_sys::*;

#[test]
fn test_crypto_pqsign_mldsa44_bytes() {
    assert!(unsafe { crypto_pqsign_mldsa44_bytes() } == crypto_pqsign_mldsa44_BYTES as usize)
}

#[test]
fn test_crypto_pqsign_mldsa44_publickeybytes() {
    assert!(
        unsafe { crypto_pqsign_mldsa44_publickeybytes() }
            == crypto_pqsign_mldsa44_PUBLICKEYBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_mldsa44_secretkeybytes() {
    assert!(
        unsafe { crypto_pqsign_mldsa44_secretkeybytes() }
            == crypto_pqsign_mldsa44_SECRETKEYBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_mldsa44_seedbytes() {
    assert!(
        unsafe { crypto_pqsign_mldsa44_seedbytes() } == crypto_pqsign_mldsa44_SEEDBYTES as usize
    )
}

#[test]
fn test_crypto_pqsign_mldsa44_contextbytes_max() {
    assert!(
        unsafe { crypto_pqsign_mldsa44_contextbytes_max() }
            == crypto_pqsign_mldsa44_CONTEXTBYTES_MAX as usize
    )
}

#[test]
fn test_crypto_pqsign_mldsa44_sign_and_verify_with_context() {
    let seed = [0x2au8; crypto_pqsign_mldsa44_SEEDBYTES as usize];
    let mut pk = [0u8; crypto_pqsign_mldsa44_PUBLICKEYBYTES as usize];
    let mut sk = [0u8; crypto_pqsign_mldsa44_SECRETKEYBYTES as usize];
    let mut sig = [0u8; crypto_pqsign_mldsa44_BYTES as usize];
    let mut sig_len = 0;
    let message = b"message";
    let context = b"context";
    unsafe {
        assert!(sodium_init() >= 0);
        assert_eq!(
            crypto_pqsign_mldsa44_seed_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()),
            0
        );
        assert_eq!(
            crypto_pqsign_mldsa44_detached_ctx(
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
        crypto_pqsign_mldsa44_verify_detached_ctx(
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
