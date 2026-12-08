use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize, PublicKey};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use jsonwebtoken::EncodingKey;

pub(crate) fn generate_keypair() -> (KeyPair, PublicKey) {
    let private = KeyPair::generate(KeySize::Rsa2048).expect("generate test RSA key");
    let public = private.public_key().clone();
    (private, public)
}

pub(crate) fn public_components(public: &PublicKey) -> (&[u8], &[u8]) {
    (
        public.modulus().big_endian_without_leading_zero(),
        public.exponent().big_endian_without_leading_zero(),
    )
}

pub(crate) fn encoding_key(private: &KeyPair) -> EncodingKey {
    let der: Pkcs8V1Der<'static> = private.as_der().expect("encode test RSA key");
    let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{encoded}\n-----END PRIVATE KEY-----\n");
    EncodingKey::from_rsa_pem(pem.as_bytes()).expect("parse test RSA key")
}
