use bs58;
use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use k256::elliptic_curve::rand_core::OsRng;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(&first).into()
}

pub fn public_key_to_address(pubkey_bytes: &[u8]) -> String {
    let sha_hash = Sha256::digest(pubkey_bytes);
    let pubkey_hash = Ripemd160::digest(&sha_hash);

    let mut payload = Vec::with_capacity(25);
    payload.push(0x00);
    payload.extend_from_slice(&pubkey_hash);

    let checksum = double_sha256(&payload);
    payload.extend_from_slice(&checksum[..4]);
    bs58::encode(payload).into_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletData {
    pub name: String,
    pub private_key_hex: String,
    pub public_key_hex: String,
    pub address: String,
}

impl WalletData {
    pub fn new(name: &str) -> Self {
        let signing_key = SigningKey::random(&mut OsRng);
        let pubkey_bytes = signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let address = public_key_to_address(&pubkey_bytes);

        Self {
            name: name.to_string(),
            private_key_hex: hex::encode(signing_key.to_bytes()),
            public_key_hex: hex::encode(pubkey_bytes),
            address,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<String, String> {
        let priv_bytes = hex::decode(&self.private_key_hex).map_err(|e| e.to_string())?;
        let signing_key = SigningKey::from_slice(&priv_bytes).map_err(|e| e.to_string())?;
        let sig: Signature = signing_key.sign(message);
        Ok(hex::encode(sig.to_der().as_bytes()))
    }
}

pub fn verify_signature(pubkey_hex: &str, sig_hex: &str, message: &[u8]) -> Result<(), String> {
    let pubkey_bytes = hex::decode(pubkey_hex).map_err(|_| "公開鍵Hexが不正です")?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "署名Hexが不正です")?;
    let verifying_key =
        VerifyingKey::from_sec1_bytes(&pubkey_bytes).map_err(|_| "公開鍵が不正です")?;
    let signature = Signature::from_der(&sig_bytes).map_err(|_| "署名DERが不正です")?;

    verifying_key
        .verify(message, &signature)
        .map_err(|_| "電子署名の検証に失敗しました".to_string())
}