use crate::crypto::double_sha256;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub hash: String,
    pub is_left: bool,
}

fn hash_pair(left_hex: &str, right_hex: &str) -> String {
    let mut combined = hex::decode(left_hex).expect("hex decode");
    combined.extend_from_slice(&hex::decode(right_hex).expect("hex decode"));
    hex::encode(double_sha256(&combined))
}

pub fn compute_merkle_root(txids: &[String]) -> String {
    if txids.is_empty() {
        return hex::encode([0u8; 32]);
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(level.last().unwrap().clone());
        }
        level = level
            .chunks(2)
            .map(|pair| hash_pair(&pair[0], &pair[1]))
            .collect();
    }
    level[0].clone()
}

pub fn build_merkle_proof(txids: &[String], target_txid: &str) -> Option<Vec<MerkleProofStep>> {
    let mut idx = txids.iter().position(|id| id == target_txid)?;
    let mut level = txids.to_vec();
    let mut proof = Vec::new();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(level.last().unwrap().clone());
        }
        let (sibling_idx, is_left) = if idx % 2 == 0 {
            (idx + 1, false)
        } else {
            (idx - 1, true)
        };
        proof.push(MerkleProofStep {
            hash: level[sibling_idx].clone(),
            is_left,
        });

        level = level
            .chunks(2)
            .map(|pair| hash_pair(&pair[0], &pair[1]))
            .collect();
        idx /= 2;
    }
    Some(proof)
}

pub fn verify_merkle_proof(txid: &str, proof: &[MerkleProofStep], merkle_root: &str) -> bool {
    let mut current = txid.to_string();
    for step in proof {
        current = if step.is_left {
            hash_pair(&step.hash, &current)
        } else {
            hash_pair(&current, &step.hash)
        };
    }
    current == merkle_root
}