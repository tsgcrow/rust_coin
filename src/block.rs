use crate::crypto::double_sha256;
use crate::merkle::compute_merkle_root;
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub index: u64,
    pub previous_hash: String,
    pub merkle_root: String,
    pub timestamp: u128,
    pub difficulty: usize,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn calculate_hash(&self) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(&self.index.to_le_bytes());
        raw.extend_from_slice(self.previous_hash.as_bytes());
        raw.extend_from_slice(self.merkle_root.as_bytes());
        raw.extend_from_slice(&self.timestamp.to_le_bytes());
        raw.extend_from_slice(&self.difficulty.to_le_bytes());
        raw.extend_from_slice(&self.nonce.to_le_bytes());
        hex::encode(double_sha256(&raw))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub hash: String,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn new(
        index: u64,
        previous_hash: String,
        transactions: Vec<Transaction>,
        difficulty: usize,
    ) -> Self {
        let txids: Vec<String> = transactions.iter().map(|t| t.txid.clone()).collect();
        let merkle_root = compute_merkle_root(&txids);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let header = BlockHeader {
            index,
            previous_hash,
            merkle_root,
            timestamp,
            difficulty,
            nonce: 0,
        };
        let hash = header.calculate_hash();
        Self {
            header,
            hash,
            transactions,
        }
    }

    pub fn mine(&mut self) {
        let target = "0".repeat(self.header.difficulty);
        while !self.hash.starts_with(&target) {
            self.header.nonce += 1;
            self.hash = self.header.calculate_hash();
        }
        println!(
            "Block #{} mined! (nonce: {}, txs: {}) -> {}",
            self.header.index,
            self.header.nonce,
            self.transactions.len(),
            self.hash
        );
    }
}