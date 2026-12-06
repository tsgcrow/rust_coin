use crate::block::Block;
use crate::crypto::WalletData;
use crate::merkle::{build_merkle_proof, compute_merkle_root, verify_merkle_proof};
use crate::tx::{Transaction, TxInput, TxOutput};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const WALLETS_FILE: &str = "wallets.json";

fn chain_file(port: u16) -> String {
    format!("chain_{}.json", port)
}

fn mempool_file(port: u16) -> String {
    format!("mempool_{}.json", port)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChainState {
    pub difficulty: usize,
    pub block_reward: u64,
    pub blocks: Vec<Block>,
}

impl ChainState {
    pub fn load_or_init(port: u16) -> Self {
        let path = chain_file(port);
        if Path::new(&path).exists() {
            let data = fs::read_to_string(&path).expect("chainファイル 読込エラー");
            serde_json::from_str(&data).expect("chainファイル パースエラー")
        } else {
            // 全ノードで同じ起点ハッシュになるよう、タイムスタンプを 0 に固定して生成
            let mut genesis_tx = Transaction::new_coinbase(
                "Genesis",
                0,
                Some("2026-12-06 Whitepaper-based Genesis Block".to_string()),
            );
            genesis_tx.timestamp = 0;
            genesis_tx.txid = genesis_tx.calculate_txid();

            let mut genesis = Block::new(0, "0".repeat(64), vec![genesis_tx], 3);
            genesis.header.timestamp = 0;
            genesis.hash = genesis.header.calculate_hash();
            genesis.mine();

            let state = Self {
                difficulty: 3,
                block_reward: 50,
                blocks: vec![genesis],
            };
            state.save(port);
            state
        }
    }

    pub fn save(&self, port: u16) {
        let json = serde_json::to_string_pretty(self).unwrap();
        fs::write(chain_file(port), json).expect("chainファイル 保存エラー");
    }

    /// チェーン全体から現在の未使用出力（UTXO）集合を構築
    pub fn build_utxo_set(&self) -> HashMap<(String, usize), TxOutput> {
        let mut utxos = HashMap::new();
        for block in &self.blocks {
            for tx in &block.transactions {
                for inp in &tx.inputs {
                    utxos.remove(&(inp.prev_txid.clone(), inp.vout));
                }
                for (vout, out) in tx.outputs.iter().enumerate() {
                    if out.value > 0 {
                        utxos.insert((tx.txid.clone(), vout), out.clone());
                    }
                }
            }
        }
        utxos
    }

    /// 独立検証①：フルノード検証（PoW・連鎖・マークルルート・全署名・二重支払い）
    pub fn verify_full(&self) -> Result<(), String> {
        if self.blocks.is_empty() {
            return Err("ブロックが存在しません".to_string());
        }

        let mut utxos: HashMap<(String, usize), TxOutput> = HashMap::new();

        for (i, block) in self.blocks.iter().enumerate() {
            if block.header.calculate_hash() != block.hash {
                return Err(format!("Block #{}: ヘッダハッシュが不正です", i));
            }
            let target = "0".repeat(block.header.difficulty);
            if !block.hash.starts_with(&target) {
                return Err(format!("Block #{}: PoW条件を満たしていません", i));
            }
            if i > 0 && block.header.previous_hash != self.blocks[i - 1].hash {
                return Err(format!("Block #{}: 前ブロックとのハッシュ連鎖が切れています", i));
            }

            let txids: Vec<String> = block.transactions.iter().map(|t| t.txid.clone()).collect();
            if compute_merkle_root(&txids) != block.header.merkle_root {
                return Err(format!("Block #{}: マークルルートが一致しません", i));
            }

            if block.transactions.is_empty() || !block.transactions[0].is_coinbase {
                return Err(format!("Block #{}: 先頭はCoinbase取引である必要があります", i));
            }

            let mut total_fees = 0;
            for tx in block.transactions.iter().skip(1) {
                if tx.is_coinbase {
                    return Err(format!("Block #{}: 2件目以降にCoinbase取引があります", i));
                }
                total_fees += tx.verify_and_fee(&utxos)?;
                for inp in &tx.inputs {
                    utxos.remove(&(inp.prev_txid.clone(), inp.vout));
                }
                for (vout, out) in tx.outputs.iter().enumerate() {
                    if out.value > 0 {
                        utxos.insert((tx.txid.clone(), vout), out.clone());
                    }
                }
            }

            let coinbase = &block.transactions[0];
            if coinbase.calculate_txid() != coinbase.txid {
                return Err(format!("Block #{}: Coinbaseのtxidが不正です", i));
            }
            let coinbase_sum: u64 = coinbase.outputs.iter().map(|o| o.value).sum();
            let max_reward = if i == 0 { 0 } else { self.block_reward + total_fees };
            if coinbase_sum > max_reward {
                return Err(format!("Block #{}: マイニング報酬が上限を超えています", i));
            }
            for (vout, out) in coinbase.outputs.iter().enumerate() {
                if out.value > 0 {
                    utxos.insert((coinbase.txid.clone(), vout), out.clone());
                }
            }
        }
        Ok(())
    }

    /// 独立検証②：SPV簡易検証（ブロックヘッダ群とマークルブランチのみで特定取引を検証）
    pub fn verify_spv(&self, target_txid: &str) -> Result<usize, String> {
        for (i, block) in self.blocks.iter().enumerate() {
            if block.header.calculate_hash() != block.hash {
                return Err(format!("Header #{}: ハッシュ不正", i));
            }
            if !block.hash.starts_with(&"0".repeat(block.header.difficulty)) {
                return Err(format!("Header #{}: PoW不正", i));
            }
            if i > 0 && block.header.previous_hash != self.blocks[i - 1].hash {
                return Err(format!("Header #{}: ヘッダ連鎖不正", i));
            }
        }

        for (i, block) in self.blocks.iter().enumerate() {
            let txids: Vec<String> = block.transactions.iter().map(|t| t.txid.clone()).collect();
            if let Some(proof) = build_merkle_proof(&txids, target_txid) {
                if verify_merkle_proof(target_txid, &proof, &block.header.merkle_root) {
                    let confirmations = self.blocks.len() - 1 - i;
                    return Ok(confirmations);
                } else {
                    return Err("マークルブランチの検証に失敗しました".to_string());
                }
            }
        }
        Err("指定されたtxidがチェーン内に見つかりません".to_string())
    }
}

pub fn load_wallets() -> HashMap<String, WalletData> {
    if Path::new(WALLETS_FILE).exists() {
        let data = fs::read_to_string(WALLETS_FILE).unwrap();
        serde_json::from_str(&data).unwrap()
    } else {
        HashMap::new()
    }
}

pub fn save_wallets(wallets: &HashMap<String, WalletData>) {
    fs::write(WALLETS_FILE, serde_json::to_string_pretty(wallets).unwrap()).unwrap();
}

pub fn load_mempool(port: u16) -> Vec<Transaction> {
    let path = mempool_file(port);
    if Path::new(&path).exists() {
        let data = fs::read_to_string(&path).unwrap();
        serde_json::from_str(&data).unwrap()
    } else {
        Vec::new()
    }
}

pub fn save_mempool(port: u16, mempool: &[Transaction]) {
    fs::write(mempool_file(port), serde_json::to_string_pretty(mempool).unwrap()).unwrap();
}

pub fn create_signed_tx(
    chain: &ChainState,
    mempool: &[Transaction],
    from_wallet: &WalletData,
    to_address: &str,
    amount: u64,
    fee: u64,
    message: Option<String>,
) -> Result<Transaction, String> {
    let mut utxos = chain.build_utxo_set();
    for pending in mempool {
        for inp in &pending.inputs {
            utxos.remove(&(inp.prev_txid.clone(), inp.vout));
        }
    }

    let needed = amount + fee;
    let mut gathered = 0;
    let mut inputs = Vec::new();

    for ((txid, vout), out) in &utxos {
        if out.multisig_pubkeys.is_empty() && out.address == from_wallet.address {
            inputs.push(TxInput {
                prev_txid: txid.clone(),
                vout: *vout,
                signatures: vec![],
                pubkeys: vec![],
            });
            gathered += out.value;
            if gathered >= needed {
                break;
            }
        }
    }

    if gathered < needed {
        return Err(format!("残高不足です（必要: {}, 保有UTXO: {}）", needed, gathered));
    }

    let mut outputs = vec![TxOutput {
        value: amount,
        address: to_address.to_string(),
        message,
        multisig_pubkeys: vec![],
    }];
    if gathered > needed {
        outputs.push(TxOutput {
            value: gathered - needed,
            address: from_wallet.address.clone(),
            message: None,
            multisig_pubkeys: vec![],
        });
    }

    let mut tx = Transaction::new(inputs, outputs);
    tx.sign(from_wallet)?;
    Ok(tx)
}