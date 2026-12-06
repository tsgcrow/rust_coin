use crate::crypto::{double_sha256, public_key_to_address, verify_signature, WalletData};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_txid: String,
    pub vout: usize,
    pub signature: Option<String>,
    pub pubkey: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOutput {
    pub value: u64,
    pub address: String,
    pub message: Option<String>, // OP_RETURN相当の埋め込みメッセージ
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transaction {
    pub txid: String,
    pub is_coinbase: bool,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub timestamp: u128,
}

impl Transaction {
    pub fn new_coinbase(miner_address: &str, reward: u64, message: Option<String>) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let mut tx = Self {
            txid: String::new(),
            is_coinbase: true,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: reward,
                address: miner_address.to_string(),
                message,
            }],
            timestamp,
        };
        tx.txid = tx.calculate_txid();
        tx
    }

    pub fn new(inputs: Vec<TxInput>, outputs: Vec<TxOutput>) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let mut tx = Self {
            txid: String::new(),
            is_coinbase: false,
            inputs,
            outputs,
            timestamp,
        };
        tx.txid = tx.calculate_txid();
        tx
    }

    pub fn calculate_txid(&self) -> String {
        // 署名自体を除いた取引骨子から txid を一意に算出
        let mut raw = Vec::new();
        raw.push(if self.is_coinbase { 1 } else { 0 });
        raw.extend_from_slice(&self.timestamp.to_le_bytes());
        for inp in &self.inputs {
            raw.extend_from_slice(inp.prev_txid.as_bytes());
            raw.extend_from_slice(&inp.vout.to_le_bytes());
        }
        for out in &self.outputs {
            raw.extend_from_slice(&out.value.to_le_bytes());
            raw.extend_from_slice(out.address.as_bytes());
            if let Some(msg) = &out.message {
                raw.extend_from_slice(msg.as_bytes());
            }
        }
        hex::encode(double_sha256(&raw))
    }

    pub fn sign(&mut self, wallet: &WalletData) -> Result<(), String> {
        if self.is_coinbase {
            return Err("Coinbase取引には署名できません".to_string());
        }
        let msg = self.txid.as_bytes();
        let sig = wallet.sign(msg)?;
        for inp in &mut self.inputs {
            inp.signature = Some(sig.clone());
            inp.pubkey = Some(wallet.public_key_hex.clone());
        }
        Ok(())
    }

    /// 検証：txid一致・参照UTXOの存在・署名一致・金額収支を確認し、手数料を返す
    pub fn verify_and_fee(&self, utxos: &HashMap<(String, usize), TxOutput>) -> Result<u64, String> {
        if self.calculate_txid() != self.txid {
            return Err(format!("txidが改ざんされています: {}", self.txid));
        }
        if self.is_coinbase {
            return Ok(0);
        }

        let mut input_sum: u64 = 0;
        for inp in &self.inputs {
            let utxo = utxos
                .get(&(inp.prev_txid.clone(), inp.vout))
                .ok_or_else(|| format!("無効または使用済みのUTXO参照: {}:{}", inp.prev_txid, inp.vout))?;

            let pubkey_hex = inp.pubkey.as_deref().ok_or("公開鍵がありません")?;
            let sig_hex = inp.signature.as_deref().ok_or("署名がありません")?;

            let pubkey_bytes = hex::decode(pubkey_hex).map_err(|_| "公開鍵Hexが不正です")?;
            if public_key_to_address(&pubkey_bytes) != utxo.address {
                return Err("公開鍵とUTXO所有者のアドレスが一致しません".to_string());
            }

            verify_signature(pubkey_hex, sig_hex, self.txid.as_bytes())?;
            input_sum += utxo.value;
        }

        let output_sum: u64 = self.outputs.iter().map(|o| o.value).sum();
        if input_sum < output_sum {
            return Err("出力合計が入力合計を上回っています".to_string());
        }
        Ok(input_sum - output_sum)
    }
}