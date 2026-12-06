use crate::crypto::{double_sha256, public_key_to_address, verify_signature, WalletData};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_txid: String,
    pub vout: usize,
    #[serde(default)]
    pub signatures: Vec<String>,
    #[serde(default)]
    pub pubkeys: Vec<String>,
    #[serde(default)]
    pub preimage: Option<String>, // HTLC解除用の秘密の合言葉 R
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOutput {
    pub value: u64,
    pub address: String,
    pub message: Option<String>,
    #[serde(default)]
    pub multisig_pubkeys: Vec<String>, // 空なら通常アドレス、複数なら全員の署名が必要
    #[serde(default)]
    pub htlc_hash: Option<String>,      // ロック用ハッシュ H (SHA-256)
    #[serde(default)]
    pub htlc_timeout: Option<u64>,      // 返金可能になるブロック高 T
    #[serde(default)]
    pub refund_address: Option<String>, // 期限切れ時の返金先（送信者）
}

fn verify_single_sig(inp: &TxInput, expected_address: &str, txid: &str) -> Result<(), String> {
    if inp.pubkeys.len() != 1 || inp.signatures.len() != 1 {
        return Err("通常の取引には公開鍵と署名が1つずつ必要です".to_string());
    }
    let pubkey_bytes = hex::decode(&inp.pubkeys[0]).map_err(|_| "公開鍵Hex不正")?;
    if public_key_to_address(&pubkey_bytes) != expected_address {
        return Err("公開鍵とUTXO所有者のアドレスが一致しません".to_string());
    }
    verify_signature(&inp.pubkeys[0], &inp.signatures[0], txid.as_bytes())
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
                multisig_pubkeys: vec![],
                htlc_hash: None,
                htlc_timeout: None,
                refund_address: None,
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
            for pk in &out.multisig_pubkeys {
                raw.extend_from_slice(pk.as_bytes());
            }
            if let Some(h) = &out.htlc_hash {
                raw.extend_from_slice(h.as_bytes());
            }
            if let Some(t) = out.htlc_timeout {
                raw.extend_from_slice(&t.to_le_bytes());
            }
            if let Some(r) = &out.refund_address {
                raw.extend_from_slice(r.as_bytes());
            }
        }
        hex::encode(double_sha256(&raw))
    }

    /// 通常の1人署名
    pub fn sign(&mut self, wallet: &WalletData) -> Result<(), String> {
        if self.is_coinbase {
            return Err("can't sign coinbase trade".to_string());
        }
        let sig = wallet.sign(self.txid.as_bytes())?;
        for inp in &mut self.inputs {
            inp.signatures = vec![sig.clone()];
            inp.pubkeys = vec![wallet.public_key_hex.clone()];
        }
        Ok(())
    }

    /// 複数人でのマルチシグ署名
    pub fn sign_multisig(&mut self, wallets: &[&WalletData]) -> Result<(), String> {
        if self.is_coinbase {
            return Err("can't sign coinbase trade".to_string());
        }
        let mut sigs = Vec::new();
        let mut pks = Vec::new();
        for w in wallets {
            sigs.push(w.sign(self.txid.as_bytes())?);
            pks.push(w.public_key_hex.clone());
        }
        for inp in &mut self.inputs {
            inp.signatures = sigs.clone();
            inp.pubkeys = pks.clone();
        }
        Ok(())
    }

    /// 検証：HTLC・通常アドレス・マルチシグの3パターンを検証し、手数料を返す
    pub fn verify_and_fee(
        &self,
        utxos: &HashMap<(String, usize), TxOutput>,
        current_height: u64,
    ) -> Result<u64, String> {
        if self.calculate_txid() != self.txid {
            return Err(format!("tempered txid: {}", self.txid));
        }
        if self.is_coinbase {
            return Ok(0);
        }

        let mut input_sum: u64 = 0;
        for inp in &self.inputs {
            let utxo = utxos
                .get(&(inp.prev_txid.clone(), inp.vout))
                .ok_or_else(|| format!("無効または使用済みのUTXO参照: {}:{}", inp.prev_txid, inp.vout))?;

            if let Some(expected_hash) = &utxo.htlc_hash {
                // パターン1：HTLCの検証
                if let Some(preimage) = &inp.preimage {
                    // ルートA：秘密 R (preimage) による解除
                    let actual_hash = hex::encode(Sha256::digest(preimage.as_bytes()));
                    if actual_hash != *expected_hash {
                        return Err("HTLCエラー: プリイメージ(R)のハッシュが一致しません".to_string());
                    }
                    verify_single_sig(inp, &utxo.address, &self.txid)?;
                } else {
                    // ルートB：タイムアウト後の返金
                    let timeout = utxo.htlc_timeout.ok_or("タイムアウト設定がありません")?;
                    if current_height < timeout {
                        return Err(format!(
                            "HTLCエラー: まだタイムアウト前です (現在: {}, 期限: {})",
                            current_height, timeout
                        ));
                    }
                    let refund_addr = utxo.refund_address.as_deref().ok_or("返金先がありません")?;
                    verify_single_sig(inp, refund_addr, &self.txid)?;
                }
            } else if utxo.multisig_pubkeys.is_empty() {
                // パターン2：通常アドレスの検証（1人）
                verify_single_sig(inp, &utxo.address, &self.txid)?;
            } else {
                // パターン3：マルチシグの検証（全員の署名が必要）
                if inp.pubkeys.len() != utxo.multisig_pubkeys.len()
                    || inp.signatures.len() != utxo.multisig_pubkeys.len()
                {
                    return Err("マルチシグの署名数が不足しています".to_string());
                }
                for (idx, required_pk) in utxo.multisig_pubkeys.iter().enumerate() {
                    if &inp.pubkeys[idx] != required_pk {
                        return Err("マルチシグの公開鍵が一致しません".to_string());
                    }
                    verify_signature(required_pk, &inp.signatures[idx], self.txid.as_bytes())?;
                }
            }
            input_sum += utxo.value;
        }

        let output_sum: u64 = self.outputs.iter().map(|o| o.value).sum();
        if input_sum < output_sum {
            return Err("出力合計が入力合計を上回っています".to_string());
        }
        Ok(input_sum - output_sum)
    }
}