use crate::chain::{load_mempool, load_wallets, save_mempool, ChainState};
use crate::storage;
use crate::tx::{Transaction, TxInput, TxOutput};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelState {
    pub party_a_name: String,
    pub party_a_address: String,
    pub party_b_name: String,
    pub party_b_address: String,
    pub funding_txid: String,
    pub funding_vout: usize,
    pub capacity: u64,
    pub version: u64,
    pub balance_a: u64,
    pub balance_b: u64,
    pub latest_tx: Transaction,
}

impl ChannelState {
    pub fn load(port: u16) -> Result<Self, String> {
        let path = storage::ln_channel_path(port);
        storage::read_json::<Self>(&path)?
            .ok_or_else(|| "開いているチャネルがありません。先に ln open を実行してください。".to_string())
    }

    pub fn save(&self, port: u16) {
        storage::write_json(&storage::ln_channel_path(port), self)
            .expect("channelファイル保存エラー");
    }
}

/// 1. チャネル開設：L1上に2-of-2マルチシグのFunding Txを作成しメンプールへ入れる
pub fn open_channel(
    port: u16,
    from_name: &str,
    to_name: &str,
    amount: u64,
    fee: u64,
) -> Result<(), String> {
    let wallets = load_wallets();
    let wallet_a = wallets.get(from_name).ok_or("開設者のウォレットが見つかりません")?;
    let wallet_b = wallets.get(to_name).ok_or("相手方のウォレットが見つかりません")?;

    let chain = ChainState::load_or_init(port);
    let mut mempool = load_mempool(port);
    let mut utxos = chain.build_utxo_set();
    for pending in &mempool {
        for inp in &pending.inputs {
            utxos.remove(&(inp.prev_txid.clone(), inp.vout));
        }
    }

    let needed = amount + fee;
    let mut gathered = 0;
    let mut inputs = Vec::new();
    for ((txid, vout), out) in &utxos {
        if out.multisig_pubkeys.is_empty()
            && out.htlc_hash.is_none()
            && out.address == wallet_a.address
        {
            inputs.push(TxInput {
                prev_txid: txid.clone(),
                vout: *vout,
                signatures: vec![],
                pubkeys: vec![],
                preimage: None,
            });
            gathered += out.value;
            if gathered >= needed {
                break;
            }
        }
    }
    if gathered < needed {
        return Err(format!("L1残高不足です（必要: {}, 保有: {}）", needed, gathered));
    }

    let mut outputs = vec![TxOutput {
        value: amount,
        address: format!("MULTISIG_2OF2:{}:{}", from_name, to_name),
        message: Some("LN Channel Funding".to_string()),
        multisig_pubkeys: vec![
            wallet_a.public_key_hex.clone(),
            wallet_b.public_key_hex.clone(),
        ],
        htlc_hash: None,
        htlc_timeout: None,
        refund_address: None,
    }];
    if gathered > needed {
        outputs.push(TxOutput {
            value: gathered - needed,
            address: wallet_a.address.clone(),
            message: None,
            multisig_pubkeys: vec![],
            htlc_hash: None,
            htlc_timeout: None,
            refund_address: None,
        });
    }

    let mut funding_tx = Transaction::new(inputs, outputs);
    funding_tx.sign(wallet_a)?;
    let funding_txid = funding_tx.txid.clone();

    mempool.push(funding_tx);
    save_mempool(port, &mempool);

    // 初期状態（version 0: 全額Aに返す取引）を両者のマルチシグ署名付きで作成
    let mut initial_tx = Transaction::new(
        vec![TxInput {
            prev_txid: funding_txid.clone(),
            vout: 0,
            signatures: vec![],
            pubkeys: vec![],
            preimage: None,
        }],
        vec![TxOutput {
            value: amount,
            address: wallet_a.address.clone(),
            message: Some("LN Commitment v0".to_string()),
            multisig_pubkeys: vec![],
            htlc_hash: None,
            htlc_timeout: None,
            refund_address: None,
        }],
    );
    initial_tx.sign_multisig(&[wallet_a, wallet_b])?;

    let state = ChannelState {
        party_a_name: from_name.to_string(),
        party_a_address: wallet_a.address.clone(),
        party_b_name: to_name.to_string(),
        party_b_address: wallet_b.address.clone(),
        funding_txid: funding_txid.clone(),
        funding_vout: 0,
        capacity: amount,
        version: 0,
        balance_a: amount,
        balance_b: 0,
        latest_tx: initial_tx,
    };
    state.save(port);

    println!(
        "LNチャネルを開設しました（Funding txid: {}）\n※この後 `mine` を1回実行してL1でロックを確定させてください。",
        funding_txid
    );
    Ok(())
}

/// 2. オフチェーン送金（L1マイニング不要・即時署名更新）
pub fn pay_offchain(port: u16, from_name: &str, to_name: &str, amount: u64) -> Result<(), String> {
    let mut state = ChannelState::load(port)?;
    let wallets = load_wallets();
    let wallet_a = wallets.get(&state.party_a_name).ok_or("Party A ウォレット不明")?;
    let wallet_b = wallets.get(&state.party_b_name).ok_or("Party B ウォレット不明")?;

    if from_name == state.party_a_name && to_name == state.party_b_name {
        if state.balance_a < amount {
            return Err("チャネル内の残高不足です".to_string());
        }
        state.balance_a -= amount;
        state.balance_b += amount;
    } else if from_name == state.party_b_name && to_name == state.party_a_name {
        if state.balance_b < amount {
            return Err("チャネル内の残高不足です".to_string());
        }
        state.balance_b -= amount;
        state.balance_a += amount;
    } else {
        return Err("チャネルの参加者名が一致しません".to_string());
    }

    state.version += 1;

    let mut outputs = Vec::new();
    if state.balance_a > 0 {
        outputs.push(TxOutput {
            value: state.balance_a,
            address: state.party_a_address.clone(),
            message: Some(format!("LN Commitment v{}", state.version)),
            multisig_pubkeys: vec![],
            htlc_hash: None,
            htlc_timeout: None,
            refund_address: None,
        });
    }
    if state.balance_b > 0 {
        outputs.push(TxOutput {
            value: state.balance_b,
            address: state.party_b_address.clone(),
            message: Some(format!("LN Commitment v{}", state.version)),
            multisig_pubkeys: vec![],
            htlc_hash: None,
            htlc_timeout: None,
            refund_address: None,
        });
    }

    let mut commitment_tx = Transaction::new(
        vec![TxInput {
            prev_txid: state.funding_txid.clone(),
            vout: state.funding_vout,
            signatures: vec![],
            pubkeys: vec![],
            preimage: None,
        }],
        outputs,
    );
    commitment_tx.sign_multisig(&[wallet_a, wallet_b])?;
    state.latest_tx = commitment_tx;
    state.save(port);

    println!(
        "[L2 オフチェーン送金完了] version: {} | {}: {} | {}: {}",
        state.version, state.party_a_name, state.balance_a, state.party_b_name, state.balance_b
    );
    Ok(())
}

/// 3. チャネル閉鎖：最新の署名済み取引をL1のメンプールへ提出する
pub fn close_channel(port: u16) -> Result<(), String> {
    let state = ChannelState::load(port)?;
    let mut mempool = load_mempool(port);
    let txid = state.latest_tx.txid.clone();
    mempool.push(state.latest_tx);
    save_mempool(port, &mempool);

    println!(
        "最新状態 (v{}, {}: {}, {}: {}) をL1メンプールに提出しました (txid: {})。\n最後に `mine` を実行するとL1残高として確定します。",
        state.version, state.party_a_name, state.balance_a, state.party_b_name, state.balance_b, txid
    );
    Ok(())
}