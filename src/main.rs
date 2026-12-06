mod block;
mod chain;
mod crypto;
mod merkle;
mod p2p;
mod tx;
mod lightning;
mod storage;

use crate::block::Block;
use crate::chain::{
    create_signed_tx, load_mempool, load_wallets, save_mempool, save_wallets, ChainState,
};
use crate::crypto::WalletData;
use crate::tx::Transaction;
use std::env;

fn current_port() -> u16 {
    env::var("NODE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8001)
}

fn resolve_address(name_or_addr: &str) -> String {
    let wallets = load_wallets();
    wallets
        .get(name_or_addr)
        .map(|w| w.address.clone())
        .unwrap_or_else(|| name_or_addr.to_string())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let port = current_port();

    if args.len() < 2 {
        println!("now nord port: {} (can be change via NODE_PORT environment variable)", port);
        println!("haw2use:");
        println!("  cargo run -- wallet new <name>");
        println!("  cargo run -- balance <name or address>");
        println!("  cargo run -- send <sender> <receiver> <value> <fee> [message]");
        println!("  cargo run -- mine <miner name> [Coinbase massage]");
        println!("  cargo run -- verify");
        println!("  cargo run -- spv <txid>");
        println!("  cargo run -- serve");
        println!("  cargo run -- sync <TargetURL (example: http://127.0.0.1:8001)>");
        println!("  cargo run -- ln <open|pay|status|close>");
        return;
    }

    match args[1].as_str() {
        "wallet" if args.get(2).map(|s| s.as_str()) == Some("new") => {
            let name = args.get(3).expect("select wallet name");
            let mut wallets = load_wallets();
            let wallet = WalletData::new(name);
            println!("make wallet: {} -> {}", name, wallet.address);
            wallets.insert(name.clone(), wallet);
            save_wallets(&wallets);
        }
        "balance" => {
            let target = args.get(2).expect("select wallet or name");
            let addr = resolve_address(target);
            let chain = ChainState::load_or_init(port);
            let utxos = chain.build_utxo_set();
            let balance: u64 = utxos
                .values()
                .filter(|o| o.address == addr)
                .map(|o| o.value)
                .sum();
            println!("[Port {}] {} ({}) の残高: {}", port, target, addr, balance);
        }
        "send" => {
            let from_name = args.get(2).expect("select sender name");
            let to_target = args.get(3).expect("select receiver name");
            let amount: u64 = args.get(4).expect("select amount").parse().unwrap();
            let fee: u64 = args.get(5).expect("select fee").parse().unwrap();
            let message = args.get(6).cloned();

            let wallets = load_wallets();
            let from_wallet = wallets.get(from_name).expect("can't find sender");
            let to_addr = resolve_address(to_target);

            let chain = ChainState::load_or_init(port);
            let mut mempool = load_mempool(port);

            match create_signed_tx(&chain, &mempool, from_wallet, &to_addr, amount, fee, message) {
                Ok(tx) => {
                    println!("[Port {}] add trade to mempool! txid: {}", port, tx.txid);
                    mempool.push(tx);
                    save_mempool(port, &mempool);
                }
                Err(e) => eprintln!("payment error!: {}", e),
            }
        }
        "mine" => {
            let miner_name = args.get(2).expect("select miner name");
            let miner_addr = resolve_address(miner_name);
            let coinbase_msg = args.get(3).cloned();

            let mut chain = ChainState::load_or_init(port);
            let mempool = load_mempool(port);
            let utxos = chain.build_utxo_set();

            let mut valid_txs = Vec::new();
            let mut total_fees = 0;
            for tx in &mempool {
                match tx.verify_and_fee(&utxos, chain.blocks.len() as u64) {
                    Ok(fee) => {
                        total_fees += fee;
                        valid_txs.push(tx.clone());
                    }
                    Err(e) => eprintln!("skip valid trade ({}): {}", tx.txid, e),
                }
            }

            let coinbase = Transaction::new_coinbase(
                &miner_addr,
                chain.block_reward + total_fees,
                coinbase_msg,
            );
            let mut block_txs = vec![coinbase];
            block_txs.extend(valid_txs);

            let prev_hash = chain.blocks.last().unwrap().hash.clone();
            let mut block = Block::new(
                chain.blocks.len() as u64,
                prev_hash,
                block_txs,
                chain.difficulty,
            );
            block.mine();
            chain.blocks.push(block);
            chain.save(port);
            save_mempool(port, &[]);
            println!("chain_{}.json updated。", port);
        }
        "verify" => {
            let chain = ChainState::load_or_init(port);
            match chain.verify_full() {
                Ok(()) => println!(
                    "[Port {}] full  verification succeseeded! ({}block, all hash chain, PoW, Merkle root and UTXO sign are All OK)",
                    port,
                    chain.blocks.len()
                ),
                Err(e) => eprintln!("[Port {}] failed varification: {}", port, e),
            }
        }
        "spv" => {
            let txid = args.get(2).expect("select txid to verify");
            let chain = ChainState::load_or_init(port);
            match chain.verify_spv(txid) {
                Ok(confs) => println!(
                    "[Port {}] SPV easy verification succeseeded！ txid {} is included in a block（confirmation z = {}）",
                    port, txid, confs
                ),
                Err(e) => eprintln!("[Port {}] failed SPV easy varify: {}", port, e),
            }
        }
        "serve" => {
            p2p::start_server(port);
        }
        "sync" => {
            let peer_url = args
                .get(2)
                .expect("select sync URL (example: http://127.0.0.1:8001)");
            match p2p::sync_with_peer(port, peer_url) {
                Ok(true) => println!("[Port {}] synced. adopted a longer valid chain", port),
                Ok(false) => println!("[Port {}] local chain is already the longest or equal length", port),
                Err(e) => eprintln!("[Port {}] deny sync: {}", port, e),
            }
        }
        "ln" => match args.get(2).map(|s| s.as_str()) {
            Some("open") => {
                let from = args.get(3).expect("select opener name");
                let to = args.get(4).expect("select peer name");
                let amount: u64 = args.get(5).expect("select amount").parse().unwrap();
                let fee: u64 = args.get(6).map(|s| s.parse().unwrap()).unwrap_or(1);
                if let Err(e) = lightning::open_channel(port, from, to, amount, fee) {
                    eprintln!("LN open error: {}", e);
                }
            }
            Some("pay") => {
                let from = args.get(3).expect("select sender name");
                let to = args.get(4).expect("select receiver name");
                let amount: u64 = args.get(5).expect("select amount").parse().unwrap();
                if let Err(e) = lightning::pay_offchain(port, from, to, amount) {
                    eprintln!("LN pay error: {}", e);
                }
            }
            Some("status") => match lightning::ChannelState::load(port) {
                Ok(s) => println!(
                    "LN channel (v{}) | capacity: {} | {}: {} | {}: {}",
                    s.version, s.capacity, s.party_a_name, s.balance_a, s.party_b_name, s.balance_b
                ),
                Err(e) => eprintln!("{}", e),
            },
            Some("close") => {
                if let Err(e) = lightning::close_channel(port) {
                    eprintln!("LN close error: {}", e);
                }
            }
            _ => println!("usage: ln <open|pay|status|close>"),
        },
        _ => eprintln!("unknown command. run without arguments to display help"),
    }
}