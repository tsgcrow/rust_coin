use crate::chain::ChainState;
use tiny_http::{Header, Method, Response, Server};

/// ノードのHTTPサーバーを起動（GET /chain で台帳を配信）
pub fn start_server(port: u16) {
    let addr = format!("127.0.0.1:{}", port);
    let server = Server::http(&addr).expect("HTTPサーバーの起動に失敗しました");
    println!("ノード起動中: http://{} (Ctrl+C で停止)", addr);

    for request in server.incoming_requests() {
        match (request.method(), request.url()) {
            (&Method::Get, "/chain") => {
                let chain = ChainState::load_or_init(port);
                let json = serde_json::to_string(&chain).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(json).with_header(header));
            }
            _ => {
                let _ = request.respond(Response::from_string("Not Found").with_status_code(404));
            }
        }
    }
}

/// 相手ノードからチェーンを取得し、最長チェーンルールで同期する
pub fn sync_with_peer(my_port: u16, peer_url: &str) -> Result<bool, String> {
    let url = format!("{}/chain", peer_url.trim_end_matches('/'));
    let peer_chain: ChainState = ureq::get(&url)
        .call()
        .map_err(|e| format!("通信エラー: {}", e))?
        .into_json()
        .map_err(|e| format!("JSON解析エラー: {}", e))?;

    let mut my_chain = ChainState::load_or_init(my_port);

    // 1. 相手の方が長いかチェック
    if peer_chain.blocks.len() <= my_chain.blocks.len() {
        return Ok(false);
    }

    // 2. ジェネシスブロック（起点）が同じかチェック
    if peer_chain.blocks[0].hash != my_chain.blocks[0].hash {
        return Err("ジェネシスブロックが一致しないため同期できません".to_string());
    }

    // 3. 相手のチェーンがフル検証（PoW・署名・UTXO）を通るか確認
    // （長くても不正なチェーンはここで拒絶する）
    peer_chain.verify_full()?;

    // 4. 最長かつ正当なチェーンとして自分の台帳を上書き保存
    my_chain.blocks = peer_chain.blocks;
    my_chain.save(my_port);
    Ok(true)
}