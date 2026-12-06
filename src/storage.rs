use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// 鍵ファイル: data/keys/wallets.json
pub fn wallets_path() -> PathBuf {
    PathBuf::from("data").join("keys").join("wallets.json")
}

/// ノード固有のルート: data/nodes/<port>
fn node_dir(port: u16) -> PathBuf {
    PathBuf::from("data").join("nodes").join(port.to_string())
}

/// L1 チェーン台帳: data/nodes/<port>/chain.json
pub fn chain_path(port: u16) -> PathBuf {
    node_dir(port).join("chain.json")
}

/// L1 メンプール: data/nodes/<port>/mempool.json
pub fn mempool_path(port: u16) -> PathBuf {
    node_dir(port).join("mempool.json")
}

/// L2 チャネル状態: data/nodes/<port>/l2/channel.json
pub fn ln_channel_path(port: u16) -> PathBuf {
    node_dir(port).join("l2").join("channel.json")
}

/// L2 HTLC状態（拡張用）: data/nodes/<port>/l2/htlc.json
#[allow(dead_code)]
pub fn ln_htlc_path(port: u16) -> PathBuf {
    node_dir(port).join("l2").join("htlc.json")
}

/// JSON読み込み（ファイルが無い・空の場合は None を返す）
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("読込エラー ({}): {}", path.display(), e))?;
    if content.trim().is_empty() {
        return Ok(None);
    }
    let parsed = serde_json::from_str(&content)
        .map_err(|e| format!("JSON解析エラー ({}): {}", path.display(), e))?;
    Ok(Some(parsed))
}

/// JSON書き込み（親フォルダを自動作成し、一時ファイル経由で安全に保存）
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("ディレクトリ作成エラー ({}): {}", parent.display(), e))?;
    }
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("JSON変換エラー: {}", e))?;

    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json)
        .map_err(|e| format!("一時ファイル書込エラー: {}", e))?;
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("ファイル更新エラー ({}): {}", path.display(), e))?;
    Ok(())
}