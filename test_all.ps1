[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"
$exe = ".\target\debug\rust_coin.exe"
$passed = 0
$failed = 0

function Assert-Contains {
    param([string]$Name, [string]$Text, [string]$Pattern)
    if ($Text -match $Pattern) {
        Write-Host "[PASS] $Name" -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        Write-Host "  期待パターン: $Pattern"
        Write-Host "  実際の出力  : $Text"
        $script:failed++
    }
}

function Invoke-Node {
    param([string]$Port, [string[]]$CmdArgs)
    $env:NODE_PORT = $Port
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = (& $exe @CmdArgs 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
    $ErrorActionPreference = $prev
    return $out.Trim()
}

Write-Host "=== 1. クリーンビルド ===" -ForegroundColor Cyan
Remove-Item -Recurse -Force data -ErrorAction SilentlyContinue
cargo build
if ($LASTEXITCODE -ne 0) { throw "ビルドに失敗しました" }

$server8001 = $null
$server8002 = $null

try {
    Write-Host "`n=== 2. ウォレット・L1送金・マイニング・SPV検証 (Port 8001) ===" -ForegroundColor Cyan
    $null = Invoke-Node "8001" @("wallet", "new", "alice")
    $null = Invoke-Node "8001" @("wallet", "new", "bob")
    Assert-Contains "storage: data/keys/wallets.json 生成" (Test-Path "data\keys\wallets.json").ToString() "True"

    $null = Invoke-Node "8001" @("mine", "alice", "Block 1")
    $sendOut = Invoke-Node "8001" @("send", "alice", "bob", "15", "2", "Lunch payment")
    Assert-Contains "L1: 送金tx作成" $sendOut "txid:\s*([0-9a-f]{64})"

    if ($sendOut -match "txid:\s*([0-9a-f]{64})") {
        $txid = $Matches[1]
    } else {
        throw "txid の取得に失敗しました"
    }

    $null = Invoke-Node "8001" @("mine", "alice", "Block 2")
    Assert-Contains "L1: フル検証 (8001)" (Invoke-Node "8001" @("verify")) "succeseeded|成功"
    Assert-Contains "L1: SPV簡易検証 (8001)" (Invoke-Node "8001" @("spv", $txid)) "SPV.*(succeseeded|成功)"

    Write-Host "`n=== 3. 複数サーバー自動起動 & P2P最長チェーン同期 (8001 -> 8002) ===" -ForegroundColor Cyan
    $env:NODE_PORT = "8001"
    $server8001 = Start-Process -FilePath $exe -ArgumentList "serve" -PassThru -WindowStyle Hidden
    $env:NODE_PORT = "8002"
    $server8002 = Start-Process -FilePath $exe -ArgumentList "serve" -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1

    # 8002を初期化(1ブロック)して8001(3ブロック)から同期
    $null = Invoke-Node "8002" @("verify")
    $syncOut = Invoke-Node "8002" @("sync", "http://127.0.0.1:8001")
    Assert-Contains "P2P: 8002が8001から同期成功" $syncOut "synced|同期完了"
    Assert-Contains "P2P: 8002のフル検証" (Invoke-Node "8002" @("verify")) "succeseeded|成功"
    Assert-Contains "P2P: 8002でAlice残高=85" (Invoke-Node "8002" @("balance", "alice")) "85"
    Assert-Contains "P2P: 8002でBob残高=15" (Invoke-Node "8002" @("balance", "bob")) "15"

    Write-Host "`n=== 4. 改ざんチェーンの同期拒否テスト ===" -ForegroundColor Cyan
    Remove-Item "data\nodes\8002\chain.json" -Force
    $rawChain = Get-Content "data\nodes\8001\chain.json" -Raw
    $tamperedChain = $rawChain -replace '"value":\s*15', '"value": 9999'
    Set-Content "data\nodes\8001\chain.json" $tamperedChain -NoNewline

    $tamperSync = Invoke-Node "8002" @("sync", "http://127.0.0.1:8001")
    Assert-Contains "改ざん検知: 不正チェーンの同期を拒否" $tamperSync "tempered|改ざん|deny sync|同期拒否"

    # 改ざんを元に戻す
    Set-Content "data\nodes\8001\chain.json" $rawChain -NoNewline

    Write-Host "`n=== 5. L2 ライトニングチャネル (2-of-2 マルチシグ & 即時送金 & 決済) ===" -ForegroundColor Cyan
    $lnOpen = Invoke-Node "8001" @("ln", "open", "alice", "bob", "30", "1")
    Assert-Contains "LN: チャネル開設 (Funding Tx)" $lnOpen "Funding txid"
    Assert-Contains "storage: data/nodes/8001/l2/channel.json 生成" (Test-Path "data\nodes\8001\l2\channel.json").ToString() "True"

    $null = Invoke-Node "8001" @("mine", "alice", "Lock LN channel")
    $null = Invoke-Node "8001" @("ln", "pay", "alice", "bob", "10")
    $null = Invoke-Node "8001" @("ln", "pay", "alice", "bob", "5")
    $null = Invoke-Node "8001" @("ln", "pay", "bob", "alice", "2")
    $lnStatus = Invoke-Node "8001" @("ln", "status")
    Assert-Contains "LN: オフチェーン送金状態 (v3, alice=17, bob=13)" $lnStatus "v3.*17.*13"

    $null = Invoke-Node "8001" @("ln", "close")
    $null = Invoke-Node "8001" @("mine", "alice", "Settle LN channel")
    Assert-Contains "LN: 閉鎖後のL1フル検証" (Invoke-Node "8001" @("verify")) "succeseeded|成功"
    Assert-Contains "LN: BobのL1最終残高=28 (15+13)" (Invoke-Node "8001" @("balance", "bob")) "28"
}
finally {
    Write-Host "`n=== クリーンアップ（バックグラウンドサーバー停止） ===" -ForegroundColor Cyan
    if ($server8001) { Stop-Process -Id $server8001.Id -Force -ErrorAction SilentlyContinue }
    if ($server8002) { Stop-Process -Id $server8002.Id -Force -ErrorAction SilentlyContinue }
}

Write-Host "`n==============================="
Write-Host "テスト結果: PASS=$passed / FAIL=$failed" -ForegroundColor $(if ($failed -eq 0) { "Green" } else { "Red" })