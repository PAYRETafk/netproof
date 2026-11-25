# Starts the whole system locally with a NEW chain and an EMPTY demo database.
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
# The local Hardhat chain lives in memory, so chain and database always start together.
# Stop everything (except PostgreSQL) with scripts\stop.ps1.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
$node = Get-ChildItem (Join-Path $root '.tools\node') -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if ($node) { $env:Path = $node.FullName + ';' + $env:Path }
$logs = Join-Path $root '.tools\logs'
New-Item -ItemType Directory -Force $logs | Out-Null

& (Join-Path $PSScriptRoot 'stop.ps1')
& (Join-Path $PSScriptRoot 'pg-init.ps1')

$pids = @()
function Start-Bg($name, $exe, $arguments, $dir) {
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $dir -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$logs\$name.out.log" -RedirectStandardError "$logs\$name.err.log"
    $script:pids += $p.Id
    $script:pids | Set-Content (Join-Path $root '.tools\demo.pids')
}
function Wait-Http($url, $body) {
    for ($i = 0; $i -lt 80; $i++) {
        try {
            if ($body) { Invoke-RestMethod $url -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 3 | Out-Null }
            else { Invoke-RestMethod $url -TimeoutSec 3 | Out-Null }
            return
        } catch { Start-Sleep -Milliseconds 500 }
    }
    throw "$url did not come up; see $logs"
}

$contracts = Join-Path $root 'contracts'
Start-Bg 'chain' 'node.exe' @('node_modules/hardhat/dist/src/cli.js', 'node', '--port', '8545') $contracts
Wait-Http 'http://127.0.0.1:8545' '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'

Push-Location $contracts
$out = npx hardhat run scripts/deploy.ts --network localhost
Pop-Location
$dep = ($out | Where-Object { $_ -like '{*' } | Select-Object -Last 1) | ConvertFrom-Json

# .env keeps the database settings and gets the addresses of this run.
$envFile = Join-Path $root '.env'
$keep = Get-Content $envFile | Where-Object { $_ -notmatch '^NETPROOF_(CONTRACT_ADDRESS|ANCHORER_ADDRESS|ANCHOR_INTERVAL_S)=' }
[IO.File]::WriteAllLines($envFile, [string[]]($keep + "NETPROOF_CONTRACT_ADDRESS=$($dep.address)" + "NETPROOF_ANCHORER_ADDRESS=$($dep.anchorer)" + 'NETPROOF_ANCHOR_INTERVAL_S=5'))
[IO.File]::WriteAllText((Join-Path $root 'dashboard\.env.local'), "VITE_CONTRACT_ADDRESS=$($dep.address)`n")

& $py -c "from sqlalchemy import text; from netproof.db import make_sessionmaker; from netproof.settings import get_settings; s=make_sessionmaker(get_settings().database_url)(); s.execute(text('drop schema public cascade')); s.execute(text('create schema public')); s.commit()"
& $py -m alembic upgrade head
$ingest = & $py -m netproof.admin create-key demo-ingest ingest
$analyst = & $py -m netproof.admin create-key demo-analyst analyst

Start-Bg 'api' $py @('-m', 'uvicorn', 'netproof.api:create_app', '--factory', '--host', '127.0.0.1', '--port', '8000') $root
Start-Bg 'worker' $py @('-m', 'netproof.worker') $root
Start-Bg 'dashboard' 'node.exe' @('node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', '5173', '--strictPort') (Join-Path $root 'dashboard')
Wait-Http 'http://127.0.0.1:8000/api/v1/health' $null

# Keys for this run only, for the demo commands below. The file is not in git.
[IO.File]::WriteAllText((Join-Path $root '.tools\demo-keys.ps1'), "`$env:NETPROOF_INGEST_KEY='$ingest'`n`$env:NETPROOF_API_KEY='$analyst'`n`$env:DEMO_CONTRACT='$($dep.address)'`n")
Write-Output "Dashboard: http://127.0.0.1:5173   API docs: http://127.0.0.1:8000/docs"
Write-Output "Keys of this run: .tools\demo-keys.ps1 (analyst key is NETPROOF_API_KEY)"
