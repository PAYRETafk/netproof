# Creates a project-local PostgreSQL cluster (port 5433, localhost only) and .env.
# Safe to run twice.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$bin = Join-Path $root '.tools\pg\pgsql\bin'
$data = Join-Path $root '.tools\pgdata'
$envFile = Join-Path $root '.env'

if (-not (Test-Path (Join-Path $data 'PG_VERSION'))) {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pw = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $pwFile = Join-Path $root '.tools\pw.tmp'
    [IO.File]::WriteAllText($pwFile, $pw)
    & "$bin\initdb.exe" -D $data -U netproof -A scram-sha-256 --pwfile=$pwFile -E UTF8 --locale=C | Out-Null
    Remove-Item $pwFile -Confirm:$false
    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value "port = 5433`nlisten_addresses = '127.0.0.1'" -Encoding ASCII
    [IO.File]::WriteAllText($envFile, "NETPROOF_DATABASE_URL=postgresql+psycopg://netproof:$pw@127.0.0.1:5433/netproof`nNETPROOF_TEST_DATABASE_URL=postgresql+psycopg://netproof:$pw@127.0.0.1:5433/netproof_test`n")
}

& "$bin\pg_ctl.exe" -D $data status | Out-Null
if ($LASTEXITCODE -ne 0) {
    Start-Process -FilePath "$bin\pg_ctl.exe" -ArgumentList @('-D', "`"$data`"", '-l', "`"$root\.tools\pg.log`"", '-w', 'start') -WindowStyle Hidden
    # Not Start-Process -Wait: it would wait for the server itself, forever.
    for ($i = 0; $i -lt 60; $i++) {
        & "$bin\pg_isready.exe" -q -h 127.0.0.1 -p 5433
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep -Milliseconds 500
    }
}

$line = (Get-Content $envFile | Where-Object { $_ -like 'NETPROOF_DATABASE_URL=*' })
$env:PGPASSWORD = [regex]::Match($line, 'netproof:([^@]+)@').Groups[1].Value
foreach ($db in 'netproof', 'netproof_test') {
    $exists = & "$bin\psql.exe" -h 127.0.0.1 -p 5433 -U netproof -d postgres -tAc "select 1 from pg_database where datname='$db'"
    if ($exists -ne '1') { & "$bin\createdb.exe" -h 127.0.0.1 -p 5433 -U netproof $db }
}
Write-Output 'PostgreSQL ready on 127.0.0.1:5433'
