# Stops what demo.ps1 started. Only processes recorded by it, and only if the
# process is still python or node (ids can be reused by Windows).
$root = Split-Path $PSScriptRoot -Parent
$file = Join-Path $root '.tools\demo.pids'
if (Test-Path $file) {
    foreach ($id in Get-Content $file) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($p -and $p.ProcessName -in 'python', 'node') {
            taskkill /PID $id /T /F | Out-Null
        }
    }
    Remove-Item $file -Confirm:$false
}
