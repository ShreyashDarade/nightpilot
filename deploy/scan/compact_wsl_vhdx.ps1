<#
Lab only (Windows host, PowerShell 5.1+). Gives the WSL distro's freed disk space back to C:.

Why: freeing space INSIDE the distro (docker rmi, prune, fstrim) never shrinks ext4.vhdx on C:. The file only shrinks when it is compacted while the WSL VM is off.
This stops the stack, shuts WSL down, compacts the virtual disk, starts WSL and the stack again, and proves the data came back.

  powershell -File deploy\scan\compact_wsl_vhdx.ps1 -Plan                  # prints what it would do; changes nothing
  powershell -File deploy\scan\compact_wsl_vhdx.ps1 -Mode Sparse           # no admin rights: marks the vhdx sparse, then trims (WSL 2.x `--manage --set-sparse`)
  powershell -File deploy\scan\compact_wsl_vhdx.ps1 -Mode OptimizeVhd      # needs an ELEVATED PowerShell (Hyper-V Optimize-VHD -Mode Full)

Run it only with the supervisor's go and when no lane runs tests against the stack (the stack is down for about 10 to 20 minutes). Before it, tell every lane.
It never uses `--allow-unsafe`, never prunes, never removes a volume or an image. If Sparse mode is refused by this WSL version it STOPS (WSL is already shut down: it starts the distro again
and the stack comes back) and says so; the fallback is OptimizeVhd from an elevated shell.

Order: record before-state -> stop every tp-prod container gracefully (Postgres gets its stop grace) -> sync + fstrim -> wsl --shutdown -> compact -> start the distro -> stack up on the same tags
-> health (edge, alembic head, per-tenant raw_events equal to the before-state, consumer lag 0, collector connected) -> before/after sizes.
#>
[CmdletBinding()]
param(
    [ValidateSet("Sparse", "OptimizeVhd")][string]$Mode = "Sparse",
    [string]$Distro = "aura-docker",
    [string]$ImageTag = "r3-bd6d4e5",
    [string]$EgressTag = "r3-b8b90cc",
    [switch]$Plan
)
$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Out = Join-Path $Repo "deploy\prod\out\security\compact-wsl-vhdx.log"
function Log([string]$m) { $l = "{0:HH:mm:ss} {1}" -f (Get-Date), $m; Write-Host $l; if (-not $Plan) { Add-Content -Path $Out -Value $l } }
# Windows PowerShell 5.1 mangles embedded quotes when it passes `bash -c <string>` to a native exe, so every command goes
# through a temporary script file (LF endings) instead; stderr is folded into the output without terminating the script.
function Wsl([string]$cmd) {
    $f = Join-Path $env:TEMP ("tp-compact-" + [guid]::NewGuid().ToString("N") + ".sh")
    [IO.File]::WriteAllText($f, ($cmd -replace "`r", "") + "`n", (New-Object Text.UTF8Encoding $false))
    $wf = "/mnt/" + $f.Substring(0, 1).ToLower() + ($f.Substring(2) -replace "\\", "/")
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $r = & wsl.exe -d $Distro -- bash $wf 2>&1 | ForEach-Object { ("$_" -replace "`0", "") } }
    finally { $ErrorActionPreference = $old; Remove-Item -Force $f -ErrorAction SilentlyContinue }
    return ($r -join "`n")
}
function FreeGb { [math]::Round((Get-PSDrive C).Free / 1GB, 2) }
function Vhdx { Get-ChildItem "$env:LOCALAPPDATA\wsl" -Recurse -Filter ext4.vhdx -ErrorAction SilentlyContinue | Select-Object -First 1 }
$vhd = Vhdx
if (-not $vhd) { throw "ext4.vhdx not found under $env:LOCALAPPDATA\wsl" }
$wslRepo = "/mnt/" + $Repo.Substring(0, 1).ToLower() + ($Repo.Substring(2) -replace "\\", "/")
$compose = "cd '$wslRepo' && export TP_IMAGE_TAG=$ImageTag TP_EGRESS_TAG=$EgressTag TP_INDEXER_SECURITY=1 && unset TP_WEB_TAG"

if ($Mode -eq "OptimizeVhd" -and -not $Plan) {
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw "OptimizeVhd needs an elevated PowerShell (Run as administrator). Nothing was changed." }
    if (-not (Get-Command Optimize-VHD -ErrorAction SilentlyContinue)) { throw "Optimize-VHD (Hyper-V module) is not installed. Nothing was changed; use -Mode Sparse or diskpart." }
}
$steps = @(
    "1 record: C: free, vhdx size, distro df, per-tenant raw_events, alembic head, consumer lag",
    "2 stop every container of project tp-prod (docker stop, graceful), check none is left",
    "3 sync; fstrim -v /",
    "4 wsl --shutdown",
    ("5 compact: " + $(if ($Mode -eq "Sparse") { "wsl --manage $Distro --set-sparse true (no --allow-unsafe)" } else { "Optimize-VHD -Path <vhdx> -Mode Full" })),
    "6 start the distro, wait for the Docker daemon",
    "7 stack.sh up heavy scan llm proof agent on $ImageTag / egress $EgressTag",
    "8 health: edge 200, alembic head, raw_events per tenant equal to step 1, consumer lag 0, collector connected",
    "9 after: C: free, vhdx size, in-distro fstrim (Sparse mode), report")
if ($Plan) { Write-Host "PLAN ($Mode) for $($vhd.FullName)"; $steps | ForEach-Object { Write-Host "  $_" }; return }
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
Log "== compact WSL vhdx, mode $Mode, distro $Distro, tags $ImageTag / $EgressTag"
$beforeFree = FreeGb; $beforeSize = [math]::Round($vhd.Length / 1GB, 2)
Log "before: C: free $beforeFree GB, vhdx $beforeSize GB"
$tenantSql = "select tenant_id || '=' || count(*) from raw_events group by tenant_id order by 1"
$psql = "docker exec -i tp-prod-postgres-1 sh -c 'PGPASSWORD=`$(cat /run/secrets/postgres_owner_password) psql -h 127.0.0.1 -U triagepilot -d triagepilot -tA'"
$before = Wsl "echo `"$tenantSql`" | $psql"
Log ("before raw_events: " + (($before -split "`n") -join " "))
Log ("before distro: " + (Wsl "df -h / | tail -1"))
# 2. stop the stack
Log "stopping the stack"
Log (Wsl "docker stop `$(docker ps -q --filter label=com.docker.compose.project=tp-prod) 2>&1 | wc -l; echo left running: `$(docker ps -q --filter label=com.docker.compose.project=tp-prod | wc -l)")
if ((Wsl "docker ps -q --filter label=com.docker.compose.project=tp-prod | wc -l").Trim() -ne "0") { throw "containers of tp-prod are still running; stop here (nothing compacted)" }
Log (Wsl "sync; fstrim -v / 2>&1 | tail -1")
Log "wsl --shutdown"
& wsl.exe --shutdown
Start-Sleep -Seconds 8
$compactOk = $true
if ($Mode -eq "Sparse") {
    $r = (& wsl.exe --manage $Distro --set-sparse true 2>&1 | ForEach-Object { ($_ -replace "`0", "") }) -join " "
    Log "set-sparse: exit $LASTEXITCODE $r"
    if ($LASTEXITCODE -ne 0) { $compactOk = $false; Log "Sparse mode refused by this WSL version (no --allow-unsafe used). Restarting everything unchanged; use -Mode OptimizeVhd from an elevated shell." }
} else {
    Log "Optimize-VHD -Mode Full"
    Optimize-VHD -Path $vhd.FullName -Mode Full
}
# 6. start the distro
Log "starting the distro"
Wsl "true" | Out-Null
for ($i = 0; $i -lt 30; $i++) { if ((Wsl "docker info >/dev/null 2>&1 && echo up") -eq "up") { break }; Start-Sleep -Seconds 4 }
Log (Wsl "docker info --format 'docker {{.ServerVersion}} up'")
if ($Mode -eq "Sparse" -and $compactOk) { Log ("fstrim after sparse: " + (Wsl "fstrim -v / 2>&1 | tail -1")) }
# 7. stack up on the same tags
Log "stack up"
Log ((Wsl "$compose && sh deploy/scan/stack.sh up heavy scan llm proof agent 2>&1 | tail -4") -replace "`n", " | ")
# 8. health
$edge = & curl.exe -sk -m 30 -o NUL -w "%{http_code}" --resolve "triagepilot.localhost:8443:127.0.0.1" "https://triagepilot.localhost:8443/readyz"
Log "edge /readyz: $edge"
$after = Wsl "echo `"$tenantSql`" | $psql"
Log ("after raw_events:  " + (($after -split "`n") -join " "))
Log ("raw_events identical to before: " + ($after.Trim() -eq $before.Trim()))
Log ("alembic head: " + (Wsl "docker exec -i tp-prod-postgres-1 sh -c 'PGPASSWORD=`$(cat /run/secrets/postgres_owner_password) psql -h 127.0.0.1 -U triagepilot -d triagepilot -tAc `"select version_num from alembic_version`"'"))
Log (Wsl "docker exec tp-prod-redpanda-1 rpk group describe triagepilot-intake 2>/dev/null | awk '`$1 ~ /triagepilot.intake/ && `$3 ~ /^[0-9]+`$/ {l+=`$6} END {print `"consumer lag=`" l+0}'")
Log (Wsl "docker ps --format '{{.Names}} {{.Status}}' | grep -cE 'unhealthy|Restarting' | sed 's/^/unhealthy or restarting: /'")
$vhd = Vhdx
Log ("after: C: free {0} GB (before {1}), vhdx {2} GB (before {3})" -f (FreeGb), $beforeFree, [math]::Round($vhd.Length / 1GB, 2), $beforeSize)
Log "done; the collector heartbeat reaches the safety page within 30 s: check GET /v1/protection/ai-agent-safety"
