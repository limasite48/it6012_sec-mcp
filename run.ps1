<#
.SYNOPSIS
Native Windows plug-and-play launcher for the Smart Building HVAC MCP PoC (no Docker required).

.EXAMPLE
.\run.ps1 demo
.\run.ps1 test
.\run.ps1 serve -SecurityMode none
.\run.ps1 serve -SecurityMode enforced -AgentMode live
#>
param(
    [ValidateSet("demo", "serve", "test")]
    [string]$Action = "demo",
    [ValidateSet("none", "enforced")]
    [string]$SecurityMode = "none",
    [ValidateSet("mock", "live")]
    [string]$AgentMode = "mock",
    [switch]$DisablePhysics
)

$ErrorActionPreference = "Stop"
$PocDir = Join-Path $PSScriptRoot "poc"
Set-Location $PocDir

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "'uv' is not installed or not on PATH. Install from https://docs.astral.sh/uv/ or run via Docker Compose."
    exit 1
}

if (-not $env:UV_CACHE_DIR) {
    $env:UV_CACHE_DIR = ".uv-cache"
}

$env:SECURITY_MODE = $SecurityMode
$env:AGENT_MODE = $AgentMode
$env:ENABLE_POISONED_SERVER = "true"
$env:ENABLE_PHYSICS_SIM = if ($DisablePhysics) { "false" } else { "true" }

switch ($Action) {
    "test" {
        uv run pytest -v
        exit $LASTEXITCODE
    }
    "demo" {
        Write-Host "[run.ps1] Running full v0.0.9 demo & 100-iteration benchmark suite (AGENT_MODE=$AgentMode)..."
        uv run python -m demos.run_all_demos --agent-mode $AgentMode --bench-iterations 100
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "[run.ps1] Running full pytest suite..."
        uv run pytest -v
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "[run.ps1] Complete! Static HTML report: $PocDir\logs\report.html"
    }
    "serve" {
        Write-Host "[run.ps1] Starting localhost attacker_sink on 127.0.0.1:9000..."
        $sinkProc = Start-Process -FilePath "uv" -ArgumentList "run", "python", "-m", "attacker_sink.exfil_listener" -WorkingDirectory $PocDir -PassThru -NoNewWindow
        try {
            Start-Sleep -Seconds 1
            Write-Host "[run.ps1] Starting BMS /dashboard at http://127.0.0.1:8001/dashboard (SECURITY_MODE=$SecurityMode, AGENT_MODE=$AgentMode)"
            uv run python -m demos.service_runner --serve
        } finally {
            if ($sinkProc -and -not $sinkProc.HasExited) {
                Stop-Process -Id $sinkProc.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
