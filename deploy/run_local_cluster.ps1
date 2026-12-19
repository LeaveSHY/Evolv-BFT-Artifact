# Forward the existing PowerShell options to the cross-platform local demo.
param(
    [int]$Nodes = 4,
    [int]$Instances = 2,
    [int]$BasePort = 8080,
    [int]$HttpBase = 9000,
    [string]$Seed = "localtest",
    [int]$GlobalFaultBudget = 1,
    [int]$PipelineFaultBudget = 1,
    [int]$GBCMembers = 4,
    [int]$GBCFaultBudget = 1,
    [int]$ApplicationFaultBudget = 0,
    [int]$TimeoutMs = 4000,
    [int]$CheckSecs = 30,
    [switch]$Keep
)

$ErrorActionPreference = "Stop"
$python = if ($env:EVOLVBFT_PYTHON_BIN) { $env:EVOLVBFT_PYTHON_BIN } else { "python" }
$runnerArgs = @(
    "--nodes", $Nodes, "--instances", $Instances, "--base-port", $BasePort,
    "--http-base", $HttpBase, "--seed", $Seed, "--global-f", $GlobalFaultBudget,
    "--pipeline-f", $PipelineFaultBudget, "--gbc-members", $GBCMembers,
    "--gbc-f", $GBCFaultBudget, "--application-f", $ApplicationFaultBudget,
    "--timeout", $TimeoutMs, "--check-secs", $CheckSecs
)
if ($Keep) { $runnerArgs += "--keep" }
& $python (Join-Path $PSScriptRoot "run_local_cluster.py") @runnerArgs
exit $LASTEXITCODE
