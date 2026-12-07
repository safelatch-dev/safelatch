# SafeLatch local installer for Windows PowerShell (from a verified local checkout or release archive)
# Recommended zero-clone install:
#   npx -y safelatch@0.3.2 install
# Local checkout usage:
#   .\install.ps1
#   .\install.ps1 status
#   .\install.ps1 uninstall

$__safelatchScriptPath = ""
if ($null -ne $MyInvocation.MyCommand -and $null -ne $MyInvocation.MyCommand.PSObject.Properties["Path"]) {
  $__safelatchScriptPath = [string]$MyInvocation.MyCommand.Path
}
$__safelatchScriptRoot = if ($null -ne $PSScriptRoot) { [string]$PSScriptRoot } else { "" }
$__safelatchIsFile = -not [string]::IsNullOrEmpty($__safelatchScriptPath)
$__safelatchRawArgs = @()
if ($__safelatchIsFile -and $null -ne $args) {
  $__safelatchRawArgs = @($args | ForEach-Object { [string]$_ })
}
$__safelatchState = @{ ExitCode = 0 }

& {
  param([string[]]$InputArgs = @(), [string]$ScriptRoot = "", [bool]$IsFile = $false, [hashtable]$State)
  $ErrorActionPreference = "Continue"
  $defaultRepo = "https://github.com/safelatch-dev/safelatch.git"
  $defaultRef = "v0.3.2"

  if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("Node.js >= 20 is required. Install Node.js first: https://nodejs.org/")
    $State.ExitCode = 1
    return
  }

  $nodeMajorRaw = (& node -p "process.versions.node.split('.')[0]" | Out-String).Trim()
  $nodeMajor = 0
  if ($LASTEXITCODE -ne 0 -or -not [int]::TryParse($nodeMajorRaw, [ref]$nodeMajor) -or $nodeMajor -lt 20) {
    [Console]::Error.WriteLine("Node.js >= 20 is required.")
    $State.ExitCode = 1
    return
  }

  $subcommands = @("install", "uninstall", "status", "-h", "--help")
  $hasSubcmd = ($InputArgs.Length -gt 0) -and ($subcommands -contains $InputArgs[0])
  $forwardArgs = if ($hasSubcmd) { $InputArgs } else { @("install") + $InputArgs }

  if ($IsFile -and -not [string]::IsNullOrEmpty($ScriptRoot)) {
    $localManifest = Join-Path $ScriptRoot "plugin.json"
    $localInstaller = Join-Path $ScriptRoot "scripts\install.mjs"
    if ((Test-Path $localManifest) -and (Test-Path $localInstaller)) {
      & node $localInstaller @forwardArgs
      $State.ExitCode = $LASTEXITCODE
      return
    }
  }

  $geminiHome = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $env:USERPROFILE ".gemini" }
  $installedInstaller = Join-Path $geminiHome "config\plugins\safelatch\scripts\install.mjs"
  if ($hasSubcmd -and ($InputArgs[0] -ne "install") -and (Test-Path $installedInstaller)) {
    & node $installedInstaller @forwardArgs
    $State.ExitCode = $LASTEXITCODE
    return
  }

  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("git is required for cloning. Or install directly via: npx -y safelatch@0.3.2 install")
    $State.ExitCode = 1
    return
  }

  $repoUrl = if ($env:SAFELATCH_REPO) { $env:SAFELATCH_REPO } else { $defaultRepo }
  $repoRef = if ($env:SAFELATCH_REF) { $env:SAFELATCH_REF } else { $defaultRef }
  $tmpClone = Join-Path ([System.IO.Path]::GetTempPath()) ("safelatch-install-" + [System.Guid]::NewGuid().ToString("N"))
  try {
    Write-Host "Cloning safelatch@$repoRef from $repoUrl..."
    & git clone --depth 1 --branch $repoRef $repoUrl $tmpClone
    if ($LASTEXITCODE -ne 0) {
      $State.ExitCode = $LASTEXITCODE
      return
    }
    $clonedInstaller = Join-Path $tmpClone "scripts\install.mjs"
    & node $clonedInstaller @forwardArgs
    $State.ExitCode = $LASTEXITCODE
  } finally {
    if (Test-Path $tmpClone) {
      Remove-Item -Path $tmpClone -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
} -InputArgs $__safelatchRawArgs -ScriptRoot $__safelatchScriptRoot -IsFile $__safelatchIsFile -State $__safelatchState

$__exit = $__safelatchState.ExitCode
if ($__safelatchIsFile) { exit $__exit }
