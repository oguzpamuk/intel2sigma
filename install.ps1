# intel2sigma installer for Windows (PowerShell).
# Creates a virtual environment in .venv and installs intel2sigma into it.
# Usage: .\install.ps1        (run from the repository folder)
# If scripts are blocked: powershell -ExecutionPolicy Bypass -File .\install.ps1

$ErrorActionPreference = "Stop"

Set-Location -Path $PSScriptRoot

if (-not (Test-Path "pyproject.toml")) {
    Write-Error "Run this script from the intel2sigma repository folder."
    exit 1
}

# Find a Python that is 3.11 or newer. "py -3" is the Windows launcher.
$check = "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
$python = $null
foreach ($candidate in @(@("py", "-3"), @("python"), @("python3"))) {
    $exe = $candidate[0]
    $pre = @()
    if ($candidate.Count -gt 1) { $pre = $candidate[1..($candidate.Count - 1)] }
    if (Get-Command $exe -ErrorAction SilentlyContinue) {
        try {
            & $exe @pre -c $check 2>$null
            if ($LASTEXITCODE -eq 0) { $python = $candidate; break }
        } catch { }
    }
}

if (-not $python) {
    Write-Host "Error: Python 3.11 or newer is required but was not found." -ForegroundColor Red
    Write-Host "Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') and run this script again."
    exit 1
}

$exe = $python[0]
$pre = @()
if ($python.Count -gt 1) { $pre = $python[1..($python.Count - 1)] }
Write-Host "==> Using $(& $exe @pre --version)"

if (-not (Test-Path ".venv")) {
    Write-Host "==> Creating virtual environment in .venv"
    & $exe @pre -m venv .venv
    if ($LASTEXITCODE -ne 0) { Write-Error "Could not create a virtual environment."; exit 1 }
} else {
    Write-Host "==> Reusing existing virtual environment in .venv"
}

$venvPython = Join-Path ".venv" "Scripts\python.exe"

Write-Host "==> Installing intel2sigma and its dependencies (this can take a minute)"
& $venvPython -m pip install --quiet --upgrade pip
& $venvPython -m pip install --quiet -e .
if ($LASTEXITCODE -ne 0) { Write-Error "Installation failed."; exit 1 }

# Turn on the secret check for commits and pushes when this is a git repository.
if ((Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path ".git")) {
    git config core.hooksPath .githooks
    Write-Host "==> Secret check enabled for git commit and git push (.githooks)"
}

$version = & (Join-Path ".venv" "Scripts\intel2sigma.exe") --version
Write-Host "==> Installed: $version"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Activate the environment:   .venv\Scripts\Activate.ps1"
Write-Host "  2. Store your API key:         intel2sigma auth login"
Write-Host "  3. Try the sample report:      intel2sigma generate examples\sample_report.md -o out\"
Write-Host ""
Write-Host "The API key is asked for with hidden input and kept in Windows Credential Manager."
