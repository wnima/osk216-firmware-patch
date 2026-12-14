param(
    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $RepoRoot ".venv"
$ThirdPartyDir = Join-Path $RepoRoot "third_party"

if (-not $PythonExe) {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $PythonExe = "py"
        $PyArgs = @("-3")
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        $PythonExe = "python"
        $PyArgs = @()
    } else {
        throw "Python 3 not found in PATH. Install Python 3 or pass -PythonExe <path>."
    }
} else {
    $PyArgs = @()
}

if (-not (Test-Path $VenvDir)) {
    Write-Host "Creating virtual environment at $VenvDir..."
    & $PythonExe @($PyArgs + @("-m", "venv", $VenvDir))
    if ($LASTEXITCODE -ne 0) { throw "Failed to create virtual environment." }
}

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
Write-Host "Installing Python dependencies..."
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r (Join-Path $RepoRoot "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "Failed to install pip requirements." }

New-Item -ItemType Directory -Force -Path $ThirdPartyDir | Out-Null

$Repos = @(
    @{ Name = "jl-uboot-tool"; Url = "https://github.com/kagaimiq/jl-uboot-tool.git" },
    @{ Name = "jl-misctools";  Url = "https://github.com/kagaimiq/jl-misctools.git" },
    @{ Name = "pi32v2-isa";    Url = "https://github.com/jvitkauskas/pi32v2-isa.git" }
)

foreach ($r in $Repos) {
    $dest = Join-Path $ThirdPartyDir $r.Name
    if (Test-Path $dest) {
        Write-Host "Already present: $dest"
    } else {
        Write-Host "Cloning $($r.Url) -> $dest..."
        git clone --depth 1 $r.Url $dest
        if ($LASTEXITCODE -ne 0) { throw "Failed to clone $($r.Url)" }
    }
}

Write-Host ""
Write-Host "Setup complete. Python venv: $VenvPython"
