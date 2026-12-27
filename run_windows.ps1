# ReconX launcher for Windows.
# Clears Qt variables that other software (Anaconda, old PyQt installs…) may leave behind, creates the
# virtual environment on first run, and warns when the folder path is so deep that Qt plugins cannot load
# (Windows MAX_PATH: "Could not initialize any Qt platform plugin" / "The filename or extension is too long").
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

foreach ($v in "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QT_QPA_PLATFORM") {
    Remove-Item "Env:$v" -ErrorAction SilentlyContinue
}

$pluginDll = Join-Path $PSScriptRoot ".venv\Lib\site-packages\PySide6\plugins\platforms\qoffscreen.dll"
if ($pluginDll.Length -gt 240) {
    Write-Warning "ReconX is in a very deep folder ($($PSScriptRoot.Length) chars). Qt may fail to load its plugins."
    Write-Warning "Move the ReconX folder to a short path such as C:\ReconX and run this script again."
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[*] Creating virtual environment and installing requirements..."
    py -3 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
}
.\.venv\Scripts\python.exe main.py @args
