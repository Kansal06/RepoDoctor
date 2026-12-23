# Sets RepoDoctor up for one Windows user. Everything goes into one folder: the app, the programs it needs and its
# packages. It needs no administrator rights and changes neither PATH nor any program that is already there.
param(
    [string]$To = (Join-Path $env:LOCALAPPDATA 'Programs\RepoDoctor'),
    [string[]]$ShortcutsIn = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')),
    [switch]$VirusScanner,
    [switch]$JavaCheck,
    [switch]$Quiet  # no question and no start, for a test
)
$ErrorActionPreference = 'Stop'

# The versions that RepoDoctor was tested with. The checksums are the ones that each project publishes.
$programs = @(
    @{ Name = 'Python 3.12.10'; Folder = 'python'; Exe = 'tools\python.exe'; MB = 14; Sha512 = 'bbda4dcf688a94211b62d50968a91b38f305d0b8d1ecd90269f74a86f8a0a4fcebb7ca162a0753a47691eb3df0c964009bd3d8194c6fd19afae8d5fd01e1cc0f'
       Url = 'https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg' }
    @{ Name = 'Git 2.56.1'; Folder = 'git'; Exe = 'cmd\git.exe'; MB = 50; Sha256 = 'e9a9cad9be796c049d2bf709aadb728d85615011675b8e0c67548bda66f30d28'
       Url = 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/MinGit-2.56.1.2-64-bit.zip' }
    @{ Name = 'Node.js 24.20.0'; Folder = 'node'; Exe = 'node.exe'; MB = 36; Strip = 1; Sha256 = '6cac9ffbca8f6a47091e4b5c772e0606049c3871cb67d900c0cedde630e545ba'
       Url = 'https://nodejs.org/dist/v24.20.0/node-v24.20.0-win-x64.zip' }
    @{ Name = 'Gitleaks 8.30.1'; Folder = 'gitleaks'; Exe = 'gitleaks.exe'; MB = 8; Sha256 = 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e'
       Url = 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip' }
    @{ Name = 'OSV-Scanner 2.8.0'; Folder = 'osv'; Exe = 'osv-scanner.exe'; MB = 61; Plain = $true; Sha256 = 'ab2fb619a98d3288f99d275e4076054abf70d0acdc79b27a88c083533d2aed47'
       Url = 'https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_windows_amd64.exe' }
    @{ Name = 'uv 0.14.0'; Folder = 'uv'; Exe = 'uv.exe'; MB = 15; Sha256 = '4599e5fcab7f4eb1c1524c2ead0a95f825971b5d32015cdc22477193b4b7e27f'
       Url = 'https://github.com/astral-sh/uv/releases/download/0.14.0/uv-x86_64-pc-windows-msvc.zip' }
)
# Only if the user wants it. The .lib and .pdb files are large and only for people who build programs with ClamAV.
$clam = @{ Name = 'ClamAV 1.5.5'; Folder = 'clamav'; Exe = 'clamscan.exe'; MB = 226; Strip = 1; Skip = '--exclude', '*.lib', '--exclude', '*.pdb'; Sha256 = '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4'
    Url = 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip' }
# Only if the user wants it. PMD reads Java code, and needs Java to run.
$java = @(
    @{ Name = 'Java runtime 25.0.5.1'; Folder = 'java'; Exe = 'bin\java.exe'; MB = 59; Strip = 1; Sha256 = '3260a1b9899f30ac80d737daafc053042c525249f52d066101fbf81d78d73f25'
       Url = 'https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jre_x64_windows_hotspot_25.0.5.1_2.zip' }
    @{ Name = 'PMD 7.30.0'; Folder = 'pmd'; Exe = 'lib\pmd-cli-7.30.0.jar'; MB = 135; Strip = 1; Sha256 = '14fbf34dbcb51e895e27c33898cd6d7e9d028b1cc22ae23a5e8b100f7538446e'
       Url = 'https://github.com/pmd/pmd/releases/download/pmd_releases%2F7.30.0/pmd-dist-7.30.0-bin.zip' }
)

function Stop-Setup([string]$Why) {
    Write-Host "`n  $Why`n" -ForegroundColor Yellow
    exit 1
}

function Write-Step([string]$Text) {
    Write-Host "`n  $Text" -ForegroundColor Cyan
}

function Get-Program($Program) {
    # Short names inside this folder: curl and tar cannot read every letter that a Windows user name may have.
    $wanted = if ($Program.Sha512) { $Program.Sha512 } else { $Program.Sha256 }
    $mark = "$($Program.Folder).ok"
    $exe = Join-Path $Program.Folder $Program.Exe  # a virus scanner can remove it later
    if ((Test-Path $exe) -and (Test-Path $mark) -and (Get-Content $mark) -eq $wanted) { return }
    Write-Host "    $($Program.Name), $($Program.MB) MB"
    & "$env:SystemRoot\System32\curl.exe" --fail --location --proto '=https' --proto-redir '=https' --retry 3 --retry-all-errors --progress-bar --output download.tmp $Program.Url
    if ($LASTEXITCODE) { Stop-Setup "$($Program.Name) could not be downloaded. Check your internet connection and start this again." }
    $kind = if ($Program.Sha512) { 'SHA512' } else { 'SHA256' }
    if ((Get-FileHash download.tmp -Algorithm $kind).Hash -ne $wanted) {
        Remove-Item download.tmp
        Stop-Setup "The file for $($Program.Name) is not the one that was tested, so it was deleted and not used."
    }
    foreach ($old in $mark, $Program.Folder) {  # the mark first: this can be interrupted
        if (Test-Path $old) { Remove-Item $old -Recurse -Force }
    }
    New-Item $Program.Folder -ItemType Directory | Out-Null
    if ($Program.Plain) {
        Move-Item download.tmp $exe
    } else {
        $skip = @($Program.Skip | Where-Object { $_ })
        & "$env:SystemRoot\System32\tar.exe" -xf download.tmp @skip -C $Program.Folder --strip-components ([int]$Program.Strip)
        if ($LASTEXITCODE) { Stop-Setup "$($Program.Name) could not be unpacked. Is the disk full?" }
        Remove-Item download.tmp
    }
    Set-Content $mark $wanted
}

Write-Host "`n  RepoDoctor" -ForegroundColor White
Write-Host "  Checks a GitHub project on your own computer and fixes the easy problems."
if (-not $Quiet) {
    Write-Host "`n  This will download about 230 MB from the makers of these free programs:"
    Write-Host "  $(($programs | ForEach-Object { $_.Name }) -join ', ')."
    Write-Host "  Everything goes into this folder and needs about 500 MB:"
    Write-Host "  $To"
    Write-Host "  It also makes an icon on your desktop and in the Start menu. Nothing else is changed."
    if ((Read-Host "`n  Type y and press Enter to start") -ne 'y') { Stop-Setup 'Nothing was installed.' }
    if (-not $VirusScanner -and -not (Test-Path -LiteralPath "$To\programs\clamav.ok")) {
        Write-Host "`n  Do you also want ClamAV, a free virus scanner? It looks for known viruses in a project."
        Write-Host '  It downloads 340 MB more and needs 260 MB more in the folder and 1.3 GB of free memory.'
        Write-Host '  Each check of a project then takes about 20 seconds longer.'
        $VirusScanner = (Read-Host "`n  Type y and press Enter to add it. Press only Enter to leave it out") -eq 'y'
    }
    if (-not $JavaCheck -and -not (Test-Path -LiteralPath "$To\programs\pmd.ok")) {
        Write-Host "`n  Do you want to check Java code? It downloads 194 MB more and needs 330 MB more in the folder."
        $JavaCheck = (Read-Host "`n  Type y and press Enter to add it. Press only Enter to leave it out") -eq 'y'
    }
}

# Never touch a folder that belongs to something else.
$owned = "$To\made by the RepoDoctor installer.txt"
if ((Test-Path -LiteralPath $To) -and -not (Test-Path -LiteralPath $owned) -and (Get-ChildItem -LiteralPath $To -Force | Select-Object -First 1)) {
    Stop-Setup "There is already something else in $To, so nothing was installed."
}
if (Get-Process python -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith("$To\", 'OrdinalIgnoreCase') }) {
    Stop-Setup 'RepoDoctor is open. Close its window first, then start this again.'
}

Write-Step '1 of 3  Copying RepoDoctor'
New-Item $To -ItemType Directory -Force | Out-Null
Set-Content -LiteralPath $owned 'An update replaces the files in this folder. Do not keep anything of your own here.'
foreach ($old in 'repodoctor', 'frontend', 'tools') {
    if (Test-Path -LiteralPath "$To\$old") { Remove-Item -LiteralPath "$To\$old" -Recurse -Force }
}
Get-ChildItem -LiteralPath $PSScriptRoot | Where-Object Name -ne 'setup.ps1' | Copy-Item -Destination $To -Recurse -Force
Unblock-File -LiteralPath "$To\RepoDoctor.cmd"  # or Windows would ask at every start

Write-Step '2 of 3  Getting the programs it needs'
New-Item "$To\programs" -ItemType Directory -Force | Out-Null
Set-Location -LiteralPath "$To\programs"
foreach ($program in $programs) { Get-Program $program }
if ($VirusScanner -or (Test-Path clamav.ok)) {  # an update keeps it
    if ((Test-Path clamav.ok) -and -not (Test-Path clamav\freshclam.exe)) { Remove-Item clamav.ok }
    Get-Program $clam
    New-Item clamav\database -ItemType Directory -Force | Out-Null
    Write-Host '    The list of known viruses, 113 MB'
    & .\clamav\freshclam.exe --quiet "--config-file=$To\tools\freshclam.conf" "--datadir=$To\programs\clamav\database" | Out-Null  # errors go to another place and stay visible
    if ($LASTEXITCODE) { Write-Host '    The list could not be downloaded now. RepoDoctor tries again each time you open it.' -ForegroundColor Yellow }
} elseif (Test-Path clamav) {  # left over from an interrupted installation
    Remove-Item clamav -Recurse -Force
}
if ($JavaCheck -or (Test-Path pmd.ok)) {
    foreach ($program in $java) { Get-Program $program }
} else {
    foreach ($old in 'java.ok', 'java', 'pmd') { if (Test-Path $old) { Remove-Item $old -Recurse -Force } }
}

Write-Step '3 of 3  Getting its packages. This takes a minute or two.'
Set-Location -LiteralPath $To
$env:Path = ((('git\cmd', 'node', 'gitleaks', 'osv', 'uv') | ForEach-Object { "$To\programs\$_" }) + $env:Path) -join ';'
$env:PYTHONHOME = $env:PYTHONPATH = $null
& "$To\programs\python\tools\python.exe" -m venv --clear .venv
if (-not $LASTEXITCODE) {
    & "$To\.venv\Scripts\python.exe" -m pip install --quiet --no-input --no-cache-dir --disable-pip-version-check --require-hashes --only-binary ':all:' -r requirements.lock
}
if ($LASTEXITCODE) { Stop-Setup 'The Python packages could not be installed. Check your internet connection and start this again.' }
Set-Location -LiteralPath "$To\tools\eslint"
& "$To\programs\node\node.exe" "$To\programs\node\node_modules\npm\bin\npm-cli.js" ci --ignore-scripts --no-audit --no-fund --no-update-notifier --loglevel=error --cache "$To\programs\npm-cache"
if ($LASTEXITCODE) { Stop-Setup 'The JavaScript packages could not be installed. Check your internet connection and start this again.' }

# RepoDoctor itself must find every program, and in this folder.
Set-Location -LiteralPath $To
& "$To\.venv\Scripts\python.exe" -c "from pathlib import Path; from repodoctor.__main__ import find_tools; here = Path.cwd().resolve(); raise SystemExit(any(v is None or not v.resolve().is_relative_to(here) for k, v in vars(find_tools()).items() if k not in ('clamscan', 'java', 'pmd') or Path('programs', {'clamscan': 'clamav'}.get(k, k) + '.ok').exists()))"
if ($LASTEXITCODE) { Stop-Setup 'Something is missing. Your virus scanner may have removed a file. Start this again.' }

foreach ($place in $ShortcutsIn) {
    # Not with WScript.Shell: it fails if the user name has letters of another alphabet.
    New-Item (Join-Path $place 'RepoDoctor.lnk') -ItemType File -Force | Out-Null
    $link = (New-Object -ComObject Shell.Application).NameSpace($place).ParseName('RepoDoctor.lnk').GetLink
    $link.Path = "$To\RepoDoctor.cmd"
    $link.WorkingDirectory = $To
    $link.Description = 'Checks a GitHub project and fixes the easy problems'
    $link.SetIconLocation("$To\repodoctor.ico", 0)
    $link.Save()
}

Write-Host "`n  RepoDoctor is ready." -ForegroundColor Green
Write-Host '  Start it with the RepoDoctor icon on your desktop or in the Start menu.'
if (-not $Quiet -and (Read-Host "`n  Type y and press Enter to open it now") -eq 'y') { Start-Process "$To\RepoDoctor.cmd" }
exit 0
