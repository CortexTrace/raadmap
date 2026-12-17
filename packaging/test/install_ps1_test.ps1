<#
.SYNOPSIS
Tests install.ps1 without Windows: how it changes the user's PATH, what it
says when ssh-keygen is too old to check a signature, what it installs into
and removes from a folder, that a version asked for is the version
installed, and that it leaves nothing behind in the session it is run in.

.DESCRIPTION
  pwsh -NoProfile -File packaging/test/install_ps1_test.ps1

It runs in PowerShell 7 on macOS and Linux; the installer itself is proved
on Windows by the runs docs/PACKAGING.md records. The PATH tests load the functions
of install.ps1 and put a table in memory where the registry would be, so
what they prove is the text install.ps1 would write, never that Windows
accepts it: that still needs a run on a Windows machine (docs/PACKAGING.md,
"What was tried, and what was not").

The tests of the folder build a release of their own, with a stand-in
program, signed with a key made for the run and thrown away after it, and
install it with a copy of install.ps1 that differs only in the release key.
They need an ssh-keygen that signs (OpenSSH 8.1 or later) and are skipped
without one.

It ends with status 0 when every test passed and 1 otherwise.
#>
$ErrorActionPreference = 'Stop'

$Script = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'install.ps1'
$Failures = 0

# Records one test: its name, and whether what was found is what was
# wanted.
function Assert-Equal([string]$Name, $Found, $Wanted) {
    if ("$Found" -ceq "$Wanted") {
        Write-Output "ok    $Name"
    } else {
        Write-Output "FAIL  $Name"
        Write-Output "        wanted: $Wanted"
        Write-Output "        found:  $Found"
        $script:Failures++
    }
}

# Loads the functions and the named values of install.ps1 into this
# script, and runs none of it: the lines that install are neither
# functions nor plain assignments, so they are passed over.
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
# install.ps1 keeps everything it defines inside one script block, the
# scope of its own it runs in.
$body = $tree.EndBlock.Find({ param($node) $node -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $false)
foreach ($statement in $body.ScriptBlock.EndBlock.Statements) {
    $isFunction = $statement -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isValue = ($statement -is [System.Management.Automation.Language.AssignmentStatementAst]) -and
        ($statement.Left -is [System.Management.Automation.Language.VariableExpressionAst])
    if ($isFunction -or $isValue) { . ([scriptblock]::Create($statement.Extent.Text)) }
}

# The table that stands where the registry would be: the text of the
# user's PATH, the kind of value it was last written as, how many times it
# was written and how many times the change was announced.
$Registry = @{ Value = ''; Kind = 'String'; Writes = 0; Notices = 0 }
function Read-UserPathValue { return $script:Registry.Value }
function Write-UserPathValue([string]$Value) {
    $script:Registry.Value = $Value
    $script:Registry.Kind = 'ExpandString'
    $script:Registry.Writes++
}
function Send-EnvironmentChange { $script:Registry.Notices++ }
function Test-OnWindows { return $true }

# Starts a test from a PATH text as the registry might hold it.
function Reset-Registry([string]$Value) {
    $script:Registry = @{ Value = $Value; Kind = 'String'; Writes = 0; Notices = 0 }
}

$Folder = 'C:\Users\dana\AppData\Local\Programs\RaadMap'
$env:RAADMAP_TEST_LOCAL = 'C:\Users\dana\AppData\Local'
$sessionPath = $env:Path

# install.ps1 reads the registry as text, with no name filled in.
$source = Get-Content -Raw -LiteralPath $Script
Assert-Equal 'the PATH is read with its names left as written' ($source -match 'DoNotExpandEnvironmentNames') $true
Assert-Equal 'the PATH is written as an expandable string' ($source -match 'RegistryValueKind\]::ExpandString') $true
Assert-Equal 'the PATH is never read with its names filled in' ($source -match "GetEnvironmentVariable\('Path'") $false

Reset-Registry '%USERPROFILE%\bin;C:\Tools;%LOCALAPPDATA%\Microsoft\WindowsApps'
Add-ToUserPath $Folder | Out-Null
Assert-Equal 'adding keeps every entry as written, names and all' $Registry.Value "%USERPROFILE%\bin;C:\Tools;%LOCALAPPDATA%\Microsoft\WindowsApps;$Folder"
Assert-Equal 'adding writes an expandable string' $Registry.Kind 'ExpandString'
Assert-Equal 'adding writes once' $Registry.Writes 1
Assert-Equal 'adding announces the change once' $Registry.Notices 1

Add-ToUserPath $Folder | Out-Null
Assert-Equal 'adding a second time writes nothing' $Registry.Writes 1

Reset-Registry "C:\Tools;$($Folder.ToUpperInvariant())\"
Add-ToUserPath $Folder | Out-Null
Assert-Equal 'a folder already there in other capitals, with a closing backslash, is not added again' $Registry.Writes 0

Reset-Registry 'C:\Tools;%RAADMAP_TEST_LOCAL%\Programs\RaadMap'
Add-ToUserPath $Folder | Out-Null
Assert-Equal 'a folder already there behind a name is not added again' $Registry.Writes 0

Reset-Registry ''
Add-ToUserPath $Folder | Out-Null
Assert-Equal 'a user with no PATH gets the folder alone' $Registry.Value $Folder

Reset-Registry '%USERPROFILE%\bin;;C:\Tools;'
Add-ToUserPath $Folder | Out-Null
Assert-Equal 'a PATH that ends in a semicolon keeps one after the folder' $Registry.Value "%USERPROFILE%\bin;;C:\Tools;$Folder;"

# Installing and then uninstalling gives the PATH back exactly as it was.
foreach ($before in @('%USERPROFILE%\bin;C:\Tools', '%USERPROFILE%\bin;C:\Tools;', '%USERPROFILE%\bin;;C:\Tools;', '')) {
    Reset-Registry $before
    Add-ToUserPath $Folder | Out-Null
    Remove-FromUserPath $Folder | Out-Null
    Assert-Equal "install then uninstall gives back '$before'" $Registry.Value $before
}

Reset-Registry "%USERPROFILE%\bin;$Folder;%JAVA_HOME%\bin"
Remove-FromUserPath $Folder | Out-Null
Assert-Equal 'removing takes the folder alone and keeps the names' $Registry.Value '%USERPROFILE%\bin;%JAVA_HOME%\bin'
Assert-Equal 'removing writes an expandable string' $Registry.Kind 'ExpandString'
Assert-Equal 'removing announces the change once' $Registry.Notices 1

Reset-Registry '%USERPROFILE%\bin;%RAADMAP_TEST_LOCAL%\Programs\RaadMap\'
Remove-FromUserPath $Folder | Out-Null
Assert-Equal 'removing finds the folder behind a name' $Registry.Value '%USERPROFILE%\bin'

Reset-Registry '%USERPROFILE%\bin;C:\Tools'
Remove-FromUserPath $Folder | Out-Null
Assert-Equal 'removing a folder that is not there writes nothing' $Registry.Writes 0

$env:Path = $sessionPath

# An ssh-keygen older than OpenSSH 8.1 does not know -Y. A stand-in that
# answers as one does is put first on the PATH, and the script is run whole.
if ($IsWindows) {
    Write-Output 'skip  the test of an old ssh-keygen needs a system where a script can stand in for a program'
} else {
    $stand = Join-Path ([System.IO.Path]::GetTempPath()) ("raadmap-test-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stand | Out-Null
    try {
        $old = "#!/bin/sh`necho 'unknown option -- Y' >&2`necho 'usage: ssh-keygen [-q] [-b bits] [-t dsa | ecdsa | ed25519 | rsa]' >&2`nexit 1`n"
        [System.IO.File]::WriteAllText((Join-Path $stand 'ssh-keygen'), $old)
        [System.IO.File]::WriteAllText((Join-Path $stand 'ssh'), "#!/bin/sh`necho 'OpenSSH_7.7p1, OpenSSL 1.0.2k' >&2`n")
        chmod 755 (Join-Path $stand 'ssh-keygen') (Join-Path $stand 'ssh')
        $target = Join-Path $stand 'installed'
        $realPath = $env:PATH
        $env:PATH = "$stand$([System.IO.Path]::PathSeparator)$realPath"
        try {
            $said = (& pwsh -NoProfile -File $Script -From (Join-Path $stand 'no-release') -InstallDir $target 2>&1 | Out-String)
            $status = $LASTEXITCODE
        } finally {
            $env:PATH = $realPath
        }
        Assert-Equal 'an old ssh-keygen stops the install' ($status -ne 0) $true
        Assert-Equal 'it is called too old' ($said -match "This system's ssh-keygen is too old to check the release's signature\.") $true
        Assert-Equal 'the version found is named' ($said -match 'this system has OpenSSH_7\.7p1') $true
        Assert-Equal 'both ways on are given' (($said -match 'Upgrade OpenSSH to 8\.1 or later') -and ($said -match 'Check a download by hand')) $true
        Assert-Equal 'the fingerprint is given' ($said.Contains($ReleaseKeyFingerprint)) $true
        Assert-Equal 'the release is not called unsigned' ($said -match 'REFUSED|not signed') $false
        Assert-Equal 'nothing was installed' (Test-Path -LiteralPath $target) $false
    } finally {
        Remove-Item -LiteralPath $stand -Recurse -Force
    }
}

# The tests of the folder. A key is made for this run, a release is signed
# with it, and a copy of install.ps1 that trusts that key alone installs it.
$Pwsh = (Get-Process -Id $PID).Path
$Repo = Split-Path (Split-Path $PSScriptRoot)
$Lab = Join-Path ([System.IO.Path]::GetTempPath()) ("raadmap-lab-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Lab | Out-Null

# Runs the copy of the script with the given arguments, keeps what it said
# in $Said and returns whether it succeeded. PowerShell folds the message of
# an error over lines that begin with a bar, so the lines are joined again
# and every run of spaces made one.
function Invoke-Copy {
    $printed = (& $Pwsh -NoProfile -File $script:Copy @args 2>&1 | Out-String)
    $script:Said = ($printed -replace '\r?\n\s*\|', ' ') -replace '\s+', ' '
    return ($LASTEXITCODE -eq 0)
}

# Returns the text of a file, or nothing when there is none.
function Read-Text([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    return [System.IO.File]::ReadAllText($Path)
}

# Writes a file, and the folders above it.
function Set-File([string]$Path, [string]$Text) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    [System.IO.File]::WriteAllText($Path, $Text)
}

# Builds a signed release folder holding the zip of the given version for
# this processor, with the files a release zip holds: the stand-in
# programs, the papers, the manual page, the completions and licence papers.
# A second version built into the same folder is added to its checksum
# file, which is signed again.
function New-Release([string]$Folder, [string]$Version) {
    $stage = Join-Path $Lab ("stage-" + [Guid]::NewGuid().ToString('N'))
    $mark = "Generated from RaadMap's option table by `"raadmap man`"."
    Set-File (Join-Path $stage 'raadmap.exe') "stand-in for raadmap $Version`n$mark`n"
    Set-File (Join-Path $stage 'raad.exe') "stand-in for raadmap $Version`n$mark`n"
    foreach ($paper in 'LICENSE', 'NOTICE', 'README.md', 'THIRD_PARTY.md') {
        Copy-Item -LiteralPath (Join-Path $Repo $paper) -Destination (Join-Path $stage $paper)
    }
    New-Item -ItemType Directory -Path (Join-Path $stage 'man'), (Join-Path $stage 'completions') | Out-Null
    Copy-Item -LiteralPath (Join-Path (Join-Path (Join-Path $Repo 'packaging') 'man') 'raadmap.1') -Destination (Join-Path $stage 'man')
    Get-ChildItem -LiteralPath (Join-Path (Join-Path $Repo 'packaging') 'completions') -File |
        ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stage 'completions') }
    Set-File (Join-Path (Join-Path (Join-Path $stage 'licences') 'example.org') 'LICENSE') "a module's licence`n"
    Set-File (Join-Path (Join-Path (Join-Path $stage 'licences') 'go') 'LICENSE') "Go's licence`n"
    Set-File (Join-Path (Join-Path (Join-Path $stage 'licences') 'go') 'PATENTS') "Go's patents`n"
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    $zip = "raadmap_${Version}_windows_$(Get-MachineName).zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath (Join-Path $Folder $zip)
    $sum = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Folder $zip)).Hash.ToLowerInvariant()
    [System.IO.File]::AppendAllText((Join-Path $Folder $Checksums), "$sum  $zip`n")
    Remove-Item -LiteralPath (Join-Path $Folder $Signature) -Force -ErrorAction SilentlyContinue
    & ssh-keygen -Y sign -q -f $script:Key -n $SignatureNamespace (Join-Path $Folder $Checksums) 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen did not sign the test release' }
    Remove-Item -LiteralPath $stage -Recurse -Force
}

# Lists every file and folder under a folder, by its path from it, with
# forward slashes, in order, or says the folder is gone.
function Get-Tree([string]$Folder) {
    if (-not (Test-Path -LiteralPath $Folder)) { return '(the folder is gone)' }
    $root = (Get-Item -LiteralPath $Folder).FullName
    return (@(Get-ChildItem -LiteralPath $root -Recurse -Force | ForEach-Object {
                $_.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
            }) | Sort-Object) -join ' '
}

try {
    $Key = Join-Path $Lab 'key'
    & ssh-keygen -q -t ed25519 -N '' -C 'raadmap test' -f $Key 2>&1 | Out-Null
    $signs = $false
    if ($LASTEXITCODE -eq 0) {
        Set-File (Join-Path $Lab 'probe') "probe`n"
        & ssh-keygen -Y sign -q -f $Key -n $SignatureNamespace (Join-Path $Lab 'probe') 2>&1 | Out-Null
        $signs = ($LASTEXITCODE -eq 0)
    }
    if (-not $signs) {
        Write-Output 'skip  the tests of the folder need an ssh-keygen that signs (OpenSSH 8.1 or later)'
    } else {
        $testKey = ((Get-Content -Raw -LiteralPath "$Key.pub") -split '\s+')[0..1] -join ' '
        $Copy = Join-Path $Lab 'install.ps1'
        $lines = [System.IO.File]::ReadAllText($Script).Replace("'$ReleaseKey'", "'$testKey'")
        [System.IO.File]::WriteAllText($Copy, $lines)
        $changed = @(Compare-Object (Get-Content -LiteralPath $Script) (Get-Content -LiteralPath $Copy)).Count
        Assert-Equal 'the copy under test differs from install.ps1 in the release key alone' $changed 2

        $release = Join-Path $Lab 'release'
        New-Release $release '0.1.0'
        $folder = Join-Path $Lab 'clean'
        Assert-Equal 'a sound release installs into a new folder' (Invoke-Copy -From $release -InstallDir $folder) $true
        Assert-Equal 'the program is installed' (Test-Path -LiteralPath (Join-Path $folder 'raadmap.exe')) $true
        Assert-Equal 'the completions are installed' (Test-Path -LiteralPath (Join-Path (Join-Path $folder 'completions') 'raadmap.ps1')) $true
        Assert-Equal 'the licence papers are installed' (Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $folder 'licences') 'go') 'PATENTS')) $true
        Assert-Equal 'nothing in the zip is left out' ($Said -match 'left out') $false
        Assert-Equal 'installing again over itself succeeds' (Invoke-Copy -From $release -InstallDir $folder) $true
        Assert-Equal 'uninstalling succeeds' (Invoke-Copy -Uninstall -InstallDir $folder) $true
        Assert-Equal 'the folder is gone when nothing else was in it' (Test-Path -LiteralPath $folder) $false

        # A folder of someone else's is refused, and kept exactly as it was.
        $tools = Join-Path $Lab 'tools'
        Set-File (Join-Path $tools 'notes.txt') "my notes`n"
        Set-File (Join-Path (Join-Path $tools 'completions') 'mine.ps1') "# my completion`n"
        $before = Get-Tree $tools
        Assert-Equal 'installing into a folder of other files is refused' (Invoke-Copy -From $release -InstallDir $tools) $false
        Assert-Equal 'the refusal names the switch that allows it' ($Said -match 'IntoNonEmptyFolder') $true
        Assert-Equal 'the refused folder is as it was' (Get-Tree $tools) $before

        # Asked to, it installs beside them, and its removal takes its own
        # files alone, never the folder or its other files.
        Assert-Equal 'with -IntoNonEmptyFolder it installs beside them' (Invoke-Copy -From $release -InstallDir $tools -IntoNonEmptyFolder) $true
        Assert-Equal 'the program is there' (Test-Path -LiteralPath (Join-Path $tools 'raadmap.exe')) $true
        Assert-Equal 'uninstalling from the shared folder succeeds' (Invoke-Copy -Uninstall -InstallDir $tools) $true
        Assert-Equal 'only the files that were there before are left' (Get-Tree $tools) $before
        Assert-Equal 'it says the folder stays' ($Said -match 'stays') $true

        # The release's licence folder is never shared, even when asked to.
        $papers = Join-Path $Lab 'papers'
        Set-File (Join-Path (Join-Path (Join-Path $papers 'licences') 'mine') 'LICENSE') "my licence`n"
        $before = Get-Tree $papers
        Assert-Equal 'a folder that holds a licences folder is refused even with -IntoNonEmptyFolder' (Invoke-Copy -From $release -InstallDir $papers -IntoNonEmptyFolder) $false
        Assert-Equal 'that folder is as it was' (Get-Tree $papers) $before

        # A folder that holds a raadmap.exe that is not RaadMap is not an
        # install of it, and nothing in it is removed.
        $other = Join-Path $Lab 'other'
        Set-File (Join-Path $other 'raadmap.exe') "another program`n"
        Set-File (Join-Path $other 'README.md') "another program's papers`n"
        $before = Get-Tree $other
        Assert-Equal 'uninstalling from a folder whose raadmap.exe is not RaadMap succeeds' (Invoke-Copy -Uninstall -InstallDir $other) $true
        Assert-Equal 'nothing in it was removed' (Get-Tree $other) $before
        Assert-Equal 'installing into it is refused' (Invoke-Copy -From $release -InstallDir $other) $false

        # The removal never goes through a link: a folder of licences that
        # leads elsewhere is left, and so is what it leads to.
        $linked = Join-Path $Lab 'linked'
        $elsewhere = Join-Path $Lab 'elsewhere'
        Assert-Equal 'a release installs to test the links' (Invoke-Copy -From $release -InstallDir $linked) $true
        Set-File (Join-Path $elsewhere 'LICENSE') "a licence somewhere else`n"
        New-Item -ItemType SymbolicLink -Path (Join-Path (Join-Path $linked 'licences') 'away') -Target $elsewhere | Out-Null
        Assert-Equal 'uninstalling beside a link succeeds' (Invoke-Copy -Uninstall -InstallDir $linked) $true
        Assert-Equal 'what the link leads to is untouched' (Test-Path -LiteralPath (Join-Path $elsewhere 'LICENSE')) $true

        # A release file's own folder replaced by a link: uninstalling leaves the
        # file the link leads to, and installing into it again is refused.
        $junctioned = Join-Path $Lab 'junctioned'
        $outside = Join-Path $Lab 'outside'
        Assert-Equal 'a release installs to test a linked folder' (Invoke-Copy -From $release -InstallDir $junctioned) $true
        $linkedFolder = Join-Path $junctioned 'man'
        Remove-Item -LiteralPath $linkedFolder -Recurse -Force
        Set-File (Join-Path $outside 'raadmap.1') "not RaadMap's to delete`n"
        New-Item -ItemType SymbolicLink -Path $linkedFolder -Target $outside | Out-Null
        $outsideBefore = Get-Tree $outside
        Assert-Equal 'installing through a linked folder is refused' (Invoke-Copy -From $release -InstallDir $junctioned) $false
        Assert-Equal 'uninstalling beside a linked folder succeeds' (Invoke-Copy -Uninstall -InstallDir $junctioned) $true
        Assert-Equal 'what the linked folder leads to is untouched' (Get-Tree $outside) $outsideBefore

        # A version asked for is the version installed: a mirror that serves
        # an older signed release is refused, and the version is printed
        # before anything is installed.
        $older = Join-Path $Lab 'older'
        New-Release $older '0.0.9'
        $pinned = Join-Path $Lab 'pinned'
        Assert-Equal 'a mirror that serves an older signed release for -Version 0.1.0 is refused' (Invoke-Copy -From $older -Version 0.1.0 -InstallDir $pinned) $false
        Assert-Equal 'it says the release is not the version asked for' ($Said -match 'is not version 0\.1\.0') $true
        Assert-Equal 'nothing was installed' (Test-Path -LiteralPath $pinned) $false
        Assert-Equal 'asking for the version the mirror holds installs it' (Invoke-Copy -From $older -Version 0.0.9 -InstallDir $pinned) $true
        $named = $Said.IndexOf('The release is RaadMap 0.0.9.')
        $began = $Said.IndexOf('Installing RaadMap 0.0.9 into')
        Assert-Equal 'the version is printed before the install' (($named -ge 0) -and ($began -gt $named)) $true
        Assert-Equal 'with no version asked for, the version is printed all the same' (Invoke-Copy -From $older -InstallDir (Join-Path $Lab 'latest')) $true
        Assert-Equal 'it names the version found' ($Said.Contains('The release is RaadMap 0.0.9.')) $true

        # A checksum file that lists two versions names the one asked for,
        # and with none asked for the script does not guess.
        $both = Join-Path $Lab 'both'
        New-Release $both '0.0.9'
        New-Release $both '0.1.0'
        Assert-Equal 'a release that lists two versions is refused with no -Version' (Invoke-Copy -From $both -InstallDir (Join-Path $Lab 'unasked')) $false
        Assert-Equal 'it asks for -Version' ($Said -match 'Name the one to install with -Version') $true
        Assert-Equal 'with -Version it installs that one' (Invoke-Copy -From $both -Version 0.0.9 -InstallDir (Join-Path $Lab 'asked')) $true
        Assert-Equal 'and that one is installed' ((Read-Text (Join-Path (Join-Path $Lab 'asked') 'raadmap.exe')).StartsWith('stand-in for raadmap 0.0.9')) $true
        Assert-Equal 'a version that is not a plain version is refused' (Invoke-Copy -From $both -Version '0.1.0/../0.0.9' -InstallDir (Join-Path $Lab 'odd')) $false
        Assert-Equal 'and nothing was installed' (Test-Path -LiteralPath (Join-Path $Lab 'odd')) $false
    }
} finally {
    Remove-Item -LiteralPath $Lab -Recurse -Force -ErrorAction SilentlyContinue
}

# Run as "irm | iex" runs it, in the session of the person who typed the
# line, the script leaves that session as it found it: a variable of the
# same name as one of the script's, its options included, keeps its value
# and takes any value afterwards, the session's error setting is untouched,
# and none of the script's names or functions stay behind. The script is
# stopped early, by having no folder to install to.
$probe = Join-Path ([System.IO.Path]::GetTempPath()) ("raadmap-probe-" + [Guid]::NewGuid().ToString('N') + '.ps1')
[System.IO.File]::WriteAllText($probe, @'
$ErrorActionPreference = 'Continue'
$Program = 'the session''s own'
$Version, $From, $InstallDir, $Uninstall = 'v', 'f', 'i', 'u'
Remove-Item Env:LOCALAPPDATA -ErrorAction SilentlyContinue
$stopped = $false
try { Invoke-Expression (Get-Content -Raw -LiteralPath $args[0]) } catch { $stopped = "$_" -match 'Name the folder' }
$leftBehind = @(Get-Variable ShortName, ReleaseKey, Checksums, Repository -ErrorAction SilentlyContinue).Count +
    @(Get-Command Install-Release, Add-ToUserPath -ErrorAction SilentlyContinue).Count
$options = "$Version$From$InstallDir$Uninstall"
# A type left on a variable would turn these into a switch and a string.
$Uninstall, $Version = 'text', 7
$untyped = ($Uninstall -is [string]) -and ($Version -is [int])
Write-Output "$stopped|$Program|$ErrorActionPreference|$leftBehind|$options|$untyped"
'@)
try {
    $session = (& pwsh -NoProfile -File $probe $Script | Select-Object -Last 1)
} finally {
    Remove-Item -LiteralPath $probe -Force
}
Assert-Equal 'run through Invoke-Expression, the script leaves the session as it found it' $session "True|the session's own|Continue|0|vfiu|True"

if ($Failures -gt 0) {
    Write-Output "$Failures failed"
    exit 1
}
Write-Output 'every test passed'
