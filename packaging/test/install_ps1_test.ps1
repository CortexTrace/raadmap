<#
.SYNOPSIS
Tests install.ps1 without Windows: how it changes the user's PATH, what it
says when ssh-keygen is too old to check a signature, and that it leaves
nothing behind in the session it is run in.

.DESCRIPTION
  pwsh -NoProfile -File packaging/test/install_ps1_test.ps1

It runs in PowerShell 7 on any system and needs nothing else. The PATH
tests load the functions of install.ps1 and put a table in memory where
the registry would be, so what they prove is the text install.ps1 would
write, never that Windows accepts it: that still needs a run on a Windows
machine (docs/PACKAGING.md, "What was tried, and what was not").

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
