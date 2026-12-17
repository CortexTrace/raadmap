<#
.SYNOPSIS
Installs RaadMap for the current user on Windows, from a published release.

.DESCRIPTION
  irm https://raw.githubusercontent.com/CortexTrace/raadmap/main/install.ps1 | iex

The script downloads the release's checksum file, its signature and the zip
for this processor; checks the signature against the release key written
below and the zip against the signed checksums; and only then unpacks it
into a folder of your own and adds that folder to your PATH. Nothing that
was downloaded is run or unpacked before both checks have passed, and no
administrator rights are needed. docs/PACKAGING.md describes every step.

.PARAMETER Version
Install that release, written like 0.1.0. The default is the latest.

.PARAMETER From
Take the release files from this address or folder instead of the
project's releases. They are verified all the same, and with -Version they
must be that release.

.PARAMETER InstallDir
The folder to install into. The default is Programs\RaadMap under your
local application data. A folder that already holds files is used only
when it holds an earlier install of RaadMap, or when -IntoNonEmptyFolder
is given.

.PARAMETER IntoNonEmptyFolder
Install into the folder named by -InstallDir even though it already holds
files that are not an install of RaadMap. A file there with the same name
as one of the release's files is replaced. A folder that already holds a
folder named licences is refused all the same, because the release keeps
its licence papers there and removes them with it.

.PARAMETER Uninstall
Remove the files the release installs from the folder, then the folder
itself when nothing else is left in it, and take the folder off your PATH.
A file of yours in the folder is left where it is, and so are the folder
and its PATH entry.
#>
# Everything runs in a scope of its own, the options included. Under
# "irm | iex" the script runs in the session of the person who typed it,
# and without this every name it gives a value or a function to would stay
# behind in that session, over anything of the same name; a parameter block
# outside this scope would even overwrite the session's own variables of the
# same names and leave its type on them. The setting of
# $ErrorActionPreference is likewise this scope's alone, so the session's
# own is as it was when the script ends. Run as a file, the script hands its
# arguments to this scope (@args, below); under "irm | iex" it has none.
& {
    [CmdletBinding()]
    param(
        [string]$Version,
        [string]$From,
        [string]$InstallDir,
        [switch]$IntoNonEmptyFolder,
        [switch]$Uninstall
    )

    $ErrorActionPreference = 'Stop'

    $Program = 'raadmap'
    $ShortName = 'raad'
    $Repository = 'https://github.com/CortexTrace/raadmap'

    # The release key. A release is signed with its private half; this is the
    # public half, the same line as packaging/release-key/raadmap-release.pub.
    $Signer = 'releases@raadmap'
    $SignatureNamespace = 'raadmap-release'
    $ReleaseKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILgdHsgs3HfIjN0eshQWLVvQScpvPN85nK3lRqkQPLFD'
    # The fingerprint of that key, as "ssh-keygen -l" prints it. It is only
    # ever shown to the reader, for a check made by hand.
    $ReleaseKeyFingerprint = 'SHA256:9mGM2gNaMl9aB2G2IvtOfx0kyo7N7b/NWS1XabLB790'

    $Checksums = 'SHA256SUMS'
    $Signature = 'SHA256SUMS.sig'

    # Every file the release zip installs, by its path in the zip, which is
    # its path in the install folder too. The install copies these files and
    # no others, and -Uninstall removes these and no others, so a file of
    # someone else's in the same folder is never touched.
    $ReleaseFiles = @(
        "$Program.exe"
        "$ShortName.exe"
        'LICENSE'
        'NOTICE'
        'README.md'
        'THIRD_PARTY.md'
        "man/$Program.1"
        "completions/_$Program"
        "completions/$Program.bash"
        "completions/$Program.fish"
        "completions/$ShortName.fish"
        "completions/$Program.ps1"
    )
    # The zip also holds the licence papers of everything compiled into the
    # program, one folder to a module under licences. Which modules those are
    # changes with the source, so the papers are known by the names
    # packaging/prepare.sh gives them.
    $LicenceFolder = 'licences'
    $LicencePapers = @('LICENSE', 'LICENSE.txt', 'LICENSE.md', 'COPYING', 'NOTICE', 'NOTICE.txt', 'PATENTS', 'AUTHORS')
    # The words at the top of every file RaadMap writes from its option
    # table: the manual page and the completions. The program holds them in
    # order to write those files, so a raadmap.exe without them is not
    # RaadMap.
    $OwnMark = "Generated from RaadMap's option table by"
    # The largest a file named as the program is read to find those words.
    # RaadMap is a small part of this; anything larger is not RaadMap.
    $MostProgramBytes = 256MB

    # Reports whether this is Windows. Windows PowerShell 5.1 runs nowhere
    # else and has no $IsWindows, so its absence means Windows.
    function Test-OnWindows {
        $known = Get-Variable -Name IsWindows -ErrorAction SilentlyContinue
        return (-not $known) -or $known.Value
    }

    # Returns the release's word for this machine's processor.
    function Get-MachineName {
        $architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        switch ($architecture) {
            'X64' { return 'amd64' }
            'Arm64' { return 'arm64' }
            default { throw "There is no release for $architecture processors. Build from source instead (see README.md)." }
        }
    }

    # Copies or downloads one release file into a folder.
    function Get-ReleaseFile([string]$Base, [string]$Name, [string]$Folder) {
        $target = Join-Path $Folder $Name
        if ($Base -match '^https?://') {
            Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Name" -OutFile $target
        } else {
            Copy-Item -LiteralPath (Join-Path $Base $Name) -Destination $target
        }
    }

    # Runs ssh-keygen with the given arguments, hands it the given bytes on
    # its standard input, and returns how it ended and everything it printed.
    # A PowerShell pipe, or Start-Process with a redirected file, rewrites the
    # line endings of what it passes on and so spoils a signature check, which
    # is why the program is started directly here and given the bytes
    # untouched.
    function Invoke-SshKeygen([string]$Program, [string]$Arguments, [byte[]]$Bytes) {
        $start = New-Object System.Diagnostics.ProcessStartInfo
        $start.FileName = $Program
        $start.Arguments = $Arguments
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $run = [System.Diagnostics.Process]::Start($start)
        # The error stream is read while the program runs, so that the program
        # is never left waiting to write it.
        $errors = $run.StandardError.ReadToEndAsync()
        if ($Bytes) { $run.StandardInput.BaseStream.Write($Bytes, 0, $Bytes.Length) }
        $run.StandardInput.Close()
        $printed = $run.StandardOutput.ReadToEnd()
        $run.WaitForExit()
        return @{ ExitCode = $run.ExitCode; Printed = ($printed + $errors.Result).Trim() }
    }

    # Returns the path of ssh-keygen, and stops, before anything is
    # downloaded, when this system cannot check an OpenSSH signature: there is
    # no ssh-keygen, or it is older than OpenSSH 8.1, the first to know the -Y
    # option. An ssh-keygen that old answers -Y with the complaint of an option
    # it does not know; a newer one complains of what is missing after it.
    function Get-SignatureChecker {
        $sshKeygen = Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $sshKeygen) {
            throw ('ssh-keygen is needed to check the signature of the release. It is part of the OpenSSH Client, ' +
                'an optional feature of Windows: open Start, type "Optional features", add OpenSSH Client there, and run this again.')
        }
        $answer = Invoke-SshKeygen $sshKeygen.Source '-Y verify' $null
        if ($answer.Printed -notmatch "option -- '?Y") { return $sshKeygen.Source }

        $has = ''
        $ssh = Get-Command ssh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ssh) {
            $version = (Invoke-SshKeygen $ssh.Source '-V' $null).Printed -split "`n" | Select-Object -First 1
            if ($version) { $has = "; this system has $($version.Trim())" }
        }
        # The explanation is printed as plain lines, because PowerShell folds
        # the text of an error into one paragraph when it shows it.
        @(
            "This system's ssh-keygen is too old to check the release's signature."
            "Signatures are checked with OpenSSH 8.1 or later$has."
            'Nothing was downloaded and nothing was installed. This says nothing about'
            'the release itself: it has not been looked at.'
            ''
            'To go on, do one of these:'
            '  - Upgrade OpenSSH to 8.1 or later, and run this again. On Windows it is the'
            '    optional feature "OpenSSH Client", which Microsoft services through'
            '    Windows Update.'
            '  - Check a download by hand. The steps are in "Checking a download", and'
            '    in "When ssh-keygen is too old", of'
            "    $Repository/blob/main/docs/PACKAGING.md"
            '    The release key''s fingerprint is'
            "    $ReleaseKeyFingerprint"
            ''
        ) | ForEach-Object { Write-Host $_ }
        throw 'ssh-keygen is too old to check the signature of the release (see above). Nothing was installed.'
    }

    # Checks the signature of the checksum file with the given ssh-keygen, and
    # stops when it is not the release key's.
    function Assert-ReleaseSignature([string]$SshKeygen, [string]$Folder) {
        $signers = Join-Path $Folder 'allowed_signers'
        [System.IO.File]::WriteAllText($signers, "$Signer namespaces=`"$SignatureNamespace`" $ReleaseKey`n")
        # ssh-keygen reads the signed file on its standard input.
        $signed = [System.IO.File]::ReadAllBytes((Join-Path $Folder $Checksums))
        $arguments = "-Y verify -f `"$signers`" -I $Signer -n $SignatureNamespace -s `"$(Join-Path $Folder $Signature)`""
        $check = Invoke-SshKeygen $SshKeygen $arguments $signed
        if ($check.ExitCode -ne 0) {
            throw ("REFUSED: the checksum file is not signed by the RaadMap release key. Nothing was installed." +
                [Environment]::NewLine + "ssh-keygen said: $($check.Printed)")
        }
    }

    # Returns the name of the zip for this processor, as the signed checksum
    # file lists it, with its checksum and the version its name carries.
    # When a version was asked for, it is the zip of that version and no
    # other: the name a release gives it carries its version, and the
    # signature covers the name. A mirror cannot hand over another signed
    # release in its place.
    function Get-SignedArchive([string]$Folder, [string]$Machine, [string]$Wanted, [string]$Base) {
        $ending = "_windows_$Machine.zip"
        $found = @(Get-Content -LiteralPath (Join-Path $Folder $Checksums) | ForEach-Object {
                $sum, $name = $_ -split '\s+', 2
                if ($name -and $name.EndsWith($ending)) { @{ Name = $name; Sum = $sum } }
            })
        if ($Wanted) {
            $name = "${Program}_$Wanted$ending"
            $found = @($found | Where-Object { $_.Name -ceq $name })
            if ($found.Count -eq 0) {
                throw "REFUSED: the release at $Base is not version $Wanted; its signed checksum file lists no $name. Nothing was installed."
            }
        }
        if ($found.Count -eq 0) { throw "The release has no zip for Windows on $Machine." }
        if ($found.Count -gt 1) { throw "The release lists more than one zip for Windows on $Machine. Name the one to install with -Version." }
        if ($found[0].Name -notmatch '^[A-Za-z0-9._+-]+$') { throw 'The release lists an archive name that is not a plain file name.' }
        # The version is what stands between the program's name and the
        # ending; a name that does not begin with the program's is shown whole.
        $found[0].Version = $found[0].Name
        $opening = "${Program}_"
        if ($found[0].Name.StartsWith($opening) -and $found[0].Name.Length -gt $opening.Length + $ending.Length) {
            $found[0].Version = $found[0].Name.Substring($opening.Length, $found[0].Name.Length - $opening.Length - $ending.Length)
        }
        return $found[0]
    }

    # The three functions below are all this script knows of the registry. The
    # user's own PATH is the value "Path" of the key Environment under
    # HKEY_CURRENT_USER. Windows keeps it as text in which a name between
    # percent signs, such as %USERPROFILE%, stands for a variable and is
    # filled in each time a program starts. It is read and written here as
    # that text, names and all. [Environment]::GetEnvironmentVariable would
    # fill the names in, and writing its answer back would fix every one of
    # them to today's value for good.

    # Returns the text of the user's own PATH as the registry holds it, with
    # no name filled in, or nothing when the user has none.
    function Read-UserPathValue {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
        if (-not $key) { return '' }
        try {
            return [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally {
            $key.Dispose()
        }
    }

    # Writes the text of the user's own PATH, as a value whose names Windows
    # fills in (an "expandable string").
    function Write-UserPathValue([string]$Value) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        } finally {
            $key.Dispose()
        }
    }

    # Tells the programs that are running that the user's environment changed,
    # so that a terminal opened from now on has the new PATH. Windows sends
    # that notice whenever a user variable is set or removed through .NET;
    # removing one that was never there sends it and changes nothing.
    function Send-EnvironmentChange {
        [Environment]::SetEnvironmentVariable('RAADMAP_INSTALL_NOTICE', $null, 'User')
    }

    # Returns the entries of a PATH text, without the empty ones.
    function Split-PathValue([string]$Value) {
        return @($Value -split ';' | Where-Object { $_ })
    }

    # Reports whether an entry of a PATH names the folder: as it is written
    # or with its names filled in, whatever the capitals and with or without
    # a closing backslash.
    function Test-SameFolder([string]$Entry, [string]$Folder) {
        $wanted = $Folder.TrimEnd('\', '/')
        foreach ($form in @($Entry, [Environment]::ExpandEnvironmentVariables($Entry))) {
            if ($form.TrimEnd('\', '/') -ieq $wanted) { return $true }
        }
        return $false
    }

    # Puts a folder on the user's own PATH, for new terminals and for this
    # one. The folder is added at the end and every entry already there is
    # kept exactly as it was written; a PATH that ended with a separator
    # keeps one after the folder, so Remove-FromUserPath gives back the
    # value exactly as it was.
    function Add-ToUserPath([string]$Folder) {
        if (-not (Test-OnWindows)) {
            Write-Output "This is not Windows, so no PATH was changed. Run the program as $(Join-Path $Folder $Program)."
            return
        }
        $value = Read-UserPathValue
        $already = @(Split-PathValue $value | Where-Object { Test-SameFolder $_ $Folder })
        if ($already.Count -eq 0) {
            if (-not $value) { $value = $Folder }
            elseif ($value.EndsWith(';')) { $value = "$value$Folder;" }
            else { $value = "$value;$Folder" }
            Write-UserPathValue $value
            Send-EnvironmentChange
            Write-Output "Added $Folder to your PATH. Terminals you open from now on will find $Program."
        }
        if (($env:Path -split ';') -notcontains $Folder) { $env:Path = "$env:Path;$Folder" }
    }

    # Takes a folder off the user's own PATH, and leaves every other entry,
    # and every separator around them, exactly as it was written.
    function Remove-FromUserPath([string]$Folder) {
        if (-not (Test-OnWindows)) { return }
        $parts = @((Read-UserPathValue) -split ';')
        $kept = @($parts | Where-Object { -not ($_ -and (Test-SameFolder $_ $Folder)) })
        if ($kept.Count -ne $parts.Count) {
            Write-UserPathValue ($kept -join ';')
            Send-EnvironmentChange
            Write-Output "Took $Folder off your PATH."
        }
    }

    # Joins a path of the release, written with forward slashes, onto a
    # folder, with the separator of this system.
    function Join-ReleasePath([string]$Folder, [string]$Name) {
        $path = $Folder
        foreach ($part in $Name.Split('/')) { $path = Join-Path $path $part }
        return $path
    }

    # Returns the item at a path, or nothing when there is none.
    function Get-ItemOrNothing([string]$Path) {
        return Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    }

    # Reports whether an item is a link of any kind, such as a symbolic link
    # or a junction. The removal never goes through one.
    function Test-Link($Item) {
        return [bool]($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
    }

    # Reports whether a path is RaadMap's program: a plain file, not a link,
    # that holds the words RaadMap writes at the top of its generated files.
    function Test-RaadMapProgram([string]$Path) {
        $item = Get-ItemOrNothing $Path
        if (-not $item -or $item.PSIsContainer -or (Test-Link $item)) { return $false }
        if ($item.Length -gt $MostProgramBytes) { return $false }
        # Latin-1 maps every byte to one character, so the words are found
        # wherever they lie in the program's bytes.
        $text = [System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::GetEncoding(28591))
        return $text.Contains($OwnMark)
    }

    # Stops the install, before anything is downloaded, when the folder to
    # install into is a file, or holds files and is not an earlier install
    # of RaadMap, unless -IntoNonEmptyFolder was given.
    function Assert-InstallFolder {
        $item = Get-ItemOrNothing $InstallDir
        if (-not $item) { return }
        if (-not $item.PSIsContainer) { throw "$InstallDir is a file, not a folder. Name a folder with -InstallDir." }
        if (-not (Get-ChildItem -LiteralPath $InstallDir -Force | Select-Object -First 1)) { return }
        if (Test-RaadMapProgram (Join-Path $InstallDir "$Program.exe")) { return }
        if ($IntoNonEmptyFolder) {
            # Everything under licences is the release's and goes with it, so
            # a folder of that name that is someone else's is never shared.
            if (Test-Path -LiteralPath (Join-Path $InstallDir $LicenceFolder)) {
                throw ("$InstallDir already holds a folder named $LicenceFolder, where the release keeps the licence papers it removes again, " +
                    'so nothing was installed. Name a new or empty folder with -InstallDir.')
            }
            Write-Output "$InstallDir already holds other files; -IntoNonEmptyFolder was given, so RaadMap is installed beside them."
            return
        }
        throw ("$InstallDir already holds files, and they are not an install of RaadMap, so nothing was installed. " +
            'Name a new or empty folder with -InstallDir, or add -IntoNonEmptyFolder to install beside those files; ' +
            'a file there with the same name as one of the release''s is then replaced.')
    }

    # Copies the release's files from the unpacked zip into the install
    # folder: those on the list and the licence papers. A file the zip holds
    # that is neither is left out, and named.
    function Copy-ReleaseFiles([string]$Unpacked) {
        foreach ($name in $ReleaseFiles) {
            if (Test-ThroughLink $InstallDir $name) {
                throw ("REFUSED: $name would be written through a link in $InstallDir, so nothing was installed. " +
                    'Remove the link, or name another folder with -InstallDir.')
            }
        }
        $root = (Get-Item -LiteralPath $Unpacked).FullName
        $papers = (Join-Path $root $LicenceFolder) + [System.IO.Path]::DirectorySeparatorChar
        foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)) {
            $name = $file.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
            $isListed = $ReleaseFiles -contains $name
            $isPaper = $file.FullName.StartsWith($papers) -and ($LicencePapers -contains $file.Name)
            if (-not ($isListed -or $isPaper)) {
                Write-Output "  left out: $name, which this script does not know"
                continue
            }
            $target = Join-ReleasePath $InstallDir $name
            New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $target -Force
        }
    }

    # Removes one file the release installs, when it is there and is a file.
    function Remove-ReleaseFile([string]$Folder, [string]$Name) {
        if (Test-ThroughLink $Folder $Name) {
            Write-Output "  left: $Name, whose folder in $Folder is a link"
            return
        }
        $path = Join-ReleasePath $Folder $Name
        $item = Get-ItemOrNothing $path
        if ($item -and -not $item.PSIsContainer) { Remove-Item -LiteralPath $path -Force }
    }

    # Reports whether a release file's path, below the install folder, passes
    # through a folder that is a link, such as a junction. Install and
    # uninstall both refuse such a path, so neither writes or deletes
    # anything the link leads to.
    function Test-ThroughLink([string]$Folder, [string]$Name) {
        $path = $Folder
        $parts = $Name.Split('/')
        for ($i = 0; $i -lt $parts.Length - 1; $i++) {
            $path = Join-Path $path $parts[$i]
            $item = Get-ItemOrNothing $path
            if ($item -and (Test-Link $item)) { return $true }
        }
        return $false
    }

    # Removes a folder when it is empty and not a link, and reports whether
    # it did.
    function Remove-EmptyFolder([string]$Folder) {
        $item = Get-ItemOrNothing $Folder
        if (-not $item -or -not $item.PSIsContainer -or (Test-Link $item)) { return $false }
        if (Get-ChildItem -LiteralPath $Folder -Force | Select-Object -First 1) { return $false }
        Remove-Item -LiteralPath $Folder -Force
        return $true
    }

    # Removes the licence papers under a folder, and every folder below it
    # that is then empty. It never goes through a link.
    function Remove-LicencePapers([string]$Folder) {
        $item = Get-ItemOrNothing $Folder
        if (-not $item -or -not $item.PSIsContainer -or (Test-Link $item)) { return }
        foreach ($child in @(Get-ChildItem -LiteralPath $Folder -Force)) {
            if ($child.PSIsContainer) { Remove-LicencePapers $child.FullName }
            elseif ($LicencePapers -contains $child.Name) { Remove-Item -LiteralPath $child.FullName -Force }
        }
        Remove-EmptyFolder $Folder | Out-Null
    }

    function Install-Release {
        $machine = Get-MachineName
        $wanted = ''
        if ($Version) {
            $wanted = $Version.TrimStart('v')
            if ($wanted -notmatch '^[A-Za-z0-9._+-]+$') { throw "-Version takes a version written like 0.1.0, not $Version." }
        }
        $base = "$Repository/releases/latest/download"
        if ($From) { $base = $From.TrimEnd('/', '\') }
        elseif ($wanted) { $base = "$Repository/releases/download/v$wanted" }

        Assert-InstallFolder
        $sshKeygen = Get-SignatureChecker

        # A release folder on this machine is copied from, not downloaded.
        $verb = 'Downloading'
        if ($From -and $From -notmatch '^https?://') { $verb = 'Copying' }

        $work = Join-Path ([System.IO.Path]::GetTempPath()) ("$Program-install-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $work | Out-Null
        try {
            Write-Output "$verb the checksums and their signature from $base"
            Get-ReleaseFile $base $Checksums $work
            Get-ReleaseFile $base $Signature $work
            Assert-ReleaseSignature $sshKeygen $work
            Write-Output 'The checksum file is signed by the RaadMap release key.'

            $archive = Get-SignedArchive $work $machine $wanted $base
            Write-Output "The release is RaadMap $($archive.Version)."
            Write-Output "$verb $($archive.Name)"
            Get-ReleaseFile $base $archive.Name $work
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $work $archive.Name)).Hash.ToLowerInvariant()
            if ($actual -ne $archive.Sum.ToLowerInvariant()) {
                throw "REFUSED: $($archive.Name) does not match its signed checksum (expected $($archive.Sum), got $actual). Nothing was installed."
            }
            Write-Output 'The zip matches its signed checksum.'

            $unpacked = Join-Path $work 'unpacked'
            Expand-Archive -LiteralPath (Join-Path $work $archive.Name) -DestinationPath $unpacked
            if (-not (Test-Path -LiteralPath (Join-Path $unpacked "$Program.exe"))) { throw "The zip holds no $Program.exe." }

            Write-Output "Installing RaadMap $($archive.Version) into $InstallDir"
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
            Copy-ReleaseFiles $unpacked
            Write-Output "Installed into $InstallDir"
        } finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }

        Add-ToUserPath $InstallDir
        if (Test-OnWindows) {
            Write-Output "Installed: $(& (Join-Path $InstallDir "$Program.exe") --version)"
        }
        Write-Output ''
        Write-Output "Type $Program or $ShortName in any terminal to run it."
        Write-Output "For completion with the Tab key, add this line to your PowerShell profile (`$PROFILE):"
        Write-Output "  . `"$(Join-Path (Join-Path $InstallDir 'completions') "$Program.ps1")`""
        Write-Output ''
        Write-Output 'To remove RaadMap again, run this script with -Uninstall, which removes the files it installed and leaves any others.'
    }

    function Uninstall-Release {
        if (-not (Test-RaadMapProgram (Join-Path $InstallDir "$Program.exe"))) {
            Write-Output "$InstallDir holds no $Program.exe of RaadMap, so nothing was deleted."
            Remove-FromUserPath $InstallDir
            return
        }
        foreach ($name in $ReleaseFiles) { Remove-ReleaseFile $InstallDir $name }
        Remove-LicencePapers (Join-Path $InstallDir $LicenceFolder)
        foreach ($folder in @('man', 'completions')) { Remove-EmptyFolder (Join-Path $InstallDir $folder) | Out-Null }
        if (-not (Remove-EmptyFolder $InstallDir)) {
            # The folder holds files the release does not install. They and
            # the folder stay, and so does its PATH entry, which may have been
            # there before RaadMap was.
            Write-Output "Removed RaadMap's files from $InstallDir. It holds other files, so it stays, and stays on your PATH."
            return
        }
        Write-Output "Removed $InstallDir"
        # The default folder's parent, Programs, is made by the install
        # when a profile has none; an empty one is taken away again.
        if ($DefaultInstall) { Remove-EmptyFolder (Split-Path -Parent $InstallDir) | Out-Null }
        Remove-FromUserPath $InstallDir
    }

    $DefaultInstall = -not $InstallDir
    if ($DefaultInstall) {
        if (-not $env:LOCALAPPDATA) { throw 'Name the folder to install into with -InstallDir.' }
        $InstallDir = Join-Path (Join-Path $env:LOCALAPPDATA 'Programs') 'RaadMap'
    }
    # Windows PowerShell 5.1 does not offer TLS 1.2 unless it is asked to.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if ($Uninstall) { Uninstall-Release } else { Install-Release }
} @args
