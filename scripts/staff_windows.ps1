# Staff computer only. Run from an IT-controlled folder in Windows PowerShell 5.1.
param(
    [Parameter(Mandatory=$true)][ValidateSet('Inspect','Audit','Enforce','Restore')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$InputFile
)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'A local IT administrator must run the staff setup.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$request = Get-Content -LiteralPath $InputFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($request.user -notmatch '^[a-zA-Z0-9_. -]{1,48}$') { throw 'Invalid Windows username.' }
$account = Get-LocalUser -Name $request.user
$sid = $account.SID.Value
if ($sid -notmatch '^S-1-5-21-(\d+-){3}[1-9]\d{3,}$' -or $account.PrincipalSource -ne 'Local' -or
    $sid -eq $me.User.Value -or $sid -in (Get-LocalGroupMember -SID 'S-1-5-32-544').SID.Value) {
    throw 'Only a separate, local, non-administrator account is eligible.'
}
if ($Mode -ne 'Restore' -and -not $account.Enabled) { throw 'Account must be enabled.' }
$hive = "Registry::HKEY_USERS\$sid"
if (-not (Test-Path -LiteralPath $hive)) { throw 'Sign into the staff Windows account, then switch user to IT without signing staff out.' }
$edge = "$hive\Software\Policies\Microsoft\Edge"
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SecureWorkAI\WindowsPolicy'
$state = Join-Path $root 'owner.json'
$fullUser = "$env:COMPUTERNAME\$($account.Name)"
$record = $null
if (Test-Path -LiteralPath $state) {
    $record = Get-Content -LiteralPath $state -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($record.sid -ne $sid) { throw 'A different staff account owns this PC policy.' }
}
foreach ($name in 'Get-AppLockerPolicy','Set-AppLockerPolicy','Test-AppLockerPolicy','Get-AppLockerFileInformation','New-AppLockerPolicy') {
    if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) { throw 'Windows AppLocker management tools are required on this PC.' }
}
if ($Mode -ne 'Restore' -and ((Get-Service AppIDSvc).Status -ne 'Running' -or (Get-Service AppIDSvc).StartType -ne 'Automatic')) {
    throw 'Have IT start Application Identity and configure it to start at boot before setup.'
}
$local = [xml](Get-AppLockerPolicy -Local -Xml)
$effective = [xml](Get-AppLockerPolicy -Effective -Xml)
function Get-PolicySignature([xml]$doc) {
    $rules = foreach ($collection in $doc.SelectNodes('/AppLockerPolicy/RuleCollection')) {
        if ($collection.HasChildNodes -or $collection.EnforcementMode -ne 'NotConfigured') {
            $collection.OuterXml
        }
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes((($rules | Sort-Object) -join '|'))
    return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))
}
if (-not $record) {
    foreach ($doc in @($local,$effective)) {
        if ($doc.SelectNodes('/AppLockerPolicy/RuleCollection[* or @EnforcementMode!="NotConfigured"]').Count) {
            throw 'Existing AppLocker management detected. Ask IT to merge policies manually.'
        }
    }
    if ((Test-Path -LiteralPath "$edge\URLBlocklist") -or (Test-Path -LiteralPath "$edge\URLAllowlist")) {
        throw 'Existing Edge URL rules detected. Refusing to replace them.'
    }
} elseif ((Get-PolicySignature $local) -ne $record.signature -or (Get-PolicySignature $effective) -ne $record.signature) {
    throw 'Windows policy changed outside SecureWork. Ask IT to review before continuing.'
}
if ($Mode -eq 'Inspect') {
    if ($request.catalog.Count -gt 100) { throw 'Inventory limit exceeded.' }
    $apps = @()
    foreach ($file in @($request.catalog)) {
        if (-not $file) { continue }
        $item = Get-Item -LiteralPath $file
        if ($item.Extension -ne '.exe' -or $item.FullName -notmatch '^[A-Za-z]:\\Program Files( \(x86\))?\\' -or
            $item.FullName -match '[\[\]*?]' -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Choose local applications installed in protected Program Files directories.'
        }
        for ($dir = $item.Directory; $dir; $dir = $dir.Parent) {
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Link in catalog path.' }
        }
        $digest = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $xml = [xml](Get-AppLockerFileInformation -Path $item.FullName | New-AppLockerPolicy -RuleType Hash -User $fullUser -Xml)
        $hash = $xml.SelectSingleNode('//FileHash[@Type="SHA256"]')
        if (-not $hash -or $digest -ne (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash) {
            throw 'Application changed or has no AppLocker hash.'
        }
        $apps += @{path=$item.FullName; digest=$digest; auth=($hash.Data -replace '^0x','').ToLowerInvariant(); length=$item.Length}
    }
    @{sid=$sid;apps=@($apps)} | ConvertTo-Json -Compress -Depth 5 | Set-Content -LiteralPath "$InputFile.out" -Encoding UTF8
    return
}

function Set-EdgeLists([string[]]$sites, [bool]$on) {
    foreach ($list in 'URLBlocklist','URLAllowlist') {
        $path = "$edge\$list"
        $values = if ($list -eq 'URLBlocklist') { @('*') } else { $sites }
        if ($on -and -not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
        if (Test-Path -LiteralPath $path) {
            $entry = Get-Item -LiteralPath $path
            $i = 0
            if ($on) {
                foreach ($value in $values) {
                    $i++
                    New-ItemProperty -LiteralPath $path -Name "$i" -PropertyType String -Value $value -Force | Out-Null
                }
            }
            foreach ($prop in $entry.GetValueNames()) {
                if ($prop -match '^\d+$' -and [int]$prop -gt $i) { Remove-ItemProperty -LiteralPath $path -Name $prop }
            }
            if (-not $on -and -not $entry.GetValueNames().Count -and -not $entry.SubKeyCount) {
                Remove-Item -LiteralPath $path
            }
        }
    }
}
if ($record -and $record.mode -eq 'Enabled') {
    foreach ($list in 'URLBlocklist','URLAllowlist') {
        $entry = Get-Item -LiteralPath "$edge\$list"
        $expected = @($record.sites)
        if ($list -eq 'URLBlocklist') { $expected = @('*') }
        if ($entry.GetValueNames().Count -ne $expected.Count) { throw 'Edge policy changed. Review required.' }
        for ($i=0; $i -lt $expected.Count; $i++) {
            if ($entry.GetValue([string]($i+1)) -ne $expected[$i]) { throw 'Unexpected Edge policy.' }
        }
    }
} elseif ((Test-Path -LiteralPath "$edge\URLBlocklist") -or (Test-Path -LiteralPath "$edge\URLAllowlist")) {
    throw 'Existing Edge policy. Review required.'
}

$backup = Join-Path $root 'previous.xml'
if ($Mode -eq 'Restore') {
    if (-not $record) { throw 'No managed policy to restore.' }
    Set-AppLockerPolicy -XmlPolicy $backup
    if ($record.mode -eq 'Enabled') { Set-EdgeLists @() $false }
    Remove-Item -LiteralPath $state
    return
}
$plan = $request.plan
if ($plan.sid -ne $sid) { throw 'Target SID changed.' }
$enforce = $Mode -eq 'Enforce'
if ($enforce -and (-not $record -or $record.person -ne $plan.person)) { throw 'Audit this staff mapping before enforcement.' }
if (-not $enforce -and $record.mode -eq 'Enabled') { throw 'Roll back before switching back to audit.' }
if ($enforce -ne ($plan.mode -eq 'Enabled')) { throw 'Enforcement mode mismatch.' }
New-Item -ItemType Directory -Path $root -Force | Out-Null
if (-not $record) { $local.Save($backup) }
$policy = [xml]$plan.xml
$next = Join-Path $root 'candidate.xml'
$policy.Save($next)
function Assert-Decision($file, $userName, $expected) {
    $result = @(Test-AppLockerPolicy -XmlPolicy $next -Path $file -User $userName)
    if ($result.Count -ne 1 -or [string]$result[0].PolicyDecision -ne $expected) {
        throw "Unexpected policy result for $file and $userName. No policy written."
    }
}
Assert-Decision "$env:WINDIR\explorer.exe" $fullUser 'Allowed'
Assert-Decision "$env:WINDIR\System32\cmd.exe" $fullUser 'Denied'
Assert-Decision "$env:WINDIR\System32\cmd.exe" $me.Name 'Allowed'
foreach ($file in $plan.paths) { Assert-Decision $file $fullUser 'Allowed' }
$last = Join-Path $root 'rollback.xml'
$local.Save($last)
try {
    Set-AppLockerPolicy -XmlPolicy $next
    $written = [xml](Get-AppLockerPolicy -Local -Xml)
    $signature = Get-PolicySignature $written
    if ((Get-PolicySignature ([xml](Get-AppLockerPolicy -Effective -Xml))) -ne $signature) {
        throw 'Local and effective AppLocker policies differ.'
    }
    if ($enforce) {
        Set-EdgeLists @($plan.sites) $true
        if ((Get-Item -LiteralPath "$edge\URLBlocklist").GetValue('1') -ne '*') {
            throw 'Edge block list verification failed.'
        }
        $allowed = Get-Item -LiteralPath "$edge\URLAllowlist"
        if ($allowed.GetValueNames().Count -ne @($plan.sites).Count) { throw 'Edge allow list verification failed.' }
        for ($i=0; $i -lt @($plan.sites).Count; $i++) {
            if ($allowed.GetValue([string]($i+1)) -ne $plan.sites[$i]) { throw 'Unexpected Edge allowance.' }
        }
    }
    @{sid=$sid;signature=$signature;mode=$plan.mode;sites=@($plan.sites);person=$plan.person} |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$state.tmp" -Encoding UTF8
    Move-Item -LiteralPath "$state.tmp" -Destination $state -Force
} catch {
    Set-AppLockerPolicy -XmlPolicy $last
    if ($enforce) {
        if ($record.mode -eq 'Enabled') { Set-EdgeLists @($record.sites) $true }
        else { Set-EdgeLists @() $false }
    }
    throw
}
