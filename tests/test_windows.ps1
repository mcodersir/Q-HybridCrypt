param([string]$Qhc = "./build/qhc.exe")
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$exe = (Resolve-Path -LiteralPath $Qhc).Path
$dir = Join-Path ([System.IO.Path]::GetTempPath()) ("qhc آزمون " + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
function Invoke-Qhc {
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "qhc exited with $LASTEXITCODE" }
}
Push-Location -LiteralPath $dir
try {
    [System.IO.File]::WriteAllBytes((Join-Path $dir 'ورودی.bin'), [byte[]](9, 0, 7, 255))
    [System.IO.File]::WriteAllBytes((Join-Path $dir 'زمینه.bin'), [byte[]](1, 0, 253))
    Invoke-Qhc hybrid-keygen 'خصوصی.xsk' 'عمومی.xpk'
    $acl = Get-Acl -LiteralPath 'خصوصی.xsk'
    if (!$acl.AreAccessRulesProtected) { throw 'Private key inherits permissions from the folder' }
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sids = @($acl.Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    })
    if ($user -notin $sids -or 'S-1-5-18' -notin $sids -or
        @($sids | Where-Object { $_ -notin @($user, 'S-1-5-18') }).Count -ne 0) {
        throw 'Unexpected Windows access list on private key'
    }
    Invoke-Qhc hybrid-encrypt 'عمومی.xpk' 'ورودی.bin' 'نتیجه.qhc' 'زمینه.bin'
    Invoke-Qhc hybrid-decrypt 'خصوصی.xsk' 'نتیجه.qhc' 'خروجی.bin' 'زمینه.bin'
    $hash = (Get-FileHash -LiteralPath 'ورودی.bin').Hash
    if ($hash -ne (Get-FileHash -LiteralPath 'خروجی.bin').Hash) { throw 'Contents differ' }
    & $exe hybrid-decrypt 'خصوصی.xsk' 'نتیجه.qhc' 'نامعتبر.bin'
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath 'نامعتبر.bin')) {
        throw 'Authentication failure published a file'
    }
    & $exe hybrid-decrypt 'خصوصی.xsk' 'نتیجه.qhc' 'خروجی.bin' 'زمینه.bin'
    if ($LASTEXITCODE -eq 0 -or $hash -ne (Get-FileHash -LiteralPath 'خروجی.bin').Hash) {
        throw 'Existing file was overwritten'
    }
    Invoke-Qhc --version
    Write-Output 'Portable native Windows test passed: Persian paths, ACL, AAD and safe output.'
}
finally {
    Pop-Location
    Remove-Item -LiteralPath $dir -Recurse -Force
}
