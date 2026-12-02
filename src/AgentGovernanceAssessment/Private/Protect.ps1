function Protect-AgafData {
    <#
    .SYNOPSIS
        Encrypts a JSON string into the envelope the report and the page can open.
    .DESCRIPTION
        Same format as the browser (Web Crypto): key = PBKDF2-SHA256 (310,000 iterations, 16-byte salt),
        cipher = AES-256-GCM (12-byte nonce), ct = ciphertext followed by the 16-byte tag, all base64.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Json,
        [Parameter(Mandatory)][securestring]$Passphrase
    )
    $plainPass = [System.Net.NetworkCredential]::new('', $Passphrase).Password
    if ($plainPass.Length -lt 12) { throw 'The passphrase must have at least 12 characters.' }
    $salt = [byte[]]::new(16); $iv = [byte[]]::new(12)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($salt)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($iv)
    $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($plainPass, $salt, 310000, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $plainPass = $null
    try {
        $key = $kdf.GetBytes(32)
        $aes = try { [System.Security.Cryptography.AesGcm]::new($key, 16) } catch { [System.Security.Cryptography.AesGcm]::new($key) }
        try {
            $pt = [System.Text.Encoding]::UTF8.GetBytes($Json)
            $ct = [byte[]]::new($pt.Length); $tag = [byte[]]::new(16)
            $aes.Encrypt($iv, $pt, $ct, $tag)
            [ordered]@{
                v         = 1
                alg       = 'AES-GCM-256/PBKDF2-SHA256'
                iter      = 310000
                salt      = [Convert]::ToBase64String($salt)
                iv        = [Convert]::ToBase64String($iv)
                ct        = [Convert]::ToBase64String([byte[]]($ct + $tag))
                protected = $true
            } | ConvertTo-Json -Compress
        }
        finally { $aes.Dispose(); [Array]::Clear($key, 0, $key.Length) }
    }
    finally { $kdf.Dispose() }
}

function Read-AgafPassphrase {
    # Asks twice for a passphrase of at least 12 characters.
    for ($i = 0; $i -lt 3; $i++) {
        $a = Read-Host -AsSecureString 'Passphrase to protect the report (12 characters or more)'
        $b = Read-Host -AsSecureString 'Confirm the passphrase'
        $pa = [System.Net.NetworkCredential]::new('', $a).Password
        $pb = [System.Net.NetworkCredential]::new('', $b).Password
        if ($pa.Length -lt 12) { Write-Warning 'At least 12 characters.'; continue }
        if ($pa -ne $pb) { Write-Warning 'The two passphrases differ.'; continue }
        return $a
    }
    throw 'No valid passphrase entered.'
}
