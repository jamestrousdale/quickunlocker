using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

param(
    [Parameter(Mandatory)] [string] $Python,
    [Parameter(Mandatory)] [string] $TestBinary
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$directory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "quickunlocker-https-$([guid]::NewGuid())")
$rootKey = [RSA]::Create(2048)
$serverKey = [RSA]::Create(2048)
$store = [X509Store]::new([StoreName]::Root, [StoreLocation]::LocalMachine)
$root = $null
$certificate = $null
$trusted = $false
try {
    $hash = [HashAlgorithmName]::SHA256
    $padding = [RSASignaturePadding]::Pkcs1
    $now = [DateTimeOffset]::UtcNow
    $rootRequest = [CertificateRequest]::new("CN=$($directory.Name)", $rootKey, $hash, $padding)
    $rootRequest.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $rootRequest.CertificateExtensions.Add([X509KeyUsageExtension]::new([X509KeyUsageFlags]::KeyCertSign, $true))
    $root = $rootRequest.CreateSelfSigned($now.AddMinutes(-5), $now.AddHours(1))

    $request = [CertificateRequest]::new('CN=Quickunlocker loopback fixture', $serverKey, $hash, $padding)
    $names = [SubjectAlternativeNameBuilder]::new()
    $names.AddIpAddress([Net.IPAddress]::Loopback)
    $request.CertificateExtensions.Add($names.Build())
    $purposes = [OidCollection]::new()
    [void] $purposes.Add([Oid]::new('1.3.6.1.5.5.7.3.1')) # TLS server authentication
    $request.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($purposes, $false))
    $certificate = $request.Create($root, $now.AddMinutes(-4), $now.AddMinutes(30), [RandomNumberGenerator]::GetBytes(16))
    $certPath = Join-Path $directory.FullName 'certificate.pem'
    $keyPath = Join-Path $directory.FullName 'key.pem'
    [IO.File]::WriteAllText($certPath, $certificate.ExportCertificatePem())
    [IO.File]::WriteAllText($keyPath, $serverKey.ExportPkcs8PrivateKeyPem())

    # Trust only this run's public root and leave WinHTTP's TLS validation enabled.
    $store.Open([OpenFlags]::ReadWrite)
    $publicRoot = [X509Certificate2]::new($root.RawData)
    try {
        $store.Add($publicRoot)
        $trusted = $true
        & $Python (Join-Path $PSScriptRoot 'https_fixture.py') $TestBinary $certPath $keyPath
        $result = $LASTEXITCODE
    } finally {
        try {
            if ($trusted) { $store.Remove($publicRoot) }
        } finally {
            $publicRoot.Dispose()
        }
    }
} finally {
    $store.Dispose()
    if ($null -ne $certificate) { $certificate.Dispose() }
    if ($null -ne $root) { $root.Dispose() }
    $serverKey.Dispose()
    $rootKey.Dispose()
    Remove-Item -LiteralPath $directory.FullName -Recurse -Force
}
exit $result
