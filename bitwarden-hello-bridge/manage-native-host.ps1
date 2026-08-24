[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Install', 'Uninstall', 'Status')]
    [string]$Action = 'Status',

    [Parameter(Position = 1)]
    [ValidateSet('Chrome', 'Edge', 'Brave', 'Firefox')]
    [string]$Browser = 'Chrome',

    [string]$Executable
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Executable)) {
    $Executable = Join-Path $PSScriptRoot 'target\release\bitwarden-hello-bridge.exe'
}
$hostName = 'com.8bit.bitwarden'
$registryKeys = @{
    Chrome  = "HKCU:\SOFTWARE\Google\Chrome\NativeMessagingHosts\$hostName"
    Edge    = "HKCU:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\$hostName"
    Brave   = "HKCU:\SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts\$hostName"
    Firefox = "HKCU:\SOFTWARE\Mozilla\NativeMessagingHosts\$hostName"
}

$registryKey = $registryKeys[$Browser]
$installDirectory = Join-Path $env:LOCALAPPDATA 'BitwardenHelloBridge'
$installedExecutable = Join-Path $installDirectory 'bitwarden-hello-bridge.exe'
$bridgeManifest = Join-Path $installDirectory "$($Browser.ToLowerInvariant()).json"
$stateFile = Join-Path $installDirectory "$($Browser.ToLowerInvariant()).state.json"

function Get-DefaultRegistryValue([string]$LiteralRegistryPath) {
    if (-not (Test-Path -LiteralPath $LiteralRegistryPath)) {
        return $null
    }
    return (Get-Item -LiteralPath $LiteralRegistryPath).GetValue('')
}

function Write-JsonFile([string]$LiteralPath, [object]$Value) {
    $json = $Value | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($LiteralPath, $json, [System.Text.UTF8Encoding]::new($false))
}

switch ($Action) {
    'Status' {
        [pscustomobject]@{
            Browser                  = $Browser
            RegistryKey              = $registryKey
            CurrentManifest          = Get-DefaultRegistryValue $registryKey
            BridgeManifest           = $bridgeManifest
            BridgeManifestExists     = Test-Path -LiteralPath $bridgeManifest
            InstalledExecutable      = $installedExecutable
            InstalledExecutableExists = Test-Path -LiteralPath $installedExecutable
            RestoreStateExists       = Test-Path -LiteralPath $stateFile
        } | Format-List
    }

    'Install' {
        $resolvedExecutable = (Resolve-Path -LiteralPath $Executable).Path
        New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null

        if (Test-Path -LiteralPath $stateFile) {
            $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
            $sourceManifest = $state.OriginalManifest
        }
        else {
            $sourceManifest = Get-DefaultRegistryValue $registryKey
            if ([string]::IsNullOrWhiteSpace($sourceManifest)) {
                throw "No existing Bitwarden native-host registration was found for $Browser. Enable browser integration once in the official desktop app first."
            }
            if (-not (Test-Path -LiteralPath $sourceManifest)) {
                throw "The registered Bitwarden manifest does not exist: $sourceManifest"
            }
            $state = [pscustomobject]@{
                Browser          = $Browser
                RegistryKey      = $registryKey
                OriginalManifest = $sourceManifest
            }
            Write-JsonFile $stateFile $state
        }

        if (-not (Test-Path -LiteralPath $sourceManifest)) {
            throw "The original Bitwarden manifest does not exist: $sourceManifest"
        }

        $manifest = Get-Content -LiteralPath $sourceManifest -Raw | ConvertFrom-Json
        if ($manifest.name -ne $hostName) {
            throw "Unexpected native-host name in $sourceManifest"
        }

        Copy-Item -LiteralPath $resolvedExecutable -Destination $installedExecutable -Force
        $manifest.path = $installedExecutable
        $manifest.description = 'Lightweight Bitwarden Windows Hello bridge'
        Write-JsonFile $bridgeManifest $manifest

        New-Item -Path $registryKey -Force | Out-Null
        Set-Item -LiteralPath $registryKey -Value $bridgeManifest

        Write-Output "Installed the bridge for $Browser. Fully restart the browser before testing."
        Write-Output "Original manifest retained for uninstall: $sourceManifest"
    }

    'Uninstall' {
        if (-not (Test-Path -LiteralPath $stateFile)) {
            throw "No restore state exists for $Browser; refusing to guess the previous registry value."
        }

        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        if ($state.RegistryKey -ne $registryKey) {
            throw "Restore-state registry key does not match the requested browser."
        }

        New-Item -Path $registryKey -Force | Out-Null
        Set-Item -LiteralPath $registryKey -Value $state.OriginalManifest

        if (Test-Path -LiteralPath $bridgeManifest) {
            Remove-Item -LiteralPath $bridgeManifest -Force
        }
        Remove-Item -LiteralPath $stateFile -Force

        Write-Output "Restored the official Bitwarden native host for $Browser."
        Write-Output 'The shared bridge executable was retained because another browser may still use it.'
    }
}
