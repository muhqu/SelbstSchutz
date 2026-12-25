# SelbstSchutz – wird vom Tool als SYSTEM über eine kurzlebige geplante Aufgabe gestartet.
# Die MDM-WMI-Bridge (root\cimv2\mdm\dmmap) akzeptiert Änderungen nur vom Konto SYSTEM.
# Diese Datei wird bei jedem Lauf neu nach "C:\Program Files\SelbstSchutz" geschrieben;
# dort dürfen nur Administratoren schreiben.
# Ausgaben sind immer englisch; die App zeigt ihre eigene, lokalisierte Meldung an.
param(
    [ValidateSet('Apply', 'Remove')]
    [string]$Action = 'Apply'
)

$ErrorActionPreference = 'Stop'
$base       = Split-Path -Parent $MyInvocation.MyCommand.Path
$resultFile = Join-Path $base 'result.txt'
$logFile    = Join-Path $base 'last-run.log'
$staging    = Join-Path $base 'staging'

$ns     = 'root\cimv2\mdm\dmmap'
$group  = 'SelbstSchutz'
$parent = "./Vendor/MSFT/AppLocker/ApplicationLaunchRestrictions/$group"

$collections = @(
    @{ Class = 'MDM_AppLocker_ApplicationLaunchRestrictions01_EXE03';       Id = 'EXE';       File = 'exe.xml' },
    @{ Class = 'MDM_AppLocker_MSI03';                                       Id = 'MSI';       File = 'msi.xml' },
    @{ Class = 'MDM_AppLocker_Script03';                                    Id = 'Script';    File = 'script.xml' },
    @{ Class = 'MDM_AppLocker_ApplicationLaunchRestrictions01_StoreApps03'; Id = 'StoreApps'; File = 'appx.xml' }
)

Start-Transcript -Path $logFile -Force | Out-Null
try {
    Write-Output "Action: $Action, account: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    # Alte Regeln dieser Gruppe entfernen (andere Gruppen bleiben unberührt).
    foreach ($c in $collections) {
        $existing = Get-CimInstance -Namespace $ns -ClassName $c.Class `
            -Filter "ParentID='$parent' and InstanceID='$($c.Id)'" -ErrorAction SilentlyContinue
        if ($existing) {
            $existing | Remove-CimInstance
            Write-Output "Removed: $($c.Id)"
        }
    }

    if ($Action -eq 'Apply') {
        foreach ($c in $collections) {
            $path = Join-Path $staging $c.File
            if (-not (Test-Path $path)) { throw "File missing: $path" }
            $xml = Get-Content -Raw -Encoding UTF8 -Path $path
            # Die Bridge erwartet das RuleCollection-XML HTML-kodiert.
            $encoded = [System.Net.WebUtility]::HtmlEncode($xml)
            New-CimInstance -Namespace $ns -ClassName $c.Class -Property @{
                ParentID   = $parent
                InstanceID = $c.Id
                Policy     = $encoded
            } | Out-Null
            Write-Output "Applied: $($c.Id)"
        }

        # Protokolle vergrößern (Standard: 1 MB, Ringpuffer). AppLocker protokolliert auch
        # erlaubte Starts; sonst wären blockierte nach wenigen Tagen überschrieben.
        # Ein Fehler hier darf das Anwenden der Regeln nicht scheitern lassen.
        foreach ($log in 'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script') {
            try {
                if ((Get-WinEvent -ListLog $log).MaximumSizeInBytes -lt 16MB) {
                    & wevtutil.exe sl $log "/ms:$(16MB)"
                    Write-Output "Log enlarged: $log (code $LASTEXITCODE)"
                }
                # Immer ausgeben, denn last-run.log wird bei jedem Lauf überschrieben.
                Write-Output "Log size: $((Get-WinEvent -ListLog $log).MaximumSizeInBytes / 1MB) MB, $log"
            }
            catch { Write-Output "Log size not changed: $($_.Exception.Message)" }
        }

        # Der Dienst "Anwendungsidentität" setzt die Regeln durch.
        & sc.exe config AppIDSvc start= auto | Out-Null
        Start-Service -Name AppIDSvc -ErrorAction SilentlyContinue
        Write-Output "AppIDSvc: $((Get-Service AppIDSvc).Status)"
    }

    Set-Content -Path $resultFile -Value 'OK' -Encoding UTF8
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    Set-Content -Path $resultFile -Value ("ERROR: " + $_.Exception.Message) -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}
