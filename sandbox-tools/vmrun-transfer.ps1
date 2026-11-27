# Automated host -> guest -> Frida capture -> text results to host.
# Does not enable shared folders/networking and does not copy the sample back.
param([string]$SamplePath, [string]$OriginalName, [string]$RunId)
$ErrorActionPreference = 'Stop'
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$vmx = 'C:\Users\sunny\vm\Windows 11 x64.vmx'
$credentialFile = Join-Path $env:USERPROFILE 'vmrun-credentials.xml'
$guestFolder = 'C:\Users\yashwanth\Documents\folder'
$guestCaptureFolder = 'C:\Users\yashwanth\Documents\frida-selected-capture'
$guestPython = 'C:\Users\yashwanth\AppData\Local\Programs\Python\Python313\python.exe'
$captureScript = Join-Path $PSScriptRoot 'capture_selected_exe.py'
$outputFolder = Join-Path $PSScriptRoot 'Extracted'
$recordFolder = Join-Path $env:USERPROFILE 'vmrun-transfer-records'

foreach ($path in @($vmrun,$vmx,$credentialFile,$captureScript)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Required file not found: $path" }
}
$stored = Import-Clixml -LiteralPath $credentialFile
if ($stored.GuestCredential -isnot [System.Management.Automation.PSCredential] -or $stored.VmPassword -isnot [System.Security.SecureString]) {
    throw 'Credential file format is invalid; recreate vmrun-credentials.xml using the secure setup steps.'
}
$guestUser = $stored.GuestCredential.UserName
function ConvertTo-TemporaryPlainText([Security.SecureString]$Value) {
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}
$vmPassword = ConvertTo-TemporaryPlainText $stored.VmPassword
$guestPassword = ConvertTo-TemporaryPlainText $stored.GuestCredential.Password

function Invoke-VMRun([string[]]$CommandArgs) {
    # vmrun requires transient plaintext arguments; they are never written to disk by this script.
    $vmArgs = @('-T','ws','-vp',$vmPassword,'-gu',$guestUser,'-gp',$guestPassword) + $CommandArgs
    $result = & $vmrun @vmArgs 2>&1
    $code = $LASTEXITCODE
    if ($result) { $result | ForEach-Object { Write-Host $_ } }
    if ($code -ne 0) { throw "vmrun failed (exit $code): $($result -join ' ')" }
    return $result
}

function Ensure-GuestDirectory([string]$Path) {
    $check = @('-T','ws','-vp',$vmPassword,'-gu',$guestUser,'-gp',$guestPassword,'directoryExistsInGuest',$vmx,$Path)
    $output = & $vmrun @check 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0 -and ($output -join ' ') -match 'exists') { return }
    $create = @('-T','ws','-vp',$vmPassword,'-gu',$guestUser,'-gp',$guestPassword,'createDirectoryInGuest',$vmx,$Path)
    $output = & $vmrun @create 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0 -and ($output -join ' ') -notmatch 'already exists|file exists') {
        throw "Could not create guest folder '$Path': $($output -join ' ')"
    }
}

try {
    $toolsOutput = & $vmrun -T ws -vp $vmPassword checkToolsState $vmx 2>&1
    $toolsCode = $LASTEXITCODE
    if ($toolsOutput) { $toolsOutput | ForEach-Object { Write-Host $_ } }
    if ($toolsCode -ne 0 -or ($toolsOutput -join ' ') -notmatch 'running') {
        throw 'VMware Tools is not running. Start the VM and sign in before starting analysis.'
    }

    if ([string]::IsNullOrWhiteSpace($SamplePath)) {
        Add-Type -AssemblyName System.Windows.Forms
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Title = 'Select an executable to analyze in the isolated guest'
        $dialog.Filter = 'Windows executables (*.exe)|*.exe'
        $dialog.Multiselect = $false
        if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { Write-Host 'Cancelled; no file was transferred or run.'; return }
        $hostExe = $dialog.FileName
    } else {
        $hostExe = (Resolve-Path -LiteralPath $SamplePath).Path
        if (-not (Test-Path -LiteralPath $hostExe -PathType Leaf)) { throw "Sample file not found: $SamplePath" }
    }
    if ([string]::IsNullOrWhiteSpace($RunId)) { $RunId = Get-Date -Format 'yyyyMMdd-HHmmssfff' }
    if ($RunId -notmatch '^[A-Za-z0-9_-]{1,80}$') { throw 'RunId contains unsupported characters.' }
    if ([string]::IsNullOrWhiteSpace($OriginalName)) { $OriginalName = [IO.Path]::GetFileName($hostExe) }
    $originalName = [IO.Path]::GetFileName($OriginalName)
    if ([IO.Path]::GetExtension($originalName) -ine '.exe') { throw 'Only .exe samples can be sent to the dynamic sandbox.' }
    $safeStem = [IO.Path]::GetFileNameWithoutExtension($originalName) -replace '[^A-Za-z0-9_.-]','_'
    $guestExe = Join-Path $guestFolder "$RunId`__$originalName"
    $guestCaptureScript = Join-Path $guestFolder "capture_selected_exe__$runId.py"
    $guestSequence = Join-Path $guestCaptureFolder "${safeStem}__${runId}_api_sequence.txt"
    $guestRawLog = Join-Path $guestCaptureFolder "${safeStem}__${runId}_frida_trace.log"
    $hostSequence = Join-Path $outputFolder "${safeStem}__${runId}_api_sequence.txt"
    $hostRawLog = Join-Path $outputFolder "${safeStem}__${runId}_frida_trace.log"

    Ensure-GuestDirectory $guestFolder
    Ensure-GuestDirectory $guestCaptureFolder
    Invoke-VMRun @('CopyFileFromHostToGuest',$vmx,$hostExe,$guestExe)
    Invoke-VMRun @('CopyFileFromHostToGuest',$vmx,$captureScript,$guestCaptureScript)
    Write-Host "Transferred sample to guest: $guestExe"
    Write-Host 'Starting Frida capture in the guest (maximum trace time: 60 seconds)...' -ForegroundColor Cyan
    Invoke-VMRun @('runProgramInGuest',$vmx,'-interactive',$guestPython,$guestCaptureScript,$guestExe,$runId)

    New-Item -ItemType Directory -Path $outputFolder -Force | Out-Null
    Invoke-VMRun @('CopyFileFromGuestToHost',$vmx,$guestSequence,$hostSequence)
    Invoke-VMRun @('CopyFileFromGuestToHost',$vmx,$guestRawLog,$hostRawLog)
    New-Item -ItemType Directory -Path $recordFolder -Force | Out-Null
    [pscustomobject]@{ RunId=$runId; HostSample=$hostExe; GuestSample=$guestExe; HostSequence=$hostSequence } |
        Export-Csv -LiteralPath (Join-Path $recordFolder 'analysis-runs.csv') -NoTypeInformation -Append
    Write-Host "`nAPI sequence saved to: $hostSequence" -ForegroundColor Green
    Write-Host "Raw trace log, if present: $hostRawLog"
    Write-Host 'Review the guest output before using it; the sample was not copied back.' -ForegroundColor Yellow
} finally {
    Remove-Variable vmPassword,guestPassword,stored -ErrorAction SilentlyContinue
}
