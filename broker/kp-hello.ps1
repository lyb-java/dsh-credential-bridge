param(
  [string]$Mode = "check",
  [string]$Reason = "Unlock kp-broker vault"
)
# Windows Hello prompt via WinRT UserConsentVerifier (ASCII only; reason passed in).
$ErrorActionPreference = "Stop"
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]
} catch {
  Write-Output "Unavailable"
  exit 0
}
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await($op, $type) {
  try {
    $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))
    if (-not $task.Wait(20000)) { return $null }
    return $task.Result
  } catch { return $null }
}
$avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
if ($Mode -eq "check") {
  if ($null -eq $avail) { Write-Output "Unavailable" } else { Write-Output "$avail" }
  exit 0
}
if ("$avail" -ne "Available") {
  Write-Output "Unavailable"
  exit 0
}
$result = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($Reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
if ($null -eq $result) { Write-Output "Unavailable" } else { Write-Output "$result" }
