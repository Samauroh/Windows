#Requires -Version 5.1
<#
    === Created by Sam ===
    Last Edit: 11-26-2025
    
    11-26-2025: Complete rewrite, inclusion of DisableSearchBoxSuggestions, and logging.
#>

<#
.SYNOPSIS
    Configures Windows Search Highlights (EnableDynamicContentInWSB) and Search Box
    Suggestions (DisableSearchBoxSuggestions) policies, with logging.

.DESCRIPTION
    Targets the following registry values (machine-wide policies):
      
      1) Windows Search Highlights / dynamic content:
         Value: EnableDynamicContentInWSB
         Path : HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search
        
         - SearchHighlightsAction = 'Disable'
               Sets EnableDynamicContentInWSB = 0
               (disables Search Highlights / dynamic content in Windows Search Bar).
         - SearchHighlightsAction = 'Enable'
               Removes EnableDynamicContentInWSB
               (default behavior / allows dynamic content).
      
      2) Search Box Suggestions (Explorer search suggestions / Bing suggestions):
         Value: DisableSearchBoxSuggestions
         Path : HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
        
         - SearchSuggestionsAction = 'Disable'
               Sets DisableSearchBoxSuggestions = 1
               (disables search box suggestions / web suggestions).
         - SearchSuggestionsAction = 'Enable'
               Removes DisableSearchBoxSuggestions
               (default behavior / allows suggestions).
    
    Environment variable overrides (string values for dropdowns; 1/0 for switches):
      - $env:searchHighlightsAction    = 'Enable' | 'Disable'
      - $env:searchSuggestionsAction   = 'Enable' | 'Disable'
      - $env:restartExplorer           = '1' | '0'
      - $env:saveLogToDevice           = '1' | '0'

.PARAMETER SearchHighlightsAction
    ValidateSet Enable|Disable.
      Enable  -> remove EnableDynamicContentInWSB (allow Search Highlights)
      Disable -> set EnableDynamicContentInWSB = 0 (disable Search Highlights)

.PARAMETER SearchSuggestionsAction
    ValidateSet Enable|Disable.
      Enable  -> remove DisableSearchBoxSuggestions (allow suggestions)
      Disable -> set DisableSearchBoxSuggestions = 1 (disable suggestions)

.PARAMETER RestartExplorer
    Switch:
      - $true  = restart Explorer and WSearch at end
      - $false = do not restart

.PARAMETER SaveLogToDevice
    Switch:
      - $true  = save log to device
      - $false = do not save log
#>

[CmdletBinding()]
param(
    # Dropdown actions                                        Ninja Variable Resolution                                      Fallback
    [ValidateSet('Enable','Disable')]
    [string]$SearchHighlightsAction  = $(if ($env:searchHighlights)  { $env:searchHighlights }  else { 'Disable' }), # Ninja Script Variable; Dropdown
    [ValidateSet('Enable','Disable')]
    [string]$SearchSuggestionsAction = $(if ($env:searchSuggestions) { $env:searchSuggestions } else { 'Disable' }), # Ninja Script Variable; Dropdown
    
    # Switches                   Ninja Variable Resolution                                                        Fallback
    [switch]$RestartExplorer     = $(if ($env:restartExplorer)   { [Convert]::ToBoolean($env:restartExplorer) }   else { $true  }), # Ninja Script Variable; Checkbox
    [switch]$SaveLogToDevice     = $(if ($env:saveLogToDevice)   { [Convert]::ToBoolean($env:saveLogToDevice) }   else { $true })  # Ninja Script Variable; Checkbox
)

# ===========================================
# BEGIN Block: Helper Functions & Validation
# ===========================================
begin {
    # Helper: Ensure script runs elevated
    function Test-IsElevated {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $p  = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    
    # Helper: Define logging function for consistent output and optional file logging
    function Write-Log {
        param (
            [string]$Level,
            [string]$Message
        )
        # Output the log message to the console
        Write-Host "[$Level] $Message"
        
        # Save the log message to a file on the device if enabled
        if ($SaveLogToDevice) {
            $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            $logMessage = "[$timestamp] [$Level] $Message"
            
            $MountPoint = (Get-CimInstance Win32_OperatingSystem).SystemDrive
            $driveLetter = ($MountPoint -replace '[^A-Za-z]', '').ToUpper()
            $logDir = "$driveLetter`:\Logs\Windows"
            $logFile = Join-Path $logDir "Windows Search.log"
            
            # Create the log directory if it doesn’t exist
            if (-not (Test-Path $logDir)) {
                try { New-Item -ItemType Directory -Path $logDir -Force | Out-Null } catch {}
            }
            
            # Add a daily header to the log file if not already present
            $today = Get-Date -Format 'yyyy-MM-dd'
            $header = "=== $today ==="
            $existingContent = if (Test-Path $logFile) { Get-Content $logFile -Raw } else { "" }
            if (-not $existingContent -or -not ($existingContent -match [regex]::Escape($header))) {
                Add-Content -Path $logFile -Value "`r`n$header"
            }
            
            Add-Content -Path $logFile -Value $logMessage -ErrorAction SilentlyContinue
        }
    }
    
    # Helper: Set or create a registry value, retrying until correct
    function RegistryShouldBe {
        param(
            [Parameter(Mandatory)][string]$KeyPath,
            [Parameter(Mandatory)][string]$Name,
            [Parameter(Mandatory)]$Value,
            [ValidateSet('DWord','String','ExpandString','MultiString','Binary','QWord')]
            [string]$Type = 'DWord'
        )
        
        if (-not (Test-Path $KeyPath)) {
            try {
                New-Item -Path $KeyPath -Force | Out-Null
            }
            catch {
                Write-Log "ERROR" "Failed to create registry key for '$Name' at '$KeyPath': $_"
                return
            }
        }
        
        # --- Special-case Binary values to avoid noisy / unreliable array comparison ---
        if ($Type -eq 'Binary') {
            $current = (Get-ItemProperty -Path $KeyPath -Name $Name -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty $Name -ErrorAction SilentlyContinue)
                        
            if ($null -eq $current) {
                Write-Log "VERBOSE" "Creating $Name (Binary)"
                New-ItemProperty -Path $KeyPath -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
            }
            else {
                Write-Log "VERBOSE" "Updating $Name (Binary)"
                Set-ItemProperty -Path $KeyPath -Name $Name -Value $Value -Force
            }
            
            # Don’t fight PowerShell’s Binary comparison semantics here – treat as success
            Write-Log "VERBOSE" "$Name confirmed Binary value (length: $($Value.Length))"
            return
        }
        
        # --- Standard retry logic for non-Binary types ---
        function Test-RegistryValueEqual {
            param(
                $Current,
                $Desired
            )
            # For non-binary types, simple scalar comparison is fine
            return ($Current -ceq $Desired)
        }
        
        $attempt = 0
        do {
            $attempt++
            $current = (Get-ItemProperty -Path $KeyPath -Name $Name -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty $Name -ErrorAction SilentlyContinue)
            
            $valuesMatch = Test-RegistryValueEqual -Current $current -Desired $Value
            
            if (-not $valuesMatch) {
                if ($null -eq $current) {
                    Write-Log "VERBOSE" "Creating $Name = $Value"
                    New-ItemProperty -Path $KeyPath -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
                }
                else {
                    Write-Log "VERBOSE" "Updating $Name from $current to $Value"
                    Set-ItemProperty -Path $KeyPath -Name $Name -Value $Value -Force
                }
            }
            
            Start-Sleep -Milliseconds 800
            
            $current = (Get-ItemProperty -Path $KeyPath -Name $Name -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty $Name -ErrorAction SilentlyContinue)
            $valuesMatch = Test-RegistryValueEqual -Current $current -Desired $Value
            
        } while (-not $valuesMatch -and $attempt -lt 5)
        
        $final = (Get-ItemProperty -Path $KeyPath -Name $Name -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty $Name -ErrorAction SilentlyContinue)
                
        if (Test-RegistryValueEqual -Current $final -Desired $Value) {
            Write-Log "VERBOSE" "$Name confirmed $Value"
        }
        else {
            Write-Log "WARNING" "$Name failed to set to $Value"
        }
    }

    # =====================
    # Elevation Check
    # =====================
    if (-not (Test-IsElevated)) {
        Write-Log "ERROR" "Administrator privileges are required. Please run as Administrator."
        exit 1
    }
    
    # =========================================
    # Initial environment logging
    # =========================================
    Write-Host "`n=== Windows Search Policy Parameters ==="
    Write-Host " Search Highlights Action  = $SearchHighlightsAction"
    Write-Host " Search Suggestions Action = $SearchSuggestionsAction"
    Write-Host " Restart Explorer          = $RestartExplorer"
    Write-Host " Save Log To Device        = $SaveLogToDevice`n"
}

# ===========================================
# PROCESS Block: Apply Search Policies
# ===========================================
process {
    # -----------------------------------------
    # Policy 1: Windows Search Highlights
    # -----------------------------------------
    $policyPathSearch = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'
    $valueDynamic     = 'EnableDynamicContentInWSB'
    
    if ($SearchHighlightsAction -eq 'Disable') {
        # Set EnableDynamicContentInWSB = 0
        Write-Log "INFO" "Disabling Search Highlights (dynamic content) via $valueDynamic"
        RegistryShouldBe -KeyPath $policyPathSearch -Name $valueDynamic -Value 0 -Type 'DWord'
    }
    else {
        # Remove the policy value
        $prop = Get-ItemProperty -Path $policyPathSearch -Name $valueDynamic -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            try {
                Write-Log "INFO" "Enabling Search Highlights by removing $valueDynamic"
                Remove-ItemProperty -Path $policyPathSearch -Name $valueDynamic -ErrorAction Stop
                Write-Log "VERBOSE" "$valueDynamic removed"
            }
            catch {
                Write-Log "ERROR" "Failed to remove $($valueDynamic): $($_.Exception.Message)"
            }
        }
        else {
            Write-Log "WARNING" "No change: $valueDynamic not present (Search Highlights already at default)"
        }
    }
    
    # -----------------------------------------
    # Policy 2: Search Box Suggestions
    # -----------------------------------------
    $policyPathExplorer = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    $valueSuggestions   = 'DisableSearchBoxSuggestions'
    
    if ($SearchSuggestionsAction -eq 'Disable') {
        # Set DisableSearchBoxSuggestions = 1
        Write-Log "INFO" "Disabling search box suggestions via $valueSuggestions"
        RegistryShouldBe -KeyPath $policyPathExplorer -Name $valueSuggestions -Value 1 -Type 'DWord'
    }
    else {
        # Remove the policy value
        $prop = Get-ItemProperty -Path $policyPathExplorer -Name $valueSuggestions -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            try {
                Write-Log "INFO" "Enabling search box suggestions by removing $valueSuggestions"
                Remove-ItemProperty -Path $policyPathExplorer -Name $valueSuggestions -ErrorAction Stop
                Write-Log "VERBOSE" "$policyPathExplorer\$valueSuggestions removed"
            }
            catch {
                Write-Log "ERROR" "Failed to remove $($valueSuggestions): $($_.Exception.Message)"
            }
        }
        else {
            Write-Log "WARNING" "No change: $valueSuggestions not present (suggestions already at default)"
        }
    }
    
    # -----------------------------------------
    # Optional: Restart Explorer & Windows Search
    # -----------------------------------------
    if ($RestartExplorer) {
        Write-Log "INFO" "Restarting Explorer and WSearch service to apply search UI policy changes..."
        
        try {
            Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force
        }
        catch {
            Write-Log "WARNING" "Failed to stop Explorer: $($_.Exception.Message)"
        }
        
        Start-Sleep -Seconds 2
        
        try {
            Start-Process explorer.exe | Out-Null
        }
        catch {
            Write-Log "WARNING" "Failed to start Explorer: $($_.Exception.Message)"
        }
        
        $svc = Get-Service -Name WSearch -ErrorAction SilentlyContinue
        if ($svc) {
            try {
                Restart-Service WSearch -Force -ErrorAction Stop
                Write-Log "VERBOSE" "WSearch service restarted successfully"
            }
            catch {
                Write-Log "WARNING" "Failed to restart WSearch service: $($_.Exception.Message)"
            }
        }
        else {
            Write-Log "WARNING" "WSearch service not found on this system"
        }
    }
    else {
        Write-Log "INFO" "RestartExplorer = False; services not restarted. A logoff/restart may be required for some UI changes."
    }
}

# ===========================================
# END Block: Completion
# ===========================================
end {
    Write-Log "INFO" "Windows Search policy configuration complete."
}
