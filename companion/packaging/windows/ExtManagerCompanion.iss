#ifndef MyAppVersion
  #error "MyAppVersion must be defined"
#endif
#ifndef TargetArch
  #define TargetArch "win-x64"
#endif
#ifndef StageDir
  #error "StageDir must be defined"
#endif
#ifndef OutputDir
  #error "OutputDir must be defined"
#endif
#ifndef ExtensionId
  #define ExtensionId "afodnennijlgmgbbjfmcbhhgcpcdjmlk"
#endif
#ifndef ManagerUpdateUrl
  #define ManagerUpdateUrl "https://github.com/danprav04/ext-manager/releases/latest/download/update.xml"
#endif
#ifndef SigningPubkey
  #define SigningPubkey ""
#endif
#ifndef ApiBaseUrl
  #define ApiBaseUrl "https://tools.danprav.me"
#endif
#define CbcmEnrollmentToken GetEnv("EXTMGR_CBCM_TOKEN")

[Setup]
AppId={{7A9B2F40-6C8E-4F1D-9E5A-2D3F8B6A1C01}
AppName=ExtManager Companion
AppVersion={#MyAppVersion}
AppPublisher=ExtManager
AppPublisherURL={#ApiBaseUrl}
AppSupportURL={#ApiBaseUrl}
DefaultDirName={autopf}\ExtManager
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
#if TargetArch == "win-arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
OutputDir={#OutputDir}
OutputBaseFilename=ExtManager-Companion-Setup-{#MyAppVersion}-{#TargetArch}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
UninstallDisplayName=ExtManager Companion
UninstallDisplayIcon={app}\python\pythonw.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Registry]
; Chrome Native Messaging host (machine-wide + invoking user)
Root: HKLM; Subkey: "Software\Google\Chrome\NativeMessagingHosts\com.extmanager.host"; ValueType: string; ValueName: ""; ValueData: "{app}\com.extmanager.host.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\com.extmanager.host"; ValueType: string; ValueName: ""; ValueData: "{app}\com.extmanager.host.json"; Flags: uninsdeletekey
; Fixed-target extmanager:// URL protocol handler (invokes pythonw.exe directly, NEVER cmd.exe/.bat)
Root: HKLM; Subkey: "Software\Classes\extmanager"; ValueType: string; ValueName: ""; ValueData: "URL:ExtManager Companion Protocol"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\extmanager"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\extmanager\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\python\pythonw.exe"" -I ""{app}\ext_manager_host.py"" --handle-uri ""%1"""
Root: HKCU; Subkey: "Software\Classes\extmanager"; ValueType: string; ValueName: ""; ValueData: "URL:ExtManager Companion Protocol"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\extmanager"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\extmanager\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\python\pythonw.exe"" -I ""{app}\ext_manager_host.py"" --handle-uri ""%1"""
#if CbcmEnrollmentToken != ""
; Chrome Enterprise Core (CBCM) enrollment token — ONLY written when no other organization already manages Chrome
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome"; ValueType: string; ValueName: "CloudManagementEnrollmentToken"; ValueData: "{#CbcmEnrollmentToken}"; Check: ShouldWriteCbcmToken
#endif

[Run]
Filename: "{app}\python\python.exe"; Parameters: "-I ""{app}\configure_windows.py"" --install-dir ""{app}"" --python-exe ""{app}\python\python.exe"" --extension-id ""{#ExtensionId}"" --manager-update-url ""{#ManagerUpdateUrl}"" --signing-pubkey ""{#SigningPubkey}"" --api-base-url ""{#ApiBaseUrl}"""; StatusMsg: "Configuring ExtManager Companion..."; Flags: runhidden waituntilterminated
#if CbcmEnrollmentToken != ""
Filename: "{app}\python\pythonw.exe"; Parameters: "-I ""{app}\ext_manager_host.py"" --handle-uri ""extmanager://install-manager"""; Description: "Write local ExtensionInstallForcelist fallback (leave unchecked if pushed via Google Admin Console)"; Flags: postinstall skipifsilent unchecked nowait
#else
Filename: "{app}\python\pythonw.exe"; Parameters: "-I ""{app}\ext_manager_host.py"" --handle-uri ""extmanager://install-manager"""; Description: "Install the ExtManager Chrome Extension now (domain/MDM-managed Chrome only; otherwise use Manual Unpacked)"; Flags: postinstall skipifsilent unchecked nowait
#endif

[UninstallDelete]
Type: files; Name: "{app}\config.json"
Type: files; Name: "{app}\policy_helper.py"
Type: files; Name: "{app}\ext_manager_host.bat"
Type: files; Name: "{app}\com.extmanager.host.json"
Type: files; Name: "{app}\policy.lock"
Type: files; Name: "{app}\used_jtis.json"
Type: filesandordirs; Name: "{app}\extmanager\__pycache__"
Type: filesandordirs; Name: "{app}\__pycache__"

#if CbcmEnrollmentToken != ""
[Code]
var
  CbcmConflictWarned: Boolean;

function ShouldWriteCbcmToken(): Boolean;
var
  ExistingToken: String;
  TargetToken: String;
begin
  TargetToken := Trim('{#CbcmEnrollmentToken}');
  if RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SOFTWARE\Policies\Google\Chrome', 'CloudManagementEnrollmentToken', ExistingToken) then
  begin
    ExistingToken := Trim(ExistingToken);
    if (ExistingToken <> '') and (CompareText(ExistingToken, TargetToken) <> 0) then
    begin
      if (not CbcmConflictWarned) and (not WizardSilent) then
      begin
        CbcmConflictWarned := True;
        MsgBox(
          'Chrome on this computer is already managed by another organization.' + #13#10 + #13#10 +
          'ExtManager Companion will be installed for desktop utility apps, and your organization''s existing Chrome Enterprise enrollment will NOT be modified.',
          mbInformation,
          MB_OK
        );
      end;
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExistingToken: String;
  TargetToken: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    TargetToken := Trim('{#CbcmEnrollmentToken}');
    if RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SOFTWARE\Policies\Google\Chrome', 'CloudManagementEnrollmentToken', ExistingToken) then
    begin
      if CompareText(Trim(ExistingToken), TargetToken) = 0 then
      begin
        RegDeleteValue(HKEY_LOCAL_MACHINE, 'SOFTWARE\Policies\Google\Chrome', 'CloudManagementEnrollmentToken');
      end;
    end;
  end;
end;
#endif
