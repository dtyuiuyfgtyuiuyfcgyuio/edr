#ifndef PayloadDir
  #error PayloadDir is required
#endif
#ifndef OutputDir
  #error OutputDir is required
#endif
#ifndef PackageVersion
  #define PackageVersion "1.0.2026.1018"
#endif

[Setup]
SetupMutex=Global\EDR-Agent-Deployment-Maintenance
AppName=EDR Agent
AppVersion={#PackageVersion}
AppPublisher=EDR Project
DefaultGroupName=EDR Agent
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.19041
#ifdef StagingTest
PrivilegesRequired=lowest
DefaultDirName={localappdata}\EDR Installer Verification
AppId={{269B558E-1917-43F5-AB5A-3793C59649C5}
OutputBaseFilename=EDR-Installer-Verification
#else
PrivilegesRequired=admin
AppId={{261A4389-DA22-4DA3-9DDE-96D48A9175C1}
DefaultDirName={autopf}\EDR Agent
OutputBaseFilename=EDR-Setup-{#PackageVersion}-x64
#endif
OutputDir={#OutputDir}
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=no
RestartApplications=no
UninstallDisplayIcon={app}\edr.exe
SetupLogging=yes
InfoBeforeFile={#PayloadDir}\INSTALL.txt

[Languages]
Name: english; MessagesFile: compiler:Default.isl

[Types]
Name: standard; Description: "Agent and local Web console"
Name: minimal; Description: "Agent only"
Name: custom; Description: "Custom (optional test driver)"; Flags: iscustom

[Components]
Name: agent; Description: "EDR Agent / EDR 代理"; Types: standard minimal custom; Flags: fixed
Name: console; Description: "Local Web console / 本地 Web 控制台"; Types: standard
Name: driver; Description: "Test-signed kernel driver / 内核驱动（仅限已准备的测试虚拟机）"; Types: custom

[Tasks]
Name: startservices; Description: "Start EDR after installation / 安装完成后启动 EDR"

[Files]
Source: "{#PayloadDir}\edr.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\edr_guard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\*.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\rules\*.json"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "{#PayloadDir}\config\*"; DestDir: "{app}\config"; Flags: ignoreversion
Source: "{#PayloadDir}\installer\*.ps1"; DestDir: "{app}\installer"; Flags: ignoreversion
Source: "{#PayloadDir}\INSTALL.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\payload-manifest.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\runtime\*"; DestDir: "{app}\runtime"; Components: console; Flags: ignoreversion
Source: "{#PayloadDir}\console\*"; DestDir: "{app}\console"; Components: console; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadDir}\driver\*"; DestDir: "{app}\driver"; Components: driver; Flags: ignoreversion
Source: "{#PayloadDir}\installer\setup.ps1"; DestName: preflight.ps1; Flags: dontcopy
Source: "{#PayloadDir}\installer\maintenance.ps1"; Flags: dontcopy
Source: "{#PayloadDir}\driver\edrdrv.sys"; DestName: driver-check.sys; Flags: dontcopy
Source: "{#PayloadDir}\payload-manifest.json"; DestName: driver-check-manifest.json; Flags: dontcopy

[Icons]
Name: "{autoprograms}\EDR Agent\Open Web Console"; Filename: "http://127.0.0.1:8080"; Components: console
Name: "{autoprograms}\EDR Agent\Console access keys (administrator)"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\installer\access.ps1"" -StateDir ""{commonappdata}\EDRAgent"""; Components: console
Name: "{autoprograms}\EDR Agent\Installation guide"; Filename: "{app}\INSTALL.txt"
Name: "{autoprograms}\EDR Agent\Uninstall EDR"; Filename: "{uninstallexe}"

[Code]
var
  IntegrationError, MaintenanceTransaction: String;
  MaintenanceStarted, MaintenanceCommitted: Boolean;

function StateDir: String;
begin
#ifdef StagingTest
  Result := ExpandConstant('{app}\TestData');
#else
  Result := ExpandConstant('{commonappdata}\EDRAgent');
#endif
end;

function InvokeSetupAction(Action, ScriptPath, Extra: String): String;
var
  Params, ResultPath: String;
  ExitCode: Integer;
  ErrorText: AnsiString;
begin
  Result := '';
  ResultPath := ExpandConstant('{tmp}\edr-setup-result.txt');
  DeleteFile(ResultPath);
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
    '" -Action ' + Action + ' -AppDir "' + ExpandConstant('{app}') +
    '" -DataDir "' + StateDir + '" -ResultFile "' + ResultPath + '" ' + Extra;
  if MaintenanceTransaction <> '' then Params := Params + ' -TransactionId ' + MaintenanceTransaction;
#ifdef StagingTest
  Params := Params + ' -StageOnly';
#endif
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Params,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
    Result := 'Could not run the Windows installation helper.'
  else if ExitCode <> 0 then begin
    if LoadStringFromFile(ResultPath, ErrorText) then Result := String(ErrorText)
    else Result := 'EDR setup action failed. See the setup log; exit code ' + IntToStr(ExitCode);
  end;
end;

function ComponentArguments: String;
begin
  Result := '';
  if WizardIsComponentSelected('console') then Result := Result + ' -Console';
  if WizardIsComponentSelected('driver') then Result := Result + ' -Driver -DriverThumbprint {#DriverThumbprint}';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Extra: String;
begin
  ExtractTemporaryFile('preflight.ps1');
  ExtractTemporaryFile('maintenance.ps1');
  ExtractTemporaryFile('driver-check-manifest.json');
  if MaintenanceTransaction = '' then MaintenanceTransaction := GetSHA256OfString(ExpandConstant('{tmp}'));
  Extra := ComponentArguments;
  Extra := Extra + ' -DriverManifestFile "' + ExpandConstant('{tmp}\driver-check-manifest.json') + '"';
  if WizardIsComponentSelected('driver') then begin
    ExtractTemporaryFile('driver-check.sys');
    Extra := Extra + ' -DriverFile "' + ExpandConstant('{tmp}\driver-check.sys') + '"';
  end;
  Result := InvokeSetupAction('Preflight', ExpandConstant('{tmp}\preflight.ps1'), Extra);
  MaintenanceStarted := Result = '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Extra, Error: String;
begin
  if CurStep = ssPostInstall then begin
    Extra := ComponentArguments;
    if WizardIsTaskSelected('startservices') then Extra := Extra + ' -StartServices';
    Error := InvokeSetupAction('Install', ExpandConstant('{app}\installer\setup.ps1'), Extra);
    if Error <> '' then begin
      IntegrationError := Error;
      Log('EDR system integration failed: ' + Error);
      SuppressibleMsgBox('EDR integration failed. Files are retained for repair or uninstall.' + #13#10 + Error, mbError, MB_OK, IDOK);
    end;
  end;
  if (CurStep = ssDone) and (IntegrationError = '') and MaintenanceStarted then begin
    Error := InvokeSetupAction('Commit', ExpandConstant('{tmp}\preflight.ps1'), '');
    if Error = '' then MaintenanceCommitted := True
    else IntegrationError := Error;
  end;
end;

procedure DeinitializeSetup;
var Error: String;
begin
  if MaintenanceStarted and not MaintenanceCommitted then begin
    Error := InvokeSetupAction('Rollback', ExpandConstant('{tmp}\preflight.ps1'), '');
    if Error <> '' then begin
      IntegrationError := IntegrationError + #13#10 + 'Recovery needs attention: ' + Error;
      Log(IntegrationError);
      SuppressibleMsgBox(IntegrationError, mbError, MB_OK, IDOK);
    end;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if IntegrationError <> '' then Result := 1 else Result := 0;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and (IntegrationError <> '') then begin
    WizardForm.FinishedHeadingLabel.Caption := 'EDR setup needs attention';
    WizardForm.FinishedLabel.Caption := 'System integration failed. Installed files were retained for repair or uninstall.' + #13#10 + IntegrationError;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Error: String;
begin
  { Inno calls InitializeUninstall before displaying the confirmation dialog. }
  if CurUninstallStep <> usUninstall then Exit;
  Error := InvokeSetupAction('Uninstall', ExpandConstant('{app}\installer\setup.ps1'), '');
  if Error <> '' then RaiseException(Error);
end;
