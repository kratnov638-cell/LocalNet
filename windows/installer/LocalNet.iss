#ifndef ReleaseVersion
  #define ReleaseVersion "0.1.7"
#endif

#ifndef BuildRoot
  #define BuildRoot "..\..\target\latest"
#endif


[Setup]
AppId={{BC707450-B388-4D09-8183-E98D36FB18A9}
AppName=LocalNet
AppVersion={#ReleaseVersion}
AppPublisher=LocalNet
DefaultDirName={autopf}\LocalNet
DefaultGroupName=LocalNet
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
DisableDirPage=yes
WizardStyle=modern
SetupIconFile=..\..\crates\localnet-ui\assets\localnet.ico
UninstallDisplayIcon={app}\LocalNet.exe
Compression=lzma2
SolidCompression=yes
OutputDir=..\..\target\release-candidate
OutputBaseFilename=LocalNet-Windows-x64-Setup
CloseApplicationsFilter=LocalNet.exe
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.ForeignService=A different LocalNet service is already installed. No files or settings were changed.
russian.ForeignService=Уже установлена другая служба LocalNet. Файлы и настройки не изменены.
english.StopFailed=The existing LocalNet service could not be stopped safely.
russian.StopFailed=Не удалось безопасно остановить службу LocalNet.
english.StartFailed=LocalNet was installed, but the service could not start. Open LocalNet to retry.
russian.StartFailed=LocalNet установлен, но служба не запустилась. Откройте LocalNet, чтобы повторить запуск.
english.ForeignServiceUninstall=The LocalNet service is at a different location. It was left unchanged.
russian.ForeignServiceUninstall=Служба LocalNet установлена в другой папке и не была изменена.
english.UninstallFailed=The LocalNet service could not be removed safely. No application files were removed.
russian.UninstallFailed=Не удалось безопасно удалить службу LocalNet. Файлы программы не удалены.

english.SessionOwnerTitle=Remote Desktop access
russian.SessionOwnerTitle=Доступ через удалённый рабочий стол
english.SessionOwnerSubtitle=Choose who can manage LocalNet from a remote session
russian.SessionOwnerSubtitle=Выберите, как управлять LocalNet из удалённого сеанса
english.SessionOwnerDescription=This option keeps management private to the Windows account running this setup. Use the same account to open LocalNet afterward. Other Remote Desktop users will not be added. Unchecking this during an upgrade does not remove a previously enrolled account.
russian.SessionOwnerDescription=Управлять LocalNet сможет только учётная запись Windows, от имени которой запущен установщик. Открывайте LocalNet под той же учётной записью. Другие пользователи удалённого рабочего стола не получат доступ. Снятие галочки при обновлении не отменяет прежнее разрешение.
english.SessionOwnerOption=Allow this Windows account to manage LocalNet through Remote Desktop
russian.SessionOwnerOption=Разрешить этой учётной записи управлять LocalNet через удалённый рабочий стол

#ifdef AllowKnownPilotMigration
english.ConfirmPilotMigration=Move the existing LocalNet service from the development folder to Program Files? LocalNet will disconnect briefly. Pairing and settings will be kept.
russian.ConfirmPilotMigration=Перенести службу LocalNet из папки разработки в Program Files? LocalNet кратко отключится. Сопряжение и настройки сохранятся.
english.CancelPilotMigration=LocalNet was not migrated.
russian.CancelPilotMigration=Перенос LocalNet отменён.
english.PilotMigrationFailed=LocalNet could not be moved. Leave the old development folder in place and check the installer report before retrying.
russian.PilotMigrationFailed=Перенести LocalNet не удалось. Не удаляйте старую папку разработки. Сначала уточните состояние службы.
#endif

[Files]
Source: "{#BuildRoot}\LocalNet.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildRoot}\localnet-service-next.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildRoot}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildRoot}\wintun-LICENSE.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\LocalNet"; Filename: "{app}\LocalNet.exe"; WorkingDir: "{app}"

[Run]
#ifdef AllowKnownPilotMigration
Filename: "{app}\LocalNet.exe"; Description: "{cm:LaunchProgram,LocalNet}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: CanLaunchLocalNet
#else
Filename: "{app}\LocalNet.exe"; Description: "{cm:LaunchProgram,LocalNet}"; Flags: nowait postinstall skipifsilent runasoriginaluser
#endif

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\LocalNet';

#ifdef AllowKnownPilotMigration
  PilotPath = 'C:\LocalNet\target\release\localnet-service-next.exe';
  PilotHash = '4178AC7CD13981F06FEBA564BA6769919C149D900BF776A0285A45B7DE2E6CF8';
#endif

var
  SessionOwnerPage: TInputOptionWizardPage;
#ifdef AllowKnownPilotMigration
  PilotMigrationRequested: Boolean;
  PilotMigrationFailed: Boolean;
#endif

procedure InitializeWizard();
begin
  SessionOwnerPage := CreateInputOptionPage(wpSelectDir,
    CustomMessage('SessionOwnerTitle'), CustomMessage('SessionOwnerSubtitle'),
    CustomMessage('SessionOwnerDescription'), False, False);
  SessionOwnerPage.Add(CustomMessage('SessionOwnerOption'));
  SessionOwnerPage.Values[0] := False;
end;


function LocalNetExecutable(): String;
begin
  Result := ExpandConstant('{app}\localnet-service-next.exe');
end;

function ServiceImageMatches(const Actual, Expected: String): Boolean;
begin
  Result := (CompareText(Actual, Expected) = 0) or
    (CompareText(Actual, '"' + Expected + '"') = 0);
end;

function ServiceIsOwned(): Boolean;
var
  ImagePath, Account: String;
begin
  Result := RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) and
    RegQueryStringValue(HKLM, ServiceKey, 'ObjectName', Account) and
    (CompareText(Account, 'LocalSystem') = 0) and
    ServiceImageMatches(ImagePath, LocalNetExecutable());
end;

#ifdef AllowKnownPilotMigration
function IsKnownPilot(): Boolean;
var
  ImagePath, Account: String;
begin
  Result := False;
  if not RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) then
    Exit;
  if not RegQueryStringValue(HKLM, ServiceKey, 'ObjectName', Account) then
    Exit;
  if (CompareText(Account, 'LocalSystem') <> 0) or
     (not ServiceImageMatches(ImagePath, PilotPath)) or (not FileExists(PilotPath)) then
    Exit;
  try
    Result := CompareText(GetSHA256OfFile(PilotPath), PilotHash) = 0;
  except
    Result := False;
  end;
end;

function CanLaunchLocalNet(): Boolean;
begin
  Result := not PilotMigrationFailed;
end;
#endif

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if not RegKeyExists(HKLM, ServiceKey) then
    Exit;
  if not ServiceIsOwned() then begin
#ifdef AllowKnownPilotMigration
    if (not WizardSilent) and IsKnownPilot() then begin
      if MsgBox(CustomMessage('ConfirmPilotMigration'), mbConfirmation, MB_YESNO) = IDYES then begin
        PilotMigrationRequested := True;
        Exit;
      end;
      Result := CustomMessage('CancelPilotMigration');
      Exit;
    end;
#endif
    Result := CustomMessage('ForeignService');
    Exit;
  end;
  if not Exec(LocalNetExecutable(), '--stop-service', '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := CustomMessage('StopFailed')
  else if Code <> 0 then
    Result := CustomMessage('StopFailed');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
  ServiceArgs: String;
#ifdef AllowKnownPilotMigration
  MigrationOutput: TExecOutput;
  MigrationDetail: String;
#endif
begin
  if CurStep <> ssPostInstall then
    Exit;
#ifdef AllowKnownPilotMigration
  if PilotMigrationRequested then begin
    MigrationDetail := '';
    PilotMigrationFailed := True;
    try
      if ExecAndCaptureOutput(LocalNetExecutable(), '--migrate-known-pilot-service', '',
          SW_HIDE, ewWaitUntilTerminated, Code, MigrationOutput) then begin
        PilotMigrationFailed := Code <> 0;
        if PilotMigrationFailed and (GetArrayLength(MigrationOutput.StdErr) > 0) then
          MigrationDetail := #13#10 + Copy(MigrationOutput.StdErr[0], 1, 260);
      end;
    except
      Log('LocalNet migration helper could not be monitored');
    end;
    if PilotMigrationFailed then
      MsgBox(CustomMessage('PilotMigrationFailed') + MigrationDetail, mbError, MB_OK);
    Exit;
  end;
#endif
  ServiceArgs := '--install-and-start-service';
  if (not WizardSilent) and SessionOwnerPage.Values[0] then
    ServiceArgs := ServiceArgs + ' --enroll-session-owner';
  if not Exec(LocalNetExecutable(), ServiceArgs, '',
      SW_HIDE, ewWaitUntilTerminated, Code) then
    MsgBox(CustomMessage('StartFailed'), mbError, MB_OK)
  else if Code <> 0 then
    MsgBox(CustomMessage('StartFailed'), mbError, MB_OK);
end;


function InitializeUninstall(): Boolean;
var
  Code: Integer;
begin
  Result := True;
  if not RegKeyExists(HKLM, ServiceKey) then
    Exit;
  if not ServiceIsOwned() then begin
#ifdef AllowKnownPilotMigration
    { A canceled or rolled-back migration owns only its Program Files files. }
    if IsKnownPilot() then
      Exit;
#endif
    MsgBox(CustomMessage('ForeignServiceUninstall'), mbError, MB_OK);
    Result := False;
    Exit;
  end;
  Result := Exec(LocalNetExecutable(), '--uninstall-service', '',
    SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  if not Result then
    MsgBox(CustomMessage('UninstallFailed'), mbError, MB_OK);
end;
