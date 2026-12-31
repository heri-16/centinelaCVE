; Installer for one user, without administrator rights. Built by build-windows.sh.
Unicode true
!include MUI2.nsh
!include WinVer.nsh
!include x64.nsh

!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CentinelaCVE"
Name "CentinelaCVE"
OutFile "${OUT}"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "CentinelaCVE ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "CentinelaCVE"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey FileDescription "CentinelaCVE"
VIAddVersionKey LegalCopyright "GPL-3.0-or-later"

!define MUI_ICON centinelacve.ico
!define MUI_UNICON centinelacve.ico
!define MUI_FINISHPAGE_RUN "$INSTDIR\CentinelaCVE.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Spanish"
!insertmacro MUI_LANGUAGE "SpanishInternational"

LangString Old ${LANG_ENGLISH} "CentinelaCVE needs 64-bit Windows 10 or later."
LangString Old ${LANG_SPANISH} "CentinelaCVE necesita Windows 10 de 64 bits o posterior."
LangString Old ${LANG_SPANISHINTERNATIONAL} "CentinelaCVE necesita Windows 10 de 64 bits o posterior."
LangString Running ${LANG_ENGLISH} "CentinelaCVE is running. Close it and try again."
LangString Running ${LANG_SPANISH} "CentinelaCVE está abierto. Ciérralo y vuelve a intentarlo."
LangString Running ${LANG_SPANISHINTERNATIONAL} "CentinelaCVE está abierto. Ciérralo y vuelve a intentarlo."
LangString Task ${LANG_ENGLISH} "The background task could not be removed. Delete it in the Task Scheduler."
LangString Task ${LANG_SPANISH} "No se pudo quitar la tarea en segundo plano. Bórrala en el Programador de tareas."
LangString Task ${LANG_SPANISHINTERNATIONAL} "No se pudo quitar la tarea en segundo plano. Bórrala en el Programador de tareas."

; The folder is deleted whole, so it is always this one: neither /D nor a moved uninstaller can change it.
!macro Prepare
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\CentinelaCVE"
!macroend

; Windows does not let anyone write to a program that is running.
!macro StopIfRunning
  ${If} ${FileExists} "$INSTDIR\CentinelaCVE.exe"
    ClearErrors
    FileOpen $0 "$INSTDIR\CentinelaCVE.exe" a
    ${If} ${Errors}
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(Running)" /SD IDOK
      SetErrorLevel 2
      Quit
    ${EndIf}
    FileClose $0
  ${EndIf}
!macroend

Function .onInit
  !insertmacro Prepare
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "$(Old)" /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro Prepare
FunctionEnd

Section
  !insertmacro StopIfRunning
  ; Leaves no files of an earlier version behind. The data of the user is in another folder.
  RMDir /r "$INSTDIR"
  SetOutPath "$INSTDIR"
  File /r "${APP}/*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\CentinelaCVE.lnk" "$INSTDIR\CentinelaCVE.exe"
  WriteRegStr HKCU "${KEY}" DisplayName "CentinelaCVE"
  WriteRegStr HKCU "${KEY}" DisplayVersion "${VERSION}"
  WriteRegStr HKCU "${KEY}" DisplayIcon "$INSTDIR\CentinelaCVE.exe"
  WriteRegStr HKCU "${KEY}" Publisher "heri-16"
  WriteRegStr HKCU "${KEY}" URLInfoAbout "https://github.com/heri-16/centinelaCVE"
  WriteRegStr HKCU "${KEY}" InstallLocation "$INSTDIR"
  WriteRegStr HKCU "${KEY}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${KEY}" QuietUninstallString '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${KEY}" NoModify 1
  WriteRegDWORD HKCU "${KEY}" NoRepair 1
  SectionGetSize 0 $0
  WriteRegDWORD HKCU "${KEY}" EstimatedSize $0
SectionEnd

Section Uninstall
  !insertmacro StopIfRunning
  ExecWait '"$INSTDIR\CentinelaCVE.exe" --remove-agent' $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(Task)" /SD IDOK
  ${EndIf}
  Delete "$SMPROGRAMS\CentinelaCVE.lnk"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKCU "${KEY}"
SectionEnd
