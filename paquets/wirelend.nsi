; Installateur Windows (NSIS), en français et en anglais.
; Toujours pour tout le PC : Wirelend se relance avec des droits d'administrateur, et Program Files empêche un autre programme
; de remplacer son exe.
; Usage : makensis -DVERSION=x.y.z -DEXE=chemin/wirelend.exe -DICONE=chemin/wirelend.ico -DSORTIE=wirelend-setup.exe paquets/wirelend.nsi

Unicode true
!ifndef VERSION | EXE | ICONE | SORTIE
  !error "VERSION, EXE, ICONE et SORTIE sont requis (-D)"
!endif

!define NOM "Wirelend"
!define CLE_DESINSTALLATION "Software\Microsoft\Windows\CurrentVersion\Uninstall\Wirelend"

Name "${NOM}"
OutFile "${SORTIE}"
InstallDir "$PROGRAMFILES64\${NOM}"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ManifestDPIAware true
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "${NOM}"
VIAddVersionKey /LANG=1033 "FileDescription" "${NOM} setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "GPL v3"

!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh

!define MUI_ICON "${ICONE}"
!define MUI_UNICON "${ICONE}"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION Lancer
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
; La première langue sert à toutes les autres.
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "French"

LangString SANS64 ${LANG_ENGLISH} "${NOM} needs a 64-bit version of Windows."
LangString SANS64 ${LANG_FRENCH} "${NOM} demande une version 64 bits de Windows."
LangString OUVERT ${LANG_ENGLISH} "${NOM} is still running. Quit it from its icon near the clock, then try again."
LangString OUVERT ${LANG_FRENCH} "${NOM} est encore ouvert. Quittez-le depuis son icône près de l'horloge, puis recommencez."

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "$(SANS64)" /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; explorer.exe ouvre l'exe avec les droits de la session, pas ceux de l'installateur.
Function Lancer
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\wirelend.exe"'
FunctionEnd

; Fermer la fenêtre laisse l'appli près de l'horloge, son exe est alors verrouillé. Elle quitte d'elle-même et coupe le partage :
; l'arrêter de force tuerait aussi le gardien chargé de le faire. La force ne sert qu'aux versions 0.3 et plus anciennes, ou bloquées.
!macro Fermer
  ${If} ${FileExists} "$INSTDIR\wirelend.exe"
    nsExec::Exec '"$INSTDIR\wirelend.exe" --quit'
    Pop $0
  ${EndIf}
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM wirelend.exe'
  Pop $0
  Sleep 800
!macroend

Section "${NOM}"
  !insertmacro Fermer
  SetOutPath "$INSTDIR"
  SetOverwrite try
  ClearErrors
  File "/oname=wirelend.exe" "${EXE}"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "$(OUVERT)" /SD IDOK
    Abort
  ${EndIf}
  WriteUninstaller "$INSTDIR\uninstall.exe"
  SetShellVarContext all
  CreateShortcut "$SMPROGRAMS\${NOM}.lnk" "$INSTDIR\wirelend.exe"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "DisplayName" "${NOM}"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "Publisher" "Omeynu"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "URLInfoAbout" "https://github.com/Omeynu/wirelend"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "DisplayIcon" "$INSTDIR\wirelend.exe"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${CLE_DESINSTALLATION}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${CLE_DESINSTALLATION}" "NoModify" 1
  WriteRegDWORD HKLM "${CLE_DESINSTALLATION}" "NoRepair" 1
SectionEnd

; Les réglages (%APPDATA%\Wirelend) restent : ils appartiennent à l'utilisateur.
Section "Uninstall"
  !insertmacro Fermer
  ; Retire la règle du pare-feu.
  nsExec::Exec '"$INSTDIR\wirelend.exe" --pair 0'
  Pop $0
  ClearErrors
  Delete "$INSTDIR\wirelend.exe"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "$(OUVERT)" /SD IDOK
    Abort
  ${EndIf}
  SetShellVarContext all
  Delete "$SMPROGRAMS\${NOM}.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Wirelend"
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\Wirelend"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${CLE_DESINSTALLATION}"
SectionEnd
