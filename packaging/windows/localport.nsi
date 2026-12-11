; Localport Windows installer (NSIS 3.13, no third-party plugins).
;
; The installer only extracts files into a transaction's staging directory
; and runs the `localport system` steps (internal/cli/system.go) from a copy
; of the new localport.exe, checking each exit status; the steps make every
; change to the machine as one transaction. It never enrols a device: an
; elevated `localport up` or `localport service install` registers the
; services, and an upgrade re-registers them here.
;
; makensis defines (scripts/release/windows-package.sh):
;   VERSION    release version, e.g. 1.4.0
;   VERSION4   four-part file version, e.g. 1.4.0.0
;   SRCDIR     directory holding localport.exe, localport-session.exe,
;              LICENSE, NOTICE, THIRD_PARTY_NOTICES and, in the second pass,
;              uninstall.exe
;   OUTFILE    the installer to write
;   WRITE_UNINSTALLER  first pass only: the output writes uninstall.exe to its
;              own directory and exits; the second pass embeds that file.
;
; Switches: /S silent, /D=<dir> install directory (NSIS), /LOG=<file> appends
; each step's output to <file>; the uninstaller takes /S and /PURGE.

Unicode true
ManifestSupportedOS Win10
ManifestDPIAware true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!include LogicLib.nsh
!include x64.nsh
!include FileFunc.nsh

!define APP "Localport"
!define PUBLISHER "Localport"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Localport"
; The setup mutex lives in the private namespace the Go side opens for the
; service configuration mutex (internal/cli/serviceconfiglock_windows.go):
; same alias, an Administrators boundary and a SYSTEM and Administrators DACL,
; so no other account can create the name first and hold it.
!define NAMESPACE "LocalportServiceConfig"
!define NAMESPACE_SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
!define MUTEX "${NAMESPACE}\Setup"
; AG093: the uninstall committed and only the purge it was asked for failed.
!define EXIT_PURGE_FAILED 93

Name "${APP}"
OutFile "${OUTFILE}"
; No InstallDir or InstallDirRegKey: the stub reads InstallDirRegKey before
; .onInit from the 32-bit registry view, while the uninstall entry is in the
; 64-bit one. ChooseInstallDir sets $INSTDIR instead.
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION4}"
VIFileVersion "${VERSION4}"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP} installer"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright Localport"

Var LogFile

; RunStep runs `localport system <args>` from EXE, leaves its exit status in
; $0 and its output in $1, and writes both to the details and the log. ARGS
; quotes paths with double quotes, so the messages use backticks.
!macro RunStep EXE ARGS
  nsExec::ExecToStack '"${EXE}" system ${ARGS}'
  Pop $0
  Pop $1
  ; nsExec reports a process it could not start as text ("error",
  ; "timeout"), which LogicLib's numeric tests read as 0: count it as
  ; Windows Installer's ERROR_INSTALL_FAILURE.
  IntOp $2 $0 + 0
  ${If} "$2" != "$0"
    StrCpy $0 1603
  ${EndIf}
  DetailPrint `localport system ${ARGS}: exit $0`
  DetailPrint "$1"
  ${If} $LogFile != ""
    FileOpen $2 "$LogFile" a
    FileSeek $2 0 END
    FileWrite $2 `localport system ${ARGS}: exit $0$\r$\n$1$\r$\n`
    FileClose $2
  ${EndIf}
!macroend

; Step is RunStep that stops setup on a non-zero exit, with that exit status.
!macro Step EXE ARGS
  !insertmacro RunStep "${EXE}" `${ARGS}`
  ${If} $0 != 0
    SetErrorLevel $0
    Abort `localport system ${ARGS} failed (exit $0)`
  ${EndIf}
!macroend

; SetupFailed stops setup when it cannot take its mutex, with Windows
; Installer's ERROR_INSTALL_FAILURE.
!macro SetupFailed WHAT
  SetErrorLevel 1603
  Abort "setup could not ${WHAT} (error $1)"
!macroend

; RequireSingle refuses a second installer or uninstaller running at once,
; exiting with Windows Installer's ERROR_INSTALL_ALREADY_RUNNING. It creates
; or opens the private namespace (repeating when the namespace closes between
; the two calls, as the Go side does), then creates the mutex in it. The
; namespace and mutex handles stay open until the process exits: the name
; exists only while a handle to the namespace is open.
; Registers: $1 last error, $2 boundary descriptor, $3 SID, $4 security
; descriptor, $5 security attributes, $6 namespace, $0 mutex, $R1 counter.
!macro RequireSingle
  System::Call 'kernel32::CreateBoundaryDescriptorW(w "${NAMESPACE}", i 0) p .r2 ?e'
  Pop $1
  ${If} $2 = 0
    !insertmacro SetupFailed "create the boundary descriptor"
  ${EndIf}
  ; SECURITY_MAX_SID_SIZE; WinBuiltinAdministratorsSid is 26.
  System::Alloc 68
  Pop $3
  System::Call 'advapi32::CreateWellKnownSid(i 26, p 0, p r3, *i 68) i .r0 ?e'
  Pop $1
  ${If} $0 = 0
    !insertmacro SetupFailed "build the Administrators SID"
  ${EndIf}
  System::Call 'kernel32::AddSIDToBoundaryDescriptor(*p r2 r2, p r3) i .r0 ?e'
  Pop $1
  ${If} $0 = 0
    !insertmacro SetupFailed "add the Administrators SID to the boundary"
  ${EndIf}
  ; SDDL_REVISION_1
  System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "${NAMESPACE_SDDL}", i 1, *p .r4, p 0) i .r0 ?e'
  Pop $1
  ${If} $0 = 0
    !insertmacro SetupFailed "build the namespace security descriptor"
  ${EndIf}
  ; SECURITY_ATTRIBUTES { nLength, lpSecurityDescriptor, bInheritHandle }
  System::Call '*(&l4, p r4, i 0) p .r5'
  StrCpy $6 0
  ${For} $R1 1 8
    System::Call 'kernel32::CreatePrivateNamespaceW(p r5, p r2, w "${NAMESPACE}") p .r6 ?e'
    Pop $1
    ${If} $6 <> 0
      ${ExitFor}
    ${EndIf}
    ${If} $1 <> 183 ; ERROR_ALREADY_EXISTS
      !insertmacro SetupFailed "create the setup namespace"
    ${EndIf}
    System::Call 'kernel32::OpenPrivateNamespaceW(p r2, w "${NAMESPACE}") p .r6 ?e'
    Pop $1
    ${If} $6 <> 0
      ${ExitFor}
    ${EndIf}
    ${If} $1 <> 3 ; ERROR_PATH_NOT_FOUND: the namespace closed in between
      !insertmacro SetupFailed "open the setup namespace"
    ${EndIf}
  ${Next}
  ${If} $6 = 0
    !insertmacro SetupFailed "keep the setup namespace open"
  ${EndIf}
  System::Call 'kernel32::CreateMutexW(p r5, i 0, w "${MUTEX}") p .r0 ?e'
  Pop $1
  System::Call 'kernel32::DeleteBoundaryDescriptor(p r2)'
  System::Free $3
  System::Free $5
  System::Call 'kernel32::LocalFree(p r4)'
  ${If} $0 = 0
    !insertmacro SetupFailed "create the setup mutex"
  ${EndIf}
  ${If} $1 = 183 ; ERROR_ALREADY_EXISTS
    SetErrorLevel 1618
    Abort "another Localport installer or uninstaller is running"
  ${EndIf}
!macroend

!macro Require64Bit
  ${IfNot} ${RunningX64}
    ; ERROR_INSTALL_PLATFORM_UNSUPPORTED
    SetErrorLevel 1633
    Abort "Localport needs 64-bit Windows"
  ${EndIf}
  SetRegView 64
  ${DisableX64FSRedirection}
!macroend

; ChooseInstallDir runs after Require64Bit (SetRegView 64). A /D= is already
; in $INSTDIR and wins; without one, an earlier install's InstallLocation
; upgrades it in place, else $PROGRAMFILES64\Localport. /D= is stripped from
; $CMDLINE, so an empty $INSTDIR is the only sign that none was given.
!macro ChooseInstallDir
  ${If} $INSTDIR == ""
    ReadRegStr $INSTDIR HKLM "${UNKEY}" "InstallLocation"
  ${EndIf}
  ${If} $INSTDIR == ""
    StrCpy $INSTDIR "$PROGRAMFILES64\Localport"
  ${EndIf}
!macroend

!macro ReadLogOption
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/LOG=" $LogFile
  ${If} ${Errors}
    StrCpy $LogFile ""
  ${EndIf}
!macroend

!ifdef WRITE_UNINSTALLER

; First pass: write uninstall.exe beside this program. Quit alone exits 2.
Function .onInit
  ClearErrors
  WriteUninstaller "$EXEDIR\uninstall.exe"
  ${If} ${Errors}
    SetErrorLevel 1
  ${Else}
    SetErrorLevel 0
  ${EndIf}
  Quit
FunctionEnd

Section
SectionEnd

!else

Var Txn

Function .onInit
  !insertmacro Require64Bit
  !insertmacro ChooseInstallDir
  !insertmacro RequireSingle
  !insertmacro ReadLogOption
FunctionEnd

Section "Install"
  ; Every step runs from the new localport.exe in $PLUGINSDIR, which NSIS
  ; creates admin-only, so a first install needs no earlier binary. The Go
  ; steps make every change as one transaction (internal/cli/system.go);
  ; NSIS only extracts the release into the transaction's staging directory.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${SRCDIR}\localport.exe"
  ; The transaction id is $PLUGINSDIR's base name, unique per run.
  ${GetFileName} "$PLUGINSDIR" $Txn
  !insertmacro Step "$PLUGINSDIR\localport.exe" 'begin "$INSTDIR" "$Txn"'

  ClearErrors
  SetOutPath "$INSTDIR\.localport-txn\$Txn\staging"
  File "${SRCDIR}\localport.exe"
  File "${SRCDIR}\localport-session.exe"
  File "${SRCDIR}\uninstall.exe"
  File "${SRCDIR}\LICENSE"
  File "${SRCDIR}\NOTICE"
  File "${SRCDIR}\THIRD_PARTY_NOTICES"
  ${If} ${Errors}
    ; Nothing outside staging changed yet; rollback removes the transaction.
    SetOutPath "$PLUGINSDIR"
    !insertmacro Step "$PLUGINSDIR\localport.exe" 'rollback "$INSTDIR"'
    SetErrorLevel 84
    Abort "extracting the release failed; nothing changed"
  ${EndIf}
  SetOutPath "$PLUGINSDIR"
  ; apply rolls every change back itself when any step fails.
  !insertmacro Step "$PLUGINSDIR\localport.exe" 'apply "$INSTDIR" "$Txn"'
SectionEnd

; SetOutPath also sets the working directory, and Windows does not remove a
; process's working directory: leave $PLUGINSDIR so NSIS deletes it at exit
; instead of queuing it for a restart.
Function .onInstSuccess
  SetOutPath "$TEMP"
FunctionEnd

Function .onInstFailed
  SetOutPath "$TEMP"
FunctionEnd

!endif

; The uninstaller exists only in the first pass; the second embeds the
; uninstall.exe it wrote.
!ifdef WRITE_UNINSTALLER

Function un.onInit
  !insertmacro Require64Bit
  !insertmacro RequireSingle
  !insertmacro ReadLogOption
FunctionEnd

; RemoveSelf deletes this uninstaller and the emptied install directory,
; which the uninstall step leaves to it. From its temp copy both go now; run
; in place (_?=) its own image is in use, so Windows deletes it, then the
; directory, at the next restart.
!macro RemoveSelf
  Delete /REBOOTOK "$INSTDIR\uninstall.exe"
  RMDir /REBOOTOK "$INSTDIR"
!macroend

; RefuseIfTransactionOpen stops the uninstaller, with AG089's status and
; nothing changed, while a transaction in $INSTDIR has a journal: the commit
; removes the transaction's directory (internal/cli/system.go finish).
!macro RefuseIfTransactionOpen
  FindFirst $R2 $R3 "$INSTDIR\.localport-txn\*"
  ${DoWhile} $R3 != ""
    ${If} ${FileExists} "$INSTDIR\.localport-txn\$R3\journal.json"
      FindClose $R2
      SetErrorLevel 89
      Abort "$INSTDIR\localport.exe is missing but transaction $R3 is still open; run the installer to recover it"
    ${EndIf}
    FindNext $R2 $R3
  ${Loop}
  FindClose $R2
!macroend

; RefuseIfRegistered stops the uninstaller, with AG089's status and nothing
; changed, while KEY exists and holds a value.
!macro RefuseIfRegistered KEY WHY
  ClearErrors
  EnumRegValue $0 HKLM "${KEY}" 0
  ${IfNot} ${Errors}
  ${AndIf} $0 != ""
    SetErrorLevel 89
    Abort "$INSTDIR\localport.exe is missing but ${WHY}; nothing changed"
  ${EndIf}
!macroend

Section "Uninstall"
  InitPluginsDir
  ${IfNot} ${FileExists} "$INSTDIR\localport.exe"
    ; Only this uninstaller is left when an uninstall committed and stopped
    ; before RemoveSelf (a power loss): finish it. Not while Localport is
    ; still registered or a transaction in $INSTDIR is open, which the
    ; installer recovers.
    !insertmacro RefuseIfRegistered "${UNKEY}" "Localport is still registered"
    !insertmacro RefuseIfTransactionOpen
    !insertmacro RemoveSelf
    Return
  ${EndIf}
  ; Runs from a copy, so the transaction can move $INSTDIR\localport.exe.
  ClearErrors
  CopyFiles /SILENT "$INSTDIR\localport.exe" "$PLUGINSDIR\localport.exe"
  ${If} ${Errors}
    SetErrorLevel 89
    Abort "$INSTDIR\localport.exe could not be copied; nothing changed"
  ${EndIf}
  SetOutPath "$PLUGINSDIR"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PURGE" $R1
  ${If} ${Errors}
    !insertmacro RunStep "$PLUGINSDIR\localport.exe" 'uninstall "$INSTDIR"'
  ${Else}
    !insertmacro RunStep "$PLUGINSDIR\localport.exe" 'uninstall "$INSTDIR" --purge'
  ${EndIf}
  ; Past the commit point only the purge can fail: the uninstall stands.
  ${If} $0 == 0
  ${OrIf} $0 == ${EXIT_PURGE_FAILED}
    !insertmacro RemoveSelf
  ${EndIf}
  ${If} $0 != 0
    SetErrorLevel $0
    Abort `localport system uninstall failed (exit $0)`
  ${EndIf}
SectionEnd

; As in the installer: leave $PLUGINSDIR so NSIS deletes it at exit.
Function un.onUninstSuccess
  SetOutPath "$TEMP"
FunctionEnd

Function un.onUninstFailed
  SetOutPath "$TEMP"
FunctionEnd

!endif
