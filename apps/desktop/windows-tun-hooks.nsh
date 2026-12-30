; The application only elevates the bundle installed in the protected default directory.
!macro NSIS_HOOK_PREINSTALL
  StrCmp "$INSTDIR" "C:\Program Files\Singport" +2 0
  Abort "Windows TUN requires the default Singport installation directory in Program Files."
  ; Older guardians have no kill-on-close job. Let Restart Manager close the
  ; installed core while the guardian can still restore the system proxy.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\singport-core-sing-box.exe" "${PRODUCTNAME}"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\singport-core-sing-box.exe" "${PRODUCTNAME}"
!macroend

!macro RequireSingportFile path
  IfFileExists "$INSTDIR\${path}" +2 0
  Abort "Missing Singport component: ${path}. Please reinstall."
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro RequireSingportFile "${MAINBINARYNAME}.exe"
  !insertmacro RequireSingportFile "singport-core-sing-box.exe"
  !insertmacro RequireSingportFile "libcronet.dll"
  !insertmacro RequireSingportFile "windows-tun\singport-helper.exe"
  !insertmacro RequireSingportFile "windows-tun\sing-box.exe"
  !insertmacro RequireSingportFile "windows-tun\wintun.dll"
  !insertmacro RequireSingportFile "windows-tun\bundle-v2.sha256"
  !insertmacro RequireSingportFile "windows-tun\Wintun-LICENSE.txt"
  ; A split-token administrator can otherwise own the files under their user SID.
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /setowner *S-1-5-32-544'
  Pop $0
  StrCmp $0 "0" +2 0
  Abort "Could not set the Singport installation owner."
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX'
  Pop $0
  StrCmp $0 "0" +2 0
  Abort "Could not set the Singport installation permissions."
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR\windows-tun" /reset /T'
  Pop $0
  StrCmp $0 "0" +2 0
  Abort "Could not reset the Windows TUN bundle permissions."
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR\windows-tun" /setowner *S-1-5-32-544 /T'
  Pop $0
  StrCmp $0 "0" +2 0
  Abort "Could not set the Windows TUN bundle owner."
!macroend
