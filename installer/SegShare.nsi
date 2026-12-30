; SegShare 安装脚本（NSIS 3.x，Unicode；只用 NSIS 自带组件）。
;
; 归属注释：本文件为 SegShare 新写，结构参照 LanShare 既有安装脚本的思路。
;
; 构建（仓库根目录；本文件为 UTF-8 无 BOM，NSIS 需要 /INPUTCHARSET UTF8）：
;   "C:\Program Files (x86)\NSIS\makensis.exe" /INPUTCHARSET UTF8 /DVERSION=0.1.0 "installer\SegShare.nsi"
; 可选宏（构建脚本传入）：
;   /DSRC=<免安装目录>   输入：含 SegShare.exe、core\mihomo.exe、LICENSES\、BUILDINFO.txt 的目录
;   /DOUTDIR=<输出目录>  安装包输出目录
; 只传 VERSION 时：输入默认 release\SegShare-<版本>-test，输出目录默认 release。
; 路径可以带空格：/D 的值整体带引号，脚本里凡是用到 ${SRC} / ${OUTDIR} / ${VERSION} 的地方都加了引号。
; 这些默认值只在构建机上用，不会写进安装程序的界面文字。
;
; 依据：技术方案第 7 节；AC-19、AC-20。
;   - 按用户安装到 %LOCALAPPDATA%\Programs\SegShare\，不申请管理员权限，不写 HKLM。
;   - 安装内容：SegShare.exe、core\mihomo.exe、LICENSES\ 四份、BUILDINFO.txt、uninstall.exe。
;   - 开始前若 SegShare 正在运行：显示「重试 / 取消」请用户先退出，绝不强杀；取消即中止。
;   - 卸载：删程序文件与快捷方式，再询问是否保留配置与日志（默认保留，只有选「否」才删）；
;     不碰 Windows 凭据管理器，只在界面文字里告知如何手动删除。
;   - 用户可见文字一律中文。不检测 .NET 或其它运行时（程序自包含）。
;
; 第三方所需的系统 DLL 不在此列：全部用 NSIS 自带插件，没有 nsProcess / UAC / StdUtils。

Unicode true
SetCompressor /SOLID lzma

; ---------------------------------------------------------------------------
; 构建参数：命令行 /D 覆盖，未传时用下面的默认值
; ---------------------------------------------------------------------------
; 版本号：构建脚本从 Cargo.toml 的 version 读出后以 /DVERSION=<版本> 传入；
; 未传时用默认值（与写下此脚本时的仓库版本一致），发布前需保证二者一致。
!ifndef VERSION
  !define VERSION "0.1.0"
!endif
; 输入目录（免安装目录：含 SegShare.exe、core\mihomo.exe、LICENSES\、BUILDINFO.txt）。
!ifndef SRC
  ; 本地里程碑测试目录名带 -mN-test 标记时，请用 /DSRC 指定实际目录（构建脚本会传入）。
  !define SRC "..\release\SegShare-${VERSION}-test"
!endif
; 输出目录（安装包写到这里）。
!ifndef OUTDIR
  !define OUTDIR "..\release"
!endif

!define APP_NAME "SegShare"
!define APP_PUBLISHER "SegShare 项目"
!define APP_EXE "SegShare.exe"
!define APP_CORE "core\mihomo.exe"
!define APP_UNINSTALLER "uninstall.exe"
!define APP_REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\SegShare"

Name "${APP_NAME} ${VERSION}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "${APP_REGKEY}" "InstallLocation"
OutFile "${OUTDIR}\${APP_NAME}_${VERSION}_x64-setup.exe"
ShowInstDetails show
ShowUninstDetails show
BrandingText "${APP_NAME} ${VERSION}"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "欢迎安装 ${APP_NAME}"
!define MUI_WELCOMEPAGE_TEXT "本向导将把 ${APP_NAME} ${VERSION} 安装到当前用户目录。$\r$\n$\r$\n不需要管理员权限，不会修改系统路由或网卡设置。$\r$\n$\r$\n点击「下一步」继续安装，点击「取消」退出。"
!insertmacro MUI_PAGE_WELCOME
!define MUI_LICENSEPAGE_TEXT_TOP "请阅读以下许可协议。继续安装表示您接受这些条款。"
!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_LICENSEPAGE_CHECKBOX_TEXT "我接受许可协议中的条款"
!insertmacro MUI_PAGE_LICENSE "LICENSES\SegShare-GPL-3.0.txt"
; 组件页：可选组件 = 桌面快捷方式（默认勾选，可取消）。
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "${APP_NAME} 安装完成"
!define MUI_FINISHPAGE_TEXT "${APP_NAME} 已安装完成。$\r$\n$\r$\n可以从开始菜单启动，程序会驻留在系统托盘。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即运行 ${APP_NAME}"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "SimpChinese"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=2052 "ProductName" "${APP_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "${APP_NAME} 安装程序"
VIAddVersionKey /LANG=2052 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey /LANG=2052 "LegalCopyright" "${APP_NAME} 项目，GPL-3.0-only"

; ---------------------------------------------------------------------------
; 运行时变量
; ---------------------------------------------------------------------------
Var AppRunning
Var KeepData

; ---------------------------------------------------------------------------
; 进程检测：是否已有 SegShare 主程序在运行
;
; 为什么不用 FindWindow：托盘常驻程序可能没有可见主窗口，也不应靠窗口标题猜；
; 也不用第三方插件。这里用 psapi（系统组件；PSAPI.DLL 已合并进 kernel32，Windows 7+ 都有）：
;   psapi::EnumProcesses → 系统 PID 数组（事先 System::Alloc 好缓冲区）
;   对每个 PID：kernel32::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_VM_READ)
;              psapi::GetModuleBaseNameW 取基名 → kernel32::lstrcmpiW 与 "SegShare.exe" 比较（不区分大小写）
; 打不开的进程（系统/其它用户）跳过；同名内核进程 mihomo.exe 不匹配；绝不调用 TerminateProcess。
; 只用 NSIS 自带的 System.dll（没有额外插件）。
; 写法要点（NSIS System 插件在 32 位安装器里调 64 位系统 API）：
;   - 捕获输出的 Unicode 字符串用 “w .R1” 这类目标寄存器写法，不能用 “w .r1”；
;   - 指针/句柄只做比较，不参与运算；整数 PID 用 i 类型传。
; ---------------------------------------------------------------------------
Function CheckAppRunning
  StrCpy $AppRunning "0"
  System::Alloc 4096        ; PID 数组（最多 1024 个）
  Pop $R0
  System::Alloc 4           ; EnumProcesses 返回的字节数
  Pop $R1
  System::Call 'psapi::EnumProcesses(p R0, i 4096, p R1)i.R2'
  IntCmp $R2 0 done
  System::Call '*$R1(i .R3)'
  IntCmp $R3 0 done
  System::Alloc 4           ; 读出当前条目 PID 的暂存
  Pop $R4
  System::Alloc 520         ; 基名缓冲区（260 个 UTF-16 字符）
  Pop $R5
  System::Alloc 4
  Pop $R6
  StrCpy $R7 0              ; 数组字节下标
  scan:
  IntCmpU $R7 $R3 scan_done
  IntOp $R8 $R0 + $R7
  System::Call 'kernel32::RtlMoveMemory(p R4, p R8, i 4)'
  System::Call '*$R4(i .R9)'  ; $R9 = PID
  StrCmp $R9 0 next
  System::Call 'kernel32::OpenProcess(i 0x1010, i 0, i R9)p.R2'
  StrCmp $R2 0 next
  System::Call 'psapi::GetModuleBaseNameW(p R2, p 0, p R5, i 260)i.R1'
  IntCmp $R1 0 close_process
  System::Call 'kernel32::lstrcpyW(w .R6, p R5)i.R1'
  System::Call 'kernel32::lstrcmpiW(w R6, w "${APP_EXE}")i.R1'
  IntCmp $R1 0 found
  close_process:
  System::Call 'kernel32::CloseHandle(p R2)'
  next:
  IntOp $R7 $R7 + 4
  Goto scan
  found:
  StrCpy $AppRunning "1"
  System::Call 'kernel32::CloseHandle(p R2)'
  scan_done:
  done:
  System::Free $R0
  System::Free $R1
  System::Free $R4
  System::Free $R5
  System::Free $R6
FunctionEnd

; 安装前调用：若主程序在运行，请用户退出后点「重试」；点「取消」则 Abort 中止安装。
; 不强杀。回滚由 NSIS 在 Abort 时负责（此处尚未写入安装文件）。
Function CheckAppNotRunningForInstall
  Call CheckAppRunning
  ${If} $AppRunning == "1"
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "检测到 ${APP_NAME} 正在运行。$\r$\n$\r$\n请先退出 ${APP_NAME}（可从系统托盘退出），然后点击「重试」。$\r$\n点击「取消」将退出安装。" /SD IDRETRY
    Call CheckAppRunning
    ${If} $AppRunning == "1"
      Abort "安装已取消：${APP_NAME} 仍在运行，请先退出后再运行安装程序。"
    ${EndIf}
  ${EndIf}
FunctionEnd

; 卸载时调用：逻辑同安装前检测（卸载器里也检查一次）。
Function un.CheckAppRunning
  StrCpy $AppRunning "0"
  System::Alloc 4096
  Pop $R0
  System::Alloc 4
  Pop $R1
  System::Call 'psapi::EnumProcesses(p R0, i 4096, p R1)i.R2'
  IntCmp $R2 0 done
  System::Call '*$R1(i .R3)'
  IntCmp $R3 0 done
  System::Alloc 4
  Pop $R4
  System::Alloc 520
  Pop $R5
  System::Alloc 4
  Pop $R6
  StrCpy $R7 0
  scan:
  IntCmpU $R7 $R3 scan_done
  IntOp $R8 $R0 + $R7
  System::Call 'kernel32::RtlMoveMemory(p R4, p R8, i 4)'
  System::Call '*$R4(i .R9)'
  StrCmp $R9 0 next
  System::Call 'kernel32::OpenProcess(i 0x1010, i 0, i R9)p.R2'
  StrCmp $R2 0 next
  System::Call 'psapi::GetModuleBaseNameW(p R2, p 0, p R5, i 260)i.R1'
  IntCmp $R1 0 close_process
  System::Call 'kernel32::lstrcpyW(w .R6, p R5)i.R1'
  System::Call 'kernel32::lstrcmpiW(w R6, w "${APP_EXE}")i.R1'
  IntCmp $R1 0 found
  close_process:
  System::Call 'kernel32::CloseHandle(p R2)'
  next:
  IntOp $R7 $R7 + 4
  Goto scan
  found:
  StrCpy $AppRunning "1"
  System::Call 'kernel32::CloseHandle(p R2)'
  scan_done:
  done:
  System::Free $R0
  System::Free $R1
  System::Free $R4
  System::Free $R5
  System::Free $R6
FunctionEnd

Function .onInit
  ; 仅支持 64 位 Windows 10 / 11；本程序为 64 位。
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "${APP_NAME} 需要 64 位 Windows 10 或 Windows 11。"
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
FunctionEnd

; ---------------------------------------------------------------------------
; 安装
; ---------------------------------------------------------------------------
; 可选组件：桌面快捷方式（默认勾选，归入 § 可选；卸载时一并删除）。
Section "桌面快捷方式" SectionDesk
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  ; 桌面快捷方式依赖程序已装好；NSIS 会自动把它排在 SectionMain 之后。
SectionEnd
LangString DESC_SectionDesk ${LANG_SIMPCHINESE} "在桌面创建 ${APP_NAME} 快捷方式。不需要时可以取消勾选。"

Section "-SegShare" SectionMain
  ; 写入任何安装文件之前，先检测并请用户退出正在运行的实例。
  Call CheckAppNotRunningForInstall

  SetOutPath "$INSTDIR"
  SetOverwrite on
  File "${SRC}\${APP_EXE}"
  SetOutPath "$INSTDIR\core"
  File "${SRC}\${APP_CORE}"
  SetOutPath "$INSTDIR\LICENSES"
  File "LICENSES\SegShare-GPL-3.0.txt"
  File "LICENSES\Mihomo-GPL-3.0.txt"
  File "LICENSES\THIRD-PARTY-NOTICES.txt"
  SetOutPath "$INSTDIR"
  ; 「关于」页展示的构建信息（由构建脚本从 CARGO_PKG_VERSION 生成，放在免安装目录根下）。
  ; 必须在上面那句 SetOutPath 之后：否则它会落进 LICENSES\，而卸载是按 $INSTDIR\BUILDINFO.txt 删的，
  ; 删不到就会留下一个卸不掉的目录。
  File "${SRC}\BUILDINFO.txt"

  ; 卸载程序（放最后写，避免安装未完成时出现半截的卸载入口）。
  WriteUninstaller "$INSTDIR\${APP_UNINSTALLER}"

  ; 开始菜单快捷方式（始终创建，归入必须组件，不可取消）。
  CreateDirectory "$SMPROGRAMS"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  ; 只写当前用户的卸载登记（HKCU），不写 HKLM。
  WriteRegStr HKCU "${APP_REGKEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${APP_REGKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${APP_REGKEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${APP_REGKEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKCU "${APP_REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${APP_REGKEY}" "UninstallString" '"$INSTDIR\${APP_UNINSTALLER}"'
  WriteRegStr HKCU "${APP_REGKEY}" "QuietUninstallString" '"$INSTDIR\${APP_UNINSTALLER}" /S'
  WriteRegDWORD HKCU "${APP_REGKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${APP_REGKEY}" "NoRepair" 1
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SectionDesk} $(DESC_SectionDesk)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ---------------------------------------------------------------------------
; 卸载
; ---------------------------------------------------------------------------
Function un.onInit
  StrCpy $KeepData "1"
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Section "Uninstall"
  ; 1) 若主程序仍在运行，先请用户从托盘退出（不强杀）；用户取消则中止卸载。
  Call un.CheckAppRunning
  ${If} $AppRunning == "1"
    un_running_loop:
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "检测到 ${APP_NAME} 正在运行。$\r$\n$\r$\n请先退出 ${APP_NAME}（可从系统托盘退出），然后点击「重试」。$\r$\n点击「取消」将停止卸载。" /SD IDRETRY
    Call un.CheckAppRunning
    ${If} $AppRunning == "1"
      Goto un_running_loop
    ${EndIf}
  ${EndIf}

  ; 2) 询问是否保留配置与日志：默认「是（保留）」；选「否」才删除。
  ;    凭据管理器不在此处处理，只在文字里告知如何手动删除。
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON1 "是否保留配置与日志？$\r$\n$\r$\n选择「是」：保留配置与日志（推荐）。$\r$\n选择「否」：删除配置与日志。$\r$\n$\r$\nWindows 凭据管理器中的 ${APP_NAME} 条目不会被本卸载程序删除；如需清除，请打开「凭据管理器 → Windows 凭据」，手动删除名为 ${APP_NAME} 的条目。" /SD IDYES IDNO un_remove_data
  StrCpy $KeepData "1"
  Goto un_ask_done
  un_remove_data:
  StrCpy $KeepData "0"
  un_ask_done:

  ; 3) 删除快捷方式。
  Delete "$SMPROGRAMS\${APP_NAME}.lnk"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  ; 4) 删除程序文件（先内核/许可/构建信息，再主程序与卸载器本身）。
  Delete "$INSTDIR\${APP_CORE}"
  RMDir "$INSTDIR\core"
  Delete "$INSTDIR\LICENSES\SegShare-GPL-3.0.txt"
  Delete "$INSTDIR\LICENSES\Mihomo-GPL-3.0.txt"
  Delete "$INSTDIR\LICENSES\THIRD-PARTY-NOTICES.txt"
  RMDir "$INSTDIR\LICENSES"
  Delete "$INSTDIR\BUILDINFO.txt"
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${APP_UNINSTALLER}"
  RMDir "$INSTDIR"

  ; 5) 删除当前用户的卸载登记。
  DeleteRegKey HKCU "${APP_REGKEY}"

  ; 6) 用户选择「不保留」时才删除配置与日志；不碰凭据管理器。
  ${If} $KeepData == "0"
    RMDir /r "$APPDATA\${APP_NAME}"
    RMDir /r "$LOCALAPPDATA\${APP_NAME}\logs"
    RMDir "$LOCALAPPDATA\${APP_NAME}"
    DetailPrint "已删除配置与日志。"
  ${Else}
    DetailPrint "已保留配置与日志。"
  ${EndIf}

  DetailPrint "Windows 凭据管理器中的 ${APP_NAME} 条目未被删除。如需清除，请打开凭据管理器 → Windows 凭据，删除名为 ${APP_NAME} 的条目。"
SectionEnd
