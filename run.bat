@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

set "WORKSPACE="
set "DEVICE_SERIAL="
set "PKG_FILTER="
set "ASE_APK="
set "COLLECT_MODE=full"
set "ANALYSIS_MODE=full"
set "IGNORE_REGISTERED=0"
set "SKIP_COMPONENTS=0"
set "SKIP_JAVA=0"
set "SKIP_NATIVE=0"
set "SKIP_POST=0"
set "ANALYZE_ONLY=0"
set "DEX_EXPORT_FLAG=0"
set "RUN_DEX_EXPORT=1"
set "PROBE_FAILED=0"

:parse_args
if "%~1"=="" goto :args_done
set "ARG=%~1"

if /i "%ARG%"=="-h" goto :show_help
if /i "%ARG%"=="--help" goto :show_help
if "%ARG%"=="/?" goto :show_help

if /i "%ARG%"=="--analyze-only" (
    set "COLLECT_MODE=skip"
    set "ANALYZE_ONLY=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--skip-collect" (
    set "COLLECT_MODE=skip"
    set "ANALYZE_ONLY=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--collect-only" (
    set "ANALYSIS_MODE=collect_only"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--probe-only" (
    set "COLLECT_MODE=probe_only"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--dex-export" (
    set "DEX_EXPORT_FLAG=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="-d" (
    set "DEVICE_SERIAL=%~2"
    shift
    shift
    goto :parse_args
)
if /i "%ARG%"=="--device" (
    set "DEVICE_SERIAL=%~2"
    shift
    shift
    goto :parse_args
)
if /i "%ARG%"=="-s" (
    set "PKG_FILTER=-s"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--system" (
    set "PKG_FILTER=-s"
    shift
    goto :parse_args
)
if "%ARG%"=="-3" (
    set "PKG_FILTER=-3"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--third-party" (
    set "PKG_FILTER=-3"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--ase-apk" (
    set "ASE_APK=%~2"
    shift
    shift
    goto :parse_args
)
if /i "%ARG%"=="--ignore-registered" (
    set "IGNORE_REGISTERED=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--skip-components" (
    set "SKIP_COMPONENTS=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--skip-java" (
    set "SKIP_JAVA=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--skip-native" (
    set "SKIP_NATIVE=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="--skip-post" (
    set "SKIP_POST=1"
    shift
    goto :parse_args
)
if /i "%ARG%"=="-o" (
    set "WORKSPACE=%~2"
    shift
    shift
    goto :parse_args
)
if /i "%ARG%"=="--output" (
    set "WORKSPACE=%~2"
    shift
    shift
    goto :parse_args
)

if not defined WORKSPACE (
    set "WORKSPACE=%~1"
    shift
    goto :parse_args
)

echo Error: Unexpected argument: %~1 >&2
goto :show_help_err

:args_done
if not defined WORKSPACE (
    echo Error: ^<workspace_dir^> is required. >&2
    goto :show_help_err
)

rem Resolve mode interactions (mirrors run.sh)
if "%DEX_EXPORT_FLAG%"=="1" if "%ANALYZE_ONLY%"=="0" if not "%COLLECT_MODE%"=="probe_only" (
    set "COLLECT_MODE=skip"
    set "SKIP_JAVA=1"
    set "SKIP_NATIVE=1"
    set "SKIP_POST=1"
    set "RUN_DEX_EXPORT=1"
    goto :modes_resolved
)
if "%COLLECT_MODE%"=="probe_only" (
    set "SKIP_COMPONENTS=1"
    set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"
    goto :modes_resolved
)
if "%ANALYZE_ONLY%"=="1" if "%DEX_EXPORT_FLAG%"=="0" (
    set "RUN_DEX_EXPORT=0"
    goto :modes_resolved
)
if "%ANALYSIS_MODE%"=="collect_only" set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"
if "%SKIP_COMPONENTS%"=="1" set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"
if "%SKIP_JAVA%"=="1" set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"
if "%SKIP_NATIVE%"=="1" set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"
if "%SKIP_POST%"=="1" set "RUN_DEX_EXPORT=%DEX_EXPORT_FLAG%"

:modes_resolved
if not exist "%WORKSPACE%" mkdir "%WORKSPACE%"
for %%I in ("%WORKSPACE%") do set "WORKSPACE=%%~fI"

rem Detect Python executable
set "PY_CMD="
if defined PYTHON (
    set "PY_CMD=%PYTHON%"
) else (
    where python >nul 2>&1 && set "PY_CMD=python"
)
if not defined PY_CMD (
    where py >nul 2>&1 && set "PY_CMD=py -3"
)
if not defined PY_CMD (
    where python3 >nul 2>&1 && set "PY_CMD=python3"
)
if not defined PY_CMD (
    echo Error: Python 3 not found in PATH. Set PYTHON environment variable or install Python 3.9+. >&2
    exit /b 1
)

rem ==============================================================================
rem Phase 1: Collector
rem ==============================================================================
if not "%COLLECT_MODE%"=="skip" (
    echo ============================================================
    echo [ASE] Phase 1/4: Firmware Collection ^(collector^)
    echo ============================================================

    call :check_adb_device
    if "!HAS_DEVICE!"=="1" (
        set "COLLECT_ARGS=-o "%WORKSPACE%""
        if defined DEVICE_SERIAL set "COLLECT_ARGS=!COLLECT_ARGS! -d "!DEVICE_SERIAL!""
        if defined PKG_FILTER set "COLLECT_ARGS=!COLLECT_ARGS! !PKG_FILTER!"
        if defined ASE_APK set "COLLECT_ARGS=!COLLECT_ARGS! --ase-apk "!ASE_APK!""
        if "%COLLECT_MODE%"=="probe_only" set "COLLECT_ARGS=!COLLECT_ARGS! --probe-only"
        if "%ANALYSIS_MODE%"=="collect_only" set "COLLECT_ARGS=!COLLECT_ARGS! --skip-probe"

        set "ACC_FILE=%WORKSPACE%\accessible_services.txt"
        set "BEFORE_ACC_STAMP="
        if exist "!ACC_FILE!" (
            for %%F in ("!ACC_FILE!") do set "BEFORE_ACC_STAMP=%%~tF_%%~zF"
        )

        echo [*] Running collector on device...
        %PY_CMD% "%SCRIPT_DIR%\collector\collect.py" !COLLECT_ARGS!
        if errorlevel 1 exit /b !ERRORLEVEL!

        if not "%PKG_FILTER%"=="-3" if not "%ANALYSIS_MODE%"=="collect_only" (
            set "AFTER_ACC_STAMP="
            if exist "!ACC_FILE!" (
                for %%F in ("!ACC_FILE!") do set "AFTER_ACC_STAMP=%%~tF_%%~zF"
            )
            if not exist "!ACC_FILE!" (
                set "PROBE_FAILED=1"
            ) else (
                findstr /C:"Row:" "!ACC_FILE!" >nul 2>&1
                if errorlevel 1 (
                    set "PROBE_FAILED=1"
                ) else if defined BEFORE_ACC_STAMP (
                    if "!BEFORE_ACC_STAMP!"=="!AFTER_ACC_STAMP!" set "PROBE_FAILED=1"
                )
            )
        )
    ) else (
        if "%COLLECT_MODE%"=="probe_only" (
            echo Error: --probe-only specified, but no adb device detected. >&2
            exit /b 1
        )
        if exist "%WORKSPACE%\packages" (
            echo [!] Warning: No adb device detected, but existing firmware dump found in '%WORKSPACE%'.
            echo [!] Skipping collection and proceeding directly to analysis...
        ) else if exist "%WORKSPACE%\service_list.txt" (
            echo [!] Warning: No adb device detected, but existing firmware dump found in '%WORKSPACE%'.
            echo [!] Skipping collection and proceeding directly to analysis...
        ) else (
            echo Error: No adb device detected and '%WORKSPACE%' is not an existing firmware dump. >&2
            echo Please connect a device via adb or provide an existing dump directory. >&2
            exit /b 1
        )
    )
)

if "%ANALYSIS_MODE%"=="collect_only" (
    echo.
    echo ============================================================
    echo [ASE] Collection Completed Successfully!
    echo ============================================================
    echo Dump directory: %WORKSPACE%
    exit /b 0
)

rem ==============================================================================
rem Phase 2: Java Analyzer
rem ==============================================================================
if "%SKIP_JAVA%"=="0" (
    echo.
    echo ============================================================
    echo [ASE] Phase 2/4: Java Components ^& AIDL Analysis ^(java_analyzer^)
    echo ============================================================

    call :ensure_analyzer_jar
    if errorlevel 1 exit /b !ERRORLEVEL!

    set "JAVA_ARGS="%WORKSPACE%""
    if "%SKIP_COMPONENTS%"=="1" set "JAVA_ARGS=!JAVA_ARGS! --aidl"
    if "%IGNORE_REGISTERED%"=="1" set "JAVA_ARGS=!JAVA_ARGS! --ignore-registered"

    if not defined JAVA_OPTS set "JAVA_OPTS=-XX:MaxRAMPercentage=50.0"
    java !JAVA_OPTS! -jar "!JAR_PATH!" !JAVA_ARGS!
    if errorlevel 1 exit /b !ERRORLEVEL!
)

rem ==============================================================================
rem Phase 3: Native Analyzer
rem ==============================================================================
if "%SKIP_NATIVE%"=="0" (
    echo.
    echo ============================================================
    echo [ASE] Phase 3/4: Native AIDL Analysis ^(native_analyzer^)
    echo ============================================================

    set "NATIVE_ARGS="%WORKSPACE%""
    if "%IGNORE_REGISTERED%"=="1" set "NATIVE_ARGS=!NATIVE_ARGS! --ignore-registered"

    %PY_CMD% "%SCRIPT_DIR%\native_analyzer\native_analyzer.py" !NATIVE_ARGS!
    if errorlevel 1 exit /b !ERRORLEVEL!
)

rem ==============================================================================
rem Phase 4: Post Analyzer
rem ==============================================================================
if "%SKIP_POST%"=="0" (
    echo.
    echo ============================================================
    echo [ASE] Phase 4/4: Reconciliation ^& Gap Analysis ^(post_analyzer^)
    echo ============================================================

    %PY_CMD% "%SCRIPT_DIR%\post_analyzer\post_analyzer.py" "%WORKSPACE%"
    if errorlevel 1 exit /b !ERRORLEVEL!
)

rem ==============================================================================
rem Phase 5: DEX Feature Database Export
rem ==============================================================================
if "%RUN_DEX_EXPORT%"=="1" (
    echo.
    echo ============================================================
    echo [ASE] Phase 5: DEX Feature Database Export ^(dex_index.db^)
    echo ============================================================

    call :ensure_analyzer_jar
    if errorlevel 1 exit /b !ERRORLEVEL!

    if not defined JAVA_OPTS set "JAVA_OPTS=-XX:MaxRAMPercentage=50.0"
    java !JAVA_OPTS! -jar "!JAR_PATH!" "%WORKSPACE%" --dex-export
    if errorlevel 1 exit /b !ERRORLEVEL!
)

rem ==============================================================================
rem Summary
rem ==============================================================================
echo.
echo ============================================================
echo [ASE] Pipeline Execution Completed!
echo ============================================================
echo Workspace directory: %WORKSPACE%
echo Output artifacts:
if exist "%WORKSPACE%\all_comp.json" echo   - Full Components:        %WORKSPACE%\all_comp.json
if exist "%WORKSPACE%\accessible_comp.json" echo   - Accessible Components:  %WORKSPACE%\accessible_comp.json
if exist "%WORKSPACE%\service_aidl.txt" echo   - Registered Java AIDL:   %WORKSPACE%\service_aidl.txt
if exist "%WORKSPACE%\accessible_service_aidl.txt" echo   - Accessible Java AIDL:   %WORKSPACE%\accessible_service_aidl.txt
if exist "%WORKSPACE%\native_aidl.txt" echo   - Native AIDL:            %WORKSPACE%\native_aidl.txt
if exist "%WORKSPACE%\accessible_native_aidl.txt" echo   - Accessible Native AIDL: %WORKSPACE%\accessible_native_aidl.txt
if exist "%WORKSPACE%\unresolved_accessible_services.txt" echo   - Unresolved Blindspots:  %WORKSPACE%\unresolved_accessible_services.txt
if exist "%WORKSPACE%\dex_index.db" echo   - DEX Feature DB:         %WORKSPACE%\dex_index.db
if "%PROBE_FAILED%"=="1" (
    echo. >&2
    echo [ERROR] Failed to obtain accessible_services.txt from AttackSurfaceExplorer. >&2
    echo         Please unlock the device / verify ASE APK permissions, then re-run: >&2
    echo           run.bat "%WORKSPACE%" --probe-only >&2
)
echo.
exit /b 0

rem ==============================================================================
rem Helpers
rem ==============================================================================
:ensure_analyzer_jar
set "JAR_PATH=%SCRIPT_DIR%\java_analyzer\build\libs\analyzer-1.0.0-all.jar"
set "NEED_BUILD=0"
if not exist "%JAR_PATH%" set "NEED_BUILD=1"
if "%REBUILD%"=="1" set "NEED_BUILD=1"
if "%NEED_BUILD%"=="1" (
    echo [*] Building java_analyzer jar ^(analyzer-1.0.0-all.jar^)...
    pushd "%SCRIPT_DIR%\java_analyzer"
    call gradlew.bat shadowJar
    set "BUILD_RC=!ERRORLEVEL!"
    popd
    if not "!BUILD_RC!"=="0" exit /b !BUILD_RC!
    if not exist "%JAR_PATH%" (
        echo Error: Build finished but %JAR_PATH% was not found. >&2
        exit /b 1
    )
)
exit /b 0

:check_adb_device
set "HAS_DEVICE=0"
where adb >nul 2>&1
if errorlevel 1 exit /b 0
if defined DEVICE_SERIAL (
    for /f "skip=1 tokens=1,2" %%A in ('adb devices 2^>nul') do (
        if "%%A"=="%DEVICE_SERIAL%" if "%%B"=="device" set "HAS_DEVICE=1"
    )
) else (
    for /f "skip=1 tokens=1,2" %%A in ('adb devices 2^>nul') do (
        if "%%B"=="device" set "HAS_DEVICE=1"
    )
)
exit /b 0

:show_help
call :print_help
exit /b 0

:show_help_err
call :print_help
exit /b 1

:print_help
echo Usage: %~nx0 [OPTIONS] ^<workspace_dir^>
echo.
echo Run the end-to-end Android Framework Attack Surface Explorer pipeline:
echo   [Collector] -^> [Java Analyzer] -^> [Native Analyzer] -^> [Post Analyzer] -^> [DexExport]
echo.
echo Arguments:
echo   ^<workspace_dir^>         Directory for dumped firmware and analysis results.
echo.
echo Workflow Modes:
echo   ^(default^)               Full pipeline: collect, analyze, and export dex_index.db.
echo   --analyze-only, --skip-collect
echo                           Skip collection phase, run Java/Native/Post analyzers only.
echo   --collect-only          Run firmware collection only ^(skip probe and analysis phases^).
echo   --probe-only            Only refresh accessible_services.txt on device, then re-run
echo                           service-accessibility-dependent stages ^(Java AIDL, Native, Post^).
echo   --dex-export            Export full DEX feature database ^(dex_index.db^) only ^(combine with
echo                           --analyze-only to run both^).
echo.
echo Collector Options:
echo   -d, --device ^<serial^>   Target adb device serial ID.
echo   -s, --system            Only dump system packages.
echo   -3, --third-party       Only dump third-party packages.
echo   --ase-apk ^<path^>        Path to custom AttackSurfaceExplorer APK.
echo.
echo Analyzer Options:
echo   --ignore-registered     Do not filter by service_list.txt; output all discovered AIDL services.
echo   --skip-components       Skip component accessibility analysis.
echo   --skip-java             Skip Java analysis ^(components and Java AIDL^).
echo   --skip-native           Skip Native AIDL analysis.
echo   --skip-post             Skip Post reconciliation analysis.
echo.
echo General Options:
echo   -h, --help              Show this help message.
echo.
echo Examples:
echo   run.bat C:\firmware\pixel8
echo   run.bat C:\firmware\pixel8 --analyze-only
echo   run.bat C:\firmware\pixel8 --probe-only
echo   run.bat C:\firmware\pixel8 --dex-export
exit /b 0
