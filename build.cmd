@echo off
rem Baut SelbstSchutz und schreibt die komplette Ausgabe nach build.log
cd /d "%~dp0"
echo Baue SelbstSchutz (Release) ... das dauert beim ersten Mal ein paar Minuten.
echo ===== cargo build --release ===== > build.log
cargo build --release >> build.log 2>&1
set BUILD_ERR=%ERRORLEVEL%
echo. >> build.log
echo ===== cargo test --release ===== >> build.log
cargo test --release >> build.log 2>&1
set TEST_ERR=%ERRORLEVEL%
echo BUILD_EXIT=%BUILD_ERR% TEST_EXIT=%TEST_ERR% >> build.log
type build.log
echo.
if "%BUILD_ERR%"=="0" (echo Fertig: target\release\selbstschutz.exe) else (echo Build fehlgeschlagen - siehe build.log)
pause
