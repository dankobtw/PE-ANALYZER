@echo off
echo Building simple version...
cd simple
g++ -o pe_analyzer_simple.exe pe_analyzer_simple.cpp
if %errorlevel% neq 0 (
    echo [!] simple build failed
) else (
    echo [OK] simple\pe_analyzer_simple.exe
)
cd ..

echo.
echo Building advanced version...
cd advanced
g++ -o pe_analyzer.exe PE.cpp imports.cpp
if %errorlevel% neq 0 (
    echo [!] advanced build failed
) else (
    echo [OK] advanced\pe_analyzer.exe
)
cd ..

echo.
echo Building GUI version...
cd gui
if exist app_icon.ico (
    windres resources.rc -O coff -o resources.o
    g++ -o pe_gui.exe main.cpp pe_analysis.cpp string_utils.cpp resources.o -mwindows -lcomdlg32 -lcomctl32
) else (
    g++ -o pe_gui.exe main.cpp pe_analysis.cpp string_utils.cpp -mwindows -lcomdlg32 -lcomctl32
)
if %errorlevel% neq 0 (
    echo [!] gui build failed
) else (
    echo [OK] gui\pe_gui.exe
)
cd ..

echo.
echo Done.
pause
