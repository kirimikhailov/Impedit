@echo off
rem MinGW-w64: windres вшивает иконку, манифест (визуальные стили) и версию
windres -O coff Impedit.rc -o Impedit_res.o || exit /b 1
g++ -std=c++17 -O2 -municode -mwindows Impedit.cpp Impedit_res.o -o Impedit.exe -lcomctl32 -lcomdlg32 -lole32 -luuid -luxtheme -lshell32 -lgdi32 -static
rem MSVC: rc Impedit.rc  &&  cl /EHsc /O2 /DUNICODE Impedit.cpp Impedit.res /link /SUBSYSTEM:WINDOWS comctl32.lib comdlg32.lib ole32.lib uuid.lib uxtheme.lib shell32.lib
