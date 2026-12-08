@echo off
rem PortWatch launcher (console window).
rem
rem This is a thin wrapper around portwatch_exe.py, which is also what
rem PortWatch.exe runs. Keeping one code path means the batch file and the
rem .exe always behave the same: they pick the database for the network you are
rem on, seed it on the first visit, print which one was opened, then serve.
rem
rem Prefer double-clicking PortWatch.exe if it is present - it needs no Python.

cd /d %~dp0
python portwatch_exe.py %*
pause
