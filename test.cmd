@echo off
cd /d "%~dp0"
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /r:System.Web.Extensions.dll /main:Test /out:HostsTests.exe Dns.cs Window.cs tests\HostsTests.cs tests\WindowTests.cs
if errorlevel 1 exit /b 1
HostsTests.exe
exit /b %errorlevel%
