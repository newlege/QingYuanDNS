@echo off
cd /d "%~dp0"
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /optimize+ /target:winexe /platform:x64 /win32icon:QingYuan.ico /r:System.Web.Extensions.dll /out:QingYuanDNS.exe Dns.cs Window.cs
exit /b %errorlevel%
