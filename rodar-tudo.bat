@echo off
setlocal EnableExtensions
title RadTestSecurity - fechar e subir tudo

cd /d "%~dp0"
set "ROOT=%~dp0"
set "API=%ROOT%src\RadTestSecurity.Api"
set "UI=%ROOT%src\rad-test-security-ui"
set "ZAPDIR="
if exist "%ProgramFiles%\ZAP\Zed Attack Proxy\zap.bat" set "ZAPDIR=%ProgramFiles%\ZAP\Zed Attack Proxy"
if exist "%ProgramFiles(x86)%\ZAP\Zed Attack Proxy\zap.bat" set "ZAPDIR=%ProgramFiles(x86)%\ZAP\Zed Attack Proxy"

echo.
echo  ============================================
echo   RAD RadTestSecurity - fechar e subir tudo
echo  ============================================
echo.

where dotnet >nul 2>&1
if errorlevel 1 (
  echo  [ERRO] .NET SDK nao encontrado. Instale o .NET 8.
  pause
  exit /b 1
)
where node >nul 2>&1
if errorlevel 1 (
  echo  [ERRO] Node.js nao encontrado. Instale o Node 20+.
  pause
  exit /b 1
)
if not exist "%API%\RadTestSecurity.Api.csproj" (
  echo  [ERRO] API nao encontrada:
  echo         %API%
  pause
  exit /b 1
)
if not exist "%UI%\package.json" (
  echo  [ERRO] UI nao encontrada:
  echo         %UI%
  pause
  exit /b 1
)

echo  [0/5] Encerrando portas 5189, 5173 e 8090...
taskkill /FI "WINDOWTITLE eq RAD API*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq RAD UI*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq RAD ZAP*" /T /F >nul 2>&1
taskkill /IM RadTestSecurity.Api.exe /T /F >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ports=5189,5173,8090; foreach($p in $ports){ Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue } }"
ping -n 3 127.0.0.1 >nul

if not exist "%UI%\node_modules\" (
  echo  [1/5] npm install na UI...
  pushd "%UI%"
  call npm install
  if errorlevel 1 (
    popd
    echo  [ERRO] npm install falhou.
    pause
    exit /b 1
  )
  popd
) else (
  echo  [1/5] node_modules ok.
)

echo  [2/5] Compilando a API...
pushd "%API%"
dotnet build --nologo -v q
if errorlevel 1 (
  popd
  echo  [ERRO] Falha no build da API.
  pause
  exit /b 1
)
popd

echo  [3/5] Subindo API  http://localhost:5189
start "RAD API :5189" /D "%API%" cmd /k dotnet run --launch-profile http --no-build

echo  [4/5] Subindo UI   http://localhost:5173
start "RAD UI :5173" /D "%UI%" cmd /k npm run dev

if defined ZAPDIR (
  echo  [5/5] Subindo ZAP  http://localhost:8090
  start "RAD ZAP :8090" /D "%ZAPDIR%" cmd /k zap.bat -daemon -port 8090 -config api.disablekey=true
) else (
  echo  [5/5] ZAP nao instalado. DAST fica em Erro 0%%.
  echo         Rode tools\zap\instalar-zap.bat como Administrador.
)

echo.
echo  Aguardando a API...
set /a TENT=0
:espera_api
set /a TENT+=1
powershell -NoProfile -Command "try { Invoke-WebRequest -Uri http://localhost:5189/swagger/index.html -UseBasicParsing -TimeoutSec 2 | Out-Null; exit 0 } catch { exit 1 }"
if not errorlevel 1 goto api_ok
if %TENT% GEQ 40 (
  echo  [AVISO] API ainda nao respondeu. Abrindo o navegador assim mesmo.
  goto abre
)
ping -n 2 127.0.0.1 >nul
goto espera_api

:api_ok
echo  API no ar.
:abre
start "" http://localhost:5173

echo.
echo  Janelas: RAD API :5189  e  RAD UI :5173
if defined ZAPDIR echo           RAD ZAP :8090
echo.
echo  Login: admin@radinfo.com.br
echo  Senha: veja SENHA-LOCAL.txt
echo.
echo  Rode este bat de novo para fechar e abrir tudo.
echo.
pause
endlocal
exit /b 0
