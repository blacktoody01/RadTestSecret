@echo off
setlocal EnableExtensions
title RAD RadTestSecurity - Instalar OWASP ZAP (DAST)

echo.
echo  ============================================
echo   RadTestSecurity — dependencias do DAST
echo  ============================================
echo   Instala o OWASP ZAP (scanner). Sem ele o
echo   modulo DAST fica em Erro 0%%.
echo.

net session >nul 2>&1
if errorlevel 1 (
  echo  [ERRO] Abra este .bat como Administrador:
  echo         botao direito ^> Executar como administrador
  pause
  exit /b 1
)

set "ZAP1=%ProgramFiles%\ZAP\Zed Attack Proxy\zap.bat"
set "ZAP2=%ProgramFiles(x86)%\ZAP\Zed Attack Proxy\zap.bat"

if exist "%ZAP1%" goto :ja_instalado
if exist "%ZAP2%" goto :ja_instalado

echo  [1/2] Procurando winget...
where winget >nul 2>&1
if not errorlevel 1 (
  echo  [2/2] Instalando ZAP.ZAP via winget...
  winget install --id ZAP.ZAP -e --accept-package-agreements --accept-source-agreements
  if errorlevel 1 (
    echo  winget falhou. Tentando Chocolatey...
    goto :choco
  )
  goto :conferir
)

:choco
where choco >nul 2>&1
if not errorlevel 1 (
  echo  [2/2] Instalando zaproxy via Chocolatey...
  choco install zaproxy -y
  goto :conferir
)

echo  [ERRO] Nem winget nem Chocolatey encontrados.
echo  Baixe o instalador Windows em:
echo  https://www.zaproxy.org/download/
start "" "https://www.zaproxy.org/download/"
pause
exit /b 1

:conferir
timeout /t 2 /nobreak >nul
if exist "%ZAP1%" goto :ok
if exist "%ZAP2%" goto :ok
echo.
echo  [AVISO] Instalacao terminou, mas zap.bat nao foi achado.
echo  Caminhos esperados pelo RadTestSecurity:
echo    %ZAP1%
echo    %ZAP2%
echo  Reinicie o PC se o instalador pediu e rode este bat de novo.
pause
exit /b 2

:ja_instalado
echo  ZAP ja esta instalado.
goto :ok

:ok
echo.
echo  [OK] OWASP ZAP pronto.
if exist "%ZAP1%" echo  %ZAP1%
if exist "%ZAP2%" echo  %ZAP2%
echo.
echo  Proximo passo:
echo   1. Feche e abra de novo a API do RadTestSecurity
echo   2. Em Ataque DAST, clique Iniciar Scan
echo   O ZAP sobe sozinho em daemon na porta 8090.
echo.
pause
endlocal
exit /b 0
