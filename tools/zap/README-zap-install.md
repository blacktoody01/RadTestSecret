# RAD RadTestSecurity — Instalação e Setup

## Instalação do OWASP ZAP (obrigatório para o módulo DAST)

### Opção 0: script (recomendado)

Clique com o direito em `tools\zap\instalar-zap.bat` → **Executar como administrador**.

O `.bat` usa winget (`ZAP.ZAP`) e, se faltar, Chocolatey (`zaproxy`). Sem os dois, abre a página de download.

### Opção 1: winget (recomendado, Windows 10+)
```powershell
winget install ZAP.ZAP
```

### Opção 2: Chocolatey
```powershell
choco install zaproxy -y
```

### Opção 3: Download manual
Acesse: https://www.zaproxy.org/download/
Baixe: ZAP_2_x_x_windows.exe
Instale em: C:\Program Files\ZAP\Zed Attack Proxy\

---

## Verificar instalação

```powershell
# Testar se ZAP está instalado
Test-Path "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"

# Iniciar ZAP em modo daemon (para teste manual)
& "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" -daemon -port 8090 -config api.disablekey=true

# Verificar API REST do ZAP
Invoke-RestMethod "http://localhost:8090/JSON/core/view/version/"
```

---

## Configuração no appsettings.json

```json
{
  "Dast": {
    "ZapHost": "localhost",
    "ZapPorta": "8090",
    "TimeoutSegundos": "600"
  }
}
```

---

## Notas de segurança

- O ZAP só receberá URLs que estão cadastradas na tabela `Alvo` do banco
- O daemon ZAP deve rodar localmente (não expor a porta 8090 externamente)
- Configure firewall para bloquear acesso externo à porta 8090
