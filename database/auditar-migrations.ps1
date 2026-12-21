# Confere se as tabelas (dbo.X) e colunas (COL_LENGTH('dbo.X','Y')) citadas nas migrations
# 020–039 existem no banco. Rode num banco migrado SEM as migrations novas para auditá-las.
# tabelas.txt e colunas.txt vão para uma pasta temporária (fora do repositório).
#
#   .\database\auditar-migrations.ps1 -Servidor ".\SQLTESTE2022" -Banco RAD_RadTestSecurity_CI
param(
    [string]$Servidor = "(localdb)\RadTestCI",
    [string]$Banco = "RAD_RadTestSecurity"
)
$temp = Join-Path ([IO.Path]::GetTempPath()) "radtest-auditoria"
New-Item -ItemType Directory -Force $temp | Out-Null
$tabelas = Join-Path $temp "tabelas.txt"
$colunas = Join-Path $temp "colunas.txt"

sqlcmd -S $Servidor -E -d $Banco -h -1 -W -Q "SET NOCOUNT ON; SELECT name FROM sys.objects WHERE type IN ('U','SO')" | Set-Content $tabelas  # tabelas e sequences (023 cria dbo.SeqCodigoAlvo)
sqlcmd -S $Servidor -E -d $Banco -h -1 -W -Q "SET NOCOUNT ON; SELECT OBJECT_NAME(object_id)+'.'+name FROM sys.columns" | Set-Content $colunas

Get-ChildItem (Join-Path $PSScriptRoot "0[23]*.sql") | ForEach-Object {
    $arq = $_
    (Select-String -Path $arq.FullName -Pattern 'dbo\.(\w+)' -AllMatches).Matches |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | ForEach-Object {
            if (-not (Select-String -Path $tabelas -Pattern "^$_\s*$" -Quiet)) {
                Write-Host "TABELA INEXISTENTE: $_ em $($arq.Name)"
            }
        }
    (Select-String -Path $arq.FullName -Pattern 'COL_LENGTH\(''dbo\.(\w+)'',''(\w+)''\)') | ForEach-Object {
        $t = $_.Matches[0].Groups[1].Value; $c = $_.Matches[0].Groups[2].Value
        if (-not (Select-String -Path $colunas -Pattern "^$t\.$c\s*$" -Quiet)) {
            Write-Host "COLUNA INEXISTENTE: $t.$c em $($arq.Name)"
        }
    }
}
