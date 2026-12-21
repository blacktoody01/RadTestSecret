# Roda as migrations em ordem (001 até a última, ou até -Ate) e para no primeiro erro.
# Para um banco descartável, passe -Banco com outro nome: os scripts são copiados para uma
# pasta temporária com RAD_RadTestSecurity trocado pelo nome dado, e o banco real não é tocado.
#
#   .\database\executar-todas.ps1 -Servidor ".\SQLTESTE2022" -Banco RAD_RadTestSecurity_CI
#   .\database\executar-todas.ps1 -Servidor "(localdb)\RadTestCI" -Ate 27
param(
    [string]$Servidor = "(localdb)\RadTestCI",
    [string]$Banco = "RAD_RadTestSecurity",
    [int]$Ate = 999
)
$ErrorActionPreference = "Stop"
$pasta = $PSScriptRoot
$temp = Join-Path ([IO.Path]::GetTempPath()) "radtest-migrations-$Banco"
New-Item -ItemType Directory -Force $temp | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)

$scripts = Get-ChildItem $pasta -Filter "*.sql" | Where-Object { $_.Name -match "^\d{3}_" } | Sort-Object Name |
    Where-Object { [int]$_.Name.Substring(0, 3) -le $Ate }

foreach ($s in $scripts) {
    $texto = [IO.File]::ReadAllText($s.FullName, $utf8)
    if ($Banco -ne "RAD_RadTestSecurity") { $texto = $texto.Replace("RAD_RadTestSecurity", $Banco) }
    $copia = Join-Path $temp $s.Name
    [IO.File]::WriteAllText($copia, $texto, $utf8)

    # 001 cria o banco a partir do master; as demais rodam dentro dele (várias não têm USE).
    $bd = if ($s.Name -like "001_*") { "master" } else { $Banco }
    Write-Host "==> $($s.Name)"
    sqlcmd -S $Servidor -E -d $bd -b -f 65001 -i $copia
    if ($LASTEXITCODE -ne 0) { throw "Falhou em $($s.Name) (código $LASTEXITCODE)." }
}
Write-Host "OK: $($scripts.Count) migration(s) em $Servidor / $Banco."
