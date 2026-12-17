import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Grid, Chip,
  Dialog, DialogTitle, DialogContent, DialogActions,
  FormControlLabel, Checkbox, Alert, LinearProgress,
  Table, TableHead, TableRow, TableCell, TableBody,
  alpha, Tooltip, TextField, MenuItem,
} from '@mui/material';
import {
  BugReport as BugIcon, PlayArrow as PlayIcon, Stop as StopIcon,
  Assessment as ReportIcon, TravelExplore as ExploreIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { alvoApi, dastApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

function fnErroDast(aErro: unknown, aAlvoNome?: string, aAmbiente?: string) {
  const raw = (aErro as any)?.response?.data?.erro ?? '';
  if (/gest[aã]o\s+de\s+desconto/i.test(raw)) {
    return `${aAlvoNome ?? 'Este alvo'} (${aAmbiente ?? 'ambiente atual'}) não tem rotas deste sistema para DAST. Descubra as rotas no ambiente e selecione o que será explorado.`;
  }
  return raw || 'Não foi possível iniciar o DAST. Confira a API e as rotas do alvo.';
}

/** Rota-modelo do conector Genérico (raiz e health) ou arquivo estático: não é rota do sistema. */
function fnEhRotaGenerica(r: { caminho: string; descricao?: string | null }) {
  const caminho = (r.caminho ?? '').split('?')[0].replace(/\/+$/, '') || '/';
  if ((caminho === '/' && r.descricao === 'Raiz da aplicação') || (caminho === '/health' && r.descricao === 'Health endpoint')) return true;
  return /\.(webmanifest|json|js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|xml|html?)$/i.test(caminho);
}

interface DastPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
}

const VETORES = [
  { id: 'SQLi',          label: 'Injeção SQL (SQLi)',     cor: '#7B1FA2', descricao: 'Testa inputs que podem vazar dados do banco via SQL injection' },
  { id: 'XSS',           label: 'Cross-Site Scripting',   cor: '#C62828', descricao: 'Detecta se scripts injetados são refletidos ou armazenados' },
  { id: 'CSRF',          label: 'CSRF',                   cor: '#C62828', descricao: 'Verifica proteção contra requisições cross-site forjadas' },
  { id: 'JWT',           label: 'Bypass JWT / Auth',      cor: '#8D522B', descricao: 'Testa alg:none, token manipulado, brute-force de secret fraco' },
  { id: 'IDOR',          label: 'IDOR',                   cor: '#C47D00', descricao: 'Tenta acessar recursos de outros usuários trocando IDs' },
  { id: 'BizLogic',      label: 'Business Logic',         cor: '#C47D00', descricao: 'Valores negativos, quantidades inválidas, bypass de aprovação' },
  { id: 'PathTraversal', label: 'Path Traversal / LFI',   cor: '#C62828', descricao: 'Tenta ler arquivos fora do wwwroot (../appsettings.json)' },
  { id: 'Misconfig',     label: 'Security Misconfig',     cor: '#0277BD', descricao: 'Swagger, debug endpoints, stack trace, headers expostos' },
];

const severidadeOrder = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };

export function DastPage({ alvoId, alvoNome, alvoAmbiente }: DastPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();

  const [vetoresSelecionados, setVetoresSelecionados] = useState<string[]>(
    ['SQLi', 'XSS', 'CSRF', 'JWT', 'Misconfig']
  );
  const [modo, setModo] = useState<'Rapido' | 'Completo'>('Rapido');
  const [cbConfirmacao, setCbConfirmacao] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [rotaIds, setRotaIds] = useState<number[]>([]);
  const [msgDescoberta, setMsgDescoberta] = useState<string | null>(null);
  const [filtroRota, setFiltroRota] = useState('');
  const [filtroMetodo, setFiltroMetodo] = useState('TODOS');

  const { data: alvoDetalhe } = useQuery({
    queryKey: ['alvo', alvoId],
    queryFn: () => alvoApi.buscar(alvoId!).then(r => r.data),
    enabled: !!alvoId,
  });

  // Só as rotas do sistema: sem repetidas, sem as rotas-modelo do conector Genérico (/ e /health)
  // e sem arquivos (manifest, imagens…), que não são rota de API para atacar.
  const todasRotasAlvo: any[] = alvoDetalhe?.rotas ?? [];
  const rotasAlvo: any[] = todasRotasAlvo.filter((r: any, i: number, lista: any[]) =>
    !fnEhRotaGenerica(r)
    && lista.findIndex((x: any) => x.metodo === r.metodo && x.caminho.toLowerCase() === r.caminho.toLowerCase()) === i);
  const rotasOcultas = todasRotasAlvo.length - rotasAlvo.length;

  const { data: historico = [] } = useQuery({
    queryKey: ['dast-historico', alvoId],
    queryFn: () => alvoId ? dastApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('dast', alvoId, historico);

  const { data: runAtual } = useQuery({
    queryKey: ['dast-run', runAtivo],
    queryFn: () => dastApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === 'Rodando' || status === 'Aguardando' ? 3000 : false;
    },
  });

  const iniciarMutation = useMutation({
    mutationFn: (dto: unknown) => dastApi.iniciar(dto),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      setDialogOpen(false);
      qc.invalidateQueries({ queryKey: ['dast-historico', alvoId] });
    },
  });

  const descobrirMutation = useMutation({
    mutationFn: () => alvoApi.descobrirRotas(alvoId!),
    onSuccess: (res) => {
      const d = res.data;
      qc.invalidateQueries({ queryKey: ['alvo', alvoId] });
      const ids = (d.rotas ?? [])
        .filter((r: any) => r.permiteAtaque && !fnEhRotaGenerica(r))
        .map((r: any) => r.id);
      setRotaIds(ids);
      setMsgDescoberta(
        d.fonte
          ? `${d.novas} rota(s) novas de ${d.alvoNome} (${d.ambiente}) · fonte: ${d.fonte}`
          : `Nenhum Swagger/OpenAPI encontrado em ${d.urlBase}. Cadastre a URL do Swagger em Alvos ou inclua as rotas na mão.`
      );
    },
  });

  useEffect(() => {
    if (!dialogOpen) return;
    const marcadas = rotasAlvo.filter((r) => r.permiteAtaque).map((r) => r.id as number);
    setRotaIds(marcadas.length ? marcadas : rotasAlvo.map((r) => r.id as number));
    setMsgDescoberta(null);
    setFiltroRota('');
    setFiltroMetodo('TODOS');
  }, [dialogOpen, alvoId]);

  const handleIniciar = () => {
    if (!alvoId || !cbConfirmacao) return;
    iniciarMutation.mutate({
      alvoId,
      vetores: vetoresSelecionados,
      modo,
      confirmacaoExplicita: true,
      rotaIds,
    });
  };

  const toggleRota = (id: number) =>
    setRotaIds((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]);

  // Filtro + marcar/desmarcar em massa (age só sobre as rotas visíveis no filtro)
  const termo = filtroRota.trim().toLowerCase();
  const rotasVisiveis = rotasAlvo.filter((r: any) =>
    (filtroMetodo === 'TODOS' || r.metodo === filtroMetodo) &&
    (!termo || `${r.metodo} ${r.caminho} ${r.descricao ?? ''}`.toLowerCase().includes(termo)));
  const idsVisiveis = rotasVisiveis.map((r: any) => r.id as number);
  const marcadasVisiveis = idsVisiveis.filter((id) => rotaIds.includes(id)).length;
  const todasVisiveisMarcadas = idsVisiveis.length > 0 && marcadasVisiveis === idsVisiveis.length;
  const metodosDisponiveis = Array.from(new Set(rotasAlvo.map((r: any) => r.metodo as string))).sort();

  const fnMarcarVisiveis = (aMarcar: boolean) =>
    setRotaIds((prev) => aMarcar
      ? Array.from(new Set([...prev, ...idsVisiveis]))
      : prev.filter((id) => !idsVisiveis.includes(id)));

  const toggleVetor = (id: string) =>
    setVetoresSelecionados(prev =>
      prev.includes(id) ? prev.filter(v => v !== id) : [...prev, id]);

  const alertasOrdenados = runAtual?.alertas?.sort((a: any, b: any) =>
    (severidadeOrder[a.severidade as keyof typeof severidadeOrder] ?? 5) -
    (severidadeOrder[b.severidade as keyof typeof severidadeOrder] ?? 5)
  ) ?? [];

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 0.5 }}>
            <BugIcon sx={{ color: '#C62828', fontSize: 28 }} />
            <Typography variant="h5" sx={{ fontWeight: 700 }}>
              Ataque DAST
            </Typography>
            <Chip label="OWASP ZAP" size="small" sx={{
              backgroundColor: alpha('#C62828', 0.1),
              color: '#C62828', fontWeight: 700, fontSize: 10,
            }} />
          </Box>
          <Typography variant="body2" color="text.secondary">
            Scan ativo contra {alvoNome ?? '(nenhum alvo selecionado)'} — ambiente: <strong>{alvoAmbiente ?? '—'}</strong>
            {' · '}Para ver o que a API deixou ler ou gravar sem JWT, use Validação Inteligente.
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Chip
            label="Rápido"
            onClick={() => setModo('Rapido')}
            color={modo === 'Rapido' ? 'error' : 'default'}
            variant={modo === 'Rapido' ? 'filled' : 'outlined'}
          />
          <Chip
            label="Completo"
            onClick={() => setModo('Completo')}
            color={modo === 'Completo' ? 'error' : 'default'}
            variant={modo === 'Completo' ? 'filled' : 'outlined'}
          />
          <Button
            variant="contained"
            color="error"
            startIcon={<PlayIcon />}
            onClick={() => setDialogOpen(true)}
            disabled={!alvoId}
            sx={{ borderRadius: 2, minWidth: 160 }}
          >
            Iniciar Scan DAST
          </Button>
        </Box>
      </Box>

      {/* Seleção de vetores */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 2 }}>
            Vetores de Ataque
          </Typography>
          <Grid container spacing={1.5}>
            {VETORES.map((v) => (
              <Grid size={{ xs: 12, sm: 6, md: 3 }} key={v.id}>
                <Box
                  onClick={() => toggleVetor(v.id)}
                  sx={{
                    p: 1.5, borderRadius: 2, cursor: 'pointer',
                    border: `2px solid ${vetoresSelecionados.includes(v.id) ? v.cor : alpha(v.cor, 0.2)}`,
                    background: vetoresSelecionados.includes(v.id) ? alpha(v.cor, 0.08) : 'transparent',
                    transition: 'all 0.2s',
                    '&:hover': { background: alpha(v.cor, 0.06) },
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
                    <Checkbox
                      checked={vetoresSelecionados.includes(v.id)}
                      size="small"
                      sx={{ p: 0, color: v.cor, '&.Mui-checked': { color: v.cor } }}
                    />
                    <Typography variant="body2" sx={{ fontWeight: 700,  color: v.cor, fontSize: 12 }}>
                      {v.label}
                    </Typography>
                  </Box>
                  <Typography variant="caption" color="text.secondary" sx={{ fontSize: 10, display: 'block', pl: 3.5 }}>
                    {v.descricao}
                  </Typography>
                </Box>
              </Grid>
            ))}
          </Grid>
        </CardContent>
      </Card>

      {/* Run ativo */}
      {runAtual && (
        <Card sx={{ mb: 3, border: `2px solid ${alpha('#C62828', 0.3)}` }}>
          <CardContent>
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2 }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                <StatusBubble status={runAtual.status} size="medium" />
                <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                  Run #{runAtual.id} — {alvoNome}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button size="small" variant="outlined" startIcon={<ReportIcon />}
                  onClick={() => navigate(`/historico/relatorio/Dast/${runAtual.id}`)}>
                  Relatório completo
                </Button>
                {runAtual.status === 'Rodando' && (
                  <Button size="small" color="error" startIcon={<StopIcon />}
                    onClick={() => dastApi.cancelar(runAtual.id)}>
                    Cancelar
                  </Button>
                )}
              </Box>
            </Box>
            {(runAtual.status === 'Rodando' || runAtual.status === 'Aguardando') && (
              <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>
                O scan continua no servidor. Pode mudar de módulo — ao voltar, o progresso segue daqui.
              </Alert>
            )}
            {runAtual.status === 'Erro' && (
              <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
                <strong>O DAST parou em {runAtual.progresso}% — não é a checagem defensiva. </strong>
                {runAtual.relatorioUrl && !String(runAtual.relatorioUrl).startsWith('http')
                  ? runAtual.relatorioUrl
                  : 'O OWASP ZAP não chegou a rodar. Esta API precisa do Java 17 (o instalador do ZAP já deixa um JRE Adoptium). Inicie o scan de novo após subir a API nova.'}
              </Alert>
            )}
            <LinearProgress
              variant="determinate"
              value={runAtual.progresso}
              color="error"
              sx={{ borderRadius: 2, height: 8, mb: 2 }}
            />
            <Typography variant="caption" color="text.secondary">
              {runAtual.progresso}% concluído
            </Typography>

            {/* Contadores de severidade */}
            {runAtual.totalAlertas != null && (
              <Grid container spacing={1} sx={{ mt: 2 }}>
                {[
                  { label: 'Critical', valor: runAtual.alertasCritical, cor: '#7B1FA2' },
                  { label: 'High',     valor: runAtual.alertasHigh,     cor: '#C62828' },
                  { label: 'Medium',   valor: runAtual.alertasMedium,   cor: '#C47D00' },
                  { label: 'Low',      valor: runAtual.alertasLow,      cor: '#0B8F6E' },
                ].map(s => (
                  <Grid size={3} key={s.label}>
                    <Box sx={{ textAlign: 'center', p: 1, borderRadius: 2, background: alpha(s.cor, 0.08) }}>
                      <Typography variant="h6" sx={{ fontWeight: 800,  color: s.cor }}>{s.valor ?? 0}</Typography>
                      <Typography variant="caption" sx={{ color: s.cor, fontWeight: 700, fontSize: 10 }}>{s.label}</Typography>
                    </Box>
                  </Grid>
                ))}
              </Grid>
            )}
          </CardContent>
        </Card>
      )}

      {/* Tabela de alertas */}
      {alertasOrdenados.length > 0 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>
              Alertas Encontrados ({alertasOrdenados.length})
            </Typography>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Severidade</TableCell>
                  <TableCell>Vulnerabilidade</TableCell>
                  <TableCell>Categoria</TableCell>
                  <TableCell>URL / Parâmetro</TableCell>
                  <TableCell>CWE</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {alertasOrdenados.map((alerta: any) => (
                  <TableRow key={alerta.id} hover>
                    <TableCell><StatusBubble status={alerta.severidade} /></TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>{alerta.nome}</Typography>
                      {alerta.evidencia && (
                        <Typography variant="caption" color="text.secondary" sx={{
                          display: 'block', maxWidth: 300, overflow: 'hidden',
                          textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        }}>
                          {alerta.evidencia}
                        </Typography>
                      )}
                    </TableCell>
                    <TableCell>
                      <Chip label={alerta.categoria} size="small" sx={{ fontSize: 10 }} />
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace', fontSize: 11 }}>
                        {alerta.url?.replace(/^https?:\/\/[^/]+/, '')}
                      </Typography>
                      {alerta.parametro && (
                        <Chip label={alerta.parametro} size="small" sx={{ ml: 1, fontSize: 10, fontFamily: 'monospace' }} />
                      )}
                    </TableCell>
                    <TableCell>
                      {alerta.cweId && (
                        <Tooltip title="Ver CWE">
                          <Chip
                            label={`CWE-${alerta.cweId}`}
                            size="small"
                            component="a"
                            href={`https://cwe.mitre.org/data/definitions/${alerta.cweId}.html`}
                            target="_blank"
                            clickable
                            sx={{ fontSize: 10, fontFamily: 'monospace' }}
                          />
                        </Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Dialog de confirmação */}
      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <BugIcon sx={{ color: '#C62828' }} />
          Confirmar Scan DAST
        </DialogTitle>
        <DialogContent>
          <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
            Este scan executa ataques simulados só contra <strong>{alvoNome}</strong> ({alvoAmbiente}).
            As rotas abaixo são deste alvo — não de outro produto.
          </Alert>
          <Typography variant="body2" gutterBottom>
            <strong>Alvo:</strong> {alvoNome}
          </Typography>
          <Typography variant="body2" gutterBottom>
            <strong>Ambiente:</strong> {alvoAmbiente}
          </Typography>
          <Typography variant="body2" gutterBottom>
            <strong>Vetores:</strong> {vetoresSelecionados.join(', ')}
          </Typography>
          <Typography variant="body2" gutterBottom>
            <strong>Modo:</strong> {modo}
          </Typography>

          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mt: 2, mb: 1 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
              Rotas deste ambiente ({rotaIds.length} selecionada(s))
            </Typography>
            <Button
              size="small"
              variant="outlined"
              startIcon={<ExploreIcon />}
              disabled={!alvoId || descobrirMutation.isPending}
              onClick={() => descobrirMutation.mutate()}
            >
              {descobrirMutation.isPending ? 'Lendo Swagger…' : 'Descobrir rotas no ambiente'}
            </Button>
          </Box>
          {msgDescoberta && (
            <Alert severity={msgDescoberta.startsWith('Nenhum') ? 'warning' : 'success'} sx={{ mb: 1, borderRadius: 2 }}>
              {msgDescoberta}
            </Alert>
          )}
          {rotasOcultas > 0 && (
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
              {rotasOcultas} rota(s) ocultas: repetidas, rotas-modelo do conector (/ e /health) ou arquivos (manifest, imagens).
            </Typography>
          )}
          {rotasAlvo.length === 0 ? (
            <Alert severity="info" sx={{ mb: 1, borderRadius: 2 }}>
              {alvoNome} ({alvoAmbiente}) ainda não tem rotas do sistema cadastradas.
              Clique em «Descobrir rotas no ambiente» para ler o Swagger desta URL, ou preencha a Swagger URL da API no cadastro do alvo.
            </Alert>
          ) : (
            <>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, flexWrap: 'wrap' }}>
              <FormControlLabel
                sx={{ mr: 1 }}
                control={
                  <Checkbox
                    id="cbMarcarTodasRotas"
                    size="small"
                    checked={todasVisiveisMarcadas}
                    indeterminate={marcadasVisiveis > 0 && !todasVisiveisMarcadas}
                    disabled={idsVisiveis.length === 0}
                    onChange={(e) => fnMarcarVisiveis(e.target.checked)}
                  />
                }
                label={
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {termo || filtroMetodo !== 'TODOS' ? `Marcar as ${idsVisiveis.length} filtradas` : `Marcar todas (${idsVisiveis.length})`}
                  </Typography>
                }
              />
              <TextField
                id="edtFiltroRota"
                size="small"
                placeholder="Filtrar rotas (ex.: abastecimentos)"
                value={filtroRota}
                onChange={(e) => setFiltroRota(e.target.value)}
                sx={{ flex: 1, minWidth: 200 }}
              />
              <TextField
                id="cbxFiltroMetodo"
                select
                size="small"
                label="Método"
                value={filtroMetodo}
                onChange={(e) => setFiltroMetodo(e.target.value)}
                sx={{ width: 120 }}
              >
                <MenuItem value="TODOS">Todos</MenuItem>
                {metodosDisponiveis.map((m) => <MenuItem key={m} value={m}>{m}</MenuItem>)}
              </TextField>
              <Tooltip title="Desmarca as rotas DELETE: o scan não manda apagar registros">
                <Button
                  size="small"
                  disabled={!rotasAlvo.some((r: any) => r.metodo === 'DELETE' && rotaIds.includes(r.id))}
                  onClick={() => setRotaIds((prev) => prev.filter((id) => rotasAlvo.find((r: any) => r.id === id)?.metodo !== 'DELETE'))}
                >
                  Tirar DELETE
                </Button>
              </Tooltip>
            </Box>
            <Box sx={{ maxHeight: 240, overflow: 'auto', border: '1px solid', borderColor: 'divider', borderRadius: 1, px: 1 }}>
              {rotasVisiveis.length === 0 && (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', py: 1 }}>
                  Nenhuma rota com esse filtro.
                </Typography>
              )}
              {rotasVisiveis.map((r: any) => (
                <FormControlLabel
                  key={r.id}
                  sx={{ display: 'flex', alignItems: 'center', py: 0.25 }}
                  control={
                    <Checkbox
                      size="small"
                      checked={rotaIds.includes(r.id)}
                      onChange={() => toggleRota(r.id)}
                    />
                  }
                  label={
                    <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
                      {r.metodo} {r.caminho}
                      {r.descricao ? ` · ${r.descricao}` : ''}
                    </Typography>
                  }
                />
              ))}
            </Box>
            </>
          )}

          {iniciarMutation.isError && (
            <Alert severity="error" sx={{ mt: 2, borderRadius: 2 }}>
              {fnErroDast(iniciarMutation.error, alvoNome, alvoAmbiente)}
            </Alert>
          )}
          <Box sx={{ mt: 2 }}>
            <FormControlLabel
              control={
                <Checkbox
                  id="cbConfirmacao"
                  checked={cbConfirmacao}
                  onChange={(e) => setCbConfirmacao(e.target.checked)}
                  color="error"
                />
              }
              label={
                <Typography variant="body2">
                  Confirmo que estou autorizado a executar scan DAST neste alvo e que esta ação será auditada.
                </Typography>
              }
            />
          </Box>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDialogOpen(false)} variant="outlined">Cancelar</Button>
          <Button
            onClick={handleIniciar}
            variant="contained"
            color="error"
            disabled={!cbConfirmacao || iniciarMutation.isPending || rotaIds.length === 0}
            startIcon={<PlayIcon />}
          >
            {iniciarMutation.isPending ? 'Iniciando...' : 'Iniciar Scan'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
