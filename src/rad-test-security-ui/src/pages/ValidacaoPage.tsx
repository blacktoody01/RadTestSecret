import { Fragment, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert,
  LinearProgress, Table, TableHead, TableRow, TableCell, TableBody,
  Chip, Stack, IconButton,
} from '@mui/material';
import {
  Psychology as BrainIcon, PlayArrow as PlayIcon,
  Assessment as ReportIcon, ExpandMore as ExpandIcon, ExpandLess as CollapseIcon,
} from '@mui/icons-material';
import { EvidenciaBloco } from '../components/validacao/EvidenciaBloco';
import { CartaoFuzzing, ehFuzzing } from '../components/validacao/CartaoFuzzing';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { BotaoCancelar } from '../components/shared/BotaoCancelar';
import { ConfirmacaoDialog } from '../components/shared/ConfirmacaoDialog';
import { validacaoApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

interface ValidacaoPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
}

const impactoCor: Record<string, string> = {
  Critical: '#C62828',
  High: '#C47D00',
  Medium: '#0277BD',
  Info: '#4A5568',
};

export function ValidacaoPage({ alvoId, alvoNome, alvoAmbiente }: ValidacaoPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [aberta, setAberta] = useState<number | null>(null);

  const { data: historico = [] } = useQuery({
    queryKey: ['validacao-historico', alvoId],
    queryFn: () => alvoId ? validacaoApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('validacao', alvoId, historico);

  const { data: runAtual } = useQuery({
    queryKey: ['validacao-run', runAtivo],
    queryFn: () => validacaoApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === 'Rodando' || status === 'Aguardando' ? 1500 : false;
    },
  });

  const iniciarMutation = useMutation({
    mutationFn: () => validacaoApi.iniciar({
      alvoId,
      confirmacaoExplicita: true,
      confirmouProducao: false,
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      setDialogOpen(false);
      qc.invalidateQueries({ queryKey: ['validacao-historico', alvoId] });
    },
  });

  const run = runAtual ?? historico[0];
  const resultados = run?.resultados ?? [];
  const conquistas = resultados.filter((r: any) => r.conseguiu && r.tipoProva !== 'IndicadorDast' && !ehFuzzing(r));

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <BrainIcon color="primary" />
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Validação Inteligente</Typography>
            <Chip label="Autorizada" size="small" color="primary" />
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, maxWidth: 720 }}>
            Provas controladas em {alvoNome ?? '(nenhum alvo)'} · {alvoAmbiente ?? '—'}.
            Mostra o que a API deixou ler ou gravar sem JWT e o que já estava exposto.
            Não executa injeção SQL nem grava registro real de negócio no banco.
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<PlayIcon />}
          disabled={!alvoId || iniciarMutation.isPending || alvoAmbiente === 'Cliente'}
          title={alvoAmbiente === 'Cliente' ? 'Bloqueado em alvos de Cliente: rode só em Dev ou Homolog.' : undefined}
          onClick={() => setDialogOpen(true)}
        >
          {alvoAmbiente === 'Cliente' ? 'Bloqueado em Cliente' : 'Iniciar validação'}
        </Button>
      </Box>

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>
          Selecione o alvo na sidebar e marque as rotas com PermiteAtaque.
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 3 }}>
        {[
          { t: '1. Exposição', d: 'Swagger, appsettings e web.config acessíveis sem login.' },
          { t: '2. Leitura sem JWT', d: 'GET nas rotas autenticadas do alvo (cadastros, listagens, relatórios).' },
          { t: '3. Escrita sem JWT', d: 'POST/PUT/DELETE com body marcador — não cria registro de negócio.' },
          { t: '4. Indicador DAST', d: 'Cruza o último scan ZAP. Não prova INSERT no banco.' },
          { t: '5. Fuzzing (OpenAPI)', d: 'Dados inválidos em cada operação do contrato: acha 500, stack trace e validação faltando.' },
        ].map((c) => (
          <Grid size={{ xs: 12, sm: 6, md: 2.4 }} key={c.t}>
            <Card sx={{ height: '100%' }}>
              <CardContent>
                <Typography sx={{ fontWeight: 700, mb: 0.5 }}>{c.t}</Typography>
                <Typography variant="caption" color="text.secondary">{c.d}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {run && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <StatusBubble status={run.status} size="medium" />
                <Typography sx={{ fontWeight: 700 }}>Run #{run.id}</Typography>
              </Stack>
              <Stack direction="row" spacing={1}>
                <BotaoCancelar tipo="Validacao" run={run} />
                <Button variant="outlined" startIcon={<ReportIcon />}
                  onClick={() => navigate(`/historico/relatorio/Validacao/${run.id}`)}>
                  Relatório completo
                </Button>
              </Stack>
            </Box>

            {(run.status === 'Rodando' || run.status === 'Aguardando') && (
              <LinearProgress variant="determinate" value={run.progresso ?? 0} sx={{ height: 8, borderRadius: 2, mb: 2 }} />
            )}

            {run.resumoNarrativa && (
              <Alert severity={conquistas.length ? 'error' : 'success'} sx={{ mb: 2, borderRadius: 2 }}>
                {run.resumoNarrativa}
              </Alert>
            )}

            <Grid container spacing={2} sx={{ mb: 2 }}>
              {[
                { label: 'Leu sem JWT', valor: run.conseguiuLer ?? 0, cor: '#C62828' },
                { label: 'Aceitou escrita', valor: run.conseguiuGravar ?? 0, cor: '#8D522B' },
                { label: 'Exposições', valor: run.exposicoes ?? 0, cor: '#C47D00' },
                { label: 'Indicadores DAST', valor: run.indicadoresInjecao ?? 0, cor: '#7B1FA2' },
              ].map((k) => (
                <Grid size={{ xs: 6, md: 3 }} key={k.label}>
                  <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: `1px solid ${k.cor}33` }}>
                    <Typography variant="h4" sx={{ fontWeight: 800, color: k.cor }}>{k.valor}</Typography>
                    <Typography variant="caption">{k.label}</Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>

            {conquistas.length > 0 && (
              <Box sx={{ mb: 2 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 1, color: '#C62828' }}>
                  O que conseguiu fazer
                </Typography>
                {conquistas.map((r: any) => (
                  <Alert key={r.id} severity="error" sx={{ mb: 1, borderRadius: 2, cursor: 'pointer' }}
                    onClick={() => setAberta(r.id)}>
                    <strong>{r.metodo} {r.rota}</strong> — {r.detalhe}
                  </Alert>
                ))}
              </Box>
            )}

            <CartaoFuzzing resultados={resultados} />

            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ width: 30 }} />
                  <TableCell>Prova</TableCell>
                  <TableCell>Rota</TableCell>
                  <TableCell>HTTP</TableCell>
                  <TableCell>Conseguiu?</TableCell>
                  <TableCell>O que aconteceu</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {resultados.map((r: any) => (
                  <Fragment key={r.id}>
                  <TableRow hover sx={{ cursor: 'pointer' }} onClick={() => setAberta(a => (a === r.id ? null : r.id))}>
                    <TableCell>
                      <IconButton size="small">{aberta === r.id ? <CollapseIcon fontSize="small" /> : <ExpandIcon fontSize="small" />}</IconButton>
                    </TableCell>
                    <TableCell>
                      <Chip size="small" label={r.tipoProva} sx={{
                        fontWeight: 700, color: impactoCor[r.impacto] ?? '#4A5568',
                        border: `1px solid ${impactoCor[r.impacto] ?? '#4A5568'}44`,
                      }} />
                    </TableCell>
                    <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{r.metodo} {r.rota}</TableCell>
                    <TableCell>{r.statusHttp ?? '—'}</TableCell>
                    <TableCell>{r.conseguiu ? 'Sim' : 'Não'}</TableCell>
                    <TableCell>
                      <Typography variant="caption">{r.detalhe}</Typography>
                    </TableCell>
                  </TableRow>
                  {aberta === r.id && (
                    <TableRow>
                      <TableCell colSpan={6} sx={{ bgcolor: 'rgba(0,0,0,0.02)' }}>
                        {r.evidencia ? <EvidenciaBloco texto={r.evidencia} /> : (
                          <Typography variant="caption" color="text.secondary">A resposta veio vazia.</Typography>
                        )}
                        {r.recomendacao && (
                          <Alert severity="info" sx={{ mt: 1, borderRadius: 2 }}>
                            <strong>Como corrigir: </strong>{r.recomendacao}
                          </Alert>
                        )}
                      </TableCell>
                    </TableRow>
                  )}
                  </Fragment>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Histórico deste alvo</Typography>
          {historico.length === 0 ? (
            <Typography color="text.secondary">Nenhuma validação executada.</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Run</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Leu</TableCell>
                  <TableCell>Gravou</TableCell>
                  <TableCell>Início</TableCell>
                  <TableCell align="center">Relatório</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {historico.map((r: any) => (
                  <TableRow key={r.id} hover sx={{ cursor: 'pointer' }} onClick={() => setRunAtivo(r.id)}>
                    <TableCell>#{r.id}</TableCell>
                    <TableCell><StatusBubble status={r.status} /></TableCell>
                    <TableCell>{r.conseguiuLer ?? 0}</TableCell>
                    <TableCell>{r.conseguiuGravar ?? 0}</TableCell>
                    <TableCell>{new Date(r.iniciadoEm).toLocaleString('pt-BR')}</TableCell>
                    <TableCell align="center" onClick={(e) => e.stopPropagation()}>
                      <Button size="small" startIcon={<ReportIcon />}
                        onClick={() => navigate(`/historico/relatorio/Validacao/${r.id}`)}>
                        Ver
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmacaoDialog
        open={dialogOpen}
        titulo="Autorizar validação inteligente"
        mensagem={`Vou provar, de forma controlada, o que ${alvoNome ?? 'este alvo'} deixa ler ou gravar sem JWT nas rotas com PermiteAtaque. Não envio injeção SQL e não crio registro de negócio.`}
        alerta="Só Dev ou Homolog. O relatório guarda os dados reais que a rota devolver sem login, para o dev corrigir."
        requireCheck
        checkLabel="Autorizo esta validação controlada neste alvo."
        loading={iniciarMutation.isPending}
        confirmLabel="Iniciar"
        erro={(iniciarMutation.error as any)?.response?.data?.erro
          ?? (iniciarMutation.isError ? 'Não foi possível iniciar. Confira as rotas deste alvo.' : null)}
        onClose={() => {
          setDialogOpen(false);
          iniciarMutation.reset();
        }}
        onConfirm={() => iniciarMutation.mutate()}
      />
    </Box>
  );
}
