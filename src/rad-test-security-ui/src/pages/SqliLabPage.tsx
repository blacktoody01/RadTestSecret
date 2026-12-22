import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert,
  LinearProgress, Table, TableHead, TableRow, TableCell, TableBody,
  Chip, Stack, ToggleButton, ToggleButtonGroup, alpha,
} from '@mui/material';
import {
  Storage as SqlIcon, PlayArrow as PlayIcon,
  Assessment as ReportIcon, Warning as WarningIcon,
  Shield as ShieldIcon, BugReport as BugIcon,
  Lock as LockIcon, GppBad as VulnIcon,
  CheckCircle as SafeIcon, Error as ErrorIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { BotaoCancelar } from '../components/shared/BotaoCancelar';
import { ConfirmacaoDialog } from '../components/shared/ConfirmacaoDialog';
import { sqliLabApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';
import { TabelaResultadosSqli } from '../components/sqli/TabelaResultadosSqli';
import { naoTestou } from '../components/sqli/naoTestou';

interface SqliLabPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
}

const categoriaCor: Record<string, string> = {
  UnionBased: '#B71C1C',
  BooleanBased: '#C62828',
  ErrorBased: '#D84315',
  TimeBased: '#E65100',
  StackedQuery: '#880E4F',
  CommentInjection: '#4A148C',
};

const categoriaLabel: Record<string, string> = {
  UnionBased: 'Union-Based',
  BooleanBased: 'Boolean-Based',
  ErrorBased: 'Error-Based',
  TimeBased: 'Time-Based',
  StackedQuery: 'Stacked Query',
  CommentInjection: 'Comment Injection',
};

export function SqliLabPage({ alvoId, alvoNome, alvoAmbiente }: SqliLabPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [modo, setModo] = useState<'Select' | 'Insert'>('Select');

  const { data: historico = [] } = useQuery({
    queryKey: ['sqli-lab-historico', alvoId],
    queryFn: () => alvoId ? sqliLabApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: (q) => (q.state.data ?? []).some((r: any) => r.status === 'Rodando' || r.status === 'Aguardando') ? 5000 : 30000,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('sqli-lab', alvoId, historico);

  // Sem run escolhida, mostra a mais recente (o histórico vem sem os resultados, que são pesados)
  const runExibida: number | null = runAtivo ?? historico[0]?.id ?? null;

  const { data: runAtual } = useQuery({
    queryKey: ['sqli-lab-run', runExibida],
    queryFn: () => sqliLabApi.buscar(runExibida!).then(r => r.data),
    enabled: !!runExibida,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === 'Rodando' || status === 'Aguardando' ? 3000 : false;
    },
  });

  const iniciarMutation = useMutation({
    mutationFn: () => sqliLabApi.iniciar({
      alvoId,
      modo,
      confirmacaoExplicita: true,
      confirmouGravacao: modo === 'Insert',
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      setDialogOpen(false);
      qc.invalidateQueries({ queryKey: ['sqli-lab-historico', alvoId] });
    },
  });

  const run = runAtual?.id === runExibida ? runAtual : historico.find((h: any) => h.id === runExibida) ?? runAtual;
  const resultados = run?.resultados ?? [];
  const vulneraveis = resultados.filter((r: any) => r.conseguiu);
  // Recalcula pelos resultados quando carregados (runs antigas gravaram 401/404 como "seguro")
  const contagem = resultados.length > 0 ? {
    seguros: resultados.filter((r: any) => !r.conseguiu && !naoTestou(r)).length,
    erros: resultados.filter(naoTestou).length,
  } : null;
  const nadaTestado = resultados.length > 0 && resultados.every(naoTestou);

  const isInsertBloqueado = alvoAmbiente !== 'Dev';
  const isClienteBloqueado = alvoAmbiente === 'Cliente';

  // Agrupar vulneráveis por categoria para o resumo
  const vulnPorCategoria = vulneraveis.reduce((acc: Record<string, number>, r: any) => {
    acc[r.categoria] = (acc[r.categoria] || 0) + 1;
    return acc;
  }, {});

  return (
    <Box sx={{ p: 3 }}>
      {/* Cabeçalho */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Box sx={{
              width: 40, height: 40, borderRadius: 2,
              background: 'linear-gradient(135deg, #C62828 0%, #E65100 100%)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              <SqlIcon sx={{ color: '#FFF', fontSize: 22 }} />
            </Box>
            <Typography variant="h5" sx={{ fontWeight: 700 }}>SQL Injection Lab</Typography>
            <Chip label="LAB" size="small" sx={{
              fontWeight: 800, fontSize: 10,
              backgroundColor: alpha('#C62828', 0.15),
              color: '#C62828',
              border: '1px solid',
              borderColor: alpha('#C62828', 0.3),
            }} />
            <Chip label="Ofensivo" size="small" sx={{
              fontWeight: 700, fontSize: 10,
              backgroundColor: alpha('#E65100', 0.12),
              color: '#E65100',
            }} />
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, maxWidth: 720 }}>
            Prova controlada de SQL Injection em {alvoNome ?? '(nenhum alvo)'} · {alvoAmbiente ?? '—'}.
            Envia payloads reais e analisa se o alvo é vulnerável, gerando evidências para o relatório.
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<PlayIcon />}
          disabled={!alvoId || isClienteBloqueado || iniciarMutation.isPending}
          onClick={() => setDialogOpen(true)}
          sx={{
            background: 'linear-gradient(135deg, #C62828 0%, #E65100 100%)',
            '&:hover': { background: 'linear-gradient(135deg, #B71C1C 0%, #D84315 100%)' },
            '&.Mui-disabled': { opacity: 0.5 },
          }}
        >
          Iniciar SQLi Lab
        </Button>
      </Box>

      {/* Alertas de segurança */}
      {isClienteBloqueado && (
        <Alert severity="error" icon={<LockIcon />} sx={{ mb: 2, borderRadius: 2 }}>
          <strong>Bloqueado:</strong> SQL Injection Lab não pode ser executado em alvos de ambiente Cliente (produção).
          Altere o alvo para Dev ou Homolog.
        </Alert>
      )}

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>
          Selecione o alvo na sidebar e marque as rotas com <strong>PermiteAtaque</strong>.
        </Alert>
      )}

      {/* Seletor de modo */}
      {!isClienteBloqueado && alvoId && (
        <Card sx={{ mb: 3, border: `1px solid ${alpha(modo === 'Insert' ? '#C62828' : '#E65100', 0.2)}` }}>
          <CardContent>
            <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1.5, color: 'text.secondary', letterSpacing: 0.5 }}>
              MODO DE TESTE
            </Typography>
            <ToggleButtonGroup
              value={modo}
              exclusive
              onChange={(_, v) => v && setModo(v)}
              size="small"
              sx={{ mb: 2 }}
            >
              <ToggleButton value="Select" sx={{ px: 3 }}>
                <ShieldIcon sx={{ mr: 1, fontSize: 18 }} /> SELECT (Leitura)
              </ToggleButton>
              <ToggleButton value="Insert" disabled={isInsertBloqueado} sx={{ px: 3 }}>
                <WarningIcon sx={{ mr: 1, fontSize: 18 }} /> INSERT (Gravação)
                {isInsertBloqueado && <LockIcon sx={{ ml: 1, fontSize: 14 }} />}
              </ToggleButton>
            </ToggleButtonGroup>

            <Grid container spacing={2}>
              <Grid size={{ xs: 12, md: 6 }}>
                <Box sx={{ p: 2, borderRadius: 2, border: `1px solid ${alpha('#2E7D32', 0.2)}`, bgcolor: alpha('#2E7D32', 0.04) }}>
                  <Typography sx={{ fontWeight: 700, color: '#2E7D32', mb: 0.5 }}>
                    🔍 SELECT — Leitura
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    Testa se payloads conseguem extrair dados via Union, Boolean, Error e Time-Based.
                    Não altera o banco. Disponível em Dev e Homolog.
                  </Typography>
                </Box>
              </Grid>
              <Grid size={{ xs: 12, md: 6 }}>
                <Box sx={{
                  p: 2, borderRadius: 2,
                  border: `1px solid ${alpha('#C62828', 0.2)}`,
                  bgcolor: alpha('#C62828', 0.04),
                  opacity: isInsertBloqueado ? 0.5 : 1,
                }}>
                  <Typography sx={{ fontWeight: 700, color: '#C62828', mb: 0.5 }}>
                    ⚠️ INSERT — Gravação {isInsertBloqueado && '(Bloqueado fora de Dev)'}
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    Inclui Stacked Queries que tentam inserir/alterar dados.
                    Somente em ambiente Dev com dupla confirmação.
                  </Typography>
                </Box>
              </Grid>
            </Grid>

            {/* Cards de categorias */}
            <Typography variant="subtitle2" sx={{ fontWeight: 700, mt: 3, mb: 1.5, color: 'text.secondary', letterSpacing: 0.5 }}>
              CATEGORIAS DE PAYLOAD
            </Typography>
            <Grid container spacing={1}>
              {[
                { cat: 'UnionBased', desc: 'UNION SELECT para extrair dados de outras tabelas', ico: '🔗' },
                { cat: 'BooleanBased', desc: "OR 1=1, AND 1=2 — diferenças na resposta", ico: '🔀' },
                { cat: 'ErrorBased', desc: 'CONVERT/CAST para extrair dados via erro SQL', ico: '💥' },
                { cat: 'TimeBased', desc: 'WAITFOR DELAY / SLEEP — delay na resposta', ico: '⏱️' },
                { cat: 'CommentInjection', desc: "admin'-- para ignorar parte da query", ico: '💬' },
                ...(modo === 'Insert' ? [{ cat: 'StackedQuery', desc: "'; INSERT INTO... gravação no banco", ico: '🔴' }] : []),
              ].map(c => (
                <Grid size={{ xs: 12, sm: 6, md: 4 }} key={c.cat}>
                  <Box sx={{
                    p: 1.5, borderRadius: 2,
                    border: `1px solid ${alpha(categoriaCor[c.cat] || '#666', 0.2)}`,
                    bgcolor: alpha(categoriaCor[c.cat] || '#666', 0.04),
                  }}>
                    <Typography sx={{ fontWeight: 700, fontSize: 13 }}>
                      {c.ico} {categoriaLabel[c.cat] || c.cat}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">{c.desc}</Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>
          </CardContent>
        </Card>
      )}

      {/* Resultados da Run Ativa */}
      {run && (
        <Card sx={{ mb: 3, border: vulneraveis.length > 0 ? `1px solid ${alpha('#C62828', 0.3)}` : undefined }}>
          <CardContent>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <StatusBubble status={run.status} size="medium" />
                <Typography sx={{ fontWeight: 700 }}>Run #{run.id}</Typography>
                <Chip label={run.modo} size="small" sx={{
                  fontWeight: 700,
                  backgroundColor: alpha(run.modo === 'Insert' ? '#C62828' : '#E65100', 0.12),
                  color: run.modo === 'Insert' ? '#C62828' : '#E65100',
                }} />
              </Stack>
              <Stack direction="row" spacing={1}>
                <BotaoCancelar tipo="SqliLab" run={run} />
                <Button variant="outlined" startIcon={<ReportIcon />}
                  onClick={() => navigate(`/historico/relatorio/SqliLab/${run.id}`)}>
                  Relatório completo
                </Button>
              </Stack>
            </Box>

            {(run.status === 'Rodando' || run.status === 'Aguardando') && (
              <Box sx={{ mb: 2 }}>
                <LinearProgress
                  variant="determinate"
                  value={run.progresso ?? 0}
                  sx={{
                    height: 10, borderRadius: 2,
                    bgcolor: alpha('#C62828', 0.08),
                    '& .MuiLinearProgress-bar': {
                      background: 'linear-gradient(90deg, #E65100 0%, #C62828 100%)',
                      borderRadius: 2,
                    },
                  }}
                />
                <Typography variant="caption" color="text.secondary" sx={{ mt: 0.5, display: 'block' }}>
                  Testando payloads... {run.progresso}%
                </Typography>
              </Box>
            )}

            {/* Cards de resumo */}
            <Grid container spacing={2} sx={{ mb: 2 }}>
              {[
                {
                  label: 'Vulneráveis', valor: run.vulneraveis ?? 0,
                  cor: '#C62828', icon: <VulnIcon sx={{ fontSize: 28, color: '#C62828', opacity: 0.6 }} />,
                },
                {
                  label: 'Seguros', valor: contagem?.seguros ?? run.seguros ?? 0,
                  cor: '#2E7D32', icon: <SafeIcon sx={{ fontSize: 28, color: '#2E7D32', opacity: 0.6 }} />,
                },
                {
                  label: 'Erro / não testado', valor: contagem?.erros ?? run.erros ?? 0,
                  cor: '#E65100', icon: <ErrorIcon sx={{ fontSize: 28, color: '#E65100', opacity: 0.6 }} />,
                },
                {
                  label: 'Total Tentativas', valor: run.totalTentativas ?? resultados.length,
                  cor: '#455A64', icon: <BugIcon sx={{ fontSize: 28, color: '#455A64', opacity: 0.6 }} />,
                },
              ].map(k => (
                <Grid size={{ xs: 6, md: 3 }} key={k.label}>
                  <Box sx={{
                    textAlign: 'center', p: 2, borderRadius: 2,
                    border: `1px solid ${k.cor}22`,
                    bgcolor: alpha(k.cor, 0.03),
                    position: 'relative',
                  }}>
                    <Box sx={{ position: 'absolute', top: 8, right: 12 }}>{k.icon}</Box>
                    <Typography variant="h3" sx={{ fontWeight: 800, color: k.cor }}>{k.valor}</Typography>
                    <Typography variant="caption" sx={{ fontWeight: 600 }}>{k.label}</Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>

            {/* Breakdown por categoria */}
            {vulneraveis.length > 0 && (
              <Box sx={{ mb: 2 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1, color: '#C62828' }}>
                  Brechas encontradas por categoria
                </Typography>
                <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', gap: 1 }}>
                  {Object.entries(vulnPorCategoria).map(([cat, count]) => (
                    <Chip
                      key={cat}
                      label={`${categoriaLabel[cat] || cat}: ${count}`}
                      size="small"
                      sx={{
                        fontWeight: 700,
                        backgroundColor: alpha(categoriaCor[cat] || '#666', 0.12),
                        color: categoriaCor[cat] || '#666',
                        border: `1px solid ${alpha(categoriaCor[cat] || '#666', 0.25)}`,
                      }}
                    />
                  ))}
                </Stack>
              </Box>
            )}

            {run.resumoNarrativa && run.status === 'Concluido' && (
              <Alert
                severity={vulneraveis.length > 0 ? 'error' : nadaTestado ? 'warning' : 'success'}
                icon={vulneraveis.length > 0 ? <VulnIcon /> : nadaTestado ? <WarningIcon /> : <SafeIcon />}
                sx={{ mb: 2, borderRadius: 2 }}
              >
                <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>
                  {typeof run.resumoNarrativa === 'string' && run.resumoNarrativa.length > 300
                    ? run.resumoNarrativa.substring(0, 300) + '…'
                    : run.resumoNarrativa}
                </Typography>
              </Alert>
            )}

            {/* Tabela de resultados detalhados (paginada) */}
            <TabelaResultadosSqli resultados={resultados} />
          </CardContent>
        </Card>
      )}

      {/* Histórico */}
      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Histórico deste alvo</Typography>
          {historico.length === 0 ? (
            <Typography color="text.secondary">Nenhum teste SQLi Lab executado.</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Run</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Modo</TableCell>
                  <TableCell>Vulneráveis</TableCell>
                  <TableCell>Seguros</TableCell>
                  <TableCell>Início</TableCell>
                  <TableCell align="center">Relatório</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {historico.map((r: any) => (
                  <TableRow key={r.id} hover sx={{ cursor: 'pointer' }} onClick={() => setRunAtivo(r.id)}>
                    <TableCell>#{r.id}</TableCell>
                    <TableCell><StatusBubble status={r.status} /></TableCell>
                    <TableCell>
                      <Chip label={r.modo} size="small" sx={{
                        fontWeight: 700, fontSize: 10,
                        backgroundColor: alpha(r.modo === 'Insert' ? '#C62828' : '#E65100', 0.1),
                        color: r.modo === 'Insert' ? '#C62828' : '#E65100',
                      }} />
                    </TableCell>
                    <TableCell>
                      <Typography sx={{
                        fontWeight: 700,
                        color: (r.vulneraveis ?? 0) > 0 ? '#C62828' : '#2E7D32',
                      }}>
                        {r.vulneraveis ?? 0}
                      </Typography>
                    </TableCell>
                    <TableCell>{r.seguros ?? 0}</TableCell>
                    <TableCell>{new Date(r.iniciadoEm).toLocaleString('pt-BR')}</TableCell>
                    <TableCell align="center" onClick={(e) => e.stopPropagation()}>
                      <Button size="small" startIcon={<ReportIcon />}
                        onClick={() => navigate(`/historico/relatorio/SqliLab/${r.id}`)}>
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

      {/* Dialog de Confirmação */}
      <ConfirmacaoDialog
        open={dialogOpen}
        titulo={`Autorizar SQL Injection Lab — Modo ${modo}`}
        mensagem={
          modo === 'Select'
            ? `Vou enviar payloads reais de SQL Injection (Union, Boolean, Error, Time-Based, Comment) contra as rotas com PermiteAtaque do alvo ${alvoNome ?? 'selecionado'}. Os payloads testam apenas LEITURA (SELECT) e não alteram o banco.`
            : `⚠️ MODO DESTRUTIVO: além dos payloads de leitura, vou incluir Stacked Queries que tentam INSERT/UPDATE no banco do alvo ${alvoNome ?? 'selecionado'}. Use APENAS em ambiente Dev com banco descartável.`
        }
        alerta={
          modo === 'Insert'
            ? '🔴 ATENÇÃO: O modo INSERT pode ALTERAR DADOS no banco do alvo. Use apenas em Dev com banco que pode ser recriado.'
            : 'Use exclusivamente em homologação e rede fechada. O dono do alvo precisa ter marcado PermiteAtaque nas rotas.'
        }
        danger={modo === 'Insert'}
        requireCheck
        checkLabel={
          modo === 'Insert'
            ? 'Confirmo que estou em ambiente Dev, rede fechada, e que o banco do alvo pode ser recriado.'
            : 'Confirmo que estou em rede fechada e que as rotas estão autorizadas para teste.'
        }
        loading={iniciarMutation.isPending}
        confirmLabel={`Iniciar ${modo === 'Insert' ? '🔴 INSERT' : 'SELECT'}`}
        erro={(iniciarMutation.error as any)?.response?.data?.erro
          ?? (iniciarMutation.isError ? 'Não foi possível iniciar. Verifique as rotas e o ambiente do alvo.' : null)}
        onClose={() => {
          setDialogOpen(false);
          iniciarMutation.reset();
        }}
        onConfirm={() => iniciarMutation.mutate()}
      />
    </Box>
  );
}
