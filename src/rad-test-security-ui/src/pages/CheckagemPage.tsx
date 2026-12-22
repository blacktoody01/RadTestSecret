import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert,
  LinearProgress, Table, TableHead, TableRow, TableCell, TableBody,
  MenuItem, TextField, Chip, Accordion, AccordionSummary, AccordionDetails,
  Stack, IconButton, Tooltip,
} from '@mui/material';
import {
  PlayArrow as PlayIcon, Security as SecurityIcon, ExpandMore as ExpandIcon,
  Assessment as ReportIcon,
} from '@mui/icons-material';
import { useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { BotaoCancelar } from '../components/shared/BotaoCancelar';
import { ScoreGauge } from '../components/shared/ScoreGauge';
import { checkagemApi, playbookApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

interface CheckagemPageProps {
  alvoId: number | null;
  alvoNome?: string;
}

export function CheckagemPage({ alvoId, alvoNome }: CheckagemPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [lkpPlaybook, setLkpPlaybook] = useState<number | ''>('');
  const [edtObservacoes, setEdtObservacoes] = useState('');

  const { data: playbooks = [] } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => playbookApi.listar().then(r => r.data),
  });

  const { data: historico = [] } = useQuery({
    queryKey: ['checkagem-historico', alvoId],
    queryFn: () => alvoId ? checkagemApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('checkagem', alvoId, historico);

  const { data: runAtual } = useQuery({
    queryKey: ['checkagem-run', runAtivo],
    queryFn: () => checkagemApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === 'Rodando' || status === 'Aguardando' ? 2000 : false;
    },
  });

  const iniciarMutation = useMutation({
    mutationFn: () => checkagemApi.iniciar({
      alvoId,
      playbookId: lkpPlaybook || null,
      observacoes: edtObservacoes || null,
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      qc.invalidateQueries({ queryKey: ['checkagem-historico', alvoId] });
    },
  });

  const resultados = runAtual?.resultados ?? historico[0]?.resultados ?? [];
  const score = runAtual?.scoreSeguranca ?? historico[0]?.scoreSeguranca;
  const categorias = [...new Set(resultados.map((r: any) => r.categoria))];

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <SecurityIcon color="primary" />
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Checagem Defensiva</Typography>
          </Box>
          <Typography variant="body2" color="text.secondary">
            Playbook de 25 controles contra {alvoNome ?? '(nenhum alvo selecionado)'}
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<PlayIcon />}
          disabled={!alvoId || iniciarMutation.isPending}
          onClick={() => iniciarMutation.mutate()}
        >
          Iniciar checagem
        </Button>
      </Box>

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>
          Selecione um alvo na barra lateral para executar o playbook.
        </Alert>
      )}

      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Grid container spacing={2}>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField
                id="lkpPlaybook"
                select
                fullWidth
                label="Playbook"
                value={lkpPlaybook}
                onChange={(e) => setLkpPlaybook(e.target.value === '' ? '' : Number(e.target.value))}
              >
                <MenuItem value="">Todos os 25 controles</MenuItem>
                {playbooks.map((p: any) => (
                  <MenuItem key={p.id} value={p.id}>
                    {p.nome} ({p.controles?.length ?? 0} controles)
                  </MenuItem>
                ))}
              </TextField>
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField
                id="edtObservacoes"
                fullWidth
                label="Observações"
                value={edtObservacoes}
                onChange={(e) => setEdtObservacoes(e.target.value)}
              />
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {(runAtual || historico[0]) && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2 }}>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <ScoreGauge score={score} tipo="seguranca" size={100} />
                <Box>
                  <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                    Run #{runAtual?.id ?? historico[0]?.id}
                  </Typography>
                  <StatusBubble status={runAtual?.status ?? historico[0]?.status} size="medium" />
                </Box>
              </Stack>
              <Stack spacing={1} sx={{ alignItems: 'flex-end', flex: 1, ml: 2 }}>
                {(runAtual?.id ?? historico[0]?.id) && (
                  <Button
                    variant="outlined"
                    startIcon={<ReportIcon />}
                    onClick={() => navigate(`/historico/relatorio/Checkagem/${runAtual?.id ?? historico[0]?.id}`)}
                  >
                    Relatório completo
                  </Button>
                )}
                <BotaoCancelar tipo="Check" run={runAtual ?? historico[0]} />
                {runAtual?.status === 'Rodando' && (
                  <Box sx={{ width: '100%' }}>
                    <LinearProgress variant="determinate" value={runAtual.progresso} sx={{ height: 8, borderRadius: 2 }} />
                    <Typography variant="caption">{runAtual.progresso}%</Typography>
                  </Box>
                )}
              </Stack>
            </Box>

            {categorias.map((cat) => (
              <Accordion key={String(cat)} defaultExpanded>
                <AccordionSummary expandIcon={<ExpandIcon />}>
                  <Typography sx={{ fontWeight: 700 }}>{String(cat)}</Typography>
                  <Chip size="small" sx={{ ml: 1 }}
                    label={`${resultados.filter((r: any) => r.categoria === cat && r.status === 'Passou').length}/${resultados.filter((r: any) => r.categoria === cat).length} ok`} />
                </AccordionSummary>
                <AccordionDetails>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Código</TableCell>
                        <TableCell>Controle</TableCell>
                        <TableCell>Status</TableCell>
                        <TableCell>Detalhe</TableCell>
                        <TableCell>Recomendação</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {resultados.filter((r: any) => r.categoria === cat).map((r: any) => (
                        <TableRow key={r.id} hover>
                          <TableCell sx={{ fontFamily: 'monospace', fontWeight: 700 }}>{r.controleCodigo}</TableCell>
                          <TableCell>{r.nomeControle}</TableCell>
                          <TableCell><StatusBubble status={r.status} /></TableCell>
                          <TableCell>
                            <Typography variant="caption">{r.detalhe}</Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="caption" color="text.secondary">{r.recomendacao}</Typography>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </AccordionDetails>
              </Accordion>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Histórico deste alvo</Typography>
          {historico.length === 0 ? (
            <Typography color="text.secondary">Nenhuma checagem executada.</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Run</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Score</TableCell>
                  <TableCell>Início</TableCell>
                  <TableCell align="center">Relatório</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {historico.map((r: any) => (
                  <TableRow key={r.id} hover sx={{ cursor: 'pointer' }} onClick={() => setRunAtivo(r.id)}>
                    <TableCell>#{r.id}</TableCell>
                    <TableCell><StatusBubble status={r.status} /></TableCell>
                    <TableCell>{r.scoreSeguranca ?? '—'}</TableCell>
                    <TableCell>{new Date(r.iniciadoEm).toLocaleString('pt-BR')}</TableCell>
                    <TableCell align="center" onClick={(e) => e.stopPropagation()}>
                      <Tooltip title="Relatório completo">
                        <IconButton
                          size="small"
                          color="primary"
                          aria-label="Ver relatório completo"
                          onClick={() => navigate(`/historico/relatorio/Checkagem/${r.id}`)}
                        >
                          <ReportIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </Box>
  );
}
