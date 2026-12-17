import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert,
  LinearProgress, TextField, Chip, Stack,
} from '@mui/material';
import { PlayArrow as PlayIcon, Speed as SpeedIcon, Stop as StopIcon, Assessment as ReportIcon } from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer,
} from 'recharts';
import { StatusBubble } from '../components/shared/StatusBubble';
import { ConfirmacaoDialog } from '../components/shared/ConfirmacaoDialog';
import { cargaApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

interface CargaPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
}

const PERFIS = [
  { id: 'Fumaca',  label: 'Fumaça',  desc: '5 VUs · 60s · limiar 15%', cor: '#0B8F6E' },
  { id: 'Homolog', label: 'Homolog', desc: '50 VUs · 5 min · limiar 15%', cor: '#0277BD' },
  { id: 'Pico',    label: 'Pico',    desc: 'Até o teto do alvo · 10 min', cor: '#C47D00' },
  { id: 'Custom',  label: 'Custom',  desc: 'VUs, duração e limiar manuais', cor: '#8D522B' },
];

export function CargaPage({ alvoId, alvoNome, alvoAmbiente }: CargaPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [perfil, setPerfil] = useState('Fumaca');
  const [edtVus, setEdtVus] = useState(10);
  const [edtDuracao, setEdtDuracao] = useState(60);
  const [edtLimiar, setEdtLimiar] = useState(15);
  const [dialogOpen, setDialogOpen] = useState(false);

  const { data: historico = [] } = useQuery({
    queryKey: ['carga-historico', alvoId],
    queryFn: () => alvoId ? cargaApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('carga', alvoId, historico);

  const { data: runAtual } = useQuery({
    queryKey: ['carga-run', runAtivo],
    queryFn: () => cargaApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === 'Rodando' || status === 'Aguardando' ? 2000 : false;
    },
  });

  const iniciarMutation = useMutation({
    mutationFn: () => cargaApi.iniciar({
      alvoId,
      perfil,
      vusCustom: perfil === 'Custom' ? edtVus : null,
      duracaoSegundosCustom: perfil === 'Custom' ? edtDuracao : null,
      limiarAbortErroCustom: perfil === 'Custom' ? edtLimiar : null,
      confirmouProducao: alvoAmbiente === 'Cliente',
      confirmacaoExplicita: true,
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      setDialogOpen(false);
      qc.invalidateQueries({ queryKey: ['dashboard'] });
      qc.invalidateQueries({ queryKey: ['carga-historico', alvoId] });
    },
  });

  const erroCarga = (() => {
    if (!iniciarMutation.isError) return null;
    const status = (iniciarMutation.error as any)?.response?.status;
    if (status === 403) return 'Seu usuário não pode iniciar carga (precisa Analista ou Admin).';
    const raw = (iniciarMutation.error as any)?.response?.data?.erro
      ?? (iniciarMutation.error as any)?.response?.data?.title
      ?? '';
    if (/gest[aã]o\s+de\s+desconto/i.test(raw)) {
      return `${alvoNome ?? 'Este alvo'} (${alvoAmbiente ?? 'ambiente atual'}) não está autorizado para carga. Confirme de novo ou marque Autorizado para carga em Alvos.`;
    }
    return raw || 'Não foi possível iniciar a carga. Confira a API e se o alvo está no ar.';
  })();

  const amostras = runAtual?.amostras ?? [];

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <SpeedIcon color="info" />
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Carga e Stress</Typography>
            <Chip label="NBomber" size="small" />
          </Box>
          <Typography variant="body2" color="text.secondary">
            {alvoNome ?? 'Nenhum alvo'} · ambiente {alvoAmbiente ?? '—'}
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<PlayIcon />}
          disabled={!alvoId}
          onClick={() => setDialogOpen(true)}
        >
          Iniciar carga
        </Button>
      </Box>

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>
          Selecione um alvo autorizado para carga na barra lateral.
        </Alert>
      )}

      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 2 }}>Perfil</Typography>
          <Grid container spacing={1.5}>
            {PERFIS.map((p) => (
              <Grid size={{ xs: 12, sm: 6, md: 3 }} key={p.id}>
                <Box
                  onClick={() => setPerfil(p.id)}
                  sx={{
                    p: 2, borderRadius: 2, cursor: 'pointer',
                    border: `2px solid ${perfil === p.id ? p.cor : `${p.cor}33`}`,
                    background: perfil === p.id ? `${p.cor}14` : 'transparent',
                  }}
                >
                  <Typography sx={{ fontWeight: 700,  color: p.cor }}>{p.label}</Typography>
                  <Typography variant="caption" color="text.secondary">{p.desc}</Typography>
                </Box>
              </Grid>
            ))}
          </Grid>
          {perfil === 'Custom' && (
            <Grid container spacing={2} sx={{ mt: 1 }}>
              <Grid size={4}>
                <TextField id="edtVus" type="number" label="VUs" fullWidth value={edtVus}
                  onChange={(e) => setEdtVus(Number(e.target.value))} />
              </Grid>
              <Grid size={4}>
                <TextField id="edtDuracao" type="number" label="Duração (s)" fullWidth value={edtDuracao}
                  onChange={(e) => setEdtDuracao(Number(e.target.value))} />
              </Grid>
              <Grid size={4}>
                <TextField id="edtLimiar" type="number" label="Limiar erro %" fullWidth value={edtLimiar}
                  onChange={(e) => setEdtLimiar(Number(e.target.value))} />
              </Grid>
            </Grid>
          )}
        </CardContent>
      </Card>

      {runAtual && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
              <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                <StatusBubble status={runAtual.status} size="medium" />
                <Typography sx={{ fontWeight: 700 }}>Run #{runAtual.id} · {runAtual.perfil}</Typography>
              </Stack>
              <Stack direction="row" spacing={1}>
                <Button size="small" variant="outlined" startIcon={<ReportIcon />}
                  onClick={() => navigate(`/historico/relatorio/Carga/${runAtual.id}`)}>
                  Relatório completo
                </Button>
                {runAtual.status === 'Rodando' && (
                  <Button size="small" color="error" startIcon={<StopIcon />}
                    onClick={() => cargaApi.cancelar(runAtual.id)}>
                    Cancelar
                  </Button>
                )}
              </Stack>
            </Box>
            <LinearProgress variant="determinate" value={runAtual.progresso} sx={{ height: 8, borderRadius: 2, mb: 2 }} />
            <Grid container spacing={2}>
              {[
                { label: 'p50', valor: runAtual.latenciaP50Ms, suf: 'ms' },
                { label: 'p95', valor: runAtual.latenciaP95Ms, suf: 'ms' },
                { label: 'p99', valor: runAtual.latenciaP99Ms, suf: 'ms' },
                { label: 'RPS', valor: runAtual.rpsMedio, suf: '' },
                { label: 'Erro', valor: runAtual.taxaErro, suf: '%' },
                { label: 'Requests', valor: runAtual.totalRequests, suf: '' },
              ].map((m) => (
                <Grid size={{ xs: 4, md: 2 }} key={m.label}>
                  <Box sx={{ textAlign: 'center', p: 1 }}>
                    <Typography variant="h6" sx={{ fontWeight: 800 }}>{m.valor ?? '—'}{m.valor != null ? m.suf : ''}</Typography>
                    <Typography variant="caption">{m.label}</Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>
            {runAtual.abortado && (
              <Alert severity="warning" sx={{ mt: 2 }}>{runAtual.motivoAbort}</Alert>
            )}
          </CardContent>
        </Card>
      )}

      {amostras.length > 0 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Latência e RPS</Typography>
            <ResponsiveContainer width="100%" height={280}>
              <LineChart data={amostras}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="segundo" />
                <YAxis />
                <Tooltip />
                <Legend />
                <Line type="monotone" dataKey="p50Ms" name="p50" stroke="#0B8F6E" dot={false} />
                <Line type="monotone" dataKey="p95Ms" name="p95" stroke="#C47D00" dot={false} />
                <Line type="monotone" dataKey="p99Ms" name="p99" stroke="#C62828" dot={false} />
                <Line type="monotone" dataKey="rps" name="RPS" stroke="#0277BD" dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      )}

      <ConfirmacaoDialog
        open={dialogOpen}
        titulo="Confirmar teste de carga"
        mensagem={`Perfil ${perfil} contra ${alvoNome ?? 'alvo'}. Só entram rotas GET deste alvo com PermiteCarga (ou o health, se não houver nenhuma).`}
        alerta={alvoAmbiente === 'Cliente'
          ? 'Ambiente Cliente: a execução será auditada e exige confirmação explícita.'
          : `A carga roda só em ${alvoNome ?? 'este alvo'} (${alvoAmbiente ?? '—'}). Confirme abaixo para autorizar esta run.`}
        danger={alvoAmbiente === 'Cliente'}
        requireCheck
        checkLabel={`Confirmo carga em ${alvoNome ?? 'este alvo'} e que a ação será auditada.`}
        confirmLabel="Iniciar carga"
        loading={iniciarMutation.isPending}
        erro={erroCarga}
        onClose={() => {
          setDialogOpen(false);
          iniciarMutation.reset();
        }}
        onConfirm={() => iniciarMutation.mutate()}
      />
    </Box>
  );
}
