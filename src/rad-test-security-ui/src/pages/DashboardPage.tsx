import {
  Box, Grid, Card, CardContent, Typography, Button,
  Alert, Skeleton, alpha, lighten, useTheme, Stack, IconButton, Tooltip,
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Security as SecurityIcon, BugReport as BugIcon, Speed as SpeedIcon,
  ErrorOutlined as ErrorIcon,
  WarningAmber as WarnIcon,
  Assessment as ReportIcon,
  Psychology as BrainIcon,
} from '@mui/icons-material';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ScoreGauge } from '../components/shared/ScoreGauge';
import { StatusBubble } from '../components/shared/StatusBubble';
import { dashboardApi, checkagemApi } from '../api/apiClient';

interface DashboardPageProps {
  alvoId: number | null;
  alvoNome?: string;
}

export function DashboardPage({ alvoId, alvoNome }: DashboardPageProps) {
  const theme = useTheme();
  const navigate = useNavigate();

  const { data: dashboard, isLoading, refetch } = useQuery({
    queryKey: ['dashboard', alvoId],
    queryFn: () => dashboardApi.obter(alvoId ?? undefined).then(r => r.data),
    refetchInterval: 15000,
    enabled: true,
  });

  const lastCheckagem = useQuery({
    queryKey: ['checkagem-last', alvoId],
    queryFn: () => alvoId
      ? checkagemApi.listarAlvo(alvoId).then(r => r.data?.[0] ?? null)
      : Promise.resolve(null),
    enabled: !!alvoId,
  });

  const statsCards = [
    {
      titulo: 'Controles Passaram',
      valor: lastCheckagem.data?.resultados?.filter((r: any) => r.status === 'Passou').length ?? '—',
      cor: '#0B8F6E', bg: '#E6F7F3',
      icon: <SecurityIcon />,
    },
    {
      titulo: 'Falhas Detectadas',
      valor: lastCheckagem.data?.resultados?.filter((r: any) => r.status === 'Falhou').length ?? '—',
      cor: '#C62828', bg: '#FFEBEB',
      icon: <ErrorIcon />,
    },
    {
      titulo: 'Avisos',
      valor: lastCheckagem.data?.resultados?.filter((r: any) => r.status === 'Aviso').length ?? '—',
      cor: '#C47D00', bg: '#FFF8E6',
      icon: <WarnIcon />,
    },
    {
      titulo: 'Alertas DAST',
      valor: dashboard?.alertasAbertos ?? '—',
      cor: '#7B1FA2', bg: '#F3E5F5',
      icon: <BugIcon />,
    },
  ];

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>
            Visão Geral
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {alvoNome ? `Alvo: ${alvoNome}` : 'Selecione um alvo na barra lateral'}
          </Typography>
        </Box>
        <Button
          variant="outlined"
          startIcon={<RefreshIcon />}
          onClick={() => refetch()}
          size="small"
          sx={{ borderRadius: 2 }}
        >
          Atualizar
        </Button>
      </Box>

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>
          Selecione um alvo ativo na barra lateral para ver os dados de segurança e performance.
        </Alert>
      )}

      {/* Score Gauges */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Grid container spacing={4} sx={{ alignItems: "center" }}>
            <Grid size={{ xs: 12, md: 4 }} sx={{ display: 'flex', justifyContent: 'center' }}>
              <ScoreGauge score={lastCheckagem.data?.scoreSeguranca} tipo="seguranca" size={140} />
            </Grid>
            <Grid size={{ xs: 12, md: 4 }} sx={{ display: 'flex', justifyContent: 'center' }}>
              <ScoreGauge score={null} tipo="performance" size={140} />
            </Grid>
            <Grid size={{ xs: 12, md: 4 }}>
              <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                Última Checagem
              </Typography>
              {isLoading ? <Skeleton height={40} /> : (
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                  {lastCheckagem.data ? (
                    <>
                      <StatusBubble status={lastCheckagem.data.status} size="medium" />
                      <Typography variant="caption" color="text.secondary">
                        {new Date(lastCheckagem.data.iniciadoEm).toLocaleString('pt-BR')}
                      </Typography>
                    </>
                  ) : (
                    <Typography variant="body2" color="text.secondary">
                      Nenhuma checagem executada
                    </Typography>
                  )}
                </Box>
              )}
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* Stats Cards */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {statsCards.map((card) => (
          <Grid size={{ xs: 6, md: 3 }} key={card.titulo}>
            <Card sx={{
              background: theme.palette.mode === 'dark'
                ? `linear-gradient(135deg, ${alpha(card.cor, 0.16)} 0%, ${alpha(card.cor, 0.03)} 100%)`
                : `linear-gradient(135deg, ${card.bg} 0%, ${alpha(card.cor, 0.08)} 100%)`,
              border: `1.5px solid ${alpha(card.cor, 0.2)}`,
            }}>
              <CardContent sx={{ py: 2, px: 2.5 }}>
                <Box sx={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between' }}>
                  <Box>
                    <Typography variant="caption" sx={{ color: theme.palette.mode === 'dark' ? lighten(card.cor, 0.3) : card.cor, fontWeight: 700, fontSize: 11 }}>
                      {card.titulo.toUpperCase()}
                    </Typography>
                    <Typography variant="h4" sx={{ color: theme.palette.mode === 'dark' ? lighten(card.cor, 0.3) : card.cor, fontWeight: 800, mt: 0.5 }}>
                      {card.valor}
                    </Typography>
                  </Box>
                  <Box sx={{
                    color: card.cor, opacity: 0.3,
                    '& .MuiSvgIcon-root': { fontSize: 36 },
                  }}>
                    {card.icon}
                  </Box>
                </Box>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Últimos Jobs */}
      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>
            Últimas Execuções
          </Typography>
          {isLoading ? (
            [...Array(3)].map((_, i) => <Skeleton key={i} height={48} sx={{ mb: 1 }} />)
          ) : dashboard?.ultimosJobs?.length > 0 ? (
            <Stack spacing={1.5}>
              {dashboard.ultimosJobs.map((job: any) => (
                <Box key={job.id} sx={{
                  display: 'flex', alignItems: 'center', gap: 2,
                  p: 1.5, borderRadius: 2,
                  background: alpha(theme.palette.primary.main, 0.04),
                  border: `1px solid ${alpha(theme.palette.primary.main, 0.08)}`,
                }}>
                  <Box sx={{
                    width: 32, height: 32, borderRadius: 1.5,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    background: job.tipo === 'Dast' ? alpha('#C62828', 0.12)
                      : job.tipo === 'Carga' ? alpha('#0277BD', 0.12)
                      : job.tipo === 'Validacao' ? alpha('#7B1FA2', 0.12)
                      : alpha('#0B8F6E', 0.12),
                  }}>
                    {job.tipo === 'Dast' ? <BugIcon sx={{ fontSize: 16, color: '#C62828' }} />
                      : job.tipo === 'Carga' ? <SpeedIcon sx={{ fontSize: 16, color: '#0277BD' }} />
                      : job.tipo === 'Validacao' ? <BrainIcon sx={{ fontSize: 16, color: '#7B1FA2' }} />
                      : <SecurityIcon sx={{ fontSize: 16, color: '#0B8F6E' }} />}
                  </Box>
                  <Box sx={{ flex: 1 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>{job.alvoNome}</Typography>
                    <Typography variant="caption" color="text.secondary">
                      {job.tipo} · {new Date(job.iniciadoEm).toLocaleString('pt-BR')}
                    </Typography>
                  </Box>
                  <StatusBubble status={job.status} />
                  {job.resumo && (
                    <Typography variant="caption" color="text.secondary">{job.resumo}</Typography>
                  )}
                  <Tooltip title="Relatório completo">
                    <IconButton
                      size="small"
                      color="primary"
                      aria-label="Ver relatório completo"
                      onClick={() => navigate(`/historico/relatorio/${job.tipo}/${job.id}`)}
                    >
                      <ReportIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                </Box>
              ))}
            </Stack>
          ) : (
            <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', py: 4 }}>
              Nenhuma execução encontrada. Inicie uma checagem ou scan DAST.
            </Typography>
          )}
        </CardContent>
      </Card>
    </Box>
  );
}
