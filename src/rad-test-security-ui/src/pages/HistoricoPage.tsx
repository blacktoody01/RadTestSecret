import { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Stack, Alert, Dialog,
  DialogTitle, DialogContent, DialogActions, Grid, IconButton, Tooltip,
} from '@mui/material';
import {
  Download as DownloadIcon, Compare as CompareIcon, Assessment as ReportIcon,
} from '@mui/icons-material';
import { useQuery } from '@tanstack/react-query';
import { AgGridReact } from 'ag-grid-react';
import {
  AllCommunityModule, ModuleRegistry, themeQuartz, type ColDef,
} from 'ag-grid-community';
import { historicoApi, checkagemApi, dastApi, cargaApi, validacaoApi } from '../api/apiClient';
import { StatusBubble } from '../components/shared/StatusBubble';
import { ScoreGauge } from '../components/shared/ScoreGauge';

function RelatorioCell(p: {
  data?: { tipo: string; id: number };
  context?: { fnAbrirRelatorio?: (tipo: string, id: number) => void };
}) {
  if (!p.data) return null;
  return (
    <Tooltip title="Relatório completo — o que foi feito e o que foi violado">
      <IconButton
        size="small"
        color="primary"
        aria-label="Ver relatório completo"
        onClick={(e) => {
          e.stopPropagation();
          p.context?.fnAbrirRelatorio?.(p.data!.tipo, p.data!.id);
        }}
      >
        <ReportIcon fontSize="small" />
      </IconButton>
    </Tooltip>
  );
}

ModuleRegistry.registerModules([AllCommunityModule]);

const grdTheme = themeQuartz.withParams({
  headerBackgroundColor: '#1a4a8a',
  headerTextColor: '#ffffff',
  fontFamily: 'Roboto, Inter, sans-serif',
});

interface HistoricoPageProps {
  alvoId: number | null;
}

export function HistoricoPage({ alvoId }: HistoricoPageProps) {
  const navigate = useNavigate();
  const grdHistorico = useRef<AgGridReact>(null);
  const [selecionados, setSelecionados] = useState<any[]>([]);
  const [comparacao, setComparacao] = useState<any[] | null>(null);

  const { data: rows = [] } = useQuery({
    queryKey: ['historico', alvoId],
    queryFn: () => historicoApi.listar(alvoId ?? undefined).then(r => r.data),
  });

  const columnDefs = useMemo<ColDef[]>(() => [
    { field: 'id', headerName: 'Run', width: 90, checkboxSelection: true, headerCheckboxSelection: true },
    { field: 'tipo', headerName: 'Tipo', width: 120 },
    { field: 'alvoNome', headerName: 'Alvo', flex: 1 },
    {
      field: 'status', headerName: 'Status', width: 140,
      cellRenderer: (p: any) => <StatusBubble status={p.value} />,
    },
    { field: 'progresso', headerName: '%', width: 80 },
    {
      field: 'iniciadoEm', headerName: 'Início', flex: 1,
      valueFormatter: (p) => p.value ? new Date(p.value).toLocaleString('pt-BR') : '',
    },
    { field: 'resumo', headerName: 'Resumo', flex: 1 },
    {
      colId: 'relatorio',
      headerName: 'Relatório',
      width: 110,
      sortable: false,
      filter: false,
      pinned: 'right',
      cellStyle: { display: 'flex', alignItems: 'center', justifyContent: 'center' },
      cellRenderer: RelatorioCell,
    },
  ], []);

  const fnExportar = async () => {
    const res = await historicoApi.exportarCsv(alvoId ?? undefined);
    const url = URL.createObjectURL(res.data);
    const a = document.createElement('a');
    a.href = url;
    a.download = `historico-rad-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const fnComparar = async () => {
    if (selecionados.length !== 2) return;
    const detalhes = await Promise.all(selecionados.map(async (job) => {
      if (job.tipo === 'Checkagem') return { ...job, detalhe: (await checkagemApi.buscar(job.id)).data };
      if (job.tipo === 'Dast') return { ...job, detalhe: (await dastApi.buscar(job.id)).data };
      if (job.tipo === 'Validacao') return { ...job, detalhe: (await validacaoApi.buscar(job.id)).data };
      return { ...job, detalhe: (await cargaApi.buscar(job.id)).data };
    }));
    setComparacao(detalhes);
  };

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>Histórico</Typography>
          <Typography variant="body2" color="text.secondary">
            Todas as execuções · selecione 2 linhas para comparar
          </Typography>
        </Box>
        <Stack direction="row" spacing={1}>
          <Button variant="outlined" startIcon={<CompareIcon />}
            disabled={selecionados.length !== 2} onClick={fnComparar}>
            Comparar
          </Button>
          <Button variant="contained" startIcon={<DownloadIcon />} onClick={fnExportar}>
            Exportar CSV
          </Button>
        </Stack>
      </Box>

      {alvoId && (
        <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>
          Filtrado pelo alvo ativo. Limpe o seletor da sidebar para ver todos.
        </Alert>
      )}

      <Card>
        <CardContent sx={{ height: 520 }}>
          <AgGridReact
            ref={grdHistorico}
            theme={grdTheme}
            rowData={rows}
            columnDefs={columnDefs}
            rowSelection="multiple"
            rowGroupPanelShow="never"
            context={{
              fnAbrirRelatorio: (tipo: string, id: number) =>
                navigate(`/historico/relatorio/${tipo}/${id}`),
            }}
            onSelectionChanged={(e) => setSelecionados(e.api.getSelectedRows())}
          />
        </CardContent>
      </Card>

      <Dialog open={!!comparacao} onClose={() => setComparacao(null)} maxWidth="md" fullWidth>
        <DialogTitle>Comparar runs</DialogTitle>
        <DialogContent>
          <Grid container spacing={2} sx={{ mt: 0.5 }}>
            {comparacao?.map((job) => (
              <Grid size={6} key={`${job.tipo}-${job.id}`}>
                <Typography sx={{ fontWeight: 700 }}>{job.tipo} #{job.id}</Typography>
                <Typography variant="caption" sx={{ display: 'block' }}>{job.alvoNome}</Typography>
                <StatusBubble status={job.status} />
                <Typography variant="body2" sx={{ mt: 1 }}>{job.resumo}</Typography>
                {job.tipo === 'Checkagem' && (
                  <Box sx={{ mt: 2, display: 'flex', justifyContent: 'center' }}>
                    <ScoreGauge score={job.detalhe?.scoreSeguranca} tipo="seguranca" size={100} />
                  </Box>
                )}
                {job.tipo === 'Dast' && (
                  <Typography variant="body2" sx={{ mt: 1 }}>
                    Alertas: {job.detalhe?.totalAlertas ?? 0} · High: {job.detalhe?.alertasHigh ?? 0}
                  </Typography>
                )}
                {job.tipo === 'Carga' && (
                  <Typography variant="body2" sx={{ mt: 1 }}>
                    p95 {job.detalhe?.latenciaP95Ms ?? '—'}ms · RPS {job.detalhe?.rpsMedio ?? '—'}
                  </Typography>
                )}
                {job.tipo === 'Validacao' && (
                  <Typography variant="body2" sx={{ mt: 1 }}>
                    Leu {job.detalhe?.conseguiuLer ?? 0} · Gravou {job.detalhe?.conseguiuGravar ?? 0}
                  </Typography>
                )}
              </Grid>
            ))}
          </Grid>
        </DialogContent>
        <DialogActions>
          {comparacao?.map((job) => (
            <Button key={`${job.tipo}-${job.id}`}
              onClick={() => { setComparacao(null); navigate(`/historico/relatorio/${job.tipo}/${job.id}`); }}>
              Relatório {job.tipo} #{job.id}
            </Button>
          ))}
          <Button onClick={() => setComparacao(null)}>Fechar</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
