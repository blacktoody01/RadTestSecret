import { useState } from 'react';
import { Alert, Button, CircularProgress, Snackbar } from '@mui/material';
import StopIcon from '@mui/icons-material/Stop';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { execucaoApi, type TipoExecucao } from '../../api/apiClient';

interface BotaoCancelarProps {
  tipo: TipoExecucao;
  run?: { id: number; status: string } | null;
}

/** Cancela a execução (na fila ou rodando) de qualquer módulo. Some quando o teste já terminou. */
export function BotaoCancelar({ tipo, run }: BotaoCancelarProps) {
  const qc = useQueryClient();
  const [erro, setErro] = useState<string | null>(null);

  const cancelar = useMutation({
    mutationFn: (id: number) => execucaoApi.cancelar(tipo, id),
    onError: (e: any) => setErro(e?.response?.data?.erro ?? 'Não consegui cancelar o teste. Tente de novo.'),
    // Também no erro: "já tinha terminado" quer dizer que a tela está atrasada.
    onSettled: () => qc.invalidateQueries(),
  });

  const ativo = run?.status === 'Rodando' || run?.status === 'Aguardando';
  return (
    <>
      {run && ativo && (
        <Button size="small" variant="outlined" color="error"
          startIcon={cancelar.isPending ? <CircularProgress size={14} color="inherit" /> : <StopIcon />}
          disabled={cancelar.isPending}
          onClick={() => cancelar.mutate(run.id)}>
          {cancelar.isPending ? 'Cancelando…' : 'Cancelar teste'}
        </Button>
      )}
      <Snackbar open={!!erro} autoHideDuration={6000} onClose={() => setErro(null)}>
        <Alert severity="warning" onClose={() => setErro(null)}>{erro}</Alert>
      </Snackbar>
    </>
  );
}
