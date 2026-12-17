import {
  Dialog, DialogTitle, DialogContent, DialogActions,
  Button, Typography, FormControlLabel, Checkbox, Alert, Box,
} from '@mui/material';
import { useState, useEffect } from 'react';

interface ConfirmacaoDialogProps {
  open: boolean;
  titulo: string;
  mensagem: string;
  alerta?: string;
  confirmLabel?: string;
  danger?: boolean;
  requireCheck?: boolean;
  checkLabel?: string;
  loading?: boolean;
  erro?: string | null;
  onClose: () => void;
  onConfirm: () => void;
}

export function ConfirmacaoDialog({
  open, titulo, mensagem, alerta,
  confirmLabel = 'Confirmar',
  danger = false,
  requireCheck = false,
  checkLabel = 'Confirmo esta ação.',
  loading = false,
  erro = null,
  onClose, onConfirm,
}: ConfirmacaoDialogProps) {
  const [cbConfirmacao, setCbConfirmacao] = useState(false);

  useEffect(() => {
    if (!open) setCbConfirmacao(false);
  }, [open]);

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{titulo}</DialogTitle>
      <DialogContent>
        {alerta && (
          <Alert severity={danger ? 'warning' : 'info'} sx={{ mb: 2, borderRadius: 2 }}>
            {alerta}
          </Alert>
        )}
        <Typography variant="body2">{mensagem}</Typography>
        {erro && (
          <Alert severity="error" sx={{ mt: 2, borderRadius: 2 }}>
            {erro}
          </Alert>
        )}
        {requireCheck && (
          <Box sx={{ mt: 2 }}>
            <FormControlLabel
              control={
                <Checkbox
                  id="cbConfirmacao"
                  checked={cbConfirmacao}
                  onChange={(e) => setCbConfirmacao(e.target.checked)}
                  color={danger ? 'error' : 'primary'}
                />
              }
              label={<Typography variant="body2">{checkLabel}</Typography>}
            />
          </Box>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} variant="outlined">Cancelar</Button>
        <Button
          onClick={onConfirm}
          variant="contained"
          color={danger ? 'error' : 'primary'}
          disabled={(requireCheck && !cbConfirmacao) || loading}
        >
          {loading ? 'Aguarde...' : confirmLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
