import { useState } from 'react';
import { Box, Button, Typography } from '@mui/material';
import { ContentCopy as CopyIcon } from '@mui/icons-material';
import { blocoEvidenciaSx } from '../../theme/coresRelatorio';

/**
 * Evidência de uma prova (o que foi lido, já mascarado no servidor), em bloco monoespaçado
 * com botão de copiar, para colar no chamado do dev.
 */
export function EvidenciaBloco({ texto, titulo = 'O que foi lido' }: { texto: string; titulo?: string }) {
  const [copiado, setCopiado] = useState(false);
  const copiar = async () => {
    await navigator.clipboard.writeText(texto);
    setCopiado(true);
    setTimeout(() => setCopiado(false), 1500);
  };
  return (
    <Box sx={{ mt: 1 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography variant="caption" sx={{ fontWeight: 700 }}>{titulo}</Typography>
        <Button size="small" startIcon={<CopyIcon fontSize="small" />} onClick={copiar}>
          {copiado ? 'Copiado' : 'Copiar'}
        </Button>
      </Box>
      <Box component="pre" sx={{ maxHeight: 420, ...blocoEvidenciaSx }}>
        {texto}
      </Box>
    </Box>
  );
}
