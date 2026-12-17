import { Alert, Box, Card, CardContent, Chip, Stack, Typography } from '@mui/material';

const sevCor: Record<string, string> = { Critical: '#7B1FA2', High: '#C62828', Medium: '#E65100', Low: '#0277BD', Info: '#4A5568' };
const sevLabel: Record<string, string> = { Critical: 'Crítico', High: 'Alto', Medium: 'Médio', Low: 'Baixo', Info: 'Info' };
const peso: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };

export const ehFuzzing = (r: any) => r.tipoProva === 'Fuzzing' || r.tipoProva === 'FuzzingResumo';

/** Resultado do fuzzing pelo contrato OpenAPI: resumo + uma falha por rota/tipo, com requisição e resposta. */
export function CartaoFuzzing({ resultados }: { resultados: any[] }) {
  const resumo = resultados.find(r => r.tipoProva === 'FuzzingResumo');
  const falhas = resultados.filter(r => r.tipoProva === 'Fuzzing' && r.conseguiu)
    .sort((a, b) => (peso[a.impacto] ?? 5) - (peso[b.impacto] ?? 5));
  if (!resumo && falhas.length === 0) return null;

  return (
    <Card sx={{ mb: 2, border: falhas.length ? '1px solid #E6510033' : undefined }}>
      <CardContent>
        <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>
          Fuzzing pelo contrato OpenAPI {falhas.length > 0 && `(${falhas.length} falha(s))`}
        </Typography>
        {resumo && (
          <Alert severity={falhas.length ? 'warning' : resumo.detalhe?.startsWith('Fuzzing não rodou') ? 'info' : 'success'}
            sx={{ mb: 2, borderRadius: 2 }}>
            {resumo.detalhe}
          </Alert>
        )}
        {falhas.map((r) => (
          <Box key={r.id ?? `${r.metodo}${r.rota}${r.detalhe}`} sx={{ mb: 2, pb: 2, borderBottom: '1px solid', borderColor: 'divider' }}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 0.5, flexWrap: 'wrap' }}>
              <Chip size="small" label={sevLabel[r.impacto] ?? r.impacto}
                sx={{ fontWeight: 800, color: '#FFF', bgcolor: sevCor[r.impacto] ?? '#4A5568' }} />
              <Typography sx={{ fontWeight: 700, fontFamily: 'monospace' }}>{r.metodo} {r.rota}</Typography>
            </Stack>
            <Typography variant="body2">{r.detalhe}</Typography>
            {r.evidencia && (
              <Box component="pre" sx={{
                mt: 1, p: 1.5, borderRadius: 1, bgcolor: 'action.hover', fontSize: 12,
                whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 260, overflow: 'auto',
              }}>
                {r.evidencia}
              </Box>
            )}
            {r.recomendacao && (
              <Alert severity="info" sx={{ mt: 1, borderRadius: 2 }}>
                <strong>Como corrigir: </strong>{r.recomendacao}
              </Alert>
            )}
          </Box>
        ))}
      </CardContent>
    </Card>
  );
}
