import { Alert, Box, Card, CardContent, Typography } from '@mui/material';
import { conceitoSeveridade, conceitoTeste, type ConceitoAchado } from '../../data/conceitosRelatorio';
import { sevLabel } from '../../relatorio/relatorioMarkdown';
import { useCoresRelatorio } from '../../theme/coresRelatorio';

/** "Entenda este teste": conceito, método, leitura e limites, antes dos números. */
export function EntendaTeste({ tipo, conclusao, comSeveridade }: { tipo: string; conclusao: string; comSeveridade?: boolean }) {
  const cores = useCoresRelatorio();
  const c = conceitoTeste[tipo];
  if (!c) return null;
  return (
    <Card sx={{ mb: 2, borderLeft: `4px solid ${cores.info}` }}>
      <CardContent>
        <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Entenda este teste</Typography>
        <Typography variant="body1" sx={{ fontWeight: 600, mb: 1.5 }}>{conclusao}</Typography>
        {[
          ['O que é', c.oQueE], ['Como testa', c.comoTesta], ['Como ler o resultado', c.comoLer], ['O que não prova', c.naoProva],
        ].map(([k, t]) => (
          <Typography key={k} variant="body2" sx={{ mb: 0.75, lineHeight: 1.7 }}>
            <Box component="strong" sx={{ color: cores.info }}>{k}: </Box>{t}
          </Typography>
        ))}
        {comSeveridade && (
          <Box sx={{ mt: 1.5 }}>
            {Object.entries(conceitoSeveridade).map(([k, t]) => (
              <Typography key={k} variant="body2" sx={{ lineHeight: 1.7 }}>
                <Box component="strong" sx={{ color: cores.sev[k] }}>{sevLabel[k]}: </Box>{t}.
              </Typography>
            ))}
          </Box>
        )}
      </CardContent>
    </Card>
  );
}

/** Explicação de um achado: o que é, por que acontece e como saber que foi corrigido. */
export function ExplicacaoAchado({ conceito }: { conceito?: ConceitoAchado }) {
  if (!conceito) return null;
  return (
    <Alert severity="info" icon={false} sx={{ mt: 1, borderRadius: 2 }}>
      <div><strong>O que é: </strong>{conceito.oQueE}</div>
      <div><strong>Causa provável: </strong>{conceito.causa}</div>
      <div><strong>Como validar a correção: </strong>{conceito.validar}</div>
    </Alert>
  );
}
