import { useState } from 'react';
import {
  Box, Card, CardContent, Typography, Accordion, AccordionSummary,
  AccordionDetails, Chip, Table, TableHead, TableRow, TableCell, TableBody, Stack,
} from '@mui/material';
import { ExpandMore as ExpandIcon, PlaylistAddCheck as PlaybookIcon } from '@mui/icons-material';
import { useQuery } from '@tanstack/react-query';
import { playbookApi } from '../api/apiClient';

const sevColor: Record<string, string> = {
  Critical: '#7B1FA2', High: '#C62828', Medium: '#C47D00', Low: '#0B8F6E', Info: '#0277BD',
};

export function PlaybooksPage() {
  const [expandido, setExpandido] = useState<number | false>(false);
  const { data: playbooks = [] } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => playbookApi.listar().then(r => r.data),
  });

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 3 }}>
        <PlaybookIcon color="primary" />
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>Playbooks</Typography>
          <Typography variant="body2" color="text.secondary">
            Controles defensivos agrupados por tipo de aplicação
          </Typography>
        </Box>
      </Box>

      {playbooks.map((pb: any) => (
        <Accordion
          key={pb.id}
          expanded={expandido === pb.id}
          onChange={(_, open) => setExpandido(open ? pb.id : false)}
          sx={{ mb: 1.5, borderRadius: 2, '&:before': { display: 'none' } }}
        >
          <AccordionSummary expandIcon={<ExpandIcon />}>
            <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', width: '100%', pr: 2 }}>
              <Typography sx={{ fontWeight: 700 }}>{pb.nome}</Typography>
              <Chip label={pb.tipoApp} size="small" />
              <Chip label={`${pb.controles?.length ?? 0} controles`} size="small" variant="outlined" />
            </Stack>
          </AccordionSummary>
          <AccordionDetails>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{pb.descricao}</Typography>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Ordem</TableCell>
                  <TableCell>Código</TableCell>
                  <TableCell>Controle</TableCell>
                  <TableCell>Categoria</TableCell>
                  <TableCell>Severidade</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {(pb.controles ?? []).map((c: any) => (
                  <TableRow key={c.id}>
                    <TableCell>{c.ordem}</TableCell>
                    <TableCell sx={{ fontFamily: 'monospace', fontWeight: 700 }}>{c.controleCodigo}</TableCell>
                    <TableCell>
                      <Typography variant="body2">{c.nome}</Typography>
                      <Typography variant="caption" color="text.secondary">{c.descricao}</Typography>
                    </TableCell>
                    <TableCell>{c.categoria}</TableCell>
                    <TableCell>
                      <Chip size="small" label={c.severidade}
                        sx={{ backgroundColor: `${sevColor[c.severidade] ?? '#0277BD'}22`,
                          color: sevColor[c.severidade] ?? '#0277BD', fontWeight: 700 }} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </AccordionDetails>
        </Accordion>
      ))}

      {playbooks.length === 0 && (
        <Card>
          <CardContent>
            <Typography color="text.secondary" sx={{ textAlign: 'center', py: 4 }}>
              Nenhum playbook cadastrado. Execute o seed 003_seed_playbooks.sql.
            </Typography>
          </CardContent>
        </Card>
      )}
    </Box>
  );
}
