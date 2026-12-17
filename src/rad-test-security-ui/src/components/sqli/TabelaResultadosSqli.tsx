import { Fragment, memo, useMemo, useState } from 'react';
import {
  Box, Typography, Table, TableHead, TableRow, TableCell, TableBody, Chip, IconButton,
  TablePagination, ToggleButton, ToggleButtonGroup, TextField, alpha,
} from '@mui/material';
import { ExpandMore as ExpandIcon, ExpandLess as CollapseIcon } from '@mui/icons-material';
import { naoTestou } from './naoTestou';

export interface ResultadoSqli {
  id: number;
  categoria: string;
  metodo: string;
  rota: string;
  parametro?: string | null;
  payload: string;
  conseguiu: boolean;
  statusHttp?: number | null;
  tempoRespostaMs?: number | null;
  detalhe?: string | null;
  evidencia?: string | null;
  recomendacao?: string | null;
  impacto: string;
}

type Filtro = 'vulneraveis' | 'erros' | 'todos';

const POR_PAGINA = [25, 50, 100];

const impactoCor: Record<string, string> = {
  Critical: '#C62828', High: '#E65100', Medium: '#F57F17', Low: '#0277BD', Info: '#4A5568',
};
const categoriaCor: Record<string, string> = {
  UnionBased: '#B71C1C', BooleanBased: '#C62828', ErrorBased: '#D84315',
  TimeBased: '#E65100', StackedQuery: '#880E4F', CommentInjection: '#4A148C',
};
const categoriaLabel: Record<string, string> = {
  UnionBased: 'Union-Based', BooleanBased: 'Boolean-Based', ErrorBased: 'Error-Based',
  TimeBased: 'Time-Based', StackedQuery: 'Stacked Query', CommentInjection: 'Comment Injection',
};

const ehErro = (r: ResultadoSqli) => naoTestou(r);

/**
 * Tabela paginada: com milhares de tentativas, desenhar tudo de uma vez travava a tela.
 * Abre nas vulneráveis (se houver) e só monta o detalhe da linha expandida.
 */
export const TabelaResultadosSqli = memo(function TabelaResultadosSqli({ resultados }: { resultados: ResultadoSqli[] }) {
  const contagem = useMemo(() => ({
    vulneraveis: resultados.filter(r => r.conseguiu).length,
    erros: resultados.filter(ehErro).length,
  }), [resultados]);

  const [filtroEscolhido, setFiltro] = useState<Filtro | null>(null);
  const filtro: Filtro = filtroEscolhido ?? (contagem.vulneraveis > 0 ? 'vulneraveis' : 'todos');
  const [busca, setBusca] = useState('');
  const [pagina, setPagina] = useState(0);
  const [porPagina, setPorPagina] = useState(25);
  const [aberta, setAberta] = useState<number | null>(null);

  const filtrados = useMemo(() => {
    const termo = busca.trim().toLowerCase();
    return resultados.filter(r =>
      (filtro === 'todos' || (filtro === 'vulneraveis' ? r.conseguiu : ehErro(r)))
      && (!termo || `${r.metodo} ${r.rota} ${r.payload} ${r.categoria}`.toLowerCase().includes(termo)));
  }, [resultados, filtro, busca]);

  const ultimaPagina = Math.max(0, Math.ceil(filtrados.length / porPagina) - 1);
  const paginaAtual = Math.min(pagina, ultimaPagina);
  const visiveis = filtrados.slice(paginaAtual * porPagina, (paginaAtual + 1) * porPagina);

  const mudarFiltro = (f: Filtro) => { setFiltro(f); setPagina(0); setAberta(null); };

  return (
    <>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 1, flexWrap: 'wrap' }}>
        <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
          Detalhamento dos payloads ({resultados.length})
        </Typography>
        <ToggleButtonGroup size="small" exclusive value={filtro} onChange={(_, v) => v && mudarFiltro(v)}>
          <ToggleButton value="vulneraveis">Vulneráveis ({contagem.vulneraveis})</ToggleButton>
          <ToggleButton value="erros">Erro / não testado ({contagem.erros})</ToggleButton>
          <ToggleButton value="todos">Todos ({resultados.length})</ToggleButton>
        </ToggleButtonGroup>
        <TextField size="small" placeholder="Filtrar por rota, payload…" value={busca}
          onChange={e => { setBusca(e.target.value); setPagina(0); }} sx={{ minWidth: 240 }} />
      </Box>

      {filtrados.length === 0 ? (
        <Typography variant="body2" color="text.secondary" sx={{ py: 2 }}>
          {filtro === 'vulneraveis' ? 'Nenhuma tentativa vulnerável.' : filtro === 'erros' ? 'Nenhum erro.' : 'Nada encontrado.'}
        </Typography>
      ) : (
        <Box sx={{ maxHeight: 560, overflow: 'auto' }}>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell sx={{ width: 30 }} />
                <TableCell>Categoria</TableCell>
                <TableCell>Rota</TableCell>
                <TableCell>Payload</TableCell>
                <TableCell>HTTP</TableCell>
                <TableCell>Tempo</TableCell>
                <TableCell>Resultado</TableCell>
                <TableCell>Impacto</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {visiveis.map(r => (
                <Fragment key={r.id}>
                  <TableRow hover sx={{ cursor: 'pointer', bgcolor: r.conseguiu ? alpha('#C62828', 0.04) : undefined }}
                    onClick={() => setAberta(a => (a === r.id ? null : r.id))}>
                    <TableCell>
                      <IconButton size="small">{aberta === r.id ? <CollapseIcon fontSize="small" /> : <ExpandIcon fontSize="small" />}</IconButton>
                    </TableCell>
                    <TableCell>
                      <Chip size="small" label={categoriaLabel[r.categoria] || r.categoria} sx={{
                        fontWeight: 700, fontSize: 10,
                        backgroundColor: alpha(categoriaCor[r.categoria] || '#666', 0.1), color: categoriaCor[r.categoria] || '#666',
                      }} />
                    </TableCell>
                    <TableCell sx={{ fontFamily: 'monospace', fontSize: 11 }}>{r.metodo} {r.rota}</TableCell>
                    <TableCell>
                      <Typography variant="caption" title={r.payload} sx={{
                        fontFamily: 'monospace', fontSize: 11, maxWidth: 220, display: 'block',
                        overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        color: r.conseguiu ? '#C62828' : 'text.secondary',
                      }}>
                        {r.payload}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" sx={{
                        fontWeight: 700,
                        color: (r.statusHttp ?? 0) >= 500 ? '#C62828' : (r.statusHttp ?? 0) >= 400 ? '#E65100' : '#2E7D32',
                      }}>
                        {r.statusHttp ?? '—'}
                      </Typography>
                    </TableCell>
                    <TableCell><Typography variant="caption">{r.tempoRespostaMs != null ? `${r.tempoRespostaMs}ms` : '—'}</Typography></TableCell>
                    <TableCell>
                      {(() => {
                        const naoTestado = naoTestou(r);
                        const cor = r.conseguiu ? '#C62828' : naoTestado ? '#4A5568' : '#2E7D32';
                        return (
                          <Chip size="small" label={r.conseguiu ? 'VULNERÁVEL' : naoTestado ? 'Não testado' : 'Seguro'}
                            title={naoTestado ? 'Não chegou a uma consulta: login (401), rota não casou (404), limite (429) ou sem resposta' : undefined} sx={{
                              fontWeight: r.conseguiu ? 800 : 600, fontSize: 10, backgroundColor: alpha(cor, 0.1), color: cor,
                            }} />
                        );
                      })()}
                    </TableCell>
                    <TableCell>
                      <Chip size="small" label={r.impacto} sx={{
                        fontWeight: 700, fontSize: 10, color: impactoCor[r.impacto] ?? '#4A5568',
                        border: `1px solid ${alpha(impactoCor[r.impacto] ?? '#4A5568', 0.3)}`,
                      }} />
                    </TableCell>
                  </TableRow>
                  {aberta === r.id && (
                    <TableRow>
                      <TableCell colSpan={8} sx={{ p: 2, bgcolor: alpha(r.conseguiu ? '#C62828' : '#455A64', 0.03) }}>
                        <Typography variant="caption" sx={{ fontWeight: 700, mb: 0.5, display: 'block' }}>Detalhe:</Typography>
                        <Typography variant="body2" sx={{ mb: 1 }}>{r.detalhe}</Typography>
                        {r.recomendacao && (
                          <>
                            <Typography variant="caption" sx={{ fontWeight: 700, mb: 0.5, display: 'block', color: '#E65100' }}>Recomendação:</Typography>
                            <Typography variant="body2" sx={{ mb: 1 }}>{r.recomendacao}</Typography>
                          </>
                        )}
                        {r.evidencia && (
                          <>
                            <Typography variant="caption" sx={{ fontWeight: 700, mb: 0.5, display: 'block' }}>Evidência (resposta do servidor):</Typography>
                            <Box sx={{
                              p: 1.5, borderRadius: 1, bgcolor: 'rgba(0,0,0,0.04)', fontFamily: 'monospace', fontSize: 11,
                              maxHeight: 200, overflow: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                            }}>
                              {r.evidencia}
                            </Box>
                          </>
                        )}
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </Box>
      )}

      {filtrados.length > POR_PAGINA[0] && (
        <TablePagination
          component="div"
          count={filtrados.length}
          page={paginaAtual}
          onPageChange={(_, p) => { setPagina(p); setAberta(null); }}
          rowsPerPage={porPagina}
          rowsPerPageOptions={POR_PAGINA}
          onRowsPerPageChange={e => { setPorPagina(Number(e.target.value)); setPagina(0); }}
          labelRowsPerPage="Por página"
          labelDisplayedRows={({ from, to, count }) => `${from}–${to} de ${count}`}
        />
      )}
    </>
  );
});
