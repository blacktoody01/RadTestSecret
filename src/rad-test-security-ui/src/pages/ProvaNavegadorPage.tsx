import { useRef, useState } from 'react';
import {
  Box, Card, CardContent, Typography, Button, Alert, Stack,
  Table, TableHead, TableRow, TableCell, TableBody, Chip,
  Dialog, DialogTitle, DialogContent, DialogActions, Divider,
} from '@mui/material';
import {
  TravelExplore as ExploreIcon, PlayArrow as PlayIcon, Stop as StopIcon,
  ContentCopy as CopyIcon, CheckCircle as OkIcon, Error as ErrIcon,
  Description as ReportIcon, Print as PrintIcon,
} from '@mui/icons-material';
import { useMutation } from '@tanstack/react-query';
import { provaApi } from '../api/apiClient';
import { fnImpactoHeader } from '../data/impactoControles';

interface ProvaNavegadorPageProps {
  alvoId: number | null;
  alvoNome?: string;
}

export function ProvaNavegadorPage({ alvoId, alvoNome }: ProvaNavegadorPageProps) {
  const [prova, setProva] = useState<any>(null);
  const [relatorioAberto, setRelatorioAberto] = useState(false);

  const abortRef = useRef<AbortController | null>(null);

  const mutation = useMutation({
    mutationFn: () => {
      abortRef.current = new AbortController();
      return provaApi.navegador(alvoId!, abortRef.current.signal);
    },
    onSuccess: (res) => setProva(res.data),
  });

  const fnTextoRelatorio = () => {
    if (!prova) return '';
    const ausentes = (prova.headers ?? []).filter((h: any) => !h.presente);
    const linhas = [
      `RELATÓRIO — Prova no navegador`,
      `Alvo: ${prova.alvoNome}`,
      `Página: ${prova.urlPagina} (HTTP ${prova.statusPagina})`,
      `Quando: ${new Date(prova.coletadoEm).toLocaleString('pt-BR')}`,
      prova.podePromover ? 'PARECER: pode promover neste recorte.' : 'PARECER: NÃO PROMOVER.',
      prova.resumo,
      '',
    ];
    ausentes.forEach((h: any, i: number) => {
      const imp = fnImpactoHeader(h.nome, prova.alvoNome);
      linhas.push(
        `${i + 1}. ${h.nome} — AUSENTE`,
        `   O que isso ocasiona: ${imp.ocasiona}`,
        `   Como o atacante se aproveita: ${imp.atacante}`,
        `   Desempenho: ${imp.desempenho}`,
        `   Como corrigir: ${imp.corrigir}`,
        '',
      );
    });
    linhas.push('GET sem token:');
    (prova.rotas ?? []).forEach((r: any) => {
      linhas.push(`   ${r.caminho} → HTTP ${r.statusHttp} · ${r.leuDado ? 'LEU DADO (furo)' : 'não leu'} — ${r.detalhe}`);
      if (r.leuDado && r.evidencia) {
        linhas.push('   O que leu:');
        String(r.evidencia).split('\n').forEach((l: string) => linhas.push(`      ${l}`));
      }
    });
    return linhas.join('\n');
  };

  const fnCopiar = async () => {
    await navigator.clipboard.writeText(fnTextoRelatorio());
  };

  return (
    <Box sx={{ p: 3, maxWidth: 1100 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <ExploreIcon color="primary" />
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Prova no navegador</Typography>
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, maxWidth: 720 }}>
            O mesmo teste do F12: headers da página <strong>login/</strong> e GET nas rotas
            autenticadas do alvo sem token. Alvo: {alvoNome ?? '(selecione na sidebar)'}.
          </Typography>
        </Box>
        <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap' }}>
          {prova && (
            <>
              <Button variant="outlined" startIcon={<CopyIcon />} onClick={fnCopiar}>
                Copiar para o time
              </Button>
              <Button variant="contained" color="secondary" startIcon={<ReportIcon />}
                onClick={() => setRelatorioAberto(true)}>
                Relatório
              </Button>
            </>
          )}
          <Button
            variant="contained"
            startIcon={<PlayIcon />}
            disabled={!alvoId || mutation.isPending}
            onClick={() => mutation.mutate()}
          >
            {mutation.isPending ? 'Coletando…' : 'Rodar prova agora'}
          </Button>
          {mutation.isPending && (
            <Button variant="outlined" color="error" startIcon={<StopIcon />} onClick={() => abortRef.current?.abort()}>
              Cancelar teste
            </Button>
          )}
        </Stack>
      </Box>

      <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>
        No Chrome: F12 → Rede → clique em <strong>login/</strong> (tipo document) → <strong>Cabeçalhos</strong>.
        Esta tela faz a mesma leitura. O botão Relatório explica o que cada falta ocasiona.
      </Alert>

      {!alvoId && (
        <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
          Selecione o alvo ativo na sidebar.
        </Alert>
      )}

      {mutation.isError && (mutation.error as any)?.code === 'ERR_CANCELED' && (
        <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>Prova cancelada.</Alert>
      )}
      {mutation.isError && (mutation.error as any)?.code !== 'ERR_CANCELED' && (
        <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
          {(mutation.error as any)?.response?.data?.erro ?? 'Falha ao coletar. Confira se o alvo está no ar.'}
        </Alert>
      )}

      {prova && (
        <>
          <Alert
            severity={prova.podePromover ? 'success' : 'error'}
            sx={{ mb: 2, borderRadius: 2 }}
          >
            <strong>{prova.podePromover ? 'Neste recorte pode promover. ' : 'Não promover. '}</strong>
            {prova.resumo}
          </Alert>

          <Card sx={{ mb: 2 }}>
            <CardContent>
              <Typography sx={{ fontWeight: 700, mb: 0.5 }}>
                Página lida: {prova.urlPagina}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                HTTP {prova.statusPagina} · {new Date(prova.coletadoEm).toLocaleString('pt-BR')}
              </Typography>
              <Table size="small" sx={{ mt: 2 }}>
                <TableHead>
                  <TableRow>
                    <TableCell>Header</TableCell>
                    <TableCell>Encontrado</TableCell>
                    <TableCell>Esperado</TableCell>
                    <TableCell>O que falta causa</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {prova.headers.map((h: any) => (
                    <TableRow key={h.nome}>
                      <TableCell sx={{ fontFamily: 'monospace', fontWeight: 700 }}>{h.nome}</TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          icon={h.presente ? <OkIcon /> : <ErrIcon />}
                          label={h.presente ? (h.valor ?? 'ok') : '(ausente)'}
                          color={h.presente ? 'success' : 'error'}
                        />
                      </TableCell>
                      <TableCell><Typography variant="caption">{h.esperado}</Typography></TableCell>
                      <TableCell><Typography variant="caption">{h.impacto}</Typography></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          {(prova.rotas ?? []).filter((r: any) => r.leuDado).length > 0 && (
            <Card sx={{ mb: 2, border: '2px solid #C6282833' }}>
              <CardContent>
                <Typography sx={{ fontWeight: 800, mb: 1, color: '#C62828' }}>
                  O que conseguiu ler sem token
                </Typography>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                  Trecho que o browser recebeu ao abrir a URL sem JWT. Mostre isso ao time.
                </Typography>
                {(prova.rotas ?? []).filter((r: any) => r.leuDado).map((r: any) => (
                  <Box key={r.caminho} sx={{
                    mb: 2, p: 2, borderRadius: 2,
                    bgcolor: (t) => t.palette.mode === 'dark' ? 'rgba(229,53,74,0.08)' : '#FFF5F5', border: '1px solid #C6282833',
                  }}>
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 1, flexWrap: 'wrap' }}>
                      <Typography sx={{ fontFamily: 'monospace', fontWeight: 700 }}>
                        GET {r.caminho}
                      </Typography>
                      <Chip size="small" color="error" label={`HTTP ${r.statusHttp}`} />
                      <Chip size="small" color="error" label="Leu sem JWT" />
                      <Button size="small" startIcon={<CopyIcon />}
                        disabled={!r.evidencia}
                        onClick={() => navigator.clipboard.writeText(r.evidencia ?? '')}>
                        Copiar trecho
                      </Button>
                    </Stack>
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
                      {r.detalhe}
                    </Typography>
                    <Box component="pre" sx={{
                      m: 0, p: 1.5, borderRadius: 1, overflow: 'auto', maxHeight: 280,
                      fontFamily: 'ui-monospace, Consolas, monospace', fontSize: 12,
                      whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                      bgcolor: '#1a1a1a', color: '#F5F5F5',
                    }}>
                      {r.evidencia || '(corpo vazio — rode a prova de novo para capturar o trecho)'}
                    </Box>
                  </Box>
                ))}
              </CardContent>
            </Card>
          )}

          <Card>
            <CardContent>
              <Typography sx={{ fontWeight: 700, mb: 1 }}>GET sem token (o que o navegador receberia)</Typography>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Rota</TableCell>
                    <TableCell>HTTP</TableCell>
                    <TableCell>Leu dado?</TableCell>
                    <TableCell>Detalhe</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {prova.rotas.map((r: any) => (
                    <TableRow key={r.caminho}>
                      <TableCell sx={{ fontFamily: 'monospace' }}>GET {r.caminho}</TableCell>
                      <TableCell>{r.statusHttp || '—'}</TableCell>
                      <TableCell>
                        <Chip size="small" color={r.leuDado ? 'error' : 'success'}
                          label={r.leuDado ? 'Sim — furo' : 'Não'} />
                      </TableCell>
                      <TableCell>
                        <Typography variant="caption">{r.detalhe}</Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </>
      )}

      <Dialog open={relatorioAberto} onClose={() => setRelatorioAberto(false)} maxWidth="md" fullWidth>
        <DialogTitle>
          Relatório da prova · {prova?.alvoNome}
        </DialogTitle>
        <DialogContent dividers id="relatorio-prova-print">
          {prova && <RelatorioProvaNavegador prova={prova} />}
        </DialogContent>
        <DialogActions>
          <Button startIcon={<CopyIcon />} onClick={fnCopiar}>Copiar</Button>
          <Button startIcon={<PrintIcon />} onClick={() => window.print()}>Imprimir</Button>
          <Button onClick={() => setRelatorioAberto(false)}>Fechar</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}

function RelatorioProvaNavegador({ prova }: { prova: any }) {
  const ausentes = (prova.headers ?? []).filter((h: any) => !h.presente);
  const presentes = (prova.headers ?? []).filter((h: any) => h.presente);
  const furos = (prova.rotas ?? []).filter((r: any) => r.leuDado);

  return (
    <Box>
      <Alert severity={prova.podePromover ? 'success' : 'error'} sx={{ mb: 2, borderRadius: 2 }}>
        <strong>{prova.podePromover ? 'Parecer: pode promover neste recorte. ' : 'Parecer: NÃO PROMOVER. '}</strong>
        {prova.resumo}
      </Alert>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Página {prova.urlPagina} · HTTP {prova.statusPagina} ·{' '}
        {new Date(prova.coletadoEm).toLocaleString('pt-BR')}
      </Typography>

      {ausentes.length > 0 && (
        <Typography variant="h6" sx={{ fontWeight: 700, mb: 1, color: '#C62828' }}>
          Problemas encontrados ({ausentes.length})
        </Typography>
      )}

      {ausentes.map((h: any) => {
        const imp = fnImpactoHeader(h.nome, prova.alvoNome);
        return (
          <Card key={h.nome} sx={{ mb: 2, border: '1px solid #C6282833' }}>
            <CardContent>
              <Typography sx={{ fontWeight: 800 }}>{h.nome}</Typography>
              <Chip size="small" color="error" label="Ausente" sx={{ mb: 1.5 }} />
              <Alert severity="error" sx={{ mb: 1, borderRadius: 2 }}>
                <strong>O que isso pode ocasionar. </strong>{imp.ocasiona}
              </Alert>
              <Alert severity="warning" sx={{ mb: 1, borderRadius: 2 }}>
                <strong>Como um atacante se aproveita. </strong>{imp.atacante}
              </Alert>
              <Alert severity="info" sx={{ mb: 1, borderRadius: 2 }}>
                <strong>Desempenho. </strong>{imp.desempenho}
              </Alert>
              <Alert severity="success" sx={{ borderRadius: 2 }}>
                <strong>Como o dev fecha. </strong>{imp.corrigir}
              </Alert>
            </CardContent>
          </Card>
        );
      })}

      {presentes.length > 0 && (
        <Typography variant="body2" sx={{ mb: 2 }}>
          Headers ok: {presentes.map((h: any) => h.nome).join(', ')}.
        </Typography>
      )}

      <Divider sx={{ my: 2 }} />
      <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>API sem token</Typography>
      {furos.length > 0 ? (
        <Alert severity="error" sx={{ mb: 1, borderRadius: 2 }}>
          <strong>O atacante entra assim: </strong>
          abre a URL no browser sem login. {prova.alvoNome ?? 'O alvo'} devolveu conteúdo.
          O card «O que conseguiu ler» mostra o trecho. Isso é exposição sem JWT — não precisa de injeção.
        </Alert>
      ) : (
        <Alert severity="success" sx={{ mb: 1, borderRadius: 2 }}>
          A API recusou GET sem JWT (401/403). Neste recorte o atacante <strong>não</strong> lê dados
          de {prova.alvoNome ?? 'negócio'} só abrindo a URL. O risco desta prova está nos headers do front, não no vazamento da API.
        </Alert>
      )}
      {(prova.rotas ?? []).map((r: any) => (
        <Box key={r.caminho} sx={{ mb: 1.5 }}>
          <Typography variant="caption" sx={{ display: 'block', fontFamily: 'monospace', fontWeight: 700 }}>
            GET {r.caminho} → {r.statusHttp} {r.leuDado ? '· LEU DADO' : ''}
          </Typography>
          {r.leuDado && r.evidencia && (
            <Box component="pre" sx={{
              m: 0, mt: 0.5, p: 1.5, borderRadius: 1, overflow: 'auto', maxHeight: 220,
              fontFamily: 'ui-monospace, Consolas, monospace', fontSize: 12,
              whiteSpace: 'pre-wrap', bgcolor: '#1a1a1a', color: '#F5F5F5',
            }}>
              {r.evidencia}
            </Box>
          )}
        </Box>
      ))}
    </Box>
  );
}
