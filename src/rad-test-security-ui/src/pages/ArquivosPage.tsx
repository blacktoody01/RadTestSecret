import { Fragment, useEffect, useState } from 'react';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert, LinearProgress,
  Table, TableHead, TableRow, TableCell, TableBody, Chip, Stack, alpha,
  Collapse, IconButton, Checkbox, FormControlLabel, ToggleButton,
  ToggleButtonGroup, TextField,
} from '@mui/material';
import {
  FindInPage as FileSearchIcon, PlayArrow as PlayIcon,
  ExpandMore as ExpandIcon, ExpandLess as CollapseIcon,
  Language as SiteIcon, Code as CodeIcon, FolderOpen as FolderIcon,
  UploadFile as UploadIcon, GppBad as BadIcon, CheckCircle as OkIcon,
  WarningAmber as WarnIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { BotaoCancelar } from '../components/shared/BotaoCancelar';
import { arquivosApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

interface ArquivosPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
  papel?: string;
}

interface Achado {
  id: number;
  frente: 'Site' | 'Codigo';
  regraCodigo: string;
  titulo: string;
  local: string;
  severidade: string;
  evidencia?: string;
  porQue?: string;
  comoCorrigir?: string;
}

const sevCor: Record<string, string> = {
  Critical: '#7B1FA2', High: '#C62828', Medium: '#E65100', Low: '#0277BD', Info: '#4A5568',
};
const sevLabel: Record<string, string> = {
  Critical: 'Crítico', High: 'Alto', Medium: 'Médio', Low: 'Baixo', Info: 'Info',
};

const veredito = (r: { criticos: number; altos: number; medios: number }) =>
  r.criticos + r.altos > 0 ? 'Reprovado' : r.medios > 0 ? 'Ressalvas' : 'Aprovado';

export function ArquivosPage({ alvoId, alvoNome, alvoAmbiente, papel }: ArquivosPageProps) {
  const qc = useQueryClient();
  const [varrerSite, setVarrerSite] = useState(true);
  const [varrerCodigo, setVarrerCodigo] = useState(false);
  const [origem, setOrigem] = useState<'Pasta' | 'Zip'>('Pasta');
  const [pastaDigitada, setPasta] = useState<string | null>(null);
  const [zip, setZip] = useState<File | null>(null);
  const [filtro, setFiltro] = useState<'Todos' | 'Site' | 'Codigo'>('Todos');
  const [abertos, setAbertos] = useState<Set<number>>(new Set());

  const { data: historico = [] } = useQuery({
    queryKey: ['arquivos-historico', alvoId],
    queryFn: () => alvoId ? arquivosApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const { data: opcoes } = useQuery({
    queryKey: ['arquivos-opcoes', alvoId],
    queryFn: () => arquivosApi.opcoes(alvoId!).then(r => r.data),
    enabled: !!alvoId,
  });

  // Enquanto o usuário não digita nada, sugere a última pasta usada neste alvo
  const pasta = pastaDigitada ?? opcoes?.ultimaPasta ?? '';

  const [runAtivo, setRunAtivo] = useRunAtivo('arquivos', alvoId, historico);

  // Abre a última varredura ao entrar na tela
  useEffect(() => {
    if (!runAtivo && historico.length > 0) setRunAtivo(historico[0].id);
  }, [historico, runAtivo]); // eslint-disable-line react-hooks/exhaustive-deps

  const { data: runAtual } = useQuery({
    queryKey: ['arquivos-run', runAtivo],
    queryFn: () => arquivosApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s === 'Rodando' || s === 'Aguardando' ? 1500 : false;
    },
  });

  const iniciar = useMutation({
    mutationFn: () => arquivosApi.iniciar({
      alvoId: alvoId!,
      varrerSite,
      varrerCodigo,
      origemCodigo: varrerCodigo ? origem : undefined,
      caminhoCodigo: pasta.trim(),
      zip,
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      qc.invalidateQueries({ queryKey: ['arquivos-historico', alvoId] });
    },
  });

  const run = runAtual;
  const achados: Achado[] = run?.achados ?? [];
  const visiveis = achados.filter(a => filtro === 'Todos' || a.frente === filtro);
  const emAndamento = run?.status === 'Rodando' || run?.status === 'Aguardando';

  const pastaBloqueada = (opcoes?.pastasPermitidas?.length ?? 0) === 0 && papel !== 'Admin';
  const podeIniciar = !!alvoId && (varrerSite || varrerCodigo) && !iniciar.isPending
    && (!varrerCodigo || (origem === 'Pasta' ? !!pasta.trim() && !pastaBloqueada : !!zip));

  const alternar = (id: number) => setAbertos(prev => {
    const n = new Set(prev);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  return (
    <Box sx={{ p: 3 }}>
      {/* Cabeçalho */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Box sx={{
              width: 40, height: 40, borderRadius: 2,
              background: 'linear-gradient(135deg, #6A1B9A 0%, #C62828 100%)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              <FileSearchIcon sx={{ color: '#FFF', fontSize: 22 }} />
            </Box>
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Arquivos Sensíveis</Typography>
            <Chip label="Somente leitura" size="small" sx={{ fontWeight: 700, fontSize: 10, bgcolor: alpha('#0B8F6E', 0.12), color: '#0B8F6E' }} />
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, maxWidth: 760 }}>
            Procura .env, pasta .git, backups, chaves e senhas esquecidas em {alvoNome ?? '(nenhum alvo)'} · {alvoAmbiente ?? '—'}.
            Pelo site publicado e/ou no código. Os segredos encontrados nunca são gravados: aparecem mascarados.
          </Typography>
        </Box>
        <Button
          variant="contained" startIcon={<PlayIcon />}
          disabled={!podeIniciar}
          onClick={() => iniciar.mutate()}
          sx={{ background: 'linear-gradient(135deg, #6A1B9A 0%, #C62828 100%)', '&.Mui-disabled': { opacity: 0.5 } }}
        >
          {iniciar.isPending ? 'Enviando…' : 'Iniciar varredura'}
        </Button>
      </Box>

      {!alvoId && (
        <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>Selecione o alvo na barra lateral.</Alert>
      )}

      {iniciar.isError && (
        <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }} onClose={() => iniciar.reset()}>
          {(iniciar.error as any)?.response?.data?.erro ?? 'Não foi possível iniciar a varredura.'}
        </Alert>
      )}

      {/* Configuração */}
      {alvoId && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1.5, color: 'text.secondary', letterSpacing: 0.5 }}>
              O QUE VARRER
            </Typography>
            <Grid container spacing={2}>
              <Grid size={{ xs: 12, md: 5 }}>
                <Box sx={{ p: 2, borderRadius: 2, border: `1px solid ${alpha('#0277BD', 0.25)}`, bgcolor: alpha('#0277BD', 0.03), height: '100%' }}>
                  <FormControlLabel
                    control={<Checkbox checked={varrerSite} onChange={e => setVarrerSite(e.target.checked)} />}
                    label={<Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}><SiteIcon fontSize="small" /><strong>Site publicado</strong></Stack>}
                  />
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', pl: 4 }}>
                    Tenta baixar /.env, /.git, appsettings, web.config, backups .zip/.sql, chaves e listagens de pasta.
                    Também lê o JavaScript do front atrás de chaves e source maps.
                  </Typography>
                </Box>
              </Grid>
              <Grid size={{ xs: 12, md: 7 }}>
                <Box sx={{ p: 2, borderRadius: 2, border: `1px solid ${alpha('#6A1B9A', 0.25)}`, bgcolor: alpha('#6A1B9A', 0.03) }}>
                  <FormControlLabel
                    control={<Checkbox checked={varrerCodigo} onChange={e => setVarrerCodigo(e.target.checked)} />}
                    label={<Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}><CodeIcon fontSize="small" /><strong>Código / pacote</strong></Stack>}
                  />
                  <Collapse in={varrerCodigo}>
                    <Box sx={{ pl: 4, pt: 1 }}>
                      <ToggleButtonGroup size="small" exclusive value={origem} onChange={(_, v) => v && setOrigem(v)} sx={{ mb: 1.5 }}>
                        <ToggleButton value="Pasta"><FolderIcon sx={{ mr: 1, fontSize: 18 }} />Pasta do repositório</ToggleButton>
                        <ToggleButton value="Zip"><UploadIcon sx={{ mr: 1, fontSize: 18 }} />.zip da publicação</ToggleButton>
                      </ToggleButtonGroup>

                      {origem === 'Pasta' ? (
                        <>
                          <TextField
                            fullWidth size="small" label="Pasta no servidor da API"
                            placeholder="E:\OUTROS PROJETOS\MeuSistema"
                            value={pasta} onChange={e => setPasta(e.target.value)}
                            disabled={pastaBloqueada}
                          />
                          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                            {pastaBloqueada
                              ? 'Nenhuma pasta liberada (Arquivos:PastasPermitidas no appsettings). Só Admin pode varrer pasta; use o .zip.'
                              : opcoes?.pastasPermitidas?.length
                                ? `Liberadas: ${opcoes.pastasPermitidas.join(' ; ')}`
                                : 'Sem lista de pastas liberadas: como Admin você pode varrer qualquer pasta.'}
                            {' '}Com git, olha só o que iria para o repositório e confere .gitignore e histórico.
                          </Typography>
                        </>
                      ) : (
                        <>
                          <Button variant="outlined" component="label" startIcon={<UploadIcon />} size="small">
                            {zip ? zip.name : 'Escolher .zip'}
                            <input hidden type="file" accept=".zip" onChange={e => setZip(e.target.files?.[0] ?? null)} />
                          </Button>
                          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                            Compacte a pasta de publicação (saída do dotnet publish / dist do front). Máx. 200 MB. O .zip é apagado ao terminar.
                          </Typography>
                        </>
                      )}
                    </Box>
                  </Collapse>
                </Box>
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      )}

      {/* Resultado */}
      {run && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Stack direction="row" spacing={2} sx={{ alignItems: 'center', mb: 2 }}>
              <StatusBubble status={run.status} size="medium" />
              <Typography sx={{ fontWeight: 700 }}>Run #{run.id}</Typography>
              {run.varrerSite && <Chip size="small" icon={<SiteIcon />} label="Site" />}
              {run.varrerCodigo && <Chip size="small" icon={<CodeIcon />} label={`${run.origemCodigo}: ${run.caminhoCodigo ?? ''}`} />}
              <Box sx={{ flex: 1 }} />
              <BotaoCancelar tipo="Arquivos" run={run} />
            </Stack>

            {emAndamento && (
              <Box sx={{ mb: 2 }}>
                <LinearProgress variant="determinate" value={run.progresso ?? 0} sx={{ height: 10, borderRadius: 2 }} />
                <Typography variant="caption" color="text.secondary">Varrendo… {run.progresso}%</Typography>
              </Box>
            )}

            {run.status === 'Concluido' && (() => {
              const v = veredito(run);
              return (
                <Alert
                  severity={v === 'Reprovado' ? 'error' : v === 'Ressalvas' ? 'warning' : 'success'}
                  icon={v === 'Reprovado' ? <BadIcon /> : v === 'Ressalvas' ? <WarnIcon /> : <OkIcon />}
                  sx={{ mb: 2, borderRadius: 2 }}
                >
                  <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{run.resumoNarrativa}</Typography>
                </Alert>
              );
            })()}

            {run.status === 'Erro' && (
              <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>{run.resumoNarrativa ?? 'A varredura falhou.'}</Alert>
            )}

            <Grid container spacing={2} sx={{ mb: 2 }}>
              {[
                { k: 'Critical', v: run.criticos }, { k: 'High', v: run.altos },
                { k: 'Medium', v: run.medios }, { k: 'Low', v: run.baixos },
              ].map(c => (
                <Grid size={{ xs: 6, md: 2.4 }} key={c.k}>
                  <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: `1px solid ${alpha(sevCor[c.k], 0.25)}`, bgcolor: alpha(sevCor[c.k], 0.04) }}>
                    <Typography variant="h4" sx={{ fontWeight: 800, color: sevCor[c.k] }}>{c.v ?? 0}</Typography>
                    <Typography variant="caption" sx={{ fontWeight: 600 }}>{sevLabel[c.k]}</Typography>
                  </Box>
                </Grid>
              ))}
              <Grid size={{ xs: 12, md: 2.4 }}>
                <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: '1px solid', borderColor: 'divider' }}>
                  <Typography variant="h4" sx={{ fontWeight: 800 }}>{run.totalVerificados ?? 0}</Typography>
                  <Typography variant="caption" sx={{ fontWeight: 600 }}>Verificados</Typography>
                </Box>
              </Grid>
            </Grid>

            <Stack direction="row" spacing={2} sx={{ alignItems: 'center', mb: 1 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>Achados ({visiveis.length})</Typography>
              <ToggleButtonGroup size="small" exclusive value={filtro} onChange={(_, v) => v && setFiltro(v)}>
                <ToggleButton value="Todos">Todos</ToggleButton>
                <ToggleButton value="Site">Site</ToggleButton>
                <ToggleButton value="Codigo">Código</ToggleButton>
              </ToggleButtonGroup>
            </Stack>

            {visiveis.length === 0 && run.status === 'Concluido' ? (
              <Typography color="text.secondary">Nenhum achado nesta frente. 🎉</Typography>
            ) : (
              <Box sx={{ maxHeight: 560, overflow: 'auto' }}>
                <Table size="small" stickyHeader>
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ width: 30 }} />
                      <TableCell>Severidade</TableCell>
                      <TableCell>O que foi encontrado</TableCell>
                      <TableCell>Onde</TableCell>
                      <TableCell>Frente</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {visiveis.map(a => (
                      <Fragment key={a.id}>
                        <TableRow hover sx={{ cursor: 'pointer' }} onClick={() => alternar(a.id)}>
                          <TableCell>
                            <IconButton size="small">{abertos.has(a.id) ? <CollapseIcon fontSize="small" /> : <ExpandIcon fontSize="small" />}</IconButton>
                          </TableCell>
                          <TableCell>
                            <Chip size="small" label={sevLabel[a.severidade] ?? a.severidade}
                              sx={{ fontWeight: 800, fontSize: 10, color: '#FFF', bgcolor: sevCor[a.severidade] ?? '#4A5568' }} />
                          </TableCell>
                          <TableCell sx={{ fontWeight: 600 }}>{a.titulo}</TableCell>
                          <TableCell sx={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 380, wordBreak: 'break-all' }}>{a.local}</TableCell>
                          <TableCell>{a.frente === 'Site' ? 'Site' : 'Código'}</TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell colSpan={5} sx={{ p: 0, borderBottom: abertos.has(a.id) ? undefined : 'none' }}>
                            <Collapse in={abertos.has(a.id)}>
                              <Box sx={{ p: 2, bgcolor: alpha(sevCor[a.severidade] ?? '#4A5568', 0.03) }}>
                                {a.porQue && (
                                  <>
                                    <Typography variant="caption" sx={{ fontWeight: 700, display: 'block' }}>Por que é um problema</Typography>
                                    <Typography variant="body2" sx={{ mb: 1.5 }}>{a.porQue}</Typography>
                                  </>
                                )}
                                {a.comoCorrigir && (
                                  <>
                                    <Typography variant="caption" sx={{ fontWeight: 700, display: 'block', color: '#0B8F6E' }}>Como corrigir</Typography>
                                    <Typography variant="body2" sx={{ mb: 1.5 }}>{a.comoCorrigir}</Typography>
                                  </>
                                )}
                                {a.evidencia && (
                                  <>
                                    <Typography variant="caption" sx={{ fontWeight: 700, display: 'block' }}>Evidência (segredo mascarado)</Typography>
                                    <Box sx={{ p: 1.5, borderRadius: 1, bgcolor: 'rgba(0,0,0,0.04)', fontFamily: 'monospace', fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                                      {a.evidencia}
                                    </Box>
                                  </>
                                )}
                                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>Regra {a.regraCodigo}</Typography>
                              </Box>
                            </Collapse>
                          </TableCell>
                        </TableRow>
                      </Fragment>
                    ))}
                  </TableBody>
                </Table>
              </Box>
            )}
          </CardContent>
        </Card>
      )}

      {/* Histórico */}
      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Histórico deste alvo</Typography>
          {historico.length === 0 ? (
            <Typography color="text.secondary">Nenhuma varredura de arquivos ainda.</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Run</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Veredito</TableCell>
                  <TableCell>Frentes</TableCell>
                  <TableCell>Crít./Alto/Médio</TableCell>
                  <TableCell>Início</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {historico.map((r: any) => {
                  const v = veredito(r);
                  return (
                    <TableRow key={r.id} hover selected={r.id === runAtivo} sx={{ cursor: 'pointer' }} onClick={() => setRunAtivo(r.id)}>
                      <TableCell>#{r.id}</TableCell>
                      <TableCell><StatusBubble status={r.status} /></TableCell>
                      <TableCell>
                        {r.status === 'Concluido' && (
                          <Chip size="small" label={v} sx={{
                            fontWeight: 700, fontSize: 10,
                            color: v === 'Reprovado' ? '#C62828' : v === 'Ressalvas' ? '#E65100' : '#0B8F6E',
                            bgcolor: alpha(v === 'Reprovado' ? '#C62828' : v === 'Ressalvas' ? '#E65100' : '#0B8F6E', 0.1),
                          }} />
                        )}
                      </TableCell>
                      <TableCell>{[r.varrerSite && 'Site', r.varrerCodigo && `Código (${r.origemCodigo})`].filter(Boolean).join(' + ')}</TableCell>
                      <TableCell>{r.criticos} / {r.altos} / {r.medios}</TableCell>
                      <TableCell>{new Date(r.iniciadoEm).toLocaleString('pt-BR')}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </Box>
  );
}
