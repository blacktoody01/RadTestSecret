import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box, Card, CardContent, Typography, Button, Grid, Alert, LinearProgress,
  Table, TableHead, TableRow, TableCell, TableBody, Chip, Stack, alpha,
  TextField, ToggleButton, ToggleButtonGroup, Dialog, DialogTitle, DialogContent,
  DialogActions, Switch, FormControlLabel, Collapse, Tooltip,
} from '@mui/material';
import {
  RocketLaunch as RocketIcon, PlayArrow as PlayIcon, Stop as StopIcon,
  GppBad as BadIcon, WarningAmber as WarnIcon, CheckCircle as OkIcon,
  FolderOpen as FolderIcon, UploadFile as UploadIcon, Block as NoneIcon,
  Tune as TuneIcon, OpenInNew as OpenIcon, VerifiedUser as AcceptIcon, Description as ReportIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { StatusBubble } from '../components/shared/StatusBubble';
import { ConfirmacaoDialog } from '../components/shared/ConfirmacaoDialog';
import { varreduraApi, arquivosApi } from '../api/apiClient';
import { useRunAtivo } from '../hooks/useRunAtivo';

interface VarreduraPageProps {
  alvoId: number | null;
  alvoNome?: string;
  alvoAmbiente?: string;
  papel?: string;
}

interface Politica {
  id: number; nome: string;
  scoreMinimoCheckagem: number; altoBloqueia: boolean; maxDastHigh: number;
  maxTaxaErroCarga: number; maxP95Ms: number;
  rodarArquivos: boolean; rodarCheckagem: boolean; rodarValidacao: boolean;
  rodarSqliLab: boolean; rodarDast: boolean; rodarCarga: boolean;
  etapaFalhaBloqueia: boolean; pararNoPrimeiroBloqueio: boolean;
}

interface Motivo {
  etapa: string; chave: string; titulo: string; severidade: string;
  nivel: 'Bloqueia' | 'Ressalva' | 'Aceito'; novo: boolean; justificativa?: string;
}

const etapaInfo: Record<string, { nome: string; link: (runId: number) => string }> = {
  Arquivos:  { nome: 'Arquivos sensíveis', link: () => '/arquivos' },
  Checkagem: { nome: 'Checagem defensiva', link: (id) => `/historico/relatorio/Checkagem/${id}` },
  Validacao: { nome: 'Validação inteligente', link: (id) => `/historico/relatorio/Validacao/${id}` },
  SqliLab:   { nome: 'SQLi Lab (leitura)', link: () => '/sqli-lab' },
  Dast:      { nome: 'Ataque DAST (ZAP)', link: (id) => `/historico/relatorio/Dast/${id}` },
  Carga:     { nome: 'Carga (Fumaça)', link: (id) => `/historico/relatorio/Carga/${id}` },
};

const vereditoCor: Record<string, string> = { Reprovado: '#C62828', Ressalvas: '#E65100', Aprovado: '#0B8F6E' };
const nivelCor: Record<string, string> = { Bloqueia: '#C62828', Ressalva: '#E65100', Aceito: '#4A5568' };
const sevCor: Record<string, string> = { Critical: '#7B1FA2', High: '#C62828', Medium: '#E65100', Low: '#0277BD', Info: '#4A5568' };
const etapaStatusCor: Record<string, string> = {
  Pendente: '#4A5568', Rodando: '#0277BD', Concluido: '#0B8F6E', Erro: '#C62828', Pulada: '#C47D00', Cancelado: '#4A5568',
};

const erroApi = (e: unknown, padrao: string) => (e as any)?.response?.data?.erro ?? padrao;

export function VarreduraPage({ alvoId, alvoNome, alvoAmbiente, papel }: VarreduraPageProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const ehAdmin = papel === 'Admin';
  const podeRodar = papel === 'Admin' || papel === 'Analista';

  const [versao, setVersao] = useState('');
  const [origem, setOrigem] = useState<'Nenhum' | 'Pasta' | 'Zip'>('Nenhum');
  const [pastaDigitada, setPasta] = useState<string | null>(null);
  const [zip, setZip] = useState<File | null>(null);
  const [confirmar, setConfirmar] = useState(false);
  const [editandoPolitica, setEditandoPolitica] = useState(false);
  const [aceitar, setAceitar] = useState<Motivo | null>(null);

  // ─── Dados ───────────────────────────────────────────────
  const { data: historico = [] } = useQuery({
    queryKey: ['varredura-historico', alvoId],
    queryFn: () => alvoId ? varreduraApi.listarAlvo(alvoId).then(r => r.data) : Promise.resolve([]),
    enabled: !!alvoId,
    refetchInterval: 8000,
  });

  const { data: politica } = useQuery<Politica>({
    queryKey: ['varredura-politica'],
    queryFn: () => varreduraApi.politica().then(r => r.data),
  });

  const { data: opcoesArquivos } = useQuery({
    queryKey: ['arquivos-opcoes', alvoId],
    queryFn: () => arquivosApi.opcoes(alvoId!).then(r => r.data),
    enabled: !!alvoId,
  });
  const pasta = pastaDigitada ?? opcoesArquivos?.ultimaPasta ?? '';
  const pastaBloqueada = (opcoesArquivos?.pastasPermitidas?.length ?? 0) === 0 && !ehAdmin;

  const { data: excecoes = [] } = useQuery({
    queryKey: ['varredura-excecoes', alvoId],
    queryFn: () => varreduraApi.excecoes(alvoId!).then(r => r.data),
    enabled: !!alvoId,
  });

  const [runAtivo, setRunAtivo] = useRunAtivo('varredura', alvoId, historico);
  useEffect(() => {
    if (!runAtivo && historico.length > 0) setRunAtivo(historico[0].id);
  }, [historico, runAtivo]); // eslint-disable-line react-hooks/exhaustive-deps

  const { data: run } = useQuery({
    queryKey: ['varredura-run', runAtivo],
    queryFn: () => varreduraApi.buscar(runAtivo!).then(r => r.data),
    enabled: !!runAtivo,
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s === 'Rodando' || s === 'Aguardando' ? 2000 : false;
    },
  });

  // ─── Ações ───────────────────────────────────────────────
  const iniciar = useMutation({
    mutationFn: () => varreduraApi.iniciar({
      alvoId: alvoId!,
      versao: versao.trim() || undefined,
      caminhoCodigo: origem === 'Pasta' ? pasta.trim() : undefined,
      zip: origem === 'Zip' ? zip : null,
    }),
    onSuccess: (res) => {
      setRunAtivo(res.data.runId);
      setConfirmar(false);
      qc.invalidateQueries({ queryKey: ['varredura-historico', alvoId] });
    },
  });

  const cancelar = useMutation({
    mutationFn: (id: number) => varreduraApi.cancelar(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['varredura-run', runAtivo] }),
  });

  const revogar = useMutation({
    mutationFn: (id: number) => varreduraApi.revogarExcecao(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['varredura-excecoes', alvoId] }),
  });

  const emAndamento = run?.status === 'Rodando' || run?.status === 'Aguardando';
  const clienteBloqueado = alvoAmbiente === 'Cliente';
  const codigoOk = origem === 'Nenhum' || (origem === 'Pasta' ? !!pasta.trim() && !pastaBloqueada : !!zip);
  const podeIniciar = !!alvoId && podeRodar && !clienteBloqueado && codigoOk && !iniciar.isPending;

  const etapasLigadas = politica ? Object.keys(etapaInfo).filter(t => (politica as any)[`rodar${t}`]) : [];
  const motivos: Motivo[] = run?.motivos ?? [];

  return (
    <Box sx={{ p: 3 }}>
      {/* Cabeçalho */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3 }}>
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Box sx={{
              width: 40, height: 40, borderRadius: 2,
              background: 'linear-gradient(135deg, #0B8F6E 0%, #0277BD 100%)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              <RocketIcon sx={{ color: '#FFF', fontSize: 22 }} />
            </Box>
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Varredura pré-produção</Typography>
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, maxWidth: 780 }}>
            Roda as etapas em sequência em {alvoNome ?? '(nenhum alvo)'} · {alvoAmbiente ?? '—'} e diz se a versão pode ir para produção:
            Aprovado, Aprovado com ressalvas ou Reprovado.
          </Typography>
        </Box>
        <Stack direction="row" spacing={1}>
          {run && emAndamento && podeRodar && (
            <Button variant="outlined" color="error" startIcon={<StopIcon />} disabled={cancelar.isPending}
              onClick={() => cancelar.mutate(run.id)}>
              Cancelar
            </Button>
          )}
          <Button variant="contained" startIcon={<PlayIcon />} disabled={!podeIniciar || emAndamento}
            onClick={() => setConfirmar(true)}
            sx={{ background: 'linear-gradient(135deg, #0B8F6E 0%, #0277BD 100%)', '&.Mui-disabled': { opacity: 0.5 } }}>
            Iniciar varredura
          </Button>
        </Stack>
      </Box>

      {!alvoId && <Alert severity="info" sx={{ mb: 3, borderRadius: 2 }}>Selecione o alvo na barra lateral.</Alert>}
      {clienteBloqueado && (
        <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
          A varredura pré-produção roda só em Dev ou Homolog. Selecione o alvo de homologação da aplicação.
        </Alert>
      )}
      {!podeRodar && alvoId && <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>Seu perfil (Viewer) só consulta as varreduras.</Alert>}

      {/* Configuração */}
      {alvoId && !clienteBloqueado && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Grid container spacing={3}>
              <Grid size={{ xs: 12, md: 5 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1.5, color: 'text.secondary', letterSpacing: 0.5 }}>VERSÃO</Typography>
                <TextField fullWidth size="small" label="Versão / build que vai para produção" placeholder="ex.: 2.14.0 ou #1234"
                  value={versao} onChange={e => setVersao(e.target.value)} slotProps={{ htmlInput: { maxLength: 64 } }} />

                <Typography variant="subtitle2" sx={{ fontWeight: 700, mt: 2.5, mb: 1, color: 'text.secondary', letterSpacing: 0.5 }}>
                  CÓDIGO (opcional, etapa Arquivos)
                </Typography>
                <ToggleButtonGroup size="small" exclusive value={origem} onChange={(_, v) => v && setOrigem(v)} sx={{ mb: 1.5 }}>
                  <ToggleButton value="Nenhum"><NoneIcon sx={{ mr: 1, fontSize: 18 }} />Só o site</ToggleButton>
                  <ToggleButton value="Pasta"><FolderIcon sx={{ mr: 1, fontSize: 18 }} />Pasta</ToggleButton>
                  <ToggleButton value="Zip"><UploadIcon sx={{ mr: 1, fontSize: 18 }} />.zip</ToggleButton>
                </ToggleButtonGroup>
                {origem === 'Pasta' && (
                  <TextField fullWidth size="small" label="Pasta do repositório no servidor da API" value={pasta}
                    onChange={e => setPasta(e.target.value)} disabled={pastaBloqueada}
                    helperText={pastaBloqueada ? 'Nenhuma pasta liberada (Arquivos:PastasPermitidas). Use o .zip.' : undefined} />
                )}
                {origem === 'Zip' && (
                  <Button variant="outlined" component="label" size="small" startIcon={<UploadIcon />}>
                    {zip ? zip.name : 'Escolher .zip da publicação'}
                    <input hidden type="file" accept=".zip" onChange={e => setZip(e.target.files?.[0] ?? null)} />
                  </Button>
                )}
              </Grid>

              <Grid size={{ xs: 12, md: 7 }}>
                <Stack direction="row" sx={{ justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700, color: 'text.secondary', letterSpacing: 0.5 }}>
                    POLÍTICA DE LIBERAÇÃO {politica ? `· ${politica.nome}` : ''}
                  </Typography>
                  {ehAdmin && politica && (
                    <Button size="small" startIcon={<TuneIcon />} onClick={() => setEditandoPolitica(v => !v)}>
                      {editandoPolitica ? 'Fechar' : 'Editar'}
                    </Button>
                  )}
                </Stack>
                {politica && (
                  <>
                    <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 0.75, mb: 1.5 }}>
                      {etapasLigadas.map((t, i) => (
                        <Chip key={t} size="small" label={`${i + 1}. ${etapaInfo[t].nome}`} sx={{ fontWeight: 600 }} />
                      ))}
                    </Stack>
                    <Typography variant="caption" color="text.secondary" component="div" sx={{ lineHeight: 1.7 }}>
                      Reprova se: qualquer achado Crítico{politica.altoBloqueia ? ', achado Alto' : ''}, score da checagem abaixo de {politica.scoreMinimoCheckagem},
                      mais de {politica.maxDastHigh} alerta(s) High no DAST, erro de carga acima de {politica.maxTaxaErroCarga}%
                      {politica.etapaFalhaBloqueia ? ', ou etapa que não rodou' : ''}.
                      <br />Ressalva: achados Médios, p95 acima de {politica.maxP95Ms} ms{politica.etapaFalhaBloqueia ? '' : ', etapas que não rodaram'}.
                    </Typography>
                    <Collapse in={editandoPolitica}>
                      <EditorPolitica politica={politica} onSalvo={() => setEditandoPolitica(false)} />
                    </Collapse>
                  </>
                )}
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      )}

      {/* Execução */}
      {run && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Stack direction="row" spacing={2} sx={{ alignItems: 'center', mb: 2 }}>
              <StatusBubble status={run.status} size="medium" />
              <Typography sx={{ fontWeight: 700 }}>Varredura #{run.id}</Typography>
              {run.versao && <Chip size="small" label={`versão ${run.versao}`} />}
              <Typography variant="caption" color="text.secondary">{new Date(run.iniciadoEm).toLocaleString('pt-BR')}</Typography>
              <Box sx={{ flex: 1 }} />
              {!emAndamento && (
                <Button size="small" variant="outlined" startIcon={<ReportIcon />}
                  onClick={() => navigate(`/historico/relatorio/Varredura/${run.id}`)}>
                  Relatório detalhado
                </Button>
              )}
            </Stack>

            {emAndamento && (
              <Box sx={{ mb: 2 }}>
                <LinearProgress variant="determinate" value={run.progresso ?? 0} sx={{ height: 10, borderRadius: 2 }} />
                <Typography variant="caption" color="text.secondary">
                  {run.etapaAtual ? `Rodando: ${etapaInfo[run.etapaAtual]?.nome ?? run.etapaAtual}` : 'Na fila'} · {run.progresso}%
                </Typography>
              </Box>
            )}

            {run.status === 'Concluido' && run.veredito && (
              <Alert
                severity={run.veredito === 'Reprovado' ? 'error' : run.veredito === 'Ressalvas' ? 'warning' : 'success'}
                icon={run.veredito === 'Reprovado' ? <BadIcon fontSize="large" /> : run.veredito === 'Ressalvas' ? <WarnIcon fontSize="large" /> : <OkIcon fontSize="large" />}
                sx={{ mb: 2, borderRadius: 2, alignItems: 'center' }}
              >
                <Typography variant="h6" sx={{ fontWeight: 800, color: vereditoCor[run.veredito] }}>
                  {run.veredito === 'Ressalvas' ? 'APROVADO COM RESSALVAS' : run.veredito.toUpperCase()}
                </Typography>
                <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{run.resumoNarrativa}</Typography>
              </Alert>
            )}
            {(run.status === 'Erro' || run.status === 'Cancelado') && (
              <Alert severity={run.status === 'Erro' ? 'error' : 'info'} sx={{ mb: 2, borderRadius: 2 }}>
                {run.resumoNarrativa ?? (run.status === 'Erro' ? 'A varredura falhou.' : 'Varredura cancelada.')}
              </Alert>
            )}

            {/* Etapas */}
            <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1 }}>Etapas</Typography>
            <Table size="small" sx={{ mb: 3 }}>
              <TableBody>
                {run.etapas.map((e: any) => (
                  <TableRow key={e.ordem}>
                    <TableCell sx={{ width: 30, fontWeight: 700 }}>{e.ordem}</TableCell>
                    <TableCell sx={{ width: 210, fontWeight: 600 }}>{etapaInfo[e.tipo]?.nome ?? e.tipo}</TableCell>
                    <TableCell sx={{ width: 110 }}>
                      <Chip size="small" label={e.status} sx={{ fontWeight: 700, fontSize: 10, color: etapaStatusCor[e.status], bgcolor: alpha(etapaStatusCor[e.status] ?? '#4A5568', 0.1) }} />
                    </TableCell>
                    <TableCell sx={{ fontSize: 12 }}>{e.resumo ?? (e.status === 'Pendente' ? 'Aguardando a vez' : '')}</TableCell>
                    <TableCell sx={{ width: 150 }}>
                      {e.bloqueios > 0 && <Chip size="small" label={`${e.bloqueios} bloq.`} sx={{ mr: 0.5, fontWeight: 700, color: '#FFF', bgcolor: nivelCor.Bloqueia }} />}
                      {e.ressalvas > 0 && <Chip size="small" label={`${e.ressalvas} ress.`} sx={{ fontWeight: 700, color: '#FFF', bgcolor: nivelCor.Ressalva }} />}
                    </TableCell>
                    <TableCell sx={{ width: 50 }}>
                      {e.runId && (
                        <Tooltip title="Abrir no módulo">
                          <Button size="small" onClick={() => navigate(etapaInfo[e.tipo].link(e.runId))}><OpenIcon fontSize="small" /></Button>
                        </Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            {/* Motivos */}
            {motivos.length > 0 && (
              <>
                <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1 }}>
                  Por que esse veredito ({run.bloqueios} bloqueio(s) · {run.ressalvas} ressalva(s) · {run.aceitos} aceito(s))
                </Typography>
                <Box sx={{ maxHeight: 520, overflow: 'auto' }}>
                  <Table size="small" stickyHeader>
                    <TableHead>
                      <TableRow>
                        <TableCell>Nível</TableCell>
                        <TableCell>Etapa</TableCell>
                        <TableCell>Achado</TableCell>
                        <TableCell>Severidade</TableCell>
                        {ehAdmin && <TableCell />}
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {motivos.map((m) => (
                        <TableRow key={`${m.etapa}|${m.chave}`} hover>
                          <TableCell sx={{ whiteSpace: 'nowrap' }}>
                            <Chip size="small" label={m.nivel} sx={{ fontWeight: 800, fontSize: 10, color: '#FFF', bgcolor: nivelCor[m.nivel] }} />
                            {m.novo && <Chip size="small" label="NOVO" sx={{ ml: 0.5, fontWeight: 800, fontSize: 10, color: '#7B1FA2', bgcolor: alpha('#7B1FA2', 0.12) }} />}
                          </TableCell>
                          <TableCell sx={{ fontSize: 12 }}>{etapaInfo[m.etapa]?.nome ?? m.etapa}</TableCell>
                          <TableCell sx={{ fontSize: 12, wordBreak: 'break-word' }}>
                            {m.titulo}
                            {m.justificativa && (
                              <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>Aceito: {m.justificativa}</Typography>
                            )}
                          </TableCell>
                          <TableCell>
                            {m.severidade !== 'Info' && (
                              <Chip size="small" label={m.severidade} sx={{ fontWeight: 700, fontSize: 10, color: sevCor[m.severidade], border: `1px solid ${alpha(sevCor[m.severidade] ?? '#4A5568', 0.4)}` }} variant="outlined" />
                            )}
                          </TableCell>
                          {ehAdmin && (
                            <TableCell>
                              {m.nivel !== 'Aceito' && !m.chave.startsWith('ETAPA:') && (
                                <Tooltip title="Aceitar o risco (exceção com prazo)">
                                  <Button size="small" onClick={() => setAceitar(m)}><AcceptIcon fontSize="small" /></Button>
                                </Tooltip>
                              )}
                            </TableCell>
                          )}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </Box>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* Exceções */}
      {alvoId && excecoes.length > 0 && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Riscos aceitos neste alvo</Typography>
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1.5 }}>
              Valem para as próximas varreduras até o prazo. Revogar faz o achado voltar a contar.
            </Typography>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Etapa</TableCell><TableCell>Achado</TableCell><TableCell>Justificativa</TableCell>
                  <TableCell>Vale até</TableCell><TableCell>Situação</TableCell>{ehAdmin && <TableCell />}
                </TableRow>
              </TableHead>
              <TableBody>
                {excecoes.map((x: any) => {
                  const vencida = x.validaAte && new Date(x.validaAte) < new Date();
                  return (
                    <TableRow key={x.id} sx={{ opacity: x.ativa && !vencida ? 1 : 0.5 }}>
                      <TableCell sx={{ fontSize: 12 }}>{etapaInfo[x.etapa]?.nome ?? x.etapa}</TableCell>
                      <TableCell sx={{ fontSize: 12 }}>{x.titulo}</TableCell>
                      <TableCell sx={{ fontSize: 12 }}>{x.justificativa}</TableCell>
                      <TableCell sx={{ fontSize: 12 }}>{x.validaAte ? new Date(x.validaAte).toLocaleDateString('pt-BR') : '—'}</TableCell>
                      <TableCell>{!x.ativa ? 'Revogada' : vencida ? 'Vencida' : 'Ativa'}</TableCell>
                      {ehAdmin && (
                        <TableCell>
                          {x.ativa && <Button size="small" color="error" disabled={revogar.isPending} onClick={() => revogar.mutate(x.id)}>Revogar</Button>}
                        </TableCell>
                      )}
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Histórico */}
      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 2 }}>Histórico deste alvo</Typography>
          {historico.length === 0 ? (
            <Typography color="text.secondary">Nenhuma varredura ainda.</Typography>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>#</TableCell><TableCell>Versão</TableCell><TableCell>Status</TableCell>
                  <TableCell>Veredito</TableCell><TableCell>Bloq./Ress./Aceitos</TableCell><TableCell>Início</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {historico.map((r: any) => (
                  <TableRow key={r.id} hover selected={r.id === runAtivo} sx={{ cursor: 'pointer' }} onClick={() => setRunAtivo(r.id)}>
                    <TableCell>#{r.id}</TableCell>
                    <TableCell>{r.versao ?? '—'}</TableCell>
                    <TableCell><StatusBubble status={r.status} /></TableCell>
                    <TableCell>
                      {r.veredito && (
                        <Chip size="small" label={r.veredito === 'Ressalvas' ? 'Com ressalvas' : r.veredito}
                          sx={{ fontWeight: 700, fontSize: 10, color: vereditoCor[r.veredito], bgcolor: alpha(vereditoCor[r.veredito], 0.1) }} />
                      )}
                    </TableCell>
                    <TableCell>{r.bloqueios} / {r.ressalvas} / {r.aceitos}</TableCell>
                    <TableCell>{new Date(r.iniciadoEm).toLocaleString('pt-BR')}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmacaoDialog
        open={confirmar}
        titulo={`Iniciar varredura pré-produção em ${alvoNome ?? 'alvo'}`}
        mensagem={`Vou rodar, em sequência: ${etapasLigadas.map(t => etapaInfo[t].nome).join(' → ')}. ` +
          'O SQLi Lab roda só em modo leitura (SELECT) e a carga só no perfil Fumaça. Pode levar de alguns minutos a meia hora.'}
        alerta="Inclui tráfego ofensivo controlado (SQLi de leitura e DAST). Use só no ambiente de homologação, com autorização do dono da aplicação."
        requireCheck
        checkLabel="Confirmo que este alvo é Dev/Homolog e que tenho autorização para testá-lo."
        loading={iniciar.isPending}
        confirmLabel="Iniciar varredura"
        erro={iniciar.isError ? erroApi(iniciar.error, 'Não foi possível iniciar a varredura.') : null}
        onClose={() => { setConfirmar(false); iniciar.reset(); }}
        onConfirm={() => iniciar.mutate()}
      />

      {aceitar && alvoId && (
        <DialogAceitarRisco alvoId={alvoId} motivo={aceitar} onFechar={() => setAceitar(null)} />
      )}
    </Box>
  );
}

// ─── Editor da política (Admin) ─────────────────────────────

function EditorPolitica({ politica, onSalvo }: { politica: Politica; onSalvo: () => void }) {
  const qc = useQueryClient();
  const [p, setP] = useState<Politica>(politica);
  const salvar = useMutation({
    mutationFn: () => varreduraApi.salvarPolitica(p),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['varredura-politica'] }); onSalvo(); },
  });
  const num = (k: keyof Politica, label: string, sufixo?: string) => (
    <TextField size="small" type="number" label={label} value={p[k] as number}
      onChange={e => setP({ ...p, [k]: Number(e.target.value) })}
      slotProps={{ input: { endAdornment: sufixo } }} sx={{ width: 170 }} />
  );
  const sw = (k: keyof Politica, label: string) => (
    <FormControlLabel control={<Switch size="small" checked={p[k] as boolean} onChange={e => setP({ ...p, [k]: e.target.checked })} />}
      label={<Typography variant="body2">{label}</Typography>} />
  );

  return (
    <Box sx={{ mt: 2, p: 2, borderRadius: 2, border: '1px solid', borderColor: 'divider' }}>
      <Typography variant="caption" sx={{ fontWeight: 700 }}>Etapas</Typography>
      <Stack direction="row" sx={{ flexWrap: 'wrap' }}>
        {sw('rodarArquivos', 'Arquivos')}{sw('rodarCheckagem', 'Checagem')}{sw('rodarValidacao', 'Validação')}
        {sw('rodarSqliLab', 'SQLi Lab')}{sw('rodarDast', 'DAST')}{sw('rodarCarga', 'Carga')}
      </Stack>
      <Typography variant="caption" sx={{ fontWeight: 700, display: 'block', mt: 1.5, mb: 1 }}>Limites</Typography>
      <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1.5 }}>
        {num('scoreMinimoCheckagem', 'Score mínimo')}
        {num('maxDastHigh', 'Máx. High no DAST')}
        {num('maxTaxaErroCarga', 'Máx. erro carga', '%')}
        {num('maxP95Ms', 'Máx. p95', 'ms')}
      </Stack>
      <Stack sx={{ mt: 1 }}>
        {sw('altoBloqueia', 'Achado Alto reprova (fora do DAST)')}
        {sw('etapaFalhaBloqueia', 'Etapa que não rodou reprova')}
        {sw('pararNoPrimeiroBloqueio', 'Parar na primeira etapa que reprovar')}
      </Stack>
      {salvar.isError && <Alert severity="error" sx={{ mt: 1 }}>{erroApi(salvar.error, 'Não foi possível salvar.')}</Alert>}
      <Button variant="contained" size="small" sx={{ mt: 1.5 }} disabled={salvar.isPending} onClick={() => salvar.mutate()}>
        Salvar política
      </Button>
    </Box>
  );
}

// ─── Aceite de risco (Admin) ────────────────────────────────

function DialogAceitarRisco({ alvoId, motivo, onFechar }: { alvoId: number; motivo: Motivo; onFechar: () => void }) {
  const qc = useQueryClient();
  const [justificativa, setJustificativa] = useState('');
  const [dias, setDias] = useState(90);
  const criar = useMutation({
    mutationFn: () => varreduraApi.criarExcecao({
      alvoId, etapa: motivo.etapa, chave: motivo.chave, titulo: motivo.titulo, justificativa, diasValidade: dias,
    }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['varredura-excecoes', alvoId] }); onFechar(); },
  });

  return (
    <Dialog open onClose={onFechar} maxWidth="sm" fullWidth>
      <DialogTitle>Aceitar risco</DialogTitle>
      <DialogContent>
        <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
          O achado deixa de reprovar as próximas varreduras deste alvo até o prazo. Use para falso positivo ou risco conhecido com plano de correção.
        </Alert>
        <Typography variant="body2" sx={{ fontWeight: 600, mb: 2 }}>{motivo.titulo}</Typography>
        <TextField fullWidth multiline minRows={3} label="Justificativa (por que é aceitável?)" value={justificativa}
          onChange={e => setJustificativa(e.target.value)} helperText="Mínimo 15 caracteres. Fica no histórico e na auditoria." />
        <TextField size="small" type="number" label="Vale por (dias)" value={dias} onChange={e => setDias(Number(e.target.value))}
          sx={{ mt: 2, width: 160 }} slotProps={{ htmlInput: { min: 1, max: 365 } }} />
        {criar.isError && <Alert severity="error" sx={{ mt: 2 }}>{erroApi(criar.error, 'Não foi possível registrar.')}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onFechar}>Voltar</Button>
        <Button variant="contained" color="warning" disabled={justificativa.trim().length < 15 || criar.isPending} onClick={() => criar.mutate()}>
          Aceitar risco
        </Button>
      </DialogActions>
    </Dialog>
  );
}
