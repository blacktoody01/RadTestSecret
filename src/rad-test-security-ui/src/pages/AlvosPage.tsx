import { useState, type ChangeEvent } from 'react';
import {
  Box, Card, CardContent, Typography, Button, Grid, TextField, MenuItem,
  Chip, Dialog, DialogTitle, DialogContent, DialogActions, Table, TableHead,
  TableRow, TableCell, TableBody, IconButton, Alert, FormControlLabel, Checkbox,
  Stack, Tooltip, Divider,
} from '@mui/material';
import {
  Add as AddIcon, Edit as EditIcon, Delete as DeleteIcon,
  Wifi as WifiIcon, PlaylistAdd as RouteIcon, TravelExplore as ExploreIcon,
  UploadFile as UploadIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { alvoApi } from '../api/apiClient';
import { ConfirmacaoDialog } from '../components/shared/ConfirmacaoDialog';

interface AlvosPageProps {
  alvoId: number | null;
}

const AMBIENTES = ['Dev', 'Homolog', 'Cliente'];
const TIPOS = ['ApiEFront', 'ApiSeparada', 'FrontEstatico', 'Generico'];
const METODOS = ['GET', 'POST', 'PUT', 'DELETE'];

const ambienteColor = (amb: string) =>
  amb === 'Cliente' ? '#C62828' : amb === 'Homolog' ? '#C47D00' : '#0B8F6E';

const formVazio = {
  nome: '', codigoInterno: '', urlBase: '', ambiente: 'Dev', tipo: 'ApiEFront',
  conectorId: 0, healthPath: '/health', swaggerUrl: '', autorizadoParaCarga: false,
  rpsMaximo: 50, tokenAutorizacaoDono: '', credencialLabUsuario: '', credencialLabSenha: '',
  credencialLab2Usuario: '', credencialLab2Senha: '', credencialLab2Isolada: false,
};

export function AlvosPage({ alvoId: _alvoId }: AlvosPageProps) {
  const qc = useQueryClient();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [rotaDialogOpen, setRotaDialogOpen] = useState(false);
  const [importAberto, setImportAberto] = useState(false);
  const [harTexto, setHarTexto] = useState('');
  const [harNome, setHarNome] = useState('');
  const [importando, setImportando] = useState(false);
  const [editId, setEditId] = useState<number | null>(null);
  const [alvoRotaId, setAlvoRotaId] = useState<number | null>(null);
  const [deleteId, setDeleteId] = useState<number | null>(null);
  const [form, setForm] = useState(formVazio);
  const [rotaForm, setRotaForm] = useState({
    metodo: 'GET', caminho: '', tipoRota: 'Publica',
    permiteCarga: false, permiteAtaque: false, descricao: '',
  });
  const [testeMsg, setTesteMsg] = useState<string | null>(null);
  const [senhasCadastradas, setSenhasCadastradas] = useState({ a: false, b: false });
  const [msgRotas, setMsgRotas] = useState<string | null>(null);

  const { data: alvos = [] } = useQuery({
    queryKey: ['alvos'],
    queryFn: () => alvoApi.listar().then(r => r.data),
  });

  const { data: conectores = [] } = useQuery({
    queryKey: ['conectores'],
    queryFn: () => alvoApi.listarConectores().then(r => r.data),
  });

  const { data: alvoDetalhe } = useQuery({
    queryKey: ['alvo', alvoRotaId],
    queryFn: () => alvoApi.buscar(alvoRotaId!).then(r => r.data),
    enabled: !!alvoRotaId,
  });

  const salvarMutation = useMutation({
    mutationFn: () => editId
      ? alvoApi.atualizar(editId, form)
      : alvoApi.criar(form),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['alvos'] });
      setDialogOpen(false);
    },
  });

  const desativarMutation = useMutation({
    mutationFn: (id: number) => alvoApi.desativar(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['alvos'] });
      setDeleteId(null);
    },
  });

  const rotaMutation = useMutation({
    mutationFn: () => alvoApi.adicionarRota(alvoRotaId!, rotaForm),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['alvo', alvoRotaId] });
      qc.invalidateQueries({ queryKey: ['alvos'] });
      setRotaForm({ metodo: 'GET', caminho: '', tipoRota: 'Publica', permiteCarga: false, permiteAtaque: false, descricao: '' });
    },
  });

  const fnAbrirNovo = () => {
    setEditId(null);
    setForm({ ...formVazio, conectorId: conectores[0]?.id ?? 0 });
    setSenhasCadastradas({ a: false, b: false });
    salvarMutation.reset();
    setDialogOpen(true);
    // Código interno é automático: mostra o próximo número (o definitivo é dado ao salvar)
    alvoApi.proximoCodigo()
      .then(({ data }) => setForm(f => ({ ...f, codigoInterno: data.codigo })))
      .catch(() => { /* fica vazio; o servidor gera ao salvar */ });
  };

  const fnAbrirEditar = (alvo: any) => {
    setEditId(alvo.id);
    setForm({
      nome: alvo.nome,
      codigoInterno: alvo.codigoInterno,
      urlBase: alvo.urlBase,
      ambiente: alvo.ambiente,
      tipo: alvo.tipo,
      conectorId: alvo.conectorId,
      healthPath: alvo.healthPath ?? '/health',
      swaggerUrl: alvo.swaggerUrl ?? '',
      autorizadoParaCarga: alvo.autorizadoParaCarga,
      rpsMaximo: alvo.rpsMaximo,
      tokenAutorizacaoDono: '',
      credencialLabUsuario: alvo.credencialLabUsuario ?? '',
      credencialLabSenha: '',
      credencialLab2Usuario: alvo.credencialLab2Usuario ?? '',
      credencialLab2Senha: '',
      credencialLab2Isolada: !!alvo.credencialLab2Isolada,
    });
    setSenhasCadastradas({ a: !!alvo.temSenhaLab, b: !!alvo.temSenhaLab2 });
    salvarMutation.reset();
    setDialogOpen(true);
  };

  const fnTestar = async (id: number) => {
    setTesteMsg(null);
    try {
      const { data } = await alvoApi.testarConexao(id);
      setTesteMsg(data.conectado ? `Alvo #${id}: conexão OK` : `Alvo #${id}: sem resposta no health`);
    } catch {
      setTesteMsg(`Alvo #${id}: falha ao testar conexão`);
    }
  };

  const fnImportarRotas = async (conectorCodigo: string) => {
    if (!alvoRotaId || !conectorCodigo) return;
    const alvo = alvos.find((a: any) => a.id === alvoRotaId);
    const ehGestao = /gestao|desconto/i.test(conectorCodigo);
    const alvoEhGestao = /desconto/i.test(alvo?.nome ?? '');
    if (ehGestao && !alvoEhGestao) {
      setMsgRotas(`O conector Gestão de Desconto não será importado em ${alvo?.nome}. Descubra as rotas no ambiente deste alvo.`);
      return;
    }
    const { data } = await alvoApi.rotasConhecidas(conectorCodigo);
    for (const r of data ?? []) {
      await alvoApi.adicionarRota(alvoRotaId, {
        metodo: r.metodo, caminho: r.caminho, tipoRota: r.tipoRota,
        permiteCarga: r.permiteCarga, permiteAtaque: r.permiteAtaque, descricao: r.descricao,
      });
    }
    qc.invalidateQueries({ queryKey: ['alvo', alvoRotaId] });
    qc.invalidateQueries({ queryKey: ['alvos'] });
    setMsgRotas(`Rotas do conector ${conectorCodigo} importadas em ${alvo?.nome}.`);
  };

  const fnDescobrirAmbiente = async () => {
    if (!alvoRotaId) return;
    setMsgRotas(null);
    try {
      const { data } = await alvoApi.descobrirRotas(alvoRotaId);
      qc.invalidateQueries({ queryKey: ['alvo', alvoRotaId] });
      qc.invalidateQueries({ queryKey: ['alvos'] });
      const extra = (data.tentativas ?? [])
        .slice(0, 6)
        .map((t: any) => `${t.status || '—'} ${t.url} (${t.detalhe})`)
        .join(' · ');
      setMsgRotas(data.fonte
        ? `${data.novas} nova(s) em ${data.alvoNome} (${data.ambiente}) · ${data.fonte}`
        : (data.mensagem ?? `Nenhum Swagger em ${data.urlBase}.`) + (extra ? ` Tentativas: ${extra}` : ''));
    } catch (e: any) {
      const status = e?.response?.status;
      if (status === 404) {
        setMsgRotas('A API local ainda não tem «descobrir rotas». Feche o RadTestSecurity.Api e suba de novo (rodar-tudo.bat).');
        return;
      }
      setMsgRotas(e?.response?.data?.erro ?? 'Falha ao descobrir rotas neste ambiente.');
    }
  };

  const fnArquivoHar = (e: ChangeEvent<HTMLInputElement>) => {
    const arq = e.target.files?.[0];
    if (!arq) return;
    setHarNome(arq.name);
    const leitor = new FileReader();
    leitor.onload = () => setHarTexto(String(leitor.result ?? ''));
    leitor.readAsText(arq);
  };

  const fnImportarHar = async () => {
    if (!alvoRotaId || !harTexto.trim()) return;
    setImportando(true);
    setMsgRotas(null);
    try {
      const { data } = await alvoApi.importarRotas(alvoRotaId, harTexto);
      qc.invalidateQueries({ queryKey: ['alvo', alvoRotaId] });
      qc.invalidateQueries({ queryKey: ['alvos'] });
      setMsgRotas(data.mensagem ?? `${data.novas} nova(s) rota(s) importada(s).`);
      setImportAberto(false);
      setHarTexto(''); setHarNome('');
    } catch (e: any) {
      setMsgRotas(e?.response?.data?.erro ?? 'Falha ao importar o HAR.');
    } finally {
      setImportando(false);
    }
  };

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 700 }}>Alvos</Typography>
          <Typography variant="body2" color="text.secondary">
            Cadastro dos sistemas que serão checados, atacados e medidos
          </Typography>
        </Box>
        <Button variant="contained" startIcon={<AddIcon />} onClick={fnAbrirNovo}>
          Novo alvo
        </Button>
      </Box>

      {testeMsg && <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }} onClose={() => setTesteMsg(null)}>{testeMsg}</Alert>}

      <Grid container spacing={2}>
        {alvos.map((alvo: any) => (
          <Grid size={{ xs: 12, md: 6 }} key={alvo.id}>
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 1 }}>
                  <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>{alvo.nome}</Typography>
                  <Chip label={alvo.ambiente} size="small" sx={{
                    backgroundColor: `${ambienteColor(alvo.ambiente)}22`,
                    color: ambienteColor(alvo.ambiente), fontWeight: 700,
                  }} />
                </Box>
                <Typography variant="caption" sx={{ fontFamily: 'monospace', display: 'block' }}>
                  {alvo.urlBase}
                </Typography>
                <Typography variant="caption" color="text.secondary">
                  {alvo.codigoInterno} · {alvo.tipo} · {alvo.conectorNome || '—'} · {alvo.rotas?.length ?? 0} rotas
                </Typography>
                <Stack direction="row" spacing={0.5} sx={{ mt: 1.5 }}>
                  <Tooltip title="Editar">
                    <IconButton size="small" onClick={() => fnAbrirEditar(alvo)}><EditIcon fontSize="small" /></IconButton>
                  </Tooltip>
                  <Tooltip title="Rotas">
                    <IconButton size="small" onClick={() => { setAlvoRotaId(alvo.id); setRotaDialogOpen(true); }}>
                      <RouteIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                  <Tooltip title="Testar conexão">
                    <IconButton size="small" onClick={() => fnTestar(alvo.id)}><WifiIcon fontSize="small" /></IconButton>
                  </Tooltip>
                  <Tooltip title="Desativar">
                    <IconButton size="small" color="error" onClick={() => setDeleteId(alvo.id)}>
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                </Stack>
              </CardContent>
            </Card>
          </Grid>
        ))}
        {alvos.length === 0 && (
          <Grid size={12}>
            <Card>
              <CardContent>
                <Typography color="text.secondary" sx={{ textAlign: 'center', py: 4 }}>
                  Nenhum alvo cadastrado. Clique em Novo alvo para começar.
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        )}
      </Grid>

      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>{editId ? 'Editar alvo' : 'Novo alvo'}</DialogTitle>
        <DialogContent>
          {salvarMutation.isError && (
            <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
              {(salvarMutation.error as { response?: { data?: { erro?: string }; status?: number } })?.response?.data?.erro
                ?? ((salvarMutation.error as { response?: { status?: number } })?.response
                  ? `A API recusou o salvamento (HTTP ${(salvarMutation.error as { response?: { status?: number } }).response?.status}).`
                  : 'API indisponível. Confira se o RadTestSecurity.Api está em http://localhost:5189.')}
            </Alert>
          )}
          <Grid container spacing={2} sx={{ mt: 0.5 }}>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtNome" label="Nome" fullWidth value={form.nome}
                onChange={(e) => setForm({ ...form, nome: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtCodigoInterno" label="Código interno" fullWidth value={form.codigoInterno}
                disabled
                helperText={editId ? undefined : 'Automático'} />
            </Grid>
            <Grid size={12}>
              <TextField id="edtUrlBase" label="URL base" fullWidth value={form.urlBase}
                onChange={(e) => setForm({ ...form, urlBase: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 4 }}>
              <TextField id="lkpAmbiente" select label="Ambiente" fullWidth value={form.ambiente}
                onChange={(e) => setForm({ ...form, ambiente: e.target.value })}>
                {AMBIENTES.map(a => <MenuItem key={a} value={a}>{a}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={{ xs: 12, md: 4 }}>
              <TextField id="lkpTipo" select label="Tipo" fullWidth value={form.tipo}
                onChange={(e) => setForm({ ...form, tipo: e.target.value })}>
                {TIPOS.map(t => <MenuItem key={t} value={t}>{t}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={{ xs: 12, md: 4 }}>
              <TextField id="lkpConector" select label="Conector" fullWidth value={form.conectorId}
                onChange={(e) => setForm({ ...form, conectorId: Number(e.target.value) })}>
                {conectores.map((c: any) => <MenuItem key={c.id ?? c.codigo} value={c.id}>{c.nome}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtHealthPath" label="Health path" fullWidth value={form.healthPath}
                onChange={(e) => setForm({ ...form, healthPath: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtSwaggerUrl" label="Swagger URL" fullWidth value={form.swaggerUrl}
                onChange={(e) => setForm({ ...form, swaggerUrl: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtRpsMaximo" label="RPS máximo" type="number" fullWidth value={form.rpsMaximo}
                onChange={(e) => setForm({ ...form, rpsMaximo: Number(e.target.value) })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <FormControlLabel
                control={<Checkbox id="cbAutorizadoParaCarga" checked={form.autorizadoParaCarga}
                  onChange={(e) => setForm({ ...form, autorizadoParaCarga: e.target.checked })} />}
                label="Autorizado para carga"
              />
            </Grid>
            <Grid size={12}>
              <Divider sx={{ my: 1 }} />
              <Typography variant="subtitle2">Credenciais de laboratório (só Dev/Homolog)</Typography>
              <Typography variant="caption" color="text.secondary">
                Contas de teste usadas pelo SQLi Lab, DAST e Validação. Com o Perfil B, a Validação testa se um usuário
                consegue abrir registros de outro (IDOR). As senhas são guardadas criptografadas e nunca voltam para a tela.
              </Typography>
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtCredencialLabUsuario" label="Perfil A — usuário" fullWidth value={form.credencialLabUsuario}
                autoComplete="off"
                onChange={(e) => setForm({ ...form, credencialLabUsuario: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtCredencialLabSenha" label="Perfil A — senha" type="password" fullWidth
                value={form.credencialLabSenha} autoComplete="new-password"
                helperText={senhasCadastradas.a ? 'Senha cadastrada. Deixe em branco para manter.' : undefined}
                onChange={(e) => setForm({ ...form, credencialLabSenha: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtCredencialLab2Usuario" label="Perfil B — usuário" fullWidth value={form.credencialLab2Usuario}
                autoComplete="off"
                onChange={(e) => setForm({ ...form, credencialLab2Usuario: e.target.value })} />
            </Grid>
            <Grid size={{ xs: 12, md: 6 }}>
              <TextField id="edtCredencialLab2Senha" label="Perfil B — senha" type="password" fullWidth
                value={form.credencialLab2Senha} autoComplete="new-password"
                helperText={senhasCadastradas.b ? 'Senha cadastrada. Deixe em branco para manter.' : undefined}
                onChange={(e) => setForm({ ...form, credencialLab2Senha: e.target.value })} />
            </Grid>
            <Grid size={12}>
              <FormControlLabel
                control={<Checkbox id="cbCredencialLab2Isolada" checked={form.credencialLab2Isolada}
                  onChange={(e) => setForm({ ...form, credencialLab2Isolada: e.target.checked })} />}
                label="Os perfis são de empresas/clientes diferentes (não devem ver os mesmos registros)"
              />
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setDialogOpen(false)} variant="outlined">Cancelar</Button>
          <Button variant="contained" onClick={() => salvarMutation.mutate()}
            disabled={!form.nome || !form.urlBase || salvarMutation.isPending}>
            Salvar
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={rotaDialogOpen} onClose={() => setRotaDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>Rotas do alvo</DialogTitle>
        <DialogContent>
          {msgRotas && (
            <Alert severity="info" sx={{ mb: 1, borderRadius: 2 }} onClose={() => setMsgRotas(null)}>
              {msgRotas}
            </Alert>
          )}
          <Stack direction="row" spacing={1} sx={{ mb: 2, mt: 1, flexWrap: 'wrap' }}>
            <Button size="small" variant="contained" startIcon={<ExploreIcon />}
              onClick={fnDescobrirAmbiente}>
              Descobrir no ambiente (Swagger)
            </Button>
            <Button size="small" variant="outlined" startIcon={<UploadIcon />}
              onClick={() => setImportAberto(true)}>
              Importar rotas (HAR)
            </Button>
            <Button size="small" variant="outlined"
              onClick={() => {
                const alvo = alvos.find((a: any) => a.id === alvoRotaId);
                const codigo = conectores.find((c: any) => c.id === alvo?.conectorId)?.codigo;
                if (codigo) fnImportarRotas(codigo);
              }}>
              Importar rotas do conector deste alvo
            </Button>
          </Stack>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Método</TableCell>
                <TableCell>Caminho</TableCell>
                <TableCell>Tipo</TableCell>
                <TableCell>Carga</TableCell>
                <TableCell>DAST</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {(alvoDetalhe?.rotas ?? []).map((r: any) => (
                <TableRow key={r.id}>
                  <TableCell>{r.metodo}</TableCell>
                  <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{r.caminho}</TableCell>
                  <TableCell>{r.tipoRota}</TableCell>
                  <TableCell>{r.permiteCarga ? 'Sim' : 'Não'}</TableCell>
                  <TableCell>{r.permiteAtaque ? 'Sim' : 'Não'}</TableCell>
                  <TableCell>
                    <IconButton size="small" color="error"
                      onClick={() => alvoApi.removerRota(alvoRotaId!, r.id)
                        .then(() => qc.invalidateQueries({ queryKey: ['alvo', alvoRotaId] }))}>
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <Divider sx={{ my: 2 }} />
          <Typography variant="subtitle2" sx={{ mb: 1 }}>Nova rota</Typography>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
            Caminho relativo do alvo, ex. <code>/api/chamadas</code> — não cole a URL completa.
          </Typography>
          <Grid container spacing={1}>
            <Grid size={3}>
              <TextField select size="small" fullWidth label="Método" value={rotaForm.metodo}
                onChange={(e) => setRotaForm({ ...rotaForm, metodo: e.target.value })}>
                {METODOS.map(m => <MenuItem key={m} value={m}>{m}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={5}>
              <TextField size="small" fullWidth label="Caminho" value={rotaForm.caminho}
                onChange={(e) => setRotaForm({ ...rotaForm, caminho: e.target.value })} />
            </Grid>
            <Grid size={4}>
              <TextField select size="small" fullWidth label="Tipo" value={rotaForm.tipoRota}
                onChange={(e) => setRotaForm({ ...rotaForm, tipoRota: e.target.value })}>
                <MenuItem value="Publica">Pública</MenuItem>
                <MenuItem value="Autenticada">Autenticada</MenuItem>
              </TextField>
            </Grid>
            <Grid size={4}>
              <FormControlLabel control={<Checkbox checked={rotaForm.permiteCarga}
                onChange={(e) => setRotaForm({ ...rotaForm, permiteCarga: e.target.checked })} />}
                label="Carga" />
            </Grid>
            <Grid size={4}>
              <FormControlLabel control={<Checkbox checked={rotaForm.permiteAtaque}
                onChange={(e) => setRotaForm({ ...rotaForm, permiteAtaque: e.target.checked })} />}
                label="DAST" />
            </Grid>
            <Grid size={4}>
              <Button variant="contained" size="small" disabled={!rotaForm.caminho || rotaMutation.isPending}
                onClick={() => rotaMutation.mutate()}>
                Adicionar
              </Button>
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRotaDialogOpen(false)}>Fechar</Button>
        </DialogActions>
      </Dialog>

      <Dialog open={importAberto} onClose={() => setImportAberto(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Importar rotas de um HAR</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ mb: 2, mt: 1 }}>
            Use quando a descoberta automática não alcança as rotas (ex.: app que busca dados no servidor).
            No navegador, logue na aplicação, abra o DevTools (F12) → aba <b>Network</b>, navegue pelas telas,
            clique com o botão direito na lista → <b>Save all as HAR</b> e suba o arquivo aqui. Só entram rotas do
            mesmo endereço do alvo; estáticos (js, css, imagens) são descartados e ids viram <code>{'{id}'}</code>.
          </Typography>
          <Button component="label" variant="outlined" size="small" startIcon={<UploadIcon />} sx={{ mb: 1 }}>
            Escolher arquivo .har
            <input hidden type="file" accept=".har,.json,application/json" onChange={fnArquivoHar} />
          </Button>
          {harNome && (
            <Typography variant="caption" sx={{ display: 'block', mb: 1 }}>
              {harNome} — {(harTexto.length / 1024).toFixed(0)} KB lido(s)
            </Typography>
          )}
          <TextField
            label="…ou cole o conteúdo do HAR aqui"
            multiline minRows={4} maxRows={10} fullWidth
            value={harTexto}
            onChange={(e) => setHarTexto(e.target.value)}
            placeholder={'{ "log": { "entries": [ … ] } }'}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setImportAberto(false)}>Cancelar</Button>
          <Button variant="contained" onClick={fnImportarHar} disabled={importando || !harTexto.trim()}>
            {importando ? 'Importando…' : 'Importar'}
          </Button>
        </DialogActions>
      </Dialog>

      <ConfirmacaoDialog
        open={!!deleteId}
        titulo="Desativar alvo"
        mensagem="O alvo será marcado como inativo e deixará de aparecer nas listas."
        danger
        confirmLabel="Desativar"
        onClose={() => setDeleteId(null)}
        onConfirm={() => deleteId && desativarMutation.mutate(deleteId)}
        loading={desativarMutation.isPending}
      />
    </Box>
  );
}
