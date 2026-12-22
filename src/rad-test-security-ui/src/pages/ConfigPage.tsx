import { useEffect, useState } from 'react';
import {
  Box, Card, CardContent, Typography, TextField, Button, Grid, Alert, Chip,
  Switch, FormControlLabel, Divider, CircularProgress,
  Dialog, DialogTitle, DialogContent, DialogActions,
} from '@mui/material';
import {
  Settings as SettingsIcon, Save as SaveIcon, Public as PublicIcon,
  NetworkCheck as NetworkCheckIcon, DeleteSweep as ResetIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { configApi, execucaoApi, type ProxySaida, type TesteProxy } from '../api/apiClient';

interface ConfigPageProps {
  papel?: string;
}

export function ConfigPage({ papel }: ConfigPageProps) {
  const qc = useQueryClient();
  const ehAdmin = papel === 'Admin';
  const [valores, setValores] = useState<Record<string, string>>({});
  const [salvo, setSalvo] = useState(false);

  const { data: configs = [], isError } = useQuery({
    queryKey: ['configuracoes'],
    queryFn: () => configApi.listar().then(r => r.data),
  });

  const salvarMutation = useMutation({
    mutationFn: async () => {
      const originais: Record<string, string> = {};
      for (const c of configs) originais[c.chave] = c.valor;
      const alteradas = Object.entries(valores).filter(([k, v]) => originais[k] !== v);
      await Promise.all(alteradas.map(([chave, valor]) => configApi.alterar(chave, valor)));
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['configuracoes'] });
      setSalvo(true);
      setTimeout(() => setSalvo(false), 2500);
    },
  });

  const valorDe = (chave: string, fallback: string) => valores[chave] ?? fallback;

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <SettingsIcon color="primary" />
          <Box>
            <Typography variant="h5" sx={{ fontWeight: 700 }}>Configurações</Typography>
            <Typography variant="body2" color="text.secondary">
              Limites globais, proxy de saída, ZAP e papéis · seu papel: <strong>{papel ?? '—'}</strong>
            </Typography>
          </Box>
        </Box>
        {ehAdmin && (
          <Button variant="contained" startIcon={<SaveIcon />}
            disabled={salvarMutation.isPending}
            onClick={() => salvarMutation.mutate()}>
            Salvar
          </Button>
        )}
      </Box>

      {!ehAdmin && (
        <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>
          Somente Admin altera os valores. Você está em modo leitura.
        </Alert>
      )}
      {isError && (
        <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
          Não foi possível carregar as configurações.
        </Alert>
      )}
      {salvo && <Alert severity="success" sx={{ mb: 2, borderRadius: 2 }}>Configurações salvas.</Alert>}

      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 2 }}>Papéis</Typography>
          <Grid container spacing={1}>
            {[
              { nome: 'Viewer', desc: 'Consulta dashboard, histórico e resultados' },
              { nome: 'Analista', desc: 'Inicia checagem, DAST e carga' },
              { nome: 'Admin', desc: 'CRUD de alvos, desativa alvos e altera limites' },
            ].map((p) => (
              <Grid size={{ xs: 12, md: 4 }} key={p.nome}>
                <Box sx={{ p: 2, borderRadius: 2, border: '1px solid', borderColor: 'divider' }}>
                  <Chip label={p.nome} size="small" color={papel === p.nome ? 'primary' : 'default'} />
                  <Typography variant="body2" sx={{ mt: 1 }}>{p.desc}</Typography>
                </Box>
              </Grid>
            ))}
          </Grid>
        </CardContent>
      </Card>

      <ProxySaidaCard ehAdmin={ehAdmin} />

      <Card>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 2 }}>Limites e horários</Typography>
          <Grid container spacing={2}>
            {configs.map((c: any) => (
              <Grid size={{ xs: 12, md: 6 }} key={c.chave}>
                <TextField
                  fullWidth
                  label={c.chave}
                  helperText={c.descricao}
                  value={valorDe(c.chave, c.valor)}
                  disabled={!ehAdmin}
                  onChange={(e) => setValores((prev) => ({ ...prev, [c.chave]: e.target.value }))}
                />
              </Grid>
            ))}
          </Grid>
        </CardContent>
      </Card>

      {ehAdmin && <ResetarTestesCard />}
    </Box>
  );
}

// ============================================================
// Resetar testes: apaga os registros de todos os módulos
// ============================================================

const PALAVRA_RESET = 'RESETAR';

function ResetarTestesCard() {
  const qc = useQueryClient();
  const [aberto, setAberto] = useState(false);
  const [edtConfirmacao, setEdtConfirmacao] = useState('');

  const resetar = useMutation({
    mutationFn: () => execucaoApi.resetar(edtConfirmacao).then(r => r.data),
    onSuccess: () => {
      // As telas lembram a última execução aberta; ela não existe mais.
      Object.keys(sessionStorage).filter(k => k.startsWith('rts_run_')).forEach(k => sessionStorage.removeItem(k));
      qc.removeQueries({ type: 'inactive' });
      qc.invalidateQueries();
      setAberto(false);
    },
  });

  const fnAbrir = () => { resetar.reset(); setEdtConfirmacao(''); setAberto(true); };

  return (
    <Card sx={{ mt: 3, border: '1px solid', borderColor: 'error.main' }}>
      <CardContent>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
          <ResetIcon color="error" fontSize="small" />
          <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>Resetar testes</Typography>
        </Box>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Apaga os registros de teste de todos os módulos e deixa o sistema como novo para testar.
          Os <strong>alvos e as rotas cadastradas continuam</strong>, assim como usuários, configurações,
          playbooks, políticas e exceções aceitas.
        </Typography>
        {resetar.isSuccess && (
          <Alert severity="success" sx={{ mb: 2, borderRadius: 2 }}>
            Testes resetados: {resetar.data.total.toLocaleString('pt-BR')} registro(s) apagado(s).
          </Alert>
        )}
        <Button variant="outlined" color="error" startIcon={<ResetIcon />} onClick={fnAbrir}>
          Resetar testes
        </Button>
      </CardContent>

      <Dialog open={aberto} onClose={() => !resetar.isPending && setAberto(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Resetar todos os testes?</DialogTitle>
        <DialogContent>
          <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
            Não dá para desfazer. Testes em andamento serão cancelados.
          </Alert>
          <Typography variant="body2" sx={{ mb: 2 }}>
            Serão apagados, de <strong>todos os alvos</strong>: execuções e resultados de varredura, checagem, DAST,
            carga, validação, SQLi Lab, arquivos, recon e exploração, a lista de achados (com as marcações de falso
            positivo e risco aceito feitas neles), as evidências e a fila.
          </Typography>
          <TextField
            fullWidth autoFocus
            label={`Digite ${PALAVRA_RESET} para confirmar`}
            value={edtConfirmacao}
            disabled={resetar.isPending}
            onChange={(e) => setEdtConfirmacao(e.target.value.trim().toUpperCase())}
          />
          {resetar.isError && (
            <Alert severity="error" sx={{ mt: 2, borderRadius: 2 }}>
              {(resetar.error as any)?.response?.data?.erro ?? 'O servidor não confirmou o reset. Confira o histórico antes de tentar de novo.'}
            </Alert>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button variant="outlined" disabled={resetar.isPending} onClick={() => setAberto(false)}>Voltar</Button>
          <Button variant="contained" color="error"
            startIcon={resetar.isPending ? <CircularProgress size={16} color="inherit" /> : <ResetIcon />}
            disabled={edtConfirmacao !== PALAVRA_RESET || resetar.isPending}
            onClick={() => resetar.mutate()}>
            {resetar.isPending ? 'Parando e apagando…' : 'Apagar tudo'}
          </Button>
        </DialogActions>
      </Dialog>
    </Card>
  );
}

// ============================================================
// Proxy residencial de saída (modo de teste de rate limit por IP)
// ============================================================

function ProxySaidaCard({ ehAdmin }: { ehAdmin: boolean }) {
  const qc = useQueryClient();
  const [habilitado, setHabilitado] = useState(false);
  const [url, setUrl] = useState('');
  const [usuario, setUsuario] = useState('');
  const [senha, setSenha] = useState('');       // '' = não mexe na senha salva
  const [temSenha, setTemSenha] = useState(false);
  const [salvoOk, setSalvoOk] = useState(false);
  const [erro, setErro] = useState<string | null>(null);
  const [teste, setTeste] = useState<TesteProxy | null>(null);

  const { data } = useQuery({
    queryKey: ['proxy-saida'],
    queryFn: () => configApi.obterProxy().then(r => r.data),
  });

  useEffect(() => {
    if (!data) return;
    setHabilitado(data.habilitado);
    setUrl(data.url ?? '');
    setUsuario(data.usuario ?? '');
    setTemSenha(data.temSenha);
    setSenha('');
  }, [data]);

  const salvar = useMutation({
    mutationFn: () => configApi.salvarProxy({
      habilitado,
      url: url.trim() || null,
      usuario: usuario.trim() || null,
      // só manda senha se o Admin digitou algo; senão mantém a salva
      ...(senha !== '' ? { senha } : {}),
    }).then(r => r.data as ProxySaida),
    onSuccess: (p) => {
      setErro(null);
      setTemSenha(p.temSenha);
      setSenha('');
      setSalvoOk(true);
      setTimeout(() => setSalvoOk(false), 2500);
      qc.invalidateQueries({ queryKey: ['proxy-saida'] });
    },
    onError: (e: any) => setErro(e?.response?.data?.erro ?? 'Falha ao salvar o proxy.'),
  });

  const testar = useMutation({
    mutationFn: () => configApi.testarProxy().then(r => r.data),
    onMutate: () => { setTeste(null); setErro(null); },
    onSuccess: (t) => setTeste(t),
    onError: (e: any) => setErro(e?.response?.data?.erro ?? 'Falha ao testar o proxy.'),
  });

  return (
    <Card sx={{ mb: 3 }}>
      <CardContent>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
          <PublicIcon color="primary" fontSize="small" />
          <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
            Proxy residencial de saída
          </Typography>
          <Chip
            size="small"
            label={habilitado ? 'Ligado' : 'Desligado'}
            color={habilitado ? 'warning' : 'default'}
            sx={{ ml: 1 }}
          />
        </Box>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Quando ligado, as requisições de teste contra o alvo saem por este proxy. Como o IP de
          saída roda a cada conexão, dá para comprovar se o limite de tentativas por IP do alvo
          (ex.: o login do RadFrota) é contornável. Alvos em <code>localhost</code> continuam
          saindo direto — aponte para um alvo remoto autorizado.
        </Typography>
        <Alert severity="info" sx={{ mb: 2, borderRadius: 2 }}>
          <strong>Opção grátis — Tor:</strong> suba o Tor (ou o Tor Browser) e use{' '}
          <code>socks5://127.0.0.1:9050</code> como URL, sem usuário/senha. Os exit nodes do Tor
          dão IPs diferentes. Aceita também <code>http://</code>, <code>https://</code> e{' '}
          <code>socks4://</code> (proxy residencial pago).
        </Alert>

        <FormControlLabel
          control={
            <Switch
              checked={habilitado}
              disabled={!ehAdmin}
              onChange={(e) => setHabilitado(e.target.checked)}
            />
          }
          label="Rotear o tráfego de teste pelo proxy"
        />

        <Grid container spacing={2} sx={{ mt: 0.5 }}>
          <Grid size={{ xs: 12, md: 6 }}>
            <TextField
              fullWidth
              label="URL do proxy (gateway)"
              placeholder="socks5://127.0.0.1:9050  ·  http://gateway.provedor.com:8000"
              helperText="http/https/socks5. Tor = socks5://127.0.0.1:9050. Aceita host:porta."
              value={url}
              disabled={!ehAdmin}
              onChange={(e) => setUrl(e.target.value)}
            />
          </Grid>
          <Grid size={{ xs: 12, md: 6 }}>
            <TextField
              fullWidth
              label="Usuário do proxy"
              helperText="Opcional. Muitos provedores embutem a rotação/sessão aqui."
              value={usuario}
              disabled={!ehAdmin}
              onChange={(e) => setUsuario(e.target.value)}
            />
          </Grid>
          <Grid size={{ xs: 12, md: 6 }}>
            <TextField
              fullWidth
              type="password"
              label="Senha do proxy"
              placeholder={temSenha ? '•••••••• (mantida)' : ''}
              helperText={temSenha
                ? 'Já há uma senha salva (cifrada). Deixe em branco para manter.'
                : 'Opcional. É gravada cifrada, nunca em texto puro.'}
              value={senha}
              disabled={!ehAdmin}
              onChange={(e) => setSenha(e.target.value)}
            />
          </Grid>
        </Grid>

        {erro && <Alert severity="error" sx={{ mt: 2, borderRadius: 2 }}>{erro}</Alert>}
        {salvoOk && <Alert severity="success" sx={{ mt: 2, borderRadius: 2 }}>Proxy salvo.</Alert>}
        {teste && (
          <Alert severity={teste.ok ? 'success' : 'warning'} sx={{ mt: 2, borderRadius: 2 }}>
            {teste.ok
              ? <>IP de saída visto pelo eco: <strong>{teste.ipSaida ?? '—'}</strong> ({teste.duracaoMs} ms).
                 Clique de novo para ver se o IP muda — é isso que derruba o limite por IP.</>
              : <>O teste não passou{teste.statusHttp ? ` (HTTP ${teste.statusHttp})` : ''}: {teste.erro ?? 'sem detalhe'}.</>}
          </Alert>
        )}

        {ehAdmin && (
          <>
            <Divider sx={{ my: 2 }} />
            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
              <Button
                variant="contained"
                startIcon={<SaveIcon />}
                disabled={salvar.isPending}
                onClick={() => salvar.mutate()}
              >
                Salvar proxy
              </Button>
              <Button
                variant="outlined"
                startIcon={testar.isPending ? <CircularProgress size={16} /> : <NetworkCheckIcon />}
                disabled={testar.isPending}
                onClick={() => testar.mutate()}
              >
                Testar (ver IP de saída)
              </Button>
            </Box>
          </>
        )}
      </CardContent>
    </Card>
  );
}
