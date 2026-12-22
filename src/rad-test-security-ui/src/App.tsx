import { useState, useEffect, createContext, useContext } from 'react';
import {
  ThemeProvider, CssBaseline, GlobalStyles, Box, AppBar, Toolbar,
  Typography, IconButton, Tooltip, Avatar, Menu, MenuItem, Divider,
} from '@mui/material';
import {
  LightMode as LightIcon, DarkMode as DarkIcon,
  Notifications as NotifIcon, Logout as LogoutIcon,
} from '@mui/icons-material';
import { flushSync } from 'react-dom';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { lightTheme, darkTheme, kali } from './theme/radTheme';
import { Sidebar } from './components/layout/Sidebar';
import { DashboardPage } from './pages/DashboardPage';
import { DastPage } from './pages/DastPage';
import { AlvosPage } from './pages/AlvosPage';
import { CheckagemPage } from './pages/CheckagemPage';
import { CargaPage } from './pages/CargaPage';
import { HistoricoPage } from './pages/HistoricoPage';
import { RelatorioPage } from './pages/RelatorioPage';
import { PlaybooksPage } from './pages/PlaybooksPage';
import { ConfigPage } from './pages/ConfigPage';
import { ValidacaoPage } from './pages/ValidacaoPage';
import { ProvaNavegadorPage } from './pages/ProvaNavegadorPage';
import { SqliLabPage } from './pages/SqliLabPage';
import { ArquivosPage } from './pages/ArquivosPage';
import { VarreduraPage } from './pages/VarreduraPage';
import { LiveOpsPage } from './pages/LiveOpsPage';
import { LoginPage } from './pages/LoginPage';
import { alvoApi } from './api/apiClient';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 30000, retry: 1 },
  },
});

interface AuthUsuario {
  email: string;
  nome: string;
  papel: string;
}

const AuthContext = createContext<{ usuario: AuthUsuario | null; logout: () => void } | null>(null);
const useAuth = () => useContext(AuthContext)!;

function fnDecodificarJwt(aToken: string): Record<string, unknown> | null {
  try {
    const parte = aToken.split('.')[1];
    if (!parte) return null;
    const base64 = parte.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.padEnd(base64.length + (4 - (base64.length % 4)) % 4, '=');
    return JSON.parse(atob(pad)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function fnUsuarioDoToken(): AuthUsuario | null {
  const token = sessionStorage.getItem('rts_token');
  if (!token) return null;
  const payload = fnDecodificarJwt(token);
  if (!payload) return null;
  const exp = Number(payload.exp ?? 0);
  if (exp * 1000 <= Date.now()) return null;
  return {
    email: String(payload.email ?? ''),
    nome: String(payload.nome ?? ''),
    papel: String(payload.papel ?? ''),
  };
}

// Papel é branco: ao imprimir somem menu e barra, e o que está recolhido aparece inteiro.
const estiloImpressao = {
  '@media print': {
    'html, body, #root': { height: 'auto', background: '#FFFFFF !important' },
    '.MuiCollapse-root': { height: 'auto !important', visibility: 'visible !important' },
    '.MuiCard-root': { boxShadow: 'none !important' },
    // Relatório aberto em diálogo: imprime só ele, sem cortar na altura da tela.
    'body:has(.relatorio-dialogo) #root': { display: 'none' },
    '.relatorio-dialogo, .relatorio-dialogo .MuiDialog-container': { position: 'static !important', height: 'auto !important' },
    '.relatorio-dialogo .MuiDialog-paper': { maxHeight: 'none !important', margin: 0, boxShadow: 'none' },
    '.relatorio-dialogo .MuiDialogContent-root': { overflow: 'visible' },
    '.relatorio-dialogo .MuiDialogActions-root, .relatorio-dialogo .MuiBackdrop-root': { display: 'none' },
  },
} as const;

function AppLayout() {
  // Tema Kali (escuro) é o padrão; a escolha fica salva no navegador.
  const [darkMode, setDarkMode] = useState(() => localStorage.getItem('rts_tema') !== 'claro');
  useEffect(() => { localStorage.setItem('rts_tema', darkMode ? 'kali' : 'claro'); }, [darkMode]);
  // O PDF sai sempre no tema claro; flushSync porque o navegador captura a página logo após o evento.
  const [imprimindo, setImprimindo] = useState(false);
  useEffect(() => {
    const fnAntes = () => flushSync(() => setImprimindo(true));
    const fnDepois = () => setImprimindo(false);
    window.addEventListener('beforeprint', fnAntes);
    window.addEventListener('afterprint', fnDepois);
    return () => {
      window.removeEventListener('beforeprint', fnAntes);
      window.removeEventListener('afterprint', fnDepois);
    };
  }, []);
  const [alvoId, setAlvoId] = useState<number | null>(() => {
    const saved = sessionStorage.getItem('rts_alvo');
    return saved ? Number(saved) : null;
  });
  const [anchorEl, setAnchorEl] = useState<null | HTMLElement>(null);
  const auth = useAuth();

  const { data: alvos } = useQuery({
    queryKey: ['alvos'],
    queryFn: () => alvoApi.listar().then(r => r.data),
    select: (data: any[]) => data.map(a => ({ id: a.id, nome: a.nome, ambiente: a.ambiente })),
  });

  const alvoAtual = alvos?.find(a => a.id === alvoId);
  const theme = darkMode && !imprimindo ? darkTheme : lightTheme;

  const fnTrocarAlvo = (id: number) => {
    setAlvoId(id);
    sessionStorage.setItem('rts_alvo', String(id));
  };

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <GlobalStyles styles={estiloImpressao} />
      <Box sx={{ display: 'flex', minHeight: '100vh' }}>
        <Box sx={{ displayPrint: 'none' }}>
          <Sidebar
            alvos={alvos ?? []}
            alvoSelecionadoId={alvoId}
            onAlvoChange={fnTrocarAlvo}
          />
        </Box>
        <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0, ml: '280px', '@media print': { ml: 0 } }}>
          <AppBar position="sticky" elevation={0} sx={{
            displayPrint: 'none',
            background: theme.palette.mode === 'dark' ? kali.panelHead : '#fff',
            borderBottom: `1px solid ${theme.palette.mode === 'dark' ? kali.line : 'rgba(0,76,153,0.08)'}`,
            color: 'text.primary',
          }}>
            <Toolbar sx={{ gap: 1 }}>
              <Typography variant="body2" color="text.secondary" sx={{ flex: 1 }}>
                {alvoAtual ? `📍 ${alvoAtual.nome} · ${alvoAtual.ambiente}` : 'Selecione um alvo'}
              </Typography>
              <Tooltip title={darkMode ? 'Modo claro' : 'Tema Kali (escuro)'}>
                <IconButton onClick={() => setDarkMode(!darkMode)} size="small">
                  {darkMode ? <LightIcon /> : <DarkIcon />}
                </IconButton>
              </Tooltip>
              <IconButton size="small">
                <NotifIcon />
              </IconButton>
              <IconButton size="small" onClick={(e) => setAnchorEl(e.currentTarget)}>
                <Avatar sx={{ width: 32, height: 32, bgcolor: 'primary.main', fontSize: 14 }}>
                  {auth.usuario?.nome?.[0]?.toUpperCase() ?? 'A'}
                </Avatar>
              </IconButton>
              <Menu
                anchorEl={anchorEl}
                open={Boolean(anchorEl)}
                onClose={() => setAnchorEl(null)}
                transformOrigin={{ horizontal: 'right', vertical: 'top' }}
                anchorOrigin={{ horizontal: 'right', vertical: 'bottom' }}
              >
                <MenuItem disabled>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>{auth.usuario?.email}</Typography>
                </MenuItem>
                <Divider />
                <MenuItem onClick={auth.logout}>
                  <LogoutIcon sx={{ mr: 1, fontSize: 18 }} /> Sair
                </MenuItem>
              </Menu>
            </Toolbar>
          </AppBar>

          <Box sx={{ flex: 1, background: theme.palette.background.default }}>
            <Routes>
              <Route path="/"          element={<DashboardPage alvoId={alvoId} alvoNome={alvoAtual?.nome} />} />
              <Route path="/live"      element={<LiveOpsPage />} />
              <Route path="/alvos"     element={<AlvosPage alvoId={alvoId} />} />
              <Route path="/checkagem" element={<CheckagemPage alvoId={alvoId} alvoNome={alvoAtual?.nome} />} />
              <Route path="/dast"      element={<DastPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} />} />
              <Route path="/validacao" element={<ValidacaoPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} />} />
              <Route path="/sqli-lab" element={<SqliLabPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} />} />
              <Route path="/varredura" element={<VarreduraPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} papel={auth.usuario?.papel} />} />
              <Route path="/arquivos"  element={<ArquivosPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} papel={auth.usuario?.papel} />} />
              <Route path="/prova"     element={<ProvaNavegadorPage alvoId={alvoId} alvoNome={alvoAtual?.nome} />} />
              <Route path="/carga"     element={<CargaPage alvoId={alvoId} alvoNome={alvoAtual?.nome} alvoAmbiente={alvoAtual?.ambiente} />} />
              <Route path="/historico" element={<HistoricoPage alvoId={alvoId} />} />
              <Route path="/historico/relatorio/:tipo/:id" element={<RelatorioPage />} />
              <Route path="/playbooks" element={<PlaybooksPage />} />
              <Route path="/config"    element={<ConfigPage papel={auth.usuario?.papel} />} />
              <Route path="*"          element={<Navigate to="/" replace />} />
            </Routes>
          </Box>
        </Box>
      </Box>
    </ThemeProvider>
  );
}

export default function App() {
  const [usuario, setUsuario] = useState<AuthUsuario | null>(() => fnUsuarioDoToken());

  const logout = () => {
    sessionStorage.removeItem('rts_token');
    setUsuario(null);
  };

  useEffect(() => {
    const fnSair = () => setUsuario(null);
    window.addEventListener('rts-unauthorized', fnSair);
    return () => window.removeEventListener('rts-unauthorized', fnSair);
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={{ usuario, logout }}>
        <BrowserRouter>
          {!usuario
            ? <ThemeProvider theme={lightTheme}><CssBaseline /><LoginPage onLogin={(_, u) => setUsuario(u)} /></ThemeProvider>
            : <AppLayout />
          }
        </BrowserRouter>
      </AuthContext.Provider>
    </QueryClientProvider>
  );
}
