import axios from 'axios';

const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_URL || '',
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
});

const fnEhLogin = (url?: string) =>
  String(url ?? '').includes('/api/auth/login');

// Inject JWT token — never attach a stale token to the login request
apiClient.interceptors.request.use((config) => {
  if (fnEhLogin(config.url)) return config;
  const token = sessionStorage.getItem('rts_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// 401 on protected routes → back to login. Never reload on /api/auth/login
// (that wipe hid the error and looked like “não entra”).
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response?.status;
    if (status === 401 && !fnEhLogin(error.config?.url)) {
      sessionStorage.removeItem('rts_token');
      window.dispatchEvent(new Event('rts-unauthorized'));
    }
    return Promise.reject(error);
  }
);

export default apiClient;

// ---- API helpers ----
export const authApi = {
  login:  (email: string, senha: string) =>
    apiClient.post('/api/auth/login', { email, senha }),
  me:     () => apiClient.get('/api/auth/me'),
};

export const alvoApi = {
  listar:            ()       => apiClient.get('/api/alvos'),
  buscar:            (id: number) => apiClient.get(`/api/alvos/${id}`),
  proximoCodigo:     ()       => apiClient.get<{ codigo: string }>('/api/alvos/proximo-codigo'),
  criar:             (dto: unknown) => apiClient.post('/api/alvos', dto),
  atualizar:         (id: number, dto: unknown) => apiClient.put(`/api/alvos/${id}`, dto),
  desativar:         (id: number) => apiClient.delete(`/api/alvos/${id}`),
  testarConexao:     (id: number) => apiClient.get(`/api/alvos/${id}/testar-conexao`),
  adicionarRota:     (id: number, dto: unknown) => apiClient.post(`/api/alvos/${id}/rotas`, dto),
  removerRota:       (id: number, rotaId: number) => apiClient.delete(`/api/alvos/${id}/rotas/${rotaId}`),
  descobrirRotas:    (id: number) => apiClient.post(`/api/alvos/${id}/descobrir-rotas`, null, { timeout: 180000 }),
  importarRotas:     (id: number, conteudo: string) => apiClient.post(`/api/alvos/${id}/importar-rotas`, { conteudo }, { timeout: 120000 }),
  listarConectores:  ()       => apiClient.get('/api/alvos/conectores'),
  rotasConhecidas:   (codigo: string) => apiClient.get(`/api/alvos/conectores/${codigo}/rotas-conhecidas`),
};

export const checkagemApi = {
  iniciar:      (dto: unknown) => apiClient.post('/api/checkagens', dto),
  buscar:       (id: number)   => apiClient.get(`/api/checkagens/${id}`),
  listarAlvo:   (alvoId: number) => apiClient.get(`/api/checkagens/alvo/${alvoId}`),
};

export const dastApi = {
  iniciar:      (dto: unknown) => apiClient.post('/api/dast', dto),
  buscar:       (id: number)   => apiClient.get(`/api/dast/${id}`),
  listarAlvo:   (alvoId: number) => apiClient.get(`/api/dast/alvo/${alvoId}`),
};

export const cargaApi = {
  iniciar:      (dto: unknown) => apiClient.post('/api/carga', dto),
  buscar:       (id: number)   => apiClient.get(`/api/carga/${id}`),
  listarAlvo:   (alvoId: number) => apiClient.get(`/api/carga/alvo/${alvoId}`),
};

// Nomes iguais aos do TipoJob da API
export type TipoExecucao =
  'Check' | 'Dast' | 'Carga' | 'Validacao' | 'SqliLab' | 'Arquivos' | 'Varredura' | 'Recon' | 'Exploracao';

export const execucaoApi = {
  cancelar: (tipo: TipoExecucao, runId: number) => apiClient.post(`/api/execucoes/${tipo}/${runId}/cancelar`),
  // Espera os testes em andamento pararem e apaga em massa: precisa de mais tempo que o padrão
  resetar: (confirmacao: string) =>
    apiClient.post<{ total: number; apagados: Record<string, number> }>('/api/execucoes/resetar', { confirmacao }, { timeout: 660000 }),
};

export const dashboardApi = {
  obter: (alvoId?: number) =>
    apiClient.get('/api/dashboard', alvoId ? { params: { alvoId } } : undefined),
};

export const playbookApi = {
  listar: () => apiClient.get('/api/playbooks'),
  buscar: (id: number) => apiClient.get(`/api/playbooks/${id}`),
};

export const provaApi = {
  navegador: (alvoId: number, signal?: AbortSignal) => apiClient.post('/api/provas/navegador', { alvoId }, { signal }),
};

export const validacaoApi = {
  iniciar:    (dto: unknown) => apiClient.post('/api/validacoes', dto),
  buscar:     (id: number)   => apiClient.get(`/api/validacoes/${id}`),
  listarAlvo: (alvoId: number) => apiClient.get(`/api/validacoes/alvo/${alvoId}`),
};

export const sqliLabApi = {
  iniciar:    (dto: unknown) => apiClient.post('/api/sqli-lab', dto),
  buscar:     (id: number)   => apiClient.get(`/api/sqli-lab/${id}`),
  listarAlvo: (alvoId: number) => apiClient.get(`/api/sqli-lab/alvo/${alvoId}`),
};

export const historicoApi = {
  listar: (alvoId?: number) =>
    apiClient.get('/api/historico', alvoId ? { params: { alvoId } } : undefined),
  exportarCsv: (alvoId?: number) =>
    apiClient.get('/api/historico/export', {
      params: alvoId ? { alvoId } : undefined,
      responseType: 'blob',
    }),
};

export interface ProxySaida {
  habilitado: boolean;
  url?: string | null;
  usuario?: string | null;
  temSenha: boolean;
}

export interface SalvarProxySaida {
  habilitado: boolean;
  url?: string | null;
  usuario?: string | null;
  // undefined/omitido = mantém a senha atual; '' = apaga; outra = troca
  senha?: string | null;
}

export interface TesteProxy {
  ok: boolean;
  statusHttp?: number | null;
  ipSaida?: string | null;
  erro?: string | null;
  duracaoMs: number;
}

export const configApi = {
  listar: () => apiClient.get('/api/configuracoes'),
  alterar: (chave: string, valor: string) =>
    apiClient.put(`/api/configuracoes/${encodeURIComponent(chave)}`, { valor }),
  obterProxy: () => apiClient.get<ProxySaida>('/api/configuracoes/proxy'),
  salvarProxy: (body: SalvarProxySaida) =>
    apiClient.put<ProxySaida>('/api/configuracoes/proxy', body),
  testarProxy: () => apiClient.post<TesteProxy>('/api/configuracoes/proxy/teste'),
};

export interface IniciarArquivosParams {
  alvoId: number;
  varrerSite: boolean;
  varrerCodigo: boolean;
  origemCodigo?: 'Pasta' | 'Zip';
  caminhoCodigo?: string;
  zip?: File | null;
}

export const arquivosApi = {
  iniciar: (p: IniciarArquivosParams) => {
    const form = new FormData();
    form.append('alvoId', String(p.alvoId));
    form.append('varrerSite', String(p.varrerSite));
    form.append('varrerCodigo', String(p.varrerCodigo));
    if (p.varrerCodigo && p.origemCodigo) form.append('origemCodigo', p.origemCodigo);
    if (p.origemCodigo === 'Pasta' && p.caminhoCodigo) form.append('caminhoCodigo', p.caminhoCodigo);
    if (p.origemCodigo === 'Zip' && p.zip) form.append('zip', p.zip);
    // multipart: o axios monta o boundary; upload grande precisa de mais tempo
    return apiClient.post('/api/arquivos', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 300000,
    });
  },
  buscar:     (id: number)     => apiClient.get(`/api/arquivos/${id}`),
  listarAlvo: (alvoId: number) => apiClient.get(`/api/arquivos/alvo/${alvoId}`),
  opcoes:     (alvoId: number) => apiClient.get(`/api/arquivos/alvo/${alvoId}/opcoes`),
};

export interface IniciarVarreduraParams {
  alvoId: number;
  versao?: string;
  caminhoCodigo?: string;
  zip?: File | null;
}

export const varreduraApi = {
  iniciar: (p: IniciarVarreduraParams) => {
    const form = new FormData();
    form.append('alvoId', String(p.alvoId));
    form.append('confirmacaoExplicita', 'true');
    if (p.versao) form.append('versao', p.versao);
    if (p.caminhoCodigo) form.append('caminhoCodigo', p.caminhoCodigo);
    if (p.zip) form.append('zip', p.zip);
    return apiClient.post('/api/varreduras', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 300000,
    });
  },
  buscar:          (id: number)     => apiClient.get(`/api/varreduras/${id}`),
  listarAlvo:      (alvoId: number) => apiClient.get(`/api/varreduras/alvo/${alvoId}`),
  politica:        ()               => apiClient.get('/api/varreduras/politica'),
  salvarPolitica:  (p: unknown)     => apiClient.put('/api/varreduras/politica', p),
  excecoes:        (alvoId: number) => apiClient.get(`/api/varreduras/alvo/${alvoId}/excecoes`),
  criarExcecao:    (dto: unknown)   => apiClient.post('/api/varreduras/excecoes', dto),
  revogarExcecao:  (id: number)     => apiClient.delete(`/api/varreduras/excecoes/${id}`),
};

// ---- Live Ops: terminal ao vivo dos jobs ----
export interface LiveOpsEvento {
  seq: number; emUtc: string; jobId: number | null; tipo: string | null; alvo: string | null;
  nivel: 'cmd' | 'info' | 'ok' | 'warn' | 'erro' | 'achado' | 'http'; texto: string;
}
export interface LiveOpsJob {
  id: number; tipo: TipoExecucao; runId: number | null; alvoId: number | null; alvoNome: string | null; ambiente: string | null;
  status: 'Rodando' | 'Aguardando'; worker: string | null; tentativas: number; host: string | null; iniciadoEmUtc: string | null;
}
export interface LiveOpsSnapshot {
  agoraUtc: string; iniciadoEmUtc: string; ultimoSeq: number;
  eventos: LiveOpsEvento[]; jobs: LiveOpsJob[]; fila: number;
  achados24h: Record<string, number>; reqPorSegundo: number;
  trafego: { ok: number; erro: number }[]; topHosts: { host: string; qtd: number }[];
  proxy: boolean; erroBanco: string | null;
}
export const liveOpsApi = {
  obter: (desde: number) => apiClient.get<LiveOpsSnapshot>('/api/liveops', { params: { desde } }),
};
