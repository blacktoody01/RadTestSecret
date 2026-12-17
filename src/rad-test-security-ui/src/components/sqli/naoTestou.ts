/**
 * Mesma regra do backend (SqliLabWorker.NaoTestou): a tentativa não chegou a uma consulta,
 * então não é "seguro". Vale para 401 (login), 404 (rota não casou), 429 (limite),
 * sem resposta, ou quando a resposta é a página do front (SPA).
 */
export interface ResultadoLab {
  conseguiu: boolean;
  statusHttp?: number | null;
  evidencia?: string | null;
}

export function ehPaginaFront(evidencia?: string | null, statusHttp?: number | null): boolean {
  if (statusHttp !== 200 || !evidencia) return false;
  const t = evidencia.trimStart().toLowerCase();
  return t.startsWith('<!doctype') || t.startsWith('<html');
}

export function naoTestou(r: ResultadoLab): boolean {
  return !r.conseguiu
    && (r.statusHttp == null || r.statusHttp === 401 || r.statusHttp === 404 || r.statusHttp === 429
      || ehPaginaFront(r.evidencia, r.statusHttp));
}
