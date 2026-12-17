import { useEffect, useState } from 'react';

/**
 * Mantém a run do módulo ao trocar de tela.
 * O worker no servidor já continua; isto só reconecta o acompanhamento.
 */
export function useRunAtivo(
  aChave: string,
  aAlvoId: number | null,
  aHistorico?: Array<{ id: number; status: string }>,
) {
  const storageKey = `rts_run_${aChave}_${aAlvoId ?? 'x'}`;

  const [runAtivo, setRunAtivoState] = useState<number | null>(() => {
    const raw = sessionStorage.getItem(storageKey);
    const n = raw ? Number(raw) : NaN;
    return Number.isFinite(n) && n > 0 ? n : null;
  });

  useEffect(() => {
    if (!aHistorico?.length) return;
    const emAndamento = aHistorico.find(
      (r) => r.status === 'Rodando' || r.status === 'Aguardando',
    );
    if (emAndamento) {
      setRunAtivoState(emAndamento.id);
      sessionStorage.setItem(storageKey, String(emAndamento.id));
    }
  }, [aHistorico, storageKey]);

  const setRunAtivo = (id: number | null) => {
    setRunAtivoState(id);
    if (id != null && id > 0) sessionStorage.setItem(storageKey, String(id));
    else sessionStorage.removeItem(storageKey);
  };

  return [runAtivo, setRunAtivo] as const;
}
