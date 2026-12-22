import { alpha, useTheme } from '@mui/material';

/**
 * Cores de severidade/nível dos relatórios. As do tema claro são escuras demais para o preto do
 * tema Kali (vermelho #C62828 sobre #0D1117 quase não se lê), por isso cada tema tem a sua.
 */
const claro = {
  sev: { Critical: '#7B1FA2', High: '#C62828', Medium: '#B84500', Low: '#0277BD', Info: '#4A5568' } as Record<string, string>,
  nivel: { Bloqueia: '#C62828', Ressalva: '#B84500', Aceito: '#4A5568' } as Record<string, string>,
  erro: '#C62828', aviso: '#9A6200', ok: '#2E7D32', info: '#0277BD', neutro: '#455A64', roxo: '#7B1FA2',
};

const escuro: typeof claro = {
  sev: { Critical: '#DD8CFF', High: '#FF7381', Medium: '#FFB057', Low: '#5CC8F5', Info: '#A3AEBD' },
  nivel: { Bloqueia: '#FF7381', Ressalva: '#FFB057', Aceito: '#A3AEBD' },
  erro: '#FF7381', aviso: '#FFCC33', ok: '#4ADE80', info: '#5CC8F5', neutro: '#A3AEBD', roxo: '#DD8CFF',
};

export function useCoresRelatorio() {
  const modoEscuro = useTheme().palette.mode === 'dark';
  const cores = modoEscuro ? escuro : claro;
  return {
    ...cores,
    /** Etiqueta cheia no claro; translúcida com texto colorido no escuro. */
    etiqueta: (cor: string | undefined) => {
      const c = cor ?? cores.neutro;
      return modoEscuro
        ? { fontWeight: 800, color: c, bgcolor: alpha(c, 0.16), border: `1px solid ${alpha(c, 0.45)}` }
        : { fontWeight: 800, color: '#FFF', bgcolor: c };
    },
    borda: (cor: string) => `1px solid ${alpha(cor, modoEscuro ? 0.45 : 0.25)}`,
  };
}

/** Bloco de código/evidência: visível nos dois temas e sem corte na impressão. */
export const blocoEvidenciaSx = {
  m: 0, p: 1.5, borderRadius: 1, fontFamily: 'monospace', fontSize: 12,
  whiteSpace: 'pre-wrap', wordBreak: 'break-word', overflow: 'auto',
  color: 'text.primary', bgcolor: 'action.hover', border: '1px solid', borderColor: 'divider',
  '@media print': { maxHeight: 'none', overflow: 'visible' },
} as const;
