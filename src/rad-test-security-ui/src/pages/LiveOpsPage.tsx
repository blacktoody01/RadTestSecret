import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { Box, Typography, Tooltip } from '@mui/material';
import { execucaoApi, liveOpsApi, type LiveOpsEvento, type LiveOpsJob, type LiveOpsSnapshot } from '../api/apiClient';
import { kali } from '../theme/radTheme';

/**
 * Live Ops: o que está sendo executado, em qual alvo, agora. Terminal estilo Kali alimentado
 * por /api/liveops (polling de 1s com "desde" = último Seq recebido), mapa origem → alvos,
 * jobs em execução, achados e tráfego.
 */

const MAX_LINHAS = 600;
const JANELA_MAPA_MS = 120_000;

const corTipo: Record<string, string> = {
  Check: kali.cyan, Dast: kali.magenta, Carga: kali.blue, Validacao: kali.green, SqliLab: kali.yellow,
  Arquivos: '#7EE787', Varredura: kali.orange, Recon: '#79C0FF', Exploracao: kali.red,
};

const fnHora = (iso: string) => new Date(iso).toLocaleTimeString('pt-BR', { hour12: false });

const fnDuracao = (ms: number) => {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
};

// ---------- blocos visuais ----------

function Painel({ titulo, direita, children, destaque, sx }: {
  titulo: ReactNode; direita?: ReactNode; children: ReactNode; destaque?: boolean; sx?: object;
}) {
  return (
    <Box sx={{
      border: `1px solid ${kali.line}`, background: kali.panel, borderRadius: '4px',
      display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'hidden', ...sx,
    }}>
      <Box sx={{
        display: 'flex', alignItems: 'center', gap: 1, px: 1.5, py: 0.9,
        borderBottom: `1px solid ${kali.line}`,
        background: destaque
          ? 'linear-gradient(90deg, rgba(54,123,240,.35), rgba(54,123,240,.05))'
          : kali.panelHead,
        color: destaque ? '#fff' : '#9AA4B2', fontSize: 11, letterSpacing: '1px', textTransform: 'uppercase',
      }}>
        {titulo}
        {direita && <Box sx={{ ml: 'auto', textTransform: 'none', letterSpacing: 0 }}>{direita}</Box>}
      </Box>
      {children}
    </Box>
  );
}

const Marcador: Record<LiveOpsEvento['nivel'], { txt: string; cor: string }> = {
  cmd: { txt: '', cor: '#fff' },
  info: { txt: '[*]', cor: kali.cyan },
  ok: { txt: '[+]', cor: kali.green },
  warn: { txt: '[!]', cor: kali.yellow },
  erro: { txt: '[-]', cor: kali.red },
  achado: { txt: '[✘] ACHADO', cor: kali.red },
  http: { txt: '[>]', cor: '#4C78C8' },
};

/** Destaca o status HTTP no fim da linha ("→ 200 84ms"). */
function TextoLinha({ ev }: { ev: LiveOpsEvento }) {
  const m = /^(.*→ )(\d{3}|falha)( .*)?$/.exec(ev.texto);
  if (!m) return <span style={{ color: ev.nivel === 'achado' ? kali.red : kali.text }}>{ev.texto}</span>;
  const st = m[2] === 'falha' ? 0 : Number(m[2]);
  const cor = st === 0 || st >= 500 ? kali.red : st >= 400 ? kali.yellow : st >= 300 ? kali.cyan : kali.green;
  return <span style={{ color: kali.text }}>{m[1]}<span style={{ color: cor }}>{m[2]}</span><span style={{ color: kali.dim }}>{m[3]}</span></span>;
}

/** Cancela o job direto do painel. É o único lugar para Recon e Exploração, que não têm tela própria. */
function BotaoKill({ job }: { job: LiveOpsJob }) {
  const [estado, setEstado] = useState<'pronto' | 'parando' | 'falhou'>('pronto');
  const fnCancelar = async (e: MouseEvent) => {
    e.stopPropagation(); // a linha inteira filtra o alvo
    setEstado('parando');
    // No sucesso a linha some sozinha quando o job sai da lista.
    try { await execucaoApi.cancelar(job.tipo, job.runId!); }
    catch { setEstado('falhou'); }
  };
  if (job.runId == null) return null;
  return (
    <Box component="button" title={`Cancelar ${job.tipo} #${job.runId}`} disabled={estado === 'parando'} onClick={fnCancelar}
      sx={{ all: 'unset', cursor: 'pointer', color: kali.red, fontSize: 11, fontWeight: 700, '&:hover, &:focus-visible': { color: '#fff' }, '&:disabled': { color: kali.dim, cursor: 'default' } }}>
      {estado === 'parando' ? 'parando…' : estado === 'falhou' ? '✕ tentar de novo' : '✕ cancelar'}
    </Box>
  );
}

function LinhaTerminal({ ev }: { ev: LiveOpsEvento }) {
  if (ev.nivel === 'cmd') {
    return (
      <Box sx={{ mt: 0.8 }}>
        <div style={{ color: kali.blue }}>
          ┌──(<span style={{ color: kali.red, fontWeight: 700 }}>rad㉿kali</span>)-[
          <span style={{ color: '#fff', fontWeight: 700 }}>~/jobs/{ev.jobId ?? '-'}</span>]
          <span style={{ color: kali.dim }}> {fnHora(ev.emUtc)}</span>
        </div>
        <div style={{ color: kali.blue }}>└─$ <span style={{ color: '#fff' }}>{ev.texto}</span></div>
      </Box>
    );
  }
  const mk = Marcador[ev.nivel] ?? Marcador.info;
  return (
    <div style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
      <span style={{ color: kali.dim }}>[{fnHora(ev.emUtc)}]</span>{' '}
      <span style={{ color: mk.cor, fontWeight: ev.nivel === 'achado' ? 700 : 400 }}>{mk.txt}</span>{' '}
      {ev.alvo && <span style={{ color: '#3E6BA8' }}>{ev.alvo} </span>}
      <TextoLinha ev={ev} />
    </div>
  );
}

// ---------- mapa origem → alvos ----------

interface NoAlvo { host: string; tipos: string[]; estado: 'achado' | 'provando' | 'rodando' | 'limpo'; rodando: boolean }
const corEstado = { achado: kali.red, provando: kali.yellow, rodando: kali.cyan, limpo: kali.green };

function MapaAlvos({ nos, selecionado, onSelecionar, workers }: {
  nos: NoAlvo[]; selecionado: string | null; onSelecionar: (h: string | null) => void; workers: number;
}) {
  const W = 560, H = 420, cx = W / 2, cy = H / 2;
  const pos = nos.map((n, i) => {
    const ang = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(nos.length, 1) + (nos.length === 2 ? Math.PI / 4 : 0);
    const r = nos.length <= 4 ? 150 : i % 2 ? 120 : 175;
    return { n, x: cx + r * Math.cos(ang), y: cy + r * Math.sin(ang) * 0.92 };
  });
  return (
    <Box sx={{ flex: 1, position: 'relative', background: 'radial-gradient(circle at 50% 50%, #0B1A2E 0, #020304 70%)', minHeight: 0 }}>
      <style>{`
        @keyframes rad-pulso { 0% { r: 9; opacity: .8 } 100% { r: 26; opacity: 0 } }
        @keyframes rad-fluxo { to { stroke-dashoffset: -24 } }
        @keyframes rad-giro { to { transform: rotate(360deg) } }
      `}</style>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid meet" style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}>
        <defs>
          <pattern id="rad-grid" width="28" height="28" patternUnits="userSpaceOnUse"><path d="M28 0H0V28" fill="none" stroke="#10243C" strokeWidth=".6" /></pattern>
          <radialGradient id="rad-glow"><stop offset="0" stopColor={kali.blue} stopOpacity=".55" /><stop offset="1" stopColor={kali.blue} stopOpacity="0" /></radialGradient>
        </defs>
        <rect width={W} height={H} fill="url(#rad-grid)" onClick={() => onSelecionar(null)} />
        <circle cx={cx} cy={cy} r="175" fill="none" stroke="#14304F" strokeDasharray="2 5" />
        <circle cx={cx} cy={cy} r="110" fill="none" stroke="#14304F" strokeDasharray="2 5" />
        <g style={{ transformOrigin: `${cx}px ${cy}px`, animation: 'rad-giro 6s linear infinite' }}>
          <path d={`M${cx} ${cy} L${cx} ${cy - 175} A175 175 0 0 1 ${cx + 140} ${cy - 105} Z`} fill="url(#rad-glow)" opacity=".45" />
        </g>
        {pos.map(({ n, x, y }) => {
          const cor = corEstado[n.estado];
          const qx = (cx + x) / 2 + (y - cy) * 0.25, qy = (cy + y) / 2 - (x - cx) * 0.25;
          const ativo = !selecionado || selecionado === n.host;
          return (
            <g key={n.host} opacity={ativo ? 1 : 0.25} style={{ cursor: 'pointer' }} onClick={() => onSelecionar(selecionado === n.host ? null : n.host)}>
              <path d={`M${cx} ${cy} Q${qx} ${qy} ${x} ${y}`} fill="none" stroke={cor} strokeWidth="1.6"
                strokeDasharray={n.rodando ? '6 6' : undefined}
                style={n.rodando ? { animation: 'rad-fluxo .8s linear infinite' } : undefined} opacity={n.rodando ? 1 : 0.45} />
              {n.rodando && <circle cx={x} cy={y} r="9" fill="none" stroke={cor} style={{ animation: 'rad-pulso 1.6s ease-out infinite' }} />}
              <circle cx={x} cy={y} r="9" fill="#020304" stroke={cor} strokeWidth="2" />
              <text x={x} y={y - 16} fill={cor} fontSize="10" textAnchor="middle" fontFamily="Consolas">{n.host.length > 26 ? n.host.slice(0, 25) + '…' : n.host}</text>
              <text x={x} y={y + 24} fill={kali.dim} fontSize="9" textAnchor="middle" fontFamily="Consolas">{n.tipos.join(' · ')}</text>
            </g>
          );
        })}
        <circle cx={cx} cy={cy} r="40" fill="none" stroke={kali.blue} opacity=".35" />
        <circle cx={cx} cy={cy} r="27" fill="#0A1A30" stroke={kali.blue} strokeWidth="2" />
        <text x={cx} y={cy - 2} fill="#fff" fontSize="11" textAnchor="middle" fontFamily="Consolas" fontWeight="700">RAD</text>
        <text x={cx} y={cy + 11} fill={kali.blue} fontSize="8" textAnchor="middle" fontFamily="Consolas">{workers} em voo</text>
        {nos.length === 0 && (
          <text x={cx} y={cy + 80} fill={kali.dim} fontSize="11" textAnchor="middle" fontFamily="Consolas">nenhum alvo ativo nos últimos 2 min</text>
        )}
      </svg>
      <Box sx={{ position: 'absolute', left: 12, bottom: 8, color: kali.dim, fontSize: 11, display: 'flex', gap: 1.5 }}>
        {(['achado', 'provando', 'rodando', 'limpo'] as const).map(e => (
          <span key={e}><span style={{ display: 'inline-block', width: 8, height: 8, borderRadius: '50%', background: corEstado[e], marginRight: 6 }} />
            {{ achado: 'achado', provando: 'alerta', rodando: 'rodando', limpo: 'concluído' }[e]}</span>
        ))}
      </Box>
    </Box>
  );
}

function Stat({ k, v, cor }: { k: string; v: ReactNode; cor: string }) {
  return (
    <Typography component="span" sx={{ fontSize: 12, color: kali.dim, fontFamily: kali.mono }}>
      {k} <b style={{ color: cor }}>{v}</b>
    </Typography>
  );
}

// ---------- página ----------

export function LiveOpsPage() {
  const [linhas, setLinhas] = useState<LiveOpsEvento[]>([]);
  const [snap, setSnap] = useState<LiveOpsSnapshot | null>(null);
  const [conectado, setConectado] = useState(true);
  const [motivoOffline, setMotivoOffline] = useState<string | null>(null);
  const [selecionado, setSelecionado] = useState<string | null>(null);
  const [pausado, setPausado] = useState(false);
  const [agora, setAgora] = useState(() => Date.now());
  const ultimoSeq = useRef(0);
  const [offsetRelogio, setOffsetRelogio] = useState(0);
  const termRef = useRef<HTMLDivElement>(null);
  const grudado = useRef(true);

  // Polling: pede só o que é novo. Se a API reiniciou (Seq voltou), recomeça do zero.
  useEffect(() => {
    let vivo = true;
    let timer: number | undefined;
    const fnBuscar = async () => {
      try {
        const { data } = await liveOpsApi.obter(ultimoSeq.current);
        if (!vivo) return;
        if (data.ultimoSeq < ultimoSeq.current) { ultimoSeq.current = 0; setLinhas([]); }
        else if (data.eventos.length) {
          ultimoSeq.current = data.eventos[data.eventos.length - 1].seq;
          setLinhas(l => [...l, ...data.eventos].slice(-MAX_LINHAS));
        }
        setOffsetRelogio(new Date(data.agoraUtc).getTime() - Date.now());
        setSnap(data);
        setConectado(true);
        setMotivoOffline(null);
      } catch (e: unknown) {
        if (vivo) {
          setConectado(false);
          const st = (e as { response?: { status?: number } })?.response?.status;
          setMotivoOffline(st === 404
            ? "a API em execução é anterior ao Live Ops: reinicie a API para ver os jobs aqui"
            : st ? `API respondeu ${st}` : "API fora do ar");
        }
      } finally {
        if (vivo) timer = window.setTimeout(fnBuscar, 1000);
      }
    };
    fnBuscar();
    const relogio = window.setInterval(() => setAgora(Date.now()), 1000);
    return () => { vivo = false; window.clearTimeout(timer); window.clearInterval(relogio); };
  }, []);

  // Auto-scroll enquanto o usuário estiver no fim do terminal.
  useEffect(() => {
    const el = termRef.current;
    if (el && grudado.current && !pausado) el.scrollTop = el.scrollHeight;
  }, [linhas, pausado, selecionado]);

  const agoraServidor = agora + offsetRelogio;
  const todosJobs = snap?.jobs ?? []; // rodando primeiro, depois a fila
  const jobs = useMemo(() => snap?.jobs.filter(j => j.status !== 'Aguardando') ?? [], [snap]);

  const nos = useMemo<NoAlvo[]>(() => {
    const mapa = new Map<string, NoAlvo>();
    const corte = agoraServidor - JANELA_MAPA_MS;
    const peso = { limpo: 0, rodando: 1, provando: 2, achado: 3 };
    const fnNo = (host: string) => {
      if (!mapa.has(host)) mapa.set(host, { host, tipos: [], estado: 'limpo', rodando: false });
      return mapa.get(host)!;
    };
    for (const j of jobs) {
      const n = fnNo(j.host ?? j.alvoNome ?? `job ${j.id}`);
      n.rodando = true;
      if (!n.tipos.includes(j.tipo)) n.tipos.push(j.tipo);
      if (peso[n.estado] < peso.rodando) n.estado = 'rodando';
    }
    for (const ev of linhas) {
      if (!ev.alvo || new Date(ev.emUtc).getTime() < corte) continue;
      const n = fnNo(ev.alvo);
      if (ev.tipo && !n.tipos.includes(ev.tipo)) n.tipos.push(ev.tipo);
      const e = ev.nivel === 'achado' ? 'achado' : ev.nivel === 'warn' || ev.nivel === 'erro' ? 'provando' : null;
      if (e && peso[n.estado] < peso[e]) n.estado = e;
    }
    for (const n of mapa.values()) if (!n.rodando && n.estado === 'provando') n.estado = 'limpo';
    return [...mapa.values()].slice(0, 10);
  }, [jobs, linhas, agoraServidor]);

  const visiveis = selecionado ? linhas.filter(l => l.alvo === selecionado) : linhas;
  const trafego = snap?.trafego ?? [];
  const maxTraf = Math.max(5, ...trafego.map(t => t.ok + t.erro));
  const fnPontos = (sel: (t: { ok: number; erro: number }) => number) =>
    trafego.map((t, i) => `${(i / Math.max(trafego.length - 1, 1)) * 300},${86 - (sel(t) / maxTraf) * 78}`).join(' ');
  const sev = snap?.achados24h ?? {};

  return (
    <Box sx={{
      height: 'calc(100vh - 64px)', p: 1.25, display: 'grid', gap: 1.25,
      gridTemplateRows: '44px minmax(0, 1fr) 220px', background: kali.bg, fontFamily: kali.mono, fontSize: 12, color: kali.text,
      position: 'relative',
      '&:before': {
        content: '""', position: 'absolute', inset: 0, pointerEvents: 'none',
        background: 'repeating-linear-gradient(0deg, rgba(255,255,255,.012) 0 1px, transparent 1px 3px)',
      },
    }}>
      <style>{`@keyframes rad-blink { 50% { opacity: .25 } } @keyframes rad-cursor { 50% { opacity: 0 } } @keyframes rad-indet { 0% { left: -40% } 100% { left: 100% } }`}</style>

      {/* topo */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2.5, border: `1px solid ${kali.line}`, background: kali.panel, px: 1.75, borderRadius: '4px' }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, color: conectado ? kali.red : kali.dim, fontWeight: 700 }}>
          <Box sx={{ width: 9, height: 9, borderRadius: '50%', background: conectado ? kali.red : kali.dim, boxShadow: conectado ? `0 0 10px ${kali.red}` : 'none', animation: conectado ? 'rad-blink 1.2s infinite' : 'none' }} />
          {conectado ? 'LIVE' : 'OFFLINE'}
        </Box>
        <Typography sx={{ fontFamily: kali.mono, fontSize: 15, color: '#fff', letterSpacing: '3px', fontWeight: 600 }}>OPERAÇÕES EM EXECUÇÃO</Typography>
        <Stat k="jobs rodando" v={jobs.length} cor={kali.green} />
        <Stat k="na fila" v={snap?.fila ?? '–'} cor={kali.yellow} />
        <Stat k="req/s" v={(snap?.reqPorSegundo ?? 0).toFixed(1)} cor={kali.cyan} />
        <Stat k="proxy saída" v={snap?.proxy ? 'ligado' : 'desligado'} cor={snap?.proxy ? kali.green : kali.dim} />
        <Typography sx={{ ml: 'auto', fontFamily: kali.mono, fontSize: 12, color: kali.dim }}>
          {new Date(agoraServidor).toLocaleString('pt-BR', { hour12: false })}
          {snap && ` · uptime ${fnDuracao(agoraServidor - new Date(snap.iniciadoEmUtc).getTime())}`}
        </Typography>
      </Box>

      {/* meio: terminal + mapa */}
      <Box sx={{ display: 'grid', gridTemplateColumns: '1.35fr 1fr', gap: 1.25, minHeight: 0 }}>
        <Painel
          titulo={<>
            <Box sx={{ display: 'flex', gap: 0.75, mr: 0.75 }}>
              {['#FF5F56', '#FFBD2E', '#27C93F'].map(c => <Box key={c} sx={{ width: 10, height: 10, borderRadius: '50%', background: c }} />)}
            </Box>
            rad@kali: ~/live {selecionado && <span style={{ color: kali.cyan, textTransform: 'none' }}>&nbsp;— filtro: {selecionado}</span>}
          </>}
          direita={<Box sx={{ display: 'flex', gap: 1.5, alignItems: 'center' }}>
            <Box component="button" onClick={() => setPausado(p => !p)} sx={{ all: 'unset', cursor: 'pointer', color: pausado ? kali.yellow : kali.dim, fontSize: 11, '&:hover': { color: '#fff' } }}>
              {pausado ? '▶ retomar rolagem' : '❚❚ pausar rolagem'}
            </Box>
            <Box component="button" onClick={() => setLinhas([])} sx={{ all: 'unset', cursor: 'pointer', color: kali.dim, fontSize: 11, '&:hover': { color: '#fff' } }}>clear</Box>
            <span style={{ color: conectado ? kali.green : kali.red, fontSize: 11 }}>● {conectado ? 'conectado' : 'sem conexão'}</span>
          </Box>}
        >
          <Box ref={termRef}
            onScroll={e => { const el = e.currentTarget; grudado.current = el.scrollHeight - el.scrollTop - el.clientHeight < 30; }}
            sx={{ flex: 1, overflowY: 'auto', px: 1.75, py: 1, lineHeight: 1.55, background: '#020304', fontSize: 12.5 }}>
            {visiveis.length === 0 && (
              <Box sx={{ color: kali.dim }}>
                <div style={{ color: kali.blue }}>┌──(<span style={{ color: kali.red, fontWeight: 700 }}>rad㉿kali</span>)-[<span style={{ color: '#fff', fontWeight: 700 }}>~/live</span>]</div>
                <div style={{ color: kali.blue }}>└─$ <span style={{ color: '#fff' }}>tail -f /var/log/rad/jobs.log</span></div>
                {motivoOffline
                  ? <div style={{ color: kali.red }}>[-] sem conexão com o Live Ops: {motivoOffline}.</div>
                  : <div>[*] aguardando jobs… dispare uma checagem, DAST, SQLi, carga ou varredura e acompanhe aqui.</div>}
              </Box>
            )}
            {visiveis.map(ev => <LinhaTerminal key={ev.seq} ev={ev} />)}
            <div style={{ color: kali.blue, marginTop: 4 }}>└─$ <span style={{ display: 'inline-block', width: 8, height: 14, verticalAlign: 'middle', background: kali.green, boxShadow: `0 0 6px ${kali.green}`, animation: 'rad-cursor 1s steps(1) infinite' }} /></div>
          </Box>
        </Painel>

        <Painel titulo="mapa de alvos · origem → destino" direita={<span style={{ color: kali.green, fontSize: 11 }}>{nos.filter(n => n.rodando).length} conexões ativas</span>}>
          <MapaAlvos nos={nos} selecionado={selecionado} onSelecionar={setSelecionado} workers={jobs.length} />
        </Painel>
      </Box>

      {/* rodapé */}
      <Box sx={{ display: 'grid', gridTemplateColumns: '1.6fr 0.8fr 1fr 1.1fr', gap: 1.25, minHeight: 0 }}>
        <Painel destaque titulo="jobs em execução e na fila" direita={snap?.erroBanco && <span style={{ color: kali.red, fontSize: 11 }}>{snap.erroBanco}</span>}>
          <Box sx={{ overflowY: 'auto', flex: 1 }}>
            <Box component="table" sx={{ width: '100%', borderCollapse: 'collapse', '& td, & th': { px: 1.25, py: 0.6, borderBottom: '1px solid #121922', textAlign: 'left', whiteSpace: 'nowrap' }, '& th': { color: kali.dim, fontWeight: 400, fontSize: 11 } }}>
              <thead><tr><th>JOB</th><th>TIPO</th><th>ALVO</th><th>WORKER</th><th>TEMPO</th><th></th><th></th></tr></thead>
              <tbody>
                {todosJobs.length === 0 && <tr><td colSpan={7} style={{ color: kali.dim }}>nenhum job rodando</td></tr>}
                {todosJobs.map(j => {
                  const naFila = j.status === 'Aguardando';
                  const host = j.host ?? j.alvoNome ?? '-';
                  const cor = corTipo[j.tipo] ?? kali.cyan;
                  return (
                    <Box component="tr" key={j.id} onClick={() => setSelecionado(selecionado === host ? null : host)}
                      sx={{ cursor: 'pointer', background: selecionado === host ? 'rgba(54,123,240,.12)' : 'transparent', '&:hover': { background: 'rgba(54,123,240,.08)' } }}>
                      <td style={{ color: kali.cyan }}>#{j.id}</td>
                      <td style={{ color: cor }}>{j.tipo}</td>
                      <td><Tooltip title={`${j.alvoNome ?? ''}${j.ambiente ? ` · ${j.ambiente}` : ''}`}><span style={{ color: kali.yellow }}>{host}</span></Tooltip></td>
                      <td style={{ color: kali.dim }}>{(j.worker ?? '-').replace(/(Job)?Worker$/, '')}</td>
                      <td>{naFila ? <span style={{ color: kali.dim }}>na fila</span> : j.iniciadoEmUtc ? fnDuracao(agoraServidor - new Date(j.iniciadoEmUtc).getTime()) : '-'}{j.tentativas > 1 && <span style={{ color: kali.yellow }}> ↻{j.tentativas}</span>}</td>
                      <td style={{ width: 100 }}>
                        {!naFila && <Box sx={{ position: 'relative', height: 5, background: '#121922', borderRadius: 3, overflow: 'hidden', width: 90 }}>
                          <Box sx={{ position: 'absolute', top: 0, bottom: 0, width: '40%', background: cor, animation: 'rad-indet 1.4s linear infinite' }} />
                        </Box>}
                      </td>
                      {/* fixa à direita: em janela estreita a tabela rola e o cancelar não pode sumir */}
                      <td style={{ position: 'sticky', right: 0, background: kali.panel }}><BotaoKill job={j} /></td>
                    </Box>
                  );
                })}
              </tbody>
            </Box>
          </Box>
        </Painel>

        <Painel destaque titulo="achados · 24h">
          <Box sx={{ px: 1.5, py: 0.75, display: 'flex', flexDirection: 'column', gap: 0.6 }}>
            {([['Critical', 'CRÍTICA', kali.red], ['High', 'ALTA', kali.orange], ['Medium', 'MÉDIA', kali.yellow], ['Low', 'BAIXA', kali.cyan], ['Info', 'INFO', '#2A3442']] as const).map(([k, rot, cor]) => (
              <Box key={k} sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ background: cor, color: k === 'Info' ? kali.text : '#000', padding: '1px 7px', borderRadius: 3, fontSize: 10, fontWeight: 700 }}>{rot}</span>
                <span style={{ fontSize: 17, fontWeight: 700, color: k === 'Info' ? kali.dim : cor }}>{sev[k] ?? 0}</span>
              </Box>
            ))}
          </Box>
        </Painel>

        <Painel destaque titulo="requisições por alvo · 5 min">
          <Box sx={{ px: 1.5, py: 0.75, display: 'flex', flexDirection: 'column', gap: 0.9, overflowY: 'auto' }}>
            {(snap?.topHosts ?? []).length === 0 && <span style={{ color: kali.dim }}>sem tráfego de saída</span>}
            {(snap?.topHosts ?? []).map(h => {
              const max = snap!.topHosts[0].qtd;
              return (
                <Box key={h.host}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: kali.text, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '75%' }}>{h.host}</span>
                    <span style={{ color: kali.cyan }}>{h.qtd.toLocaleString('pt-BR')}</span>
                  </Box>
                  <Box sx={{ height: 4, background: '#121922', borderRadius: 2, mt: 0.4 }}>
                    <Box sx={{ height: '100%', width: `${(h.qtd / max) * 100}%`, background: kali.blue, borderRadius: 2 }} />
                  </Box>
                </Box>
              );
            })}
          </Box>
        </Painel>

        <Painel destaque titulo="tráfego · últimos 60s">
          <Box sx={{ px: 1.5, py: 1, display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
            <Box sx={{ fontSize: 26, fontWeight: 700, color: kali.green, lineHeight: 1 }}>
              {(snap?.reqPorSegundo ?? 0).toFixed(1)} <span style={{ fontSize: 12, color: kali.dim, fontWeight: 400 }}>req/s</span>
            </Box>
            <svg width="100%" style={{ flex: 1, minHeight: 0 }} viewBox="0 0 300 90" preserveAspectRatio="none">
              {[22, 44, 66].map(y => <line key={y} x1="0" x2="300" y1={y} y2={y} stroke="#121922" />)}
              <polyline fill="none" stroke={kali.green} strokeWidth="1.5" points={fnPontos(t => t.ok)} vectorEffect="non-scaling-stroke" />
              <polyline fill="none" stroke={kali.red} strokeWidth="1" points={fnPontos(t => t.erro)} vectorEffect="non-scaling-stroke" />
            </svg>
            <Box sx={{ color: kali.dim, fontSize: 11 }}>— 2xx/3xx &nbsp; <span style={{ color: kali.red }}>— 4xx/5xx/falha</span></Box>
          </Box>
        </Painel>
      </Box>
    </Box>
  );
}
