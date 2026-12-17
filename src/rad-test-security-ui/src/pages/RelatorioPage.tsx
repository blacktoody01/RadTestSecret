import { useNavigate, useParams } from 'react-router-dom';
import {
  Box, Button, Card, CardContent, Typography, Alert, Stack, Grid,
  Table, TableHead, TableRow, TableCell, TableBody, Chip, Divider, Accordion,
  AccordionSummary, AccordionDetails,
} from '@mui/material';
import {
  ArrowBack as BackIcon, Print as PrintIcon, ExpandMore as ExpandIcon,
  Description as ReportIcon, ContentCopy as CopyIcon, Download as DownloadIcon,
} from '@mui/icons-material';
import { useQuery } from '@tanstack/react-query';
import { checkagemApi, dastApi, cargaApi, validacaoApi, sqliLabApi, arquivosApi, varreduraApi } from '../api/apiClient';
import { StatusBubble } from '../components/shared/StatusBubble';
import { ScoreGauge } from '../components/shared/ScoreGauge';
import { EvidenciaBloco } from '../components/validacao/EvidenciaBloco';
import { CartaoFuzzing, ehFuzzing } from '../components/validacao/CartaoFuzzing';
import { TabelaResultadosSqli } from '../components/sqli/TabelaResultadosSqli';
import { naoTestou } from '../components/sqli/naoTestou';
import { fnImpactoControle } from '../data/impactoControles';

function fnFmt(dt?: string) {
  return dt ? new Date(dt).toLocaleString('pt-BR') : '—';
}

function fnMontarAta(tipo: string, d: any): string {
  if (tipo === 'Varredura') return fnMontarAtaVarredura(d);
  const linhas = [
    'ATA DE PROVA — RadTestSecurity (RADINFO)',
    `Tipo: ${tipo} #${d.id}`,
    `Alvo: ${d.alvoNome ?? '—'}`,
    `Quando: ${fnFmt(d.iniciadoEm)} → ${fnFmt(d.concluidoEm)}`,
    `Status da run: ${d.status}`,
    '',
    'Esta ata contém o que a plataforma coletou de fato (status HTTP, header, corpo).',
    'O time reproduz no browser (F12 → Network) ou no Postman, SEM token, SEM injeção SQL.',
    '',
    ...fnCorpoAta(tipo, d),
  ];
  linhas.push('— Fim da ata. Gerada pelo RadTestSecurity. Não contém payload de injeção. —');
  return linhas.join('\n');
}

const etapaNome: Record<string, string> = {
  Arquivos: 'Arquivos sensíveis', Checkagem: 'Checagem defensiva', Validacao: 'Validação inteligente',
  SqliLab: 'SQLi Lab (leitura)', Dast: 'Ataque DAST (ZAP)', Carga: 'Carga (Fumaça)',
};
const vereditoTexto: Record<string, string> = {
  Reprovado: 'REPROVADO', Ressalvas: 'APROVADO COM RESSALVAS', Aprovado: 'APROVADO',
};
const sevPeso: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const sevLabel: Record<string, string> = { Critical: 'Crítico', High: 'Alto', Medium: 'Médio', Low: 'Baixo', Info: 'Info' };
const sevCor: Record<string, string> = { Critical: '#7B1FA2', High: '#C62828', Medium: '#E65100', Low: '#0277BD', Info: '#4A5568' };
const nivelCor: Record<string, string> = { Bloqueia: '#C62828', Ressalva: '#E65100', Aceito: '#4A5568' };

// Tipo da etapa na varredura → tipo usado aqui no relatório
const tipoRelatorio = (t: string) => (t === 'SqliLab' ? 'Sqlilab' : t);

function fnDuracao(ini?: string, fim?: string) {
  if (!ini || !fim) return '—';
  const s = Math.max(0, Math.round((new Date(fim).getTime() - new Date(ini).getTime()) / 1000));
  const m = Math.floor(s / 60);
  return m > 0 ? `${m} min ${s % 60}s` : `${s}s`;
}

function fnMontarAtaVarredura(v: any): string {
  const p = v.politica;
  const motivos: any[] = v.motivos ?? [];
  const linhas: string[] = [
    'RELATÓRIO DE VARREDURA PRÉ-PRODUÇÃO — RadTestSecurity (RADINFO)',
    '='.repeat(64),
    `Varredura: #${v.id}`,
    `Alvo: ${v.alvoNome ?? '—'}`,
    `Versão: ${v.versao ?? '—'}`,
    `Origem: ${v.origem ?? '—'}`,
    `Quando: ${fnFmt(v.iniciadoEm)} → ${fnFmt(v.concluidoEm)} (${fnDuracao(v.iniciadoEm, v.concluidoEm)})`,
    `Status: ${v.status}`,
    '',
    `VEREDITO: ${vereditoTexto[v.veredito] ?? v.veredito ?? '—'}`,
    `${v.bloqueios} bloqueio(s) · ${v.ressalvas} ressalva(s) · ${v.aceitos} aceito(s)`,
    '',
  ];
  if (v.resumoNarrativa) linhas.push(v.resumoNarrativa, '');

  if (p) {
    linhas.push(
      `POLÍTICA APLICADA · ${p.nome}`,
      `- Score mínimo da checagem: ${p.scoreMinimoCheckagem}`,
      `- Achado Alto reprova (fora do DAST): ${p.altoBloqueia ? 'sim' : 'não'}`,
      `- Máx. alertas High no DAST: ${p.maxDastHigh}`,
      `- Máx. taxa de erro na carga: ${p.maxTaxaErroCarga}%`,
      `- Máx. p95: ${p.maxP95Ms} ms`,
      `- Etapa que não rodou reprova: ${p.etapaFalhaBloqueia ? 'sim' : 'não'}`,
      '',
    );
  }

  linhas.push('ETAPAS');
  (v.etapas ?? []).forEach((e: any) => {
    linhas.push(`${e.ordem}. ${etapaNome[e.tipo] ?? e.tipo} [${e.status}] · ${e.bloqueios} bloq. · ${e.ressalvas} ress.${e.runId ? ` · run #${e.runId}` : ''}`);
    if (e.resumo) linhas.push(`   ${e.resumo}`);
  });
  linhas.push('');

  (['Bloqueia', 'Ressalva', 'Aceito'] as const).forEach((nivel) => {
    const lista = motivos.filter(m => m.nivel === nivel);
    if (!lista.length) return;
    linhas.push(`${nivel === 'Bloqueia' ? 'BLOQUEIOS' : nivel === 'Ressalva' ? 'RESSALVAS' : 'RISCOS ACEITOS'} (${lista.length})`);
    lista.forEach((m, i) => {
      linhas.push(`${i + 1}. [${etapaNome[m.etapa] ?? m.etapa}] ${m.titulo} · ${sevLabel[m.severidade] ?? m.severidade}${m.novo ? ' · NOVO' : ''}`);
      if (m.justificativa) linhas.push(`   Aceito: ${m.justificativa}`);
    });
    linhas.push('');
  });

  (v.etapas ?? []).forEach((e: any) => {
    const det = v.detalhes?.[e.tipo];
    if (!det) return;
    linhas.push('-'.repeat(64), `ETAPA ${e.ordem} · ${etapaNome[e.tipo] ?? e.tipo} (run #${det.id})`, '-'.repeat(64));
    linhas.push(...fnCorpoAta(tipoRelatorio(e.tipo), det));
  });

  linhas.push('— Fim do relatório. Gerado pelo RadTestSecurity. Não contém payload de injeção. —');
  return linhas.join('\n');
}

function fnCorpoAta(tipo: string, d: any): string[] {
  const linhas: string[] = [];

  if (tipo === 'Arquivos') {
    linhas.push(
      `Verificados: ${d.totalVerificados ?? 0} | Críticos: ${d.criticos ?? 0} | Altos: ${d.altos ?? 0} | ` +
      `Médios: ${d.medios ?? 0} | Baixos: ${d.baixos ?? 0}`,
      '',
    );
    const achados = [...(d.achados ?? [])].sort((a: any, b: any) => (sevPeso[a.severidade] ?? 5) - (sevPeso[b.severidade] ?? 5));
    if (achados.length === 0) linhas.push('Nenhum arquivo sensível encontrado.', '');
    achados.forEach((a: any, i: number) => {
      linhas.push(
        `${i + 1}. [${sevLabel[a.severidade] ?? a.severidade}] ${a.regraCodigo} · ${a.titulo} (${a.frente})`,
        `   Local: ${a.local}`,
        ...(a.evidencia ? [`   Evidência: ${a.evidencia}`] : []),
        ...(a.porQue ? [`   Por quê: ${a.porQue}`] : []),
        ...(a.comoCorrigir ? [`   Como corrigir: ${a.comoCorrigir}`] : []),
        '',
      );
    });
  }

  if (tipo === 'Carga') {
    linhas.push(
      `Perfil: ${d.perfil ?? '—'} | ${d.vusMaximo ?? '—'} VUs · ${d.duracaoSegundos ?? '—'}s`,
      `Requests: ${d.totalRequests ?? '—'} | RPS médio: ${d.rpsMedio ?? '—'} | Erro: ${d.taxaErro ?? '—'}%`,
      `Latência p50/p95/p99: ${d.latenciaP50Ms ?? '—'} / ${d.latenciaP95Ms ?? '—'} / ${d.latenciaP99Ms ?? '—'} ms`,
      ...(d.abortado ? [`Abortada: ${d.motivoAbort ?? 'limiar de erro ultrapassado'}`] : []),
      '',
    );
  }

  if (tipo === 'Checkagem') {
    const falhas = (d.resultados ?? []).filter((r: any) => r.status === 'Falhou' || r.status === 'Aviso');
    linhas.push(`Score: ${d.scoreSeguranca ?? '—'}/100`, '');
    falhas.forEach((r: any, i: number) => {
      const imp = fnImpactoControle(r.controleCodigo, d.alvoNome);
      linhas.push(
        `${i + 1}. ${r.controleCodigo} · ${r.nomeControle} (${r.status})`,
        `   Visto: ${r.detalhe ?? '—'}`,
        `   Evidência: ${r.evidencia ?? '—'}`,
        `   Na aplicação: ${imp.naAplicacao}`,
        `   Reproduzir: abra a URL base do alvo (F12 → Network → a primeira resposta).`,
        `   Confira se o header/comportamento acima aparece. Se não aparecer, a falha está confirmada.`,
        '',
      );
    });
  }

  if (tipo === 'Validacao') {
    linhas.push(d.resumoNarrativa ?? '', '');
    (d.resultados ?? []).filter((r: any) => r.conseguiu && !ehFuzzing(r)).forEach((r: any, i: number) => {
      linhas.push(
        `${i + 1}. ${r.tipoProva} · ${r.metodo} ${r.rota} → HTTP ${r.statusHttp ?? '—'}`,
        `   ${r.detalhe ?? ''}`,
        `   O que foi lido:`,
        ...String(r.evidencia ?? '(vazio)').split('\n').map((l: string) => `     ${l}`),
        `   Como corrigir: ${r.recomendacao ?? '—'}`,
        `   Reproduzir: Postman ${r.metodo} <UrlBase>${r.rota} SEM header Authorization.`,
        `   Se o HTTP for o mesmo, a falha está confirmada.`,
        '',
      );
    });
    if (!(d.resultados ?? []).some((r: any) => r.conseguiu && r.tipoProva !== 'IndicadorDast' && !ehFuzzing(r))) {
      linhas.push('Nenhuma conquista ofensiva: a API recusou leitura/escrita sem JWT neste recorte.', '');
    }

    const resumoFuzz = (d.resultados ?? []).find((r: any) => r.tipoProva === 'FuzzingResumo');
    const falhasFuzz = (d.resultados ?? []).filter((r: any) => r.tipoProva === 'Fuzzing' && r.conseguiu);
    if (resumoFuzz || falhasFuzz.length) {
      linhas.push('FUZZING PELO CONTRATO OPENAPI', resumoFuzz?.detalhe ?? '', '');
      falhasFuzz.forEach((r: any, i: number) => {
        linhas.push(
          `${i + 1}. [${r.impacto}] ${r.metodo} ${r.rota}`,
          `   ${r.detalhe ?? ''}`,
          ...String(r.evidencia ?? '').split('\n').map((l: string) => `     ${l}`),
          `   Como corrigir: ${r.recomendacao ?? '—'}`,
          '',
        );
      });
    }
  }

  if (tipo === 'Dast') {
    (d.alertas ?? []).forEach((a: any, i: number) => {
      linhas.push(
        `${i + 1}. [${a.severidade}] ${a.nome} · ${a.url}`,
        `   Evidência ZAP: ${a.evidencia ?? '—'}`,
        `   CWE: ${a.cweId ?? '—'}`,
        ...(a.solucao ? [`   Como corrigir: ${a.solucao}`] : []),
        '',
      );
    });
  }

  if (tipo === 'Sqlilab') {
    linhas.push(
      `Modo: ${d.modo} | Tentativas: ${d.totalTentativas ?? 0} | Vulneráveis: ${d.vulneraveis ?? 0} | ` +
      `Seguros: ${d.seguros ?? 0} | Não testado: ${d.erros ?? 0}`,
      '',
    );
    const vulns = (d.resultados ?? []).filter((r: any) => r.conseguiu);
    if (vulns.length === 0) {
      linhas.push('Nenhuma vulnerabilidade de SQL Injection nas tentativas que chegaram à aplicação.', '');
    } else {
      vulns.forEach((r: any, i: number) => {
        linhas.push(
          `${i + 1}. [${r.impacto}] ${r.categoria} · ${r.metodo} ${r.rota}`,
          `   Parâmetro: ${r.parametro ?? '—'}`,
          `   ${r.detalhe ?? ''}`,
          `   Como corrigir: ${r.recomendacao ?? '—'}`,
          '',
        );
      });
    }
  }

  return linhas;
}

async function fnCopiarAta(texto: string) {
  await navigator.clipboard.writeText(texto);
}

function fnBaixarAta(texto: string, nome: string) {
  const blob = new Blob([texto], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = nome;
  a.click();
  URL.revokeObjectURL(url);
}

function ImpactoBrecha({ codigo, alvoNome }: { codigo: string; alvoNome?: string }) {
  const i = fnImpactoControle(codigo, alvoNome);
  return (
    <Stack spacing={1} sx={{ mt: 1.5 }}>
      <Alert severity="error" sx={{ borderRadius: 2 }}>
        <strong>O que isso causa na aplicação. </strong>{i.naAplicacao}
      </Alert>
      <Alert severity="warning" sx={{ borderRadius: 2 }}>
        <strong>O que um atacante ganha. </strong>{i.risco}
      </Alert>
      <Alert severity="info" sx={{ borderRadius: 2 }}>
        <strong>Efeito no desempenho. </strong>{i.desempenho}
      </Alert>
    </Stack>
  );
}

function fnExplicarStatus(status: string) {
  switch (status) {
    case 'Passou': return 'O controle estava em conformidade com o padrão RAD.';
    case 'Falhou': return 'Brecha confirmada: o alvo não atendeu o controle. Corrigir antes de promover o ambiente.';
    case 'Aviso': return 'Não é falha crítica, mas há risco residual. Revisar a recomendação.';
    case 'Pulado': return 'Não conta no score: o controle não se aplica, é aceitável neste ambiente (ex.: HTTP em Dev) ou precisa de verificação manual.';
    default: return status;
  }
}

export function RelatorioPage() {
  const { tipo = '', id = '' } = useParams();
  const runId = Number(id);
  const navigate = useNavigate();
  const tipoNorm = tipo.charAt(0).toUpperCase() + tipo.slice(1).toLowerCase();

  const { data, isLoading, isError } = useQuery({
    queryKey: ['relatorio', tipoNorm, runId],
    queryFn: async () => {
      if (tipoNorm === 'Checkagem') return { tipo: 'Checkagem', detalhe: (await checkagemApi.buscar(runId)).data };
      if (tipoNorm === 'Dast') return { tipo: 'Dast', detalhe: (await dastApi.buscar(runId)).data };
      if (tipoNorm === 'Carga') return { tipo: 'Carga', detalhe: (await cargaApi.buscar(runId)).data };
      if (tipoNorm === 'Validacao') return { tipo: 'Validacao', detalhe: (await validacaoApi.buscar(runId)).data };
      if (tipoNorm === 'Sqlilab') return { tipo: 'Sqlilab', detalhe: (await sqliLabApi.buscar(runId)).data };
      if (tipoNorm === 'Arquivos') return { tipo: 'Arquivos', detalhe: (await arquivosApi.buscar(runId)).data };
      if (tipoNorm === 'Varredura') return { tipo: 'Varredura', detalhe: await fnCarregarVarredura(runId) };
      throw new Error('Tipo inválido');
    },
    enabled: Number.isFinite(runId) && runId > 0,
  });

  const d = data?.detalhe;
  const ata = d ? fnMontarAta(data!.tipo, d) : '';
  const ehVarredura = tipoNorm === 'Varredura';

  return (
    <Box sx={{ p: 3, maxWidth: 1100 }}>
      <Stack direction="row" spacing={1} sx={{ mb: 2, '@media print': { display: 'none' } }}>
        <Button startIcon={<BackIcon />} variant="outlined" onClick={() => navigate(ehVarredura ? '/varredura' : '/historico')}>
          {ehVarredura ? 'Voltar à varredura' : 'Voltar ao histórico'}
        </Button>
        <Button startIcon={<PrintIcon />} variant="contained" onClick={() => window.print()}>
          Imprimir / PDF
        </Button>
        {d && (
          <>
            <Button startIcon={<CopyIcon />} variant="outlined" onClick={() => fnCopiarAta(ata)}>
              {ehVarredura ? 'Copiar relatório (texto)' : 'Copiar ata para o time'}
            </Button>
            <Button startIcon={<DownloadIcon />} variant="outlined"
              onClick={() => fnBaixarAta(ata, ehVarredura
                ? `relatorio-varredura-${runId}${d.versao ? `-v${String(d.versao).replace(/[^\w.-]/g, '_')}` : ''}.txt`
                : `ata-prova-${tipoNorm}-${runId}.txt`)}>
              {ehVarredura ? 'Baixar relatório (.txt)' : 'Baixar ata'}
            </Button>
          </>
        )}
      </Stack>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1 }}>
        <ReportIcon color="primary" />
        <Typography variant="h5" sx={{ fontWeight: 700 }}>
          {ehVarredura ? `Relatório detalhado · Varredura pré-produção #${runId}` : `Relatório completo · ${tipoNorm} #${runId}`}
        </Typography>
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
        {ehVarredura
          ? 'Veredito, por que ele foi dado, a política aplicada e o resultado completo de cada etapa, com evidências e como corrigir.'
          : 'Tudo o que foi executado, o que passou, o que foi violado e como corrigir.'}
      </Typography>

      {isLoading && <Alert severity="info">Carregando relatório…</Alert>}
      {isError && <Alert severity="error">Não foi possível carregar este relatório.</Alert>}

      {data?.tipo === 'Checkagem' && d && <RelatorioCheckagem d={d} />}
      {data?.tipo === 'Dast' && d && <RelatorioDast d={d} />}
      {data?.tipo === 'Carga' && d && <RelatorioCarga d={d} />}
      {data?.tipo === 'Validacao' && d && <RelatorioValidacao d={d} />}
      {data?.tipo === 'Sqlilab' && d && <RelatorioSqliLab d={d} />}
      {data?.tipo === 'Arquivos' && d && <RelatorioArquivos d={d} />}
      {data?.tipo === 'Varredura' && d && <RelatorioVarredura v={d} />}
    </Box>
  );
}

// ─── Varredura pré-produção (consolida todas as etapas) ──────────

const buscarEtapa: Record<string, (id: number) => Promise<{ data: any }>> = {
  Arquivos: arquivosApi.buscar,
  Checkagem: checkagemApi.buscar,
  Validacao: validacaoApi.buscar,
  SqliLab: sqliLabApi.buscar,
  Dast: dastApi.buscar,
  Carga: cargaApi.buscar,
};

async function fnCarregarVarredura(id: number) {
  const v = (await varreduraApi.buscar(id)).data;
  const etapas: any[] = (v.etapas ?? []).filter((e: any) => e.runId && buscarEtapa[e.tipo]);
  const res = await Promise.allSettled(etapas.map(e => buscarEtapa[e.tipo](e.runId)));
  const detalhes: Record<string, any> = {};
  const falhas: string[] = [];
  res.forEach((r, i) => {
    if (r.status === 'fulfilled') detalhes[etapas[i].tipo] = r.value.data;
    else falhas.push(etapas[i].tipo);
  });
  return { ...v, detalhes, falhas };
}

function RelatorioVarredura({ v }: { v: any }) {
  const motivos: any[] = [...(v.motivos ?? [])].sort((a, b) =>
    ['Bloqueia', 'Ressalva', 'Aceito'].indexOf(a.nivel) - ['Bloqueia', 'Ressalva', 'Aceito'].indexOf(b.nivel)
    || (sevPeso[a.severidade] ?? 5) - (sevPeso[b.severidade] ?? 5));
  const p = v.politica;
  const cor = v.veredito === 'Reprovado' ? '#C62828' : v.veredito === 'Ressalvas' ? '#E65100' : '#0B8F6E';

  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Grid container spacing={2}>
            {[
              ['Alvo', v.alvoNome || '—'],
              ['Versão', v.versao ?? '—'],
              ['Origem', v.origem ?? '—'],
              ['Início', fnFmt(v.iniciadoEm)],
              ['Fim', fnFmt(v.concluidoEm)],
              ['Duração', fnDuracao(v.iniciadoEm, v.concluidoEm)],
            ].map(([k, val]) => (
              <Grid size={{ xs: 6, md: 4 }} key={k}>
                <Typography variant="caption" color="text.secondary">{k}</Typography>
                <Typography sx={{ fontWeight: 600 }}>{val}</Typography>
              </Grid>
            ))}
          </Grid>
          <Box sx={{ mt: 1.5 }}><StatusBubble status={v.status} size="medium" /></Box>
        </CardContent>
      </Card>

      {v.veredito && (
        <Alert severity={v.veredito === 'Reprovado' ? 'error' : v.veredito === 'Ressalvas' ? 'warning' : 'success'} sx={{ mb: 2, borderRadius: 2 }}>
          <Typography variant="h6" sx={{ fontWeight: 800, color: cor }}>{vereditoTexto[v.veredito] ?? v.veredito}</Typography>
          <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{v.resumoNarrativa}</Typography>
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2 }}>
        {[
          ['Bloqueios', v.bloqueios, nivelCor.Bloqueia],
          ['Ressalvas', v.ressalvas, nivelCor.Ressalva],
          ['Riscos aceitos', v.aceitos, nivelCor.Aceito],
          ['Etapas', (v.etapas ?? []).length, '#0277BD'],
        ].map(([k, val, c]) => (
          <Grid size={{ xs: 6, md: 3 }} key={String(k)}>
            <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: `1px solid ${c}33` }}>
              <Typography variant="h4" sx={{ fontWeight: 800, color: c as string }}>{val ?? 0}</Typography>
              <Typography variant="caption">{k}</Typography>
            </Box>
          </Grid>
        ))}
      </Grid>

      {p && (
        <Card sx={{ mb: 2 }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Política aplicada · {p.nome}</Typography>
            <Typography variant="body2" sx={{ lineHeight: 1.8 }}>
              Reprova se: qualquer achado Crítico{p.altoBloqueia ? ', achado Alto' : ''}, score da checagem abaixo de {p.scoreMinimoCheckagem},
              mais de {p.maxDastHigh} alerta(s) High no DAST, erro de carga acima de {p.maxTaxaErroCarga}%
              {p.etapaFalhaBloqueia ? ', ou etapa que não rodou' : ''}.
              <br />Ressalva: achados Médios, p95 acima de {p.maxP95Ms} ms{p.etapaFalhaBloqueia ? '' : ', etapas que não rodaram'}.
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Esta é a política gravada no momento da varredura (não a atual).
            </Typography>
          </CardContent>
        </Card>
      )}

      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Etapas</Typography>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>#</TableCell><TableCell>Etapa</TableCell><TableCell>Status</TableCell>
                <TableCell>Resumo</TableCell><TableCell>Bloq.</TableCell><TableCell>Ress.</TableCell><TableCell>Run</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {(v.etapas ?? []).map((e: any) => (
                <TableRow key={e.ordem}>
                  <TableCell sx={{ fontWeight: 700 }}>{e.ordem}</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>{etapaNome[e.tipo] ?? e.tipo}</TableCell>
                  <TableCell><StatusBubble status={e.status} /></TableCell>
                  <TableCell><Typography variant="caption">{e.resumo ?? '—'}</Typography></TableCell>
                  <TableCell sx={{ color: e.bloqueios ? nivelCor.Bloqueia : undefined, fontWeight: 700 }}>{e.bloqueios}</TableCell>
                  <TableCell sx={{ color: e.ressalvas ? nivelCor.Ressalva : undefined, fontWeight: 700 }}>{e.ressalvas}</TableCell>
                  <TableCell>{e.runId ? `#${e.runId}` : '—'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {motivos.length > 0 && (
        <Card sx={{ mb: 2 }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>
              Por que esse veredito ({motivos.length} achado(s))
            </Typography>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Nível</TableCell><TableCell>Etapa</TableCell><TableCell>Achado</TableCell><TableCell>Severidade</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {motivos.map((m) => (
                  <TableRow key={`${m.etapa}|${m.chave}`}>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>
                      <Chip size="small" label={m.nivel} sx={{ fontWeight: 800, fontSize: 10, color: '#FFF', bgcolor: nivelCor[m.nivel] }} />
                      {m.novo && <Chip size="small" label="NOVO" sx={{ ml: 0.5, fontWeight: 800, fontSize: 10, color: '#7B1FA2' }} variant="outlined" />}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12 }}>{etapaNome[m.etapa] ?? m.etapa}</TableCell>
                    <TableCell sx={{ fontSize: 12, wordBreak: 'break-word' }}>
                      {m.titulo}
                      {m.justificativa && (
                        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>Aceito: {m.justificativa}</Typography>
                      )}
                    </TableCell>
                    <TableCell sx={{ fontSize: 12, fontWeight: 700, color: sevCor[m.severidade] }}>
                      {sevLabel[m.severidade] ?? m.severidade}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {(v.falhas ?? []).length > 0 && (
        <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
          Não foi possível carregar o detalhe de: {v.falhas.map((t: string) => etapaNome[t] ?? t).join(', ')}.
        </Alert>
      )}

      {(v.etapas ?? []).map((e: any) => {
        const det = v.detalhes?.[e.tipo];
        if (!det) return null;
        const t = tipoRelatorio(e.tipo);
        return (
          <Box key={e.ordem} sx={{ mt: 4, '@media print': { breakBefore: 'page' } }}>
            <Divider sx={{ mb: 2 }} />
            <Typography variant="h5" sx={{ fontWeight: 800, mb: 0.5 }}>
              Etapa {e.ordem} · {etapaNome[e.tipo] ?? e.tipo}
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              Run #{det.id} · {e.resumo ?? ''} · {e.bloqueios} bloqueio(s), {e.ressalvas} ressalva(s) na varredura
            </Typography>
            {t === 'Arquivos' && <RelatorioArquivos d={det} />}
            {t === 'Checkagem' && <RelatorioCheckagem d={det} />}
            {t === 'Validacao' && <RelatorioValidacao d={det} />}
            {t === 'Sqlilab' && <RelatorioSqliLab d={det} />}
            {t === 'Dast' && <RelatorioDast d={det} />}
            {t === 'Carga' && <RelatorioCarga d={det} />}
          </Box>
        );
      })}
    </>
  );
}

function RelatorioArquivos({ d }: { d: any }) {
  const achados: any[] = [...(d.achados ?? [])].sort((a, b) => (sevPeso[a.severidade] ?? 5) - (sevPeso[b.severidade] ?? 5));
  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography sx={{ fontWeight: 700 }}>{d.alvoNome}</Typography>
          <StatusBubble status={d.status} size="medium" />
          <Typography variant="body2" sx={{ mt: 1 }}>
            Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
          </Typography>
          <Typography variant="body2">
            Frentes: {[d.varrerSite && 'site', d.varrerCodigo && `código (${d.origemCodigo ?? '—'})`].filter(Boolean).join(' + ') || '—'}
          </Typography>
        </CardContent>
      </Card>

      {d.resumoNarrativa && (
        <Alert severity={d.criticos + d.altos > 0 ? 'error' : d.medios > 0 ? 'warning' : 'success'} sx={{ mb: 2, borderRadius: 2, whiteSpace: 'pre-wrap' }}>
          {d.resumoNarrativa}
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2 }}>
        {[
          ['Verificados', d.totalVerificados, '#455A64'],
          ['Críticos', d.criticos, sevCor.Critical],
          ['Altos', d.altos, sevCor.High],
          ['Médios', d.medios, sevCor.Medium],
          ['Baixos', d.baixos, sevCor.Low],
        ].map(([k, val, c]) => (
          <Grid size={{ xs: 6, md: 2.4 }} key={String(k)}>
            <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: `1px solid ${c}33` }}>
              <Typography variant="h5" sx={{ fontWeight: 800, color: c as string }}>{val ?? 0}</Typography>
              <Typography variant="caption">{k}</Typography>
            </Box>
          </Grid>
        ))}
      </Grid>

      {achados.length === 0 ? (
        <Alert severity="success" sx={{ borderRadius: 2 }}>Nenhum arquivo sensível encontrado.</Alert>
      ) : achados.map((a) => (
        <Card key={a.id} sx={{ mb: 1.5 }}>
          <CardContent>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 1 }}>
              <Chip size="small" label={sevLabel[a.severidade] ?? a.severidade} sx={{ fontWeight: 800, color: '#FFF', bgcolor: sevCor[a.severidade] }} />
              <Chip size="small" label={a.frente} />
              <Typography sx={{ fontWeight: 700 }}>{a.regraCodigo} · {a.titulo}</Typography>
            </Stack>
            <Typography variant="body2" sx={{ fontFamily: 'monospace', mb: 1, wordBreak: 'break-all' }}>{a.local}</Typography>
            {a.evidencia && <Typography variant="body2" sx={{ mb: 1 }}><strong>Evidência: </strong>{a.evidencia}</Typography>}
            {a.porQue && <Typography variant="body2" sx={{ mb: 1 }}><strong>Por quê: </strong>{a.porQue}</Typography>}
            {a.comoCorrigir && (
              <Alert severity="info" sx={{ borderRadius: 2 }}><strong>Como corrigir: </strong>{a.comoCorrigir}</Alert>
            )}
          </CardContent>
        </Card>
      ))}
    </>
  );
}

function RelatorioSqliLab({ d }: { d: any }) {
  const resultados: any[] = d.resultados ?? [];
  const vulneraveis = resultados.filter(r => r.conseguiu);
  // 404/401/429 e a página do front não contam como "seguro": são "não testado"
  const naoTestado = resultados.length > 0 && resultados.every(naoTestou);

  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography sx={{ fontWeight: 700 }}>{d.alvoNome} · modo {d.modo}</Typography>
          <StatusBubble status={d.status} size="medium" />
          <Typography variant="body2" sx={{ mt: 1 }}>
            Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
          </Typography>
        </CardContent>
      </Card>

      {d.resumoNarrativa && (
        <Alert severity={vulneraveis.length ? 'error' : naoTestado ? 'warning' : 'success'} sx={{ mb: 2, borderRadius: 2, whiteSpace: 'pre-wrap' }}>
          {d.resumoNarrativa}
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2 }}>
        {[
          ['Vulneráveis', d.vulneraveis, '#C62828'],
          ['Seguros', d.seguros, '#2E7D32'],
          ['Erro / não testado', d.erros, '#E65100'],
          ['Total tentativas', d.totalTentativas ?? resultados.length, '#455A64'],
        ].map(([k, v, cor]) => (
          <Grid size={{ xs: 6, md: 3 }} key={String(k)}>
            <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, border: `1px solid ${cor}33` }}>
              <Typography variant="h4" sx={{ fontWeight: 800, color: cor as string }}>{v ?? 0}</Typography>
              <Typography variant="caption">{k}</Typography>
            </Box>
          </Grid>
        ))}
      </Grid>

      <Card>
        <CardContent>
          <TabelaResultadosSqli resultados={resultados} />
        </CardContent>
      </Card>
    </>
  );
}

function RelatorioCheckagem({ d }: { d: any }) {
  const resultados: any[] = d.resultados ?? [];
  const passou = resultados.filter(r => r.status === 'Passou');
  const falhou = resultados.filter(r => r.status === 'Falhou');
  const aviso = resultados.filter(r => r.status === 'Aviso');
  const pulado = resultados.filter(r => r.status === 'Pulado');
  const categorias = [...new Set(resultados.map(r => r.categoria))];

  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Stack direction="row" spacing={3} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
            <ScoreGauge score={d.scoreSeguranca} tipo="seguranca" size={110} />
            <Box sx={{ flex: 1 }}>
              <Typography sx={{ fontWeight: 700 }}>{d.alvoNome}</Typography>
              <StatusBubble status={d.status} size="medium" />
              <Typography variant="body2" sx={{ mt: 1 }}>
                Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                Playbook: {d.playbookId ?? 'todos os 25 controles'}
              </Typography>
            </Box>
          </Stack>
        </CardContent>
      </Card>

      <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
        <strong>Prova para o time (sem injeção). </strong>
        Headers ausentes não se “inserem no banco” — a prova é a resposta HTTP.
        Peça ao colega: F12 → Network → abra a URL do alvo → na primeira resposta procure
        <code> X-Content-Type-Options</code>, <code> X-Frame-Options</code> e <code> Content-Security-Policy</code>.
        Se não estiverem lá, a falha está confirmada. Use também <strong>Copiar ata para o time</strong> no topo.
      </Alert>

      <Alert severity={falhou.length ? 'error' : aviso.length ? 'warning' : 'success'} sx={{ mb: 2, borderRadius: 2 }}>
        <strong>O que foi feito. </strong>
        A checagem defensiva leu o alvo sem enviar payload de ataque: HTTPS, certificado,
        headers (CSP, HSTS, X-Frame-Options…), health anônimo, JWT, métodos HTTP, path traversal,
        front e exposição de Swagger/appsettings.
        Resultado: <strong>{passou.length} passaram</strong>, <strong>{falhou.length} falharam</strong>,
        {' '}{aviso.length} avisos e {pulado.length} pulados.
        Score {d.scoreSeguranca ?? '—'}/100
        {d.scoreSeguranca != null && d.scoreSeguranca < 60
          ? ' — postura fraca, não promover este ambiente.'
          : d.scoreSeguranca != null && d.scoreSeguranca < 80
            ? ' — aceitável só com plano de correção.'
            : ' — dentro do padrão RAD.'}
      </Alert>

      {falhou.length > 0 && (
        <Card sx={{ mb: 2, border: '1px solid #C6282833' }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1, color: '#C62828' }}>
              Brechas confirmadas ({falhou.length})
            </Typography>
            {falhou.map((r) => (
              <Box key={r.id} sx={{ mb: 2, pb: 2, borderBottom: '1px solid', borderColor: 'divider' }}>
                <Typography sx={{ fontWeight: 700 }}>{r.controleCodigo} · {r.nomeControle}</Typography>
                <StatusBubble status={r.status} />
                <Typography variant="body2" sx={{ mt: 1 }}>{fnExplicarStatus(r.status)}</Typography>
                {r.detalhe && <Typography variant="body2"><strong>O que foi visto: </strong>{r.detalhe}</Typography>}
                {r.evidencia && (
                  <Typography variant="caption" sx={{ display: 'block', fontFamily: 'monospace', mt: 0.5 }}>
                    Evidência: {r.evidencia}
                  </Typography>
                )}
                <ImpactoBrecha codigo={r.controleCodigo} alvoNome={d.alvoNome} />
                {r.recomendacao && (
                  <Alert severity="info" sx={{ mt: 1, borderRadius: 2 }}>
                    <strong>Como corrigir: </strong>{r.recomendacao}
                  </Alert>
                )}
              </Box>
            ))}
          </CardContent>
        </Card>
      )}

      {aviso.length > 0 && (
        <Card sx={{ mb: 2 }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1, color: '#C47D00' }}>
              Avisos ({aviso.length})
            </Typography>
            {aviso.map((r) => (
              <Box key={r.id} sx={{ mb: 2 }}>
                <Typography sx={{ fontWeight: 700 }}>{r.controleCodigo} · {r.nomeControle}</Typography>
                <Typography variant="body2">{r.detalhe}</Typography>
                <ImpactoBrecha codigo={r.controleCodigo} alvoNome={d.alvoNome} />
                {r.recomendacao && <Typography variant="caption" color="text.secondary">{r.recomendacao}</Typography>}
              </Box>
            ))}
          </CardContent>
        </Card>
      )}

      {categorias.map((cat) => (
        <Accordion key={String(cat)} defaultExpanded={falhou.some(r => r.categoria === cat)}>
          <AccordionSummary expandIcon={<ExpandIcon />}>
            <Typography sx={{ fontWeight: 700 }}>{String(cat)}</Typography>
            <Chip size="small" sx={{ ml: 1 }}
              label={`${resultados.filter(r => r.categoria === cat && r.status === 'Passou').length}/${resultados.filter(r => r.categoria === cat).length} ok`} />
          </AccordionSummary>
          <AccordionDetails>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Código</TableCell>
                  <TableCell>Controle</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>O que aconteceu</TableCell>
                  <TableCell>Correção</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {resultados.filter(r => r.categoria === cat).map((r) => (
                  <TableRow key={r.id}>
                    <TableCell sx={{ fontFamily: 'monospace', fontWeight: 700 }}>{r.controleCodigo}</TableCell>
                    <TableCell>{r.nomeControle}</TableCell>
                    <TableCell><StatusBubble status={r.status} /></TableCell>
                    <TableCell>
                      <Typography variant="caption">{r.detalhe}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption">{r.recomendacao}</Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </AccordionDetails>
        </Accordion>
      ))}
    </>
  );
}

function RelatorioDast({ d }: { d: any }) {
  const alertas: any[] = [...(d.alertas ?? [])].sort((a, b) => {
    const o: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
    return (o[a.severidade] ?? 5) - (o[b.severidade] ?? 5);
  });
  const graves = alertas.filter(a => a.severidade === 'Critical' || a.severidade === 'High');

  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography sx={{ fontWeight: 700 }}>{d.alvoNome}</Typography>
          <StatusBubble status={d.status} size="medium" />
          <Typography variant="body2" sx={{ mt: 1 }}>
            Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
          </Typography>
          <Typography variant="body2">
            Vetores: {(d.vetores ?? []).join(', ') || '—'}
          </Typography>
        </CardContent>
      </Card>

      {d.status === 'Erro' && (
        <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>
          <strong>Esta run DAST não chegou a 100%. </strong>
          {d.relatorioUrl && !String(d.relatorioUrl).startsWith('http')
            ? d.relatorioUrl
            : 'O ZAP não iniciou (Java fora do PATH). Suba a API nova e rode o scan de novo.'}
        </Alert>
      )}

      <Alert severity={graves.length ? 'error' : alertas.length ? 'warning' : 'success'} sx={{ mb: 2, borderRadius: 2 }}>
        <strong>O que foi feito. </strong>
        Scan ativo OWASP ZAP contra o alvo, restrito às rotas com PermiteAtaque.
        Foram encontrados <strong>{d.totalAlertas ?? alertas.length}</strong> alertas
        ({d.alertasCritical ?? 0} Critical, {d.alertasHigh ?? 0} High, {d.alertasMedium ?? 0} Medium, {d.alertasLow ?? 0} Low).
        {graves.length
          ? ' As brechas Critical/High abaixo exigem correção antes de qualquer promoção.'
          : alertas.length
            ? ' Não há Critical/High; revise Medium/Low no backlog.'
            : ' Nenhuma brecha reportada pelo ZAP neste recorte.'}
      </Alert>

      {alertas.length === 0 && (
        <Alert severity="info">Nenhum alerta persistido nesta run.</Alert>
      )}

      {alertas.map((a) => (
        <Card key={a.id} sx={{ mb: 1.5 }}>
          <CardContent>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 1 }}>
              <StatusBubble status={a.severidade} />
              <Chip size="small" label={a.categoria} />
              <Typography sx={{ fontWeight: 700 }}>{a.nome}</Typography>
            </Stack>
            <Typography variant="body2" sx={{ fontFamily: 'monospace', mb: 1 }}>{a.url}</Typography>
            {a.parametro && <Chip size="small" label={`Parâmetro: ${a.parametro}`} sx={{ mb: 1 }} />}
            {a.evidencia && (
              <Typography variant="body2" sx={{ mb: 1 }}>
                <strong>Evidência da brecha: </strong>{a.evidencia}
              </Typography>
            )}
            {a.solucao && (
              <Alert severity="info" sx={{ borderRadius: 2 }}>
                <strong>Como corrigir: </strong>{a.solucao}
              </Alert>
            )}
            {a.cweId && (
              <Typography variant="caption" sx={{ display: 'block', mt: 1 }}>
                Referência CWE-{a.cweId}
                {a.referencia ? ` · ${a.referencia}` : ''}
              </Typography>
            )}
          </CardContent>
        </Card>
      ))}
    </>
  );
}

function RelatorioCarga({ d }: { d: any }) {
  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography sx={{ fontWeight: 700 }}>{d.alvoNome} · perfil {d.perfil}</Typography>
          <StatusBubble status={d.status} size="medium" />
          <Typography variant="body2" sx={{ mt: 1 }}>
            Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
          </Typography>
          <Typography variant="body2">
            {d.vusMaximo} VUs · {d.duracaoSegundos}s
          </Typography>
        </CardContent>
      </Card>

      <Alert severity={d.abortado ? 'warning' : 'info'} sx={{ mb: 2, borderRadius: 2 }}>
        <strong>O que foi feito. </strong>
        O NBomber disparou carga nas rotas GET com PermiteCarga (ou no health).
        {d.abortado
          ? ` A run foi abortada: ${d.motivoAbort ?? 'limiar de erro ultrapassado'}.`
          : ' A run concluiu dentro do limiar de erro configurado.'}
      </Alert>

      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Métricas</Typography>
          <Table size="small">
            <TableBody>
              {[
                ['Requests', d.totalRequests],
                ['RPS médio', d.rpsMedio],
                ['Taxa de erro', d.taxaErro != null ? `${d.taxaErro}%` : '—'],
                ['Latência p50', d.latenciaP50Ms != null ? `${d.latenciaP50Ms} ms` : '—'],
                ['Latência p95', d.latenciaP95Ms != null ? `${d.latenciaP95Ms} ms` : '—'],
                ['Latência p99', d.latenciaP99Ms != null ? `${d.latenciaP99Ms} ms` : '—'],
              ].map(([k, v]) => (
                <TableRow key={String(k)}>
                  <TableCell sx={{ fontWeight: 700 }}>{k}</TableCell>
                  <TableCell>{v ?? '—'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <Divider sx={{ my: 2 }} />
          <Typography variant="body2">
            p95 alto indica gargalo. Taxa de erro acima do limiar significa que o alvo não sustenta a carga —
            isso não é brecha de segurança, mas risco de disponibilidade.
          </Typography>
        </CardContent>
      </Card>

      {(d.amostras ?? []).length > 0 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Amostras por segundo</Typography>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>s</TableCell>
                  <TableCell>p50</TableCell>
                  <TableCell>p95</TableCell>
                  <TableCell>p99</TableCell>
                  <TableCell>RPS</TableCell>
                  <TableCell>Erro %</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {d.amostras.map((a: any) => (
                  <TableRow key={a.segundo}>
                    <TableCell>{a.segundo}</TableCell>
                    <TableCell>{a.p50Ms} ms</TableCell>
                    <TableCell>{a.p95Ms} ms</TableCell>
                    <TableCell>{a.p99Ms} ms</TableCell>
                    <TableCell>{a.rps}</TableCell>
                    <TableCell>{a.taxaErro}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </>
  );
}

function RelatorioValidacao({ d }: { d: any }) {
  const resultados: any[] = d.resultados ?? [];
  const conquistas = resultados.filter(r => r.conseguiu && r.tipoProva !== 'IndicadorDast' && !ehFuzzing(r));
  const indicadores = resultados.filter(r => r.tipoProva === 'IndicadorDast');

  return (
    <>
      <Card sx={{ mb: 2 }}>
        <CardContent>
          <Typography sx={{ fontWeight: 700 }}>{d.alvoNome}</Typography>
          <StatusBubble status={d.status} size="medium" />
          <Typography variant="body2" sx={{ mt: 1 }}>
            Início: {fnFmt(d.iniciadoEm)} · Fim: {fnFmt(d.concluidoEm)}
          </Typography>
        </CardContent>
      </Card>

      <Alert severity="warning" sx={{ mb: 2, borderRadius: 2 }}>
        <strong>Prova para o time. </strong>
        Cada conquista abaixo é um request real sem JWT. O colega reproduz no Postman:
        o mesmo método e rota, sem Authorization. Se o HTTP e o corpo baterem, a falha existe.
        Injeção SQL não faz parte desta prova.
      </Alert>

      {d.resumoNarrativa && (
        <Alert severity={conquistas.length ? 'error' : 'success'} sx={{ mb: 2, borderRadius: 2 }}>
          {d.resumoNarrativa}
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 2 }}>
        {[
          ['Leu sem JWT', d.conseguiuLer],
          ['Aceitou escrita', d.conseguiuGravar],
          ['Exposições', d.exposicoes],
          ['Indicadores DAST', d.indicadoresInjecao],
        ].map(([k, v]) => (
          <Grid size={{ xs: 6, md: 3 }} key={String(k)}>
            <Card>
              <CardContent>
                <Typography variant="h5" sx={{ fontWeight: 800 }}>{v ?? 0}</Typography>
                <Typography variant="caption">{k}</Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {conquistas.length > 0 && (
        <Card sx={{ mb: 2, border: '1px solid #C6282833' }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1, color: '#C62828' }}>
              O que conseguiu fazer
            </Typography>
            {conquistas.map((r) => (
              <Box key={r.id} sx={{ mb: 2, pb: 2, borderBottom: '1px solid', borderColor: 'divider' }}>
                <Typography sx={{ fontWeight: 700 }}>{r.metodo} {r.rota}</Typography>
                <Typography variant="body2">{r.detalhe}</Typography>
                {r.evidencia && (
                  <EvidenciaBloco texto={r.evidencia} />
                )}
                {r.recomendacao && (
                  <Alert severity="info" sx={{ mt: 1, borderRadius: 2 }}>
                    <strong>Como corrigir: </strong>{r.recomendacao}
                  </Alert>
                )}
              </Box>
            ))}
          </CardContent>
        </Card>
      )}

      <CartaoFuzzing resultados={resultados} />

      {indicadores.length > 0 && (
        <Card sx={{ mb: 2 }}>
          <CardContent>
            <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>
              Indicadores do DAST (não são prova de escrita no banco)
            </Typography>
            {indicadores.map((r) => (
              <Box key={r.id} sx={{ mb: 1.5 }}>
                <Typography sx={{ fontWeight: 700 }}>{r.rota}</Typography>
                <Typography variant="body2">{r.detalhe}</Typography>
                {r.recomendacao && <Typography variant="caption" color="text.secondary">{r.recomendacao}</Typography>}
              </Box>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent>
          <Typography variant="h6" sx={{ fontWeight: 700, mb: 1 }}>Todas as provas</Typography>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Tipo</TableCell>
                <TableCell>Rota</TableCell>
                <TableCell>HTTP</TableCell>
                <TableCell>Conseguiu</TableCell>
                <TableCell>Detalhe</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {resultados.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>{r.tipoProva}</TableCell>
                  <TableCell sx={{ fontFamily: 'monospace' }}>{r.metodo} {r.rota}</TableCell>
                  <TableCell>{r.statusHttp ?? '—'}</TableCell>
                  <TableCell>{r.conseguiu ? 'Sim' : 'Não'}</TableCell>
                  <TableCell><Typography variant="caption">{r.detalhe}</Typography></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </>
  );
}
