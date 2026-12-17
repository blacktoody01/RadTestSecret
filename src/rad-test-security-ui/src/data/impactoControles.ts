export interface ImpactoControle {
  naAplicacao: string;
  risco: string;
  desempenho: string;
}

function fnComAlvo(aTexto: string, aAlvoNome?: string): string {
  const nome = (aAlvoNome ?? '').trim() || 'esta aplicação';
  return aTexto.replaceAll('{alvo}', nome);
}

const catalogo: Record<string, ImpactoControle> = {
  'HTTP-01': {
    naAplicacao: 'Tráfego e tokens circulam em texto claro. Qualquer rede no caminho (Wi-Fi, proxy) pode ver login, JWT e dados de negócio de {alvo}.',
    risco: 'Um atacante na mesma rede consegue copiar a sessão e agir como o usuário — sem precisar quebrar senha.',
    desempenho: 'HTTP em si é um pouco mais rápido que HTTPS, mas o ganho é irrelevante. O custo real é incidente e retrabalho, não milissegundos.',
  },
  'HTTP-02': {
    naAplicacao: 'O navegador pode aceitar um certificado falso e falar com um servidor que se passa por {alvo}.',
    risco: 'Phishing no meio do caminho: o usuário vê a tela certa, mas os dados vão para outro destino.',
    desempenho: 'Certificado inválido não deixa a API mais lenta. O prejuízo é confiança e parada quando o browser bloqueia o acesso.',
  },
  'HTTP-03': {
    naAplicacao: 'Quem abre a URL em HTTP continua em HTTP. Parte dos usuários nunca sobe para o canal seguro.',
    risco: 'Facilita captura de cookie/token na primeira requisição (ssl-strip).',
    desempenho: 'Sem impacto de latência. O risco é sessão vazada, não p95.',
  },
  'HTTP-04': {
    naAplicacao: 'O browser pode “adivinhar” o tipo do arquivo (MIME sniffing). Um arquivo que a API serviu como texto pode ser tratado como script ou HTML.',
    risco: 'Se em algum upload ou resposta houver conteúdo malicioso, o browser executa no contexto de {alvo} — roubo de sessão e alteração do que o usuário vê na tela.',
    desempenho: 'O header nosniff não pesa (bytes). A brecha não deixa a API lenta hoje. O prejuízo de desempenho aparece se um script extra for executado no front: mais CPU no cliente, mais chamadas à API, possível saturação.',
  },
  'HTTP-05': {
    naAplicacao: 'A tela de {alvo} pode ser aberta dentro de um iframe em outro site. O usuário pensa que está no sistema RAD.',
    risco: 'Clickjacking: o atacante posiciona botões invisíveis por cima dos seus (salvar, aprovar, excluir). O usuário clica e autoriza uma ação que não quis.',
    desempenho: 'Não altera RPS nem latência do servidor. O dano é de negócio (lançamento indevido, exclusão) e de auditoria, não de p95.',
  },
  'HTTP-06': {
    naAplicacao: 'O browser pode enviar a URL completa (com token em query) para sites de terceiros no header Referer.',
    risco: 'Vazamento de identificadores de registro ou loja para analytics ou sites externos.',
    desempenho: 'Nenhum custo de performance. Só privacidade e vazamento de contexto.',
  },
  'HTTP-07': {
    naAplicacao: 'Sem Content-Security-Policy o browser aceita script de qualquer origem e inline. Um XSS pontual vira controle da tela inteira de {alvo}.',
    risco: 'Script de terceiros pode ler o que o usuário vê (lista na tela, JWT em memória), alterar valores na UI e disparar as mesmas APIs que o operador usaria.',
    desempenho: 'CSP quase não custa no servidor (mais um header). Sem CSP, scripts extras no front aumentam tempo de carga, memória do browser e tráfego para a API — o “desempenho” piora no cliente e pode gerar pico de requests falsos.',
  },
  'HTTP-08': {
    naAplicacao: 'O browser não memoriza que este host é só HTTPS. Na próxima visita pode cair em HTTP.',
    risco: 'Abre espaço para downgrade do canal nas visitas seguintes.',
    desempenho: 'HSTS é header estático. Zero impacto de RPS. Em produção, falta dele é risco de canal, não de carga.',
  },
  'HTTP-09': {
    naAplicacao: 'Headers Server / X-Powered-By revelam IIS, ASP.NET, versão. O atacante escolhe exploits conhecidos daquela stack.',
    risco: 'Reconhecimento mais rápido: menos tentativa, mais precisão contra {alvo}.',
    desempenho: 'Remover o header não muda latência. Manter só ajuda o atacante a ser mais eficiente, não a API.',
  },
  'HTTP-10': {
    naAplicacao: 'CORS aberto permite que outro site, no browser do usuário logado, chame a API como se fosse a tela oficial.',
    risco: 'Um site malicioso no mesmo browser pode listar ou alterar dados de {alvo} usando a sessão já aberta.',
    desempenho: 'CORS permissivo não deixa a API mais rápida. Pode aumentar chamadas cross-site e carga inesperada.',
  },
  'API-01': {
    naAplicacao: 'Health deve ser anônimo. Se exigir login, o monitor cai. Se devolver demais (config, versão, connection string), vaza o ambiente.',
    risco: 'Mapa da infra para o atacante; ou falso alarme operacional.',
    desempenho: 'Health pesado (consulta no banco) compete com a API de verdade e piora p95 no IIS.',
  },
  'API-02': {
    naAplicacao: 'Rota de negócio sem JWT é dado aberto. Qualquer um lista registros, cadastros ou relatórios de {alvo}.',
    risco: 'Leitura e, se o verbo permitir, alteração sem identidade. É a brecha que a Validação Inteligente prova.',
    desempenho: 'Sem autenticação o atacante consegue varrer a API sem limite de usuário — pico de RPS e pressão no SQL.',
  },
  'API-03': {
    naAplicacao: 'Token inválido aceito ou resposta ambígua. A porta de autenticação não fecha de verdade.',
    risco: 'Sessão forjada ou enumeração de usuários pelo código de erro.',
    desempenho: 'Validar JWT é barato. Aceitar token ruim custa incidente, não milissegundo.',
  },
  'API-04': {
    naAplicacao: 'Verbo errado (DELETE no health, etc.) não é recusado com 405. A superfície de métodos fica maior que o desenhado.',
    risco: 'O atacante experimenta POST/PUT/DELETE onde só deveria existir GET.',
    desempenho: 'Métodos extras processados no pipeline geram trabalho inútil no IIS/Kestrel.',
  },
  'API-05': {
    naAplicacao: 'Body inválido devolve stack trace. Aparecem namespace, SQL e caminho de arquivo.',
    risco: 'Mapa interno de {alvo} (controllers, tabelas, pastas) para montar o próximo ataque.',
    desempenho: 'Exceção não tratada é cara: aloca, loga, às vezes aborta o request e piora p99.',
  },
  'API-06': {
    naAplicacao: 'Sem rate limit, um script pode disparar milhares de requests de login ou listagem.',
    risco: 'Força bruta de senha ou saturação da API e do SQL.',
    desempenho: 'Esta é a brecha que mais dói em desempenho: CPU, pool de conexão e p95 sobem juntos até o limiar de abort da carga.',
  },
  'API-07': {
    naAplicacao: 'Caminho com “subir pasta” pode ler arquivo fora do site (config, logs).',
    risco: 'Leitura de appsettings, connection string, segredos.',
    desempenho: 'Poucas requests bastam. O dano é vazamento, não carga — mas um dump grande de arquivo pode saturar disco/rede.',
  },
  'FRT-01': {
    naAplicacao: 'Tela autenticada abre sem mandar ao login. O front assume que “ninguém vai achar a URL”.',
    risco: 'Quem conhece a rota vê dados em cache ou dispara a API se o back também falhar.',
    desempenho: 'Bundle extra carregado para quem não deveria. Pouco no servidor, ruído no cliente.',
  },
  'FRT-02': {
    naAplicacao: 'JWT no localStorage sobrevive a XSS. Qualquer script na página lê o token.',
    risco: 'Roubo de sessão duradouro, inclusive depois que o usuário fechou a aba.',
    desempenho: 'localStorage não pesa. O custo é sessão sequestrada e chamadas em nome do usuário.',
  },
  'FRT-03': {
    naAplicacao: 'Assets sem cache ou com cache eterno: ou o front fica lento, ou o usuário fica com JS velho (bug de segurança sem atualizar).',
    risco: 'Versão antiga do front com falha já corrigida continua no browser.',
    desempenho: 'Cache mal feito é o que mais o usuário sente: TTFB do estático, reload de JS a cada tela.',
  },
  'FRT-04': {
    naAplicacao: 'Login responde “usuário não existe” vs “senha errada”. Dá para montar a lista de e-mails válidos.',
    risco: 'Enumeração de contas do time para phishing dirigido.',
    desempenho: 'Nenhum. É vazamento de existência, não de CPU.',
  },
  'FRT-05': {
    naAplicacao: 'A raiz da API devolve JSON em vez do HTML do front. O operador não acha a tela; o atacante acha o contrato.',
    risco: 'Descoberta de endpoints e campos sem abrir o Swagger.',
    desempenho: 'Irrelevante. É organização de superfície, não latência.',
  },
  'CFG-01': {
    naAplicacao: 'Pool IIS compartilhado ou 32-bit: um site vizinho ou um recycle derruba {alvo}.',
    risco: 'Menos isolamento: falha ou carga em outro app afeta o seu.',
    desempenho: 'Pool compartilhado é a causa clássica de p95 alto e recycle no horário comercial.',
  },
  'CFG-02': {
    naAplicacao: 'appsettings.json na URL entrega connection string, chaves JWT, usuário de banco.',
    risco: 'Acesso direto ao SQL e emissão de token falso. É comprometimento total.',
    desempenho: 'Uma request resolve. O prejuízo depois é dump e carga no banco, não o download do JSON.',
  },
  'CFG-03': {
    naAplicacao: 'Swagger em produção é o mapa completo da API, inclusive rotas que o front não mostra.',
    risco: 'O atacante não precisa adivinhar: testa o que o Swagger lista.',
    desempenho: 'Swagger em si é leve. O custo vem das tentativas em massa contra cada rota documentada.',
  },
  'CFG-04': {
    naAplicacao: 'Um cabeçalho (x-middleware-subrequest) pula o middleware do Next.js e abre a área logada sem senha (CVE-2025-29927).',
    risco: 'Acesso às páginas e rotas protegidas sem autenticar. Se a autorização mora só no middleware, é bypass total de login.',
    desempenho: 'A requisição é leve. O prejuízo é o acesso indevido, não a carga.',
  },
};

const porHeader: Record<string, ImpactoControle & { ocasiona: string; atacante: string; corrigir: string }> = {
  'X-Content-Type-Options': {
    ...catalogo['HTTP-04'],
    ocasiona: 'O browser “chuta” o tipo do arquivo. Um download ou resposta que deveria ser texto/imagem vira script em {alvo}. O operador continua logado; o script age no lugar dele.',
    atacante: 'Não precisa “entrar no servidor”. Se algum conteúdo malicioso passar (upload, erro HTML, arquivo estático), o browser executa no domínio da aplicação. Dá para ler o que está na tela e disparar as mesmas ações do usuário (salvar, aprovar, excluir).',
    corrigir: 'No IIS/web.config ou no middleware ASP.NET: X-Content-Type-Options: nosniff. Custa zero de performance.',
  },
  'X-Frame-Options': {
    ...catalogo['HTTP-05'],
    ocasiona: 'A tela inteira (login ou home) de {alvo} pode ser colocada dentro de outro site. O usuário acha que está no RAD e clica em aprovar/excluir/salvar.',
    atacante: 'Monta uma página que parece inocente, por cima coloca {alvo} invisível e alinha o clique do operador com o botão que ele quer. Resultado: registro criado, alterado ou apagado sem o operador ter essa intenção. Isso se chama clickjacking.',
    corrigir: 'X-Frame-Options: DENY (ou SAMEORIGIN) ou CSP com frame-ancestors \'self\'.',
  },
  'Content-Security-Policy': {
    ...catalogo['HTTP-07'],
    ocasiona: 'Qualquer script (de outro site ou colado na página) pode rodar. Um XSS pequeno vira controle da sessão de {alvo}: lista na tela, valores, token em memória.',
    atacante: 'Injeta ou carrega um script no front. Esse script usa o navegador já autenticado do operador e chama as APIs da tela oficial. A API pode até exigir JWT — o token já está no browser da vítima.',
    corrigir: 'Content-Security-Policy restringindo script-src ao seu domínio. Comece simples e feche unsafe-inline depois.',
  },
  'Referrer-Policy': {
    ...catalogo['HTTP-06'],
    ocasiona: 'Ao clicar num link externo (ajuda, analytics, CDN), o browser manda a URL completa de {alvo}. Se tiver id de registro ou token na query, vaza.',
    atacante: 'Não invade o IIS. Só lê o Referer nos logs de um site que ele controla ou de um parceiro. Com o id, tenta a API; com o token na URL, tenta a sessão.',
    corrigir: 'Referrer-Policy: strict-origin-when-cross-origin.',
  },
};

export function fnImpactoHeader(aNome: string, aAlvoNome?: string) {
  const raw = porHeader[aNome] ?? {
    naAplicacao: 'Header de segurança ausente. A página de {alvo} fica fora do padrão RAD.',
    risco: 'Aumenta a superfície para abuso no browser do operador.',
    desempenho: 'Incluir o header não pesa no p95.',
    ocasiona: 'Comportamento do browser fica no padrão inseguro em {alvo}.',
    atacante: 'Usa o que o browser permitir (iframe, script, vazamento de URL).',
    corrigir: 'Inclua o header no IIS ou no middleware da API.',
  };
  return {
    naAplicacao: fnComAlvo(raw.naAplicacao, aAlvoNome),
    risco: fnComAlvo(raw.risco, aAlvoNome),
    desempenho: fnComAlvo(raw.desempenho, aAlvoNome),
    ocasiona: fnComAlvo(raw.ocasiona, aAlvoNome),
    atacante: fnComAlvo(raw.atacante, aAlvoNome),
    corrigir: fnComAlvo(raw.corrigir, aAlvoNome),
  };
}

export function fnImpactoControle(aCodigo: string, aAlvoNome?: string): ImpactoControle {
  const raw = catalogo[aCodigo] ?? {
    naAplicacao: 'O controle falhou. {alvo} ficou fora do padrão RAD neste ponto.',
    risco: 'Aumenta a superfície para abuso. Corrija antes de promover o ambiente.',
    desempenho: 'O efeito em latência depende do controle. Trate a correção como prioridade de risco, não só de p95.',
  };
  return {
    naAplicacao: fnComAlvo(raw.naAplicacao, aAlvoNome),
    risco: fnComAlvo(raw.risco, aAlvoNome),
    desempenho: fnComAlvo(raw.desempenho, aAlvoNome),
  };
}
