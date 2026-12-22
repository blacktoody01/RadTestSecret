/**
 * Conceitos que acompanham os relatórios (tela e Markdown). Escrito para quem não rodou o teste —
 * uma pessoa ou a IA dela — entender o que foi feito, o que o resultado prova e o que não prova.
 */

export interface ConceitoTeste {
  nome: string;
  oQueE: string;
  comoTesta: string;
  comoLer: string;
  naoProva: string;
}

export const conceitoTeste: Record<string, ConceitoTeste> = {
  Checkagem: {
    nome: 'Checagem defensiva',
    oQueE: 'Confere se o alvo tem os controles básicos de segurança ligados: HTTPS, headers de proteção do navegador, exigência de login na API, tratamento de erro e configuração do servidor.',
    comoTesta: 'Faz requisições HTTP ao alvo e compara a resposta com o esperado de cada controle. Cada controle tem um código (ex.: HTTP-07, API-02).',
    comoLer: 'Falhou = o controle não foi atendido. Aviso = risco menor ou que pede revisão. Pulado / Não se aplica = não foi avaliado, então não é aprovação. O score (0 a 100) resume os controles avaliados.',
    naoProva: 'Um controle ausente é uma fragilidade, não uma invasão comprovada. E score alto não garante ausência de falhas de regra de negócio.',
  },
  Validacao: {
    nome: 'Validação inteligente',
    oQueE: 'Tenta usar a API do jeito que um intruso usaria (sem login, com token inválido, com o usuário errado) e registra o que ela permitiu.',
    comoTesta: 'Envia requisições reais às rotas cadastradas do alvo. Em rotas de escrita o corpo é só um marcador de prova, sem dado de negócio.',
    comoLer: '“Conseguiu” = a API permitiu algo que deveria recusar. O esperado sem login é HTTP 401 ou 403. Um 400, 409 ou 422 numa rota de escrita sem login também é falha: a validação do corpo rodou antes da autenticação.',
    naoProva: 'Só cobre as rotas cadastradas no alvo. Rota não cadastrada não foi testada. Um 2xx numa escrita mostra que a requisição foi aceita, não que uma linha foi gravada no banco.',
  },
  Sqlilab: {
    nome: 'SQLi Lab (injeção de SQL)',
    oQueE: 'Verifica se algum parâmetro da aplicação é interpretado pelo banco como comando SQL em vez de dado.',
    comoTesta: 'Envia entradas de teste a cada parâmetro e compara com uma resposta de referência: erro de banco, mudança de conteúdo ou atraso na resposta.',
    comoLer: 'Vulnerável = houve sinal de que a entrada alterou a consulta. Seguro = a tentativa chegou à aplicação e não houve sinal. Não testado = a tentativa parou antes de uma consulta (401, 404, 429, sem resposta ou página do front).',
    naoProva: '“Não testado” não é “seguro”. Muitos não testados significam cobertura baixa, geralmente por falta de credencial ou rota errada.',
  },
  Dast: {
    nome: 'DAST (OWASP ZAP)',
    oQueE: 'Varredura dinâmica automática: um scanner ataca a aplicação em execução, de fora, sem ver o código.',
    comoTesta: 'O OWASP ZAP envia ataques conhecidos às rotas autorizadas para ataque e gera alertas pelo padrão da resposta.',
    comoLer: 'Cada alerta traz severidade, URL, parâmetro e CWE. O mesmo problema costuma aparecer em várias URLs com uma causa só: corrija a causa, não URL por URL.',
    naoProva: 'Scanner gera falso positivo. Trate o alerta como provável até reproduzir. Zero alertas também não prova que a aplicação é segura.',
  },
  Carga: {
    nome: 'Teste de carga',
    oQueE: 'Mede se a aplicação continua respondendo bem com vários usuários ao mesmo tempo. Avalia disponibilidade e desempenho, não invasão.',
    comoTesta: 'O NBomber simula usuários virtuais (VUs) fazendo GET nas rotas liberadas para carga, ou no health.',
    comoLer: 'p95 = 95% das requisições foram mais rápidas que esse tempo. É mais fiel que a média, que esconde os casos lentos. Taxa de erro conta respostas que não foram sucesso.',
    naoProva: 'Erro 429 é limite de requisições funcionando, não queda. “Sem resposta” pode ser limite da rede ou da máquina de teste. Só 5xx indica com clareza falha do servidor.',
  },
  Arquivos: {
    nome: 'Arquivos sensíveis',
    oQueE: 'Procura segredos e arquivos que não deveriam estar acessíveis: senhas, chaves, backups, configurações e código perigoso.',
    comoTesta: 'Na frente Site, pede caminhos conhecidos ao servidor. Na frente Código, lê a pasta ou o ZIP do projeto procurando padrões de segredo, código inseguro e dependências vulneráveis.',
    comoLer: 'Frente Site = o arquivo está exposto a quem acessa a URL, mais urgente. Frente Codigo = o problema está no repositório. O campo Local diz a URL ou o arquivo e a linha.',
    naoProva: 'Um padrão de segredo pode ser valor de exemplo. Confirme se é real. Se for, apagar do código não basta: troque a credencial, porque ela continua no histórico.',
  },
  Varredura: {
    nome: 'Varredura pré-produção',
    oQueE: 'Roda os testes em sequência e decide, por uma política, se a versão pode ir para produção.',
    comoTesta: 'Cada etapa é um teste independente. Os achados são comparados com a política gravada no momento da execução.',
    comoLer: 'Reprovado = há pelo menos um bloqueio. Aprovado com ressalvas = nada bloqueia, mas há pontos a tratar. Risco aceito = alguém autorizou a exceção, com justificativa. NOVO = não existia na última versão aprovada.',
    naoProva: 'Etapa que falhou ou foi pulada não testou nada. Aprovado vale só para esta versão, este ambiente e as rotas cadastradas.',
  },
  Prova: {
    nome: 'Prova no navegador',
    oQueE: 'Uma conferência rápida que qualquer pessoa repete no navegador: os headers de proteção da página e se a API entrega dados sem login.',
    comoTesta: 'Abre a página do alvo, lê os headers da resposta e faz GET sem token nas rotas de leitura.',
    comoLer: 'Header ausente = o navegador fica no comportamento padrão, menos seguro. “Leu dado” = a API entregou conteúdo sem autenticação.',
    naoProva: 'É um recorte pequeno. “Pode promover neste recorte” não substitui a varredura completa.',
  },
};

export interface ConceitoAchado {
  oQueE: string;
  causa: string;
  validar: string;
}

export const conceitoProva: Record<string, ConceitoAchado> = {
  LeituraSemAuth: {
    oQueE: 'Leitura sem autenticação: a API entrega dados a quem não fez login.',
    causa: 'Falta [Authorize] (ou equivalente) na rota, ou ela foi liberada como anônima. Se a rota é pública de propósito, o cadastro no alvo é que está errado.',
    validar: 'Repita a requisição sem o header Authorization: deve voltar 401. Com um token válido, deve continuar funcionando.',
  },
  GravacaoSemAuth: {
    oQueE: 'Escrita sem autenticação: a API processa um POST, PUT ou DELETE de quem não fez login.',
    causa: 'A rota não exige login, ou a validação do corpo acontece antes da checagem de autenticação.',
    validar: 'Repita sem Authorization, com corpo válido e com corpo inválido: os dois devem voltar 401, nunca 400 ou 422.',
  },
  Exposicao: {
    oQueE: 'Recurso interno exposto: Swagger, configuração ou diagnóstico acessível sem login.',
    causa: 'Recurso de desenvolvimento publicado sem restrição por ambiente.',
    validar: 'Abra o caminho sem login no ambiente publicado: deve voltar 404, 401 ou 403.',
  },
  AcessoCruzado: {
    oQueE: 'IDOR/BOLA: um usuário abre o registro de outro só trocando o identificador na URL.',
    causa: 'O servidor confere se há login, mas não se aquele registro pertence a quem pediu.',
    validar: 'Com o usuário B, peça um registro que só o usuário A enxerga: deve voltar 403 ou 404.',
  },
  ListagemCompartilhada: {
    oQueE: 'Quebra de isolamento entre empresas: perfis de empresas diferentes recebem a mesma listagem.',
    causa: 'A consulta não filtra pela empresa do usuário autenticado.',
    validar: 'Liste com um usuário de cada empresa: os conjuntos não podem ter registros em comum, salvo cadastro global proposital.',
  },
  IdorParametro: {
    oQueE: 'Possível IDOR por parâmetro: a resposta mudou quando o cliente informou outro escopo (empresa, usuário) na URL.',
    causa: 'O servidor pode estar usando o escopo enviado pelo cliente em vez do que está no token. A mudança também pode ser só um filtro legítimo.',
    validar: 'Confirme com dois usuários de empresas diferentes. Depois da correção, o parâmetro não pode dar acesso a dados de outro escopo.',
  },
  JwtSegredoFraco: {
    oQueE: 'A chave que assina o JWT foi descoberta por dicionário. Quem tem a chave cria um token válido de qualquer usuário, inclusive administrador.',
    causa: 'Chave curta, padrão ou baseada no nome do sistema.',
    validar: 'Troque por chave aleatória de 256 bits ou mais, guardada fora do código. Tokens antigos devem voltar 401.',
  },
  JwtSemTls: {
    oQueE: 'O token de sessão trafega em HTTP, sem criptografia. Quem estiver na rede pode copiá-lo.',
    causa: 'O alvo está publicado sem HTTPS.',
    validar: 'A URL em HTTP deve redirecionar para HTTPS, e a API não deve aceitar o token por HTTP.',
  },
  TokenInvalido: {
    oQueE: 'A rota respondeu com sucesso a um token falso, sem assinatura válida.',
    causa: 'A validação do JWT não está ativa nessa rota, ou a rota é pública e ignora o header.',
    validar: 'Envie "Authorization: Bearer qualquer-coisa": deve voltar 401, a menos que a rota seja pública por decisão.',
  },
  VazamentoErro: {
    oQueE: 'A mensagem de erro revela detalhes internos do banco ou do SQL.',
    causa: 'A exceção é devolvida ao cliente sem tratamento.',
    validar: 'Provoque o mesmo erro: a resposta deve ser genérica, e o detalhe deve ficar só no log do servidor.',
  },
  XssRefletido: {
    oQueE: 'XSS refletido: o que vem na URL volta no HTML sem ser codificado. Um link malicioso executaria script na sessão da vítima.',
    causa: 'Entrada do usuário inserida no HTML sem codificação de saída.',
    validar: 'Envie um texto com < e > no parâmetro: no HTML da resposta eles devem aparecer como &lt; e &gt;.',
  },
  Ssti: {
    oQueE: 'SSTI: o servidor avaliou como template um texto enviado pelo usuário (7*7 virou 49). Pode evoluir para execução de código no servidor.',
    causa: 'Entrada do usuário usada como template, e não como dado do template.',
    validar: 'Envie a mesma expressão: ela deve voltar como texto literal.',
  },
  EscalonamentoPrivilegio: {
    oQueE: 'Possível escalonamento de privilégio: um perfil mais restrito abriu uma rota administrativa.',
    causa: 'A rota exige login, mas não confere o papel do usuário.',
    validar: 'Confirme se o perfil deveria ter o acesso. Se não, com ele a rota deve voltar 403.',
  },
  IndicadorDast: {
    oQueE: 'Indício vindo do scanner DAST. A validação não confirmou nem descartou.',
    causa: 'O padrão da resposta parece o de uma vulnerabilidade. Pode ser falso positivo.',
    validar: 'Leia o código da rota: se a consulta usa parâmetros, descarte. Se concatena texto, corrija e rode o DAST de novo.',
  },
  Fuzzing: {
    oQueE: 'A rota se comportou mal ao receber valores fora do contrato OpenAPI (tipo errado, vazio, extremo).',
    causa: 'Falta validação de entrada, ou o contrato não descreve o comportamento real.',
    validar: 'Repita a requisição da evidência: entrada inválida deve voltar 400 com mensagem clara, nunca 500.',
  },
};

const sqliBase = 'A entrada do usuário é concatenada no texto do SQL em vez de ir como parâmetro.';
const sqliValidar = 'Troque por consulta parametrizada e rode o SQLi Lab de novo na mesma rota: a tentativa deve sair de Vulnerável para Seguro (e não para Não testado).';
export const conceitoSqli: Record<string, ConceitoAchado> = {
  UnionBased: { oQueE: 'Injeção por UNION: permite juntar o resultado de outra consulta à resposta e ler outras tabelas.', causa: sqliBase, validar: sqliValidar },
  BooleanBased: { oQueE: 'Injeção booleana: uma condição verdadeira e uma falsa geram respostas diferentes, e isso permite deduzir dados aos poucos.', causa: sqliBase, validar: sqliValidar },
  ErrorBased: { oQueE: 'Injeção por erro: a entrada quebra a consulta e a mensagem do banco revela informação.', causa: `${sqliBase} Além disso, o erro do banco chega ao cliente.`, validar: sqliValidar },
  TimeBased: { oQueE: 'Injeção por tempo: a entrada fez o banco esperar, o que indica que o comando foi executado.', causa: sqliBase, validar: `${sqliValidar} Lentidão do ambiente pode imitar esse sinal: repita antes de concluir.` },
  StackedQuery: { oQueE: 'Consulta empilhada: permite rodar um segundo comando após o original, inclusive de escrita.', causa: sqliBase, validar: sqliValidar },
  CommentInjection: { oQueE: 'Injeção por comentário: parte da consulta é anulada, por exemplo a conferência da senha.', causa: sqliBase, validar: sqliValidar },
};

export const conceitoGenerico: ConceitoAchado = {
  oQueE: 'O alvo não se comportou como o esperado neste ponto.',
  causa: 'Não determinada pelo teste. Verifique no código ou na configuração.',
  validar: 'Rode o mesmo teste de novo depois da correção: o achado não deve reaparecer.',
};

export const conceitoSeveridade: Record<string, string> = {
  Critical: 'dá acesso a dados ou controle sem barreira. Corrigir imediatamente, antes de publicar',
  High: 'quebra de proteção importante. Corrigir antes de publicar',
  Medium: 'explorável sob certas condições ou ajuda outro ataque. Planejar a correção',
  Low: 'boa prática ausente, impacto pequeno. Tratar no backlog',
  Info: 'informação de contexto, sem risco direto',
};

export const glossario: [string, string][] = [
  ['Alvo', 'o sistema testado (site e/ou API).'],
  ['Run', 'uma execução de um teste. O número identifica a execução no RadTestSecurity.'],
  ['Evidência', 'trecho do que o alvo respondeu. Valores sensíveis podem vir mascarados com asteriscos.'],
  ['JWT / token', 'credencial enviada no header Authorization depois do login.'],
  ['401 / 403', '401 = não autenticado. 403 = autenticado, mas sem permissão. Em rota protegida, são a resposta correta.'],
  ['429', 'limite de requisições atingido.'],
  ['CWE', 'catálogo público de tipos de fraqueza de software (cwe.mitre.org).'],
  ['CSP / HSTS', 'headers que dizem ao navegador de onde aceitar scripts (CSP) e para usar só HTTPS (HSTS).'],
  ['Falso positivo', 'alerta que parece falha, mas não é.'],
];
