using System.Text.RegularExpressions;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

public class DescobertaRotasFrontTests
{
    [Fact]
    public void Extrai_chamadas_de_axios_fetch_e_template_com_metodo()
    {
        const string js = """
            const api=axios.create({baseURL:"/api"});
            api.get("/api/clientes");
            api.post("/api/clientes",e);
            api.delete(`/api/clientes/${id}`);
            fetch("/api/pedidos?pagina=1",{method:"PUT",body:x});
            o.request("PATCH", "/api/estoque/ajuste");
            n.get(`${API_URL}/v1/produtos/${p.id}/fotos`);
            """;

        var c = RotasDoFront.Extrair(js);

        Assert.Contains(new CandidatoRota("GET", "/api/clientes", true), c);
        Assert.Contains(new CandidatoRota("POST", "/api/clientes", true), c);
        Assert.Contains(new CandidatoRota("DELETE", "/api/clientes/{id}", true), c);
        Assert.Contains(new CandidatoRota("PUT", "/api/pedidos", true), c);
        Assert.Contains(new CandidatoRota("PATCH", "/api/estoque/ajuste", true), c);
        Assert.Contains(new CandidatoRota("GET", "/v1/produtos/{id}/fotos", true), c);
    }

    [Fact]
    public void Ignora_arquivos_estaticos_rotas_de_pagina_com_parametro_e_lixo()
    {
        const string js = """
            a("/assets/logo.png");b("/_next/static/chunks/x.js");c("/favicon.ico");
            {path:"/clientes/:id"};d("/");e("/1");f("//cdn.x.com/a");g("/fonts/inter");
            h("/static/css/main.css");i(" / ");
            j("/a/b");k(`/api${x}`);l("[project]/ROOT/node_modules/next/dist/compiled/process");
            """;

        Assert.Empty(RotasDoFront.Extrair(js));
    }

    [Fact]
    public void Caminho_sem_api_vira_relativo_e_prefixo_do_wrapper_e_detectado()
    {
        // Padrão do Next.js com wrapper: fetch(`/api${e}`) + chamadas relativas
        const string js = """
            async function r(e,t){return fetch(`/api${e}`,{cache:"no-store",...t})}
            r(`/limite/lojas?aMes=${e}&aAno=${t}`);
            r("/descontos",{method:"POST"});
            """;

        var c = RotasDoFront.Extrair(js);
        Assert.Contains(new CandidatoRota("GET", "/limite/lojas", false), c);
        Assert.Contains(new CandidatoRota("POST", "/descontos", false), c);
        Assert.Contains("/api", RotasDoFront.Prefixos(js));
    }

    [Fact]
    public void Detecta_api_em_outro_host()
    {
        const string js = """const c=axios.create({baseURL:"https://api.empresa.com.br"});""";
        Assert.Contains("https://api.empresa.com.br", RotasDoFront.ApisAbsolutas(js));
    }

    [Fact]
    public void Segue_chunks_do_next_vite_e_cra_so_no_mesmo_host()
    {
        var pagina = new Uri("https://app.exemplo.com/login");
        const string html = """
            <script src="/_next/static/chunks/main-abc.js"></script>
            <script src="https://cdn.outro.com/lib.js"></script>
            <link rel="modulepreload" href="/assets/vendor-1.js">
            <script>self.__next_f.push([1,"static/chunks/pagina-xyz.js"])</script>
            """;
        var scripts = RotasDoFront.ScriptsDoHtml(html, pagina).Select(u => u.AbsolutePath).ToList();

        Assert.Contains("/_next/static/chunks/main-abc.js", scripts);
        Assert.Contains("/assets/vendor-1.js", scripts);
        Assert.Contains("/_next/static/chunks/pagina-xyz.js", scripts);
        Assert.DoesNotContain(scripts, s => s.Contains("lib.js"));

        // import dinâmico do Vite é relativo ao arquivo que importa
        var vite = RotasDoFront.ScriptsDoJs("""import("./Clientes-9f8e.js")""", new Uri("https://app.exemplo.com/assets/index-1.js"));
        Assert.Equal("/assets/Clientes-9f8e.js", Assert.Single(vite).AbsolutePath);
    }

    [Fact]
    public void Payload_RSC_do_Next_depois_de_tirar_o_escape_rende_paginas_e_chunks()
    {
        // Como o Next (App Router) embute no HTML: aspas escapadas dentro de self.__next_f.push
        const string bruto = """
            <script>self.__next_f.push([1,"6:I[7497,[\"4520\",\"static/chunks/app/admin/clientes/page-7dc0d91.js\"],\"default\"]\n7:[\"$\",\"a\",null,{\"href\":\"/admin/clientes\"}]"])</script>
            """;
        var html = bruto.Replace("\\\"", "\"");
        var pagina = new Uri("https://painel.exemplo.com/admin");

        var scripts = RotasDoFront.ScriptsDoHtml(html, pagina).Select(u => u.AbsolutePath).ToList();
        Assert.Contains("/_next/static/chunks/app/admin/clientes/page-7dc0d91.js", scripts);
        Assert.Contains(RotasDoFront.Extrair(html), c => c.Caminho == "/admin/clientes" && !c.Api);

        // sem tirar o escape, nada disso aparece (era o motivo de a área logada não ser lida)
        Assert.Empty(RotasDoFront.ScriptsDoHtml(bruto, pagina));
    }

    [Theory]
    [InlineData("/manifest.webmanifest", null)]
    [InlineData("/favicon.png", null)]
    [InlineData("/api/auth/login", "/api/auth/login")]
    public void Arquivo_do_front_nao_vira_rota(string aBruto, string? aEsperado) =>
        Assert.Equal(aEsperado, RotasDoFront.Normalizar(aBruto));

    [Fact]
    public void Segue_os_modulos_do_Vite_em_modo_dev()
    {
        // O Vite dev serve o fonte transformado: os imports apontam para /src/….tsx (com ?t= às vezes)
        const string mainTsx = """
            import __vite__cjsImport0_react from "/node_modules/.vite/deps/react.js?v=c801c0d0";
            import { AuthProvider } from "/src/contexts/AuthContext.tsx";
            import App from "/src/App.tsx?t=1796906297165";
            import api from "/src/services/api.ts";
            const Pagina = lazy(() => import("/src/pages/Clientes.jsx"));
            import "/src/index.css";
            """;
        var scripts = RotasDoFront.ScriptsDoJs(mainTsx, new Uri("http://localhost:5191/src/main.tsx"))
            .Select(u => u.AbsolutePath).ToList();

        Assert.Contains("/src/contexts/AuthContext.tsx", scripts);
        Assert.Contains("/src/App.tsx", scripts);
        Assert.Contains("/src/services/api.ts", scripts);
        Assert.Contains("/src/pages/Clientes.jsx", scripts);
        Assert.DoesNotContain(scripts, s => s.Contains("node_modules") || s.EndsWith(".css"));
    }

    [Theory]
    [InlineData("""const api = axios.create({ baseURL: import.meta.env.VITE_API_URL ?? 'http://localhost:5065/api' })""", "http://localhost:5065/api")]
    [InlineData("""import.meta.env = {"BASE_URL": "/", "VITE_API_URL": "http://localhost:5065/api/"};""", "http://localhost:5065/api/")]
    [InlineData("""const base = process.env.NEXT_PUBLIC_API_URL = "https://api.empresa.com.br";""", "https://api.empresa.com.br")]
    public void Acha_a_API_em_outro_endereco(string aJs, string aEsperado) =>
        Assert.Contains(aEsperado, RotasDoFront.ApisAbsolutas(aJs));

    [Theory]
    [InlineData("/api/alertas/gerar", true)]
    [InlineData("/api/efrotas/sincronizar", true)]
    [InlineData("/auth/logout", true)]
    [InlineData("/api/clientes", false)]
    [InlineData("/limite/lojas", false)]
    public void Nao_confirma_com_get_caminhos_com_cara_de_acao(string aCaminho, bool aArriscado) =>
        Assert.Equal(aArriscado, RotasDoFront.EhArriscado(aCaminho));

    [Fact]
    public void Regex_do_zap_casa_so_rotas_autorizadas()
    {
        var regex = new Regex(ZapOrchestratorService.RegexRotas("http://localhost:5189/",
            ["/api/clientes/{id}", "api/playbooks", "/swagger?x=1"]));

        Assert.Matches(regex, "http://localhost:5189/api/clientes/42");
        Assert.Matches(regex, "http://localhost:5189/api/playbooks?tipo=web");
        Assert.Matches(regex, "http://localhost:5189/swagger/");
        Assert.DoesNotMatch(regex, "http://localhost:5189/api/clientes/42/excluir");
        Assert.DoesNotMatch(regex, "http://localhost:5189/api/usuarios");
        Assert.DoesNotMatch(regex, "http://localhost:5189");
        Assert.DoesNotMatch(regex, "http://outro:5189/api/playbooks");
    }
}
