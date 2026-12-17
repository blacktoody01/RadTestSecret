-- ============================================================
-- CFG-04: Middleware do Next.js não é contornável (CVE-2025-29927)
-- Novo controle da Checagem defensiva. Severidade High: contornar o
-- middleware é contornar a autenticação, então deve reprovar a varredura.
-- A severidade do veredito vem de PlaybookControle, por isso o controle
-- precisa existir aqui. Idempotente: pode rodar mais de uma vez.
-- ============================================================

INSERT INTO PlaybookControle (PlaybookId, ControleCodigo, Nome, Categoria, Descricao, Severidade, Ordem)
SELECT p.Id, 'CFG-04', 'Middleware do Next.js não é contornável', 'Config',
       'Rota protegida com o cabeçalho x-middleware-subrequest continua bloqueada (CVE-2025-29927).',
       'High',
       ISNULL((SELECT MAX(c.Ordem) FROM PlaybookControle c WHERE c.PlaybookId = p.Id), 0) + 1
FROM Playbook p
WHERE p.TipoApp IN ('ApiAspNet', 'FrontEstatico', 'Generico')
  AND NOT EXISTS (SELECT 1 FROM PlaybookControle c WHERE c.PlaybookId = p.Id AND c.ControleCodigo = 'CFG-04');
GO
