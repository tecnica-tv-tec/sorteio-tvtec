# Sorteio auditável · TVTEC 30 anos

Ferramenta de sorteio da camiseta do Paulista Futebol Clube com o logotipo da TVTEC, em homenagem aos 30 anos da emissora.

- Arquivo único: abra `sorteio-tvtec.html` no navegador (processamento 100% local).
- Sem limite de inscritos; 1 chance por pessoa; exclusões só com motivo registrado.
- Transparência: hash da lista congelada + compromisso de semente secreta + semente pública escolhida na hora do sorteio → resultado determinístico.
- Log de auditoria encadeado por hashes, relatório `.json` exportável e aba "Verificar sorteio" para conferência independente (inclui script Python).

## Como fazer o sorteio
1. No computador, abra a publicação no Instagram, carregue todos os comentários (⊕ e "Ver respostas").
2. Ctrl+A, Ctrl+C na página e cole na ferramenta, junto com o link da publicação.
3. Digite a senha do operador (secret `SORTEIO_PIN` no Supabase) e clique em **Identificar participantes**.
4. Confira a lista e clique em **Sortear ganhador**.

A ferramenta identifica quem comentou (o autor da publicação, perfis apenas marcados e "curtido por" não entram), registra a lista no servidor e sorteia uma única vez por lista. Todo sorteio fica público em "Sorteios realizados", com link de verificação.

Opcional: com o token oficial da Meta (`IG_ACCESS_TOKEN`, ver [CONFIGURAR-INSTAGRAM.md](CONFIGURAR-INSTAGRAM.md)), basta colar o link — a leitura dos comentários passa a ser automática.

## Auditoria
Toda ação (coleta de comentários, limpeza da lista, sorteio, verificação de seguidor, tentativa de senha incorreta) é gravada em um registro público, só de inclusão e encadeado por hash (`hash = sha256(seq|ts_txt|evento|dados|prev_hash)`). Na página, "Verificar integridade do registro" recalcula a cadeia inteira no navegador.
