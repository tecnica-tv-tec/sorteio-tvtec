# Sorteio auditável · TVTEC 30 anos

Ferramenta de sorteio da camiseta do Paulista Futebol Clube com o logotipo da TVTEC, em homenagem aos 30 anos da emissora.

- Arquivo único: abra `sorteio-tvtec.html` no navegador (processamento 100% local).
- Sem limite de inscritos; 1 chance por pessoa; exclusões só com motivo registrado.
- Transparência: hash da lista congelada + compromisso de semente secreta + semente pública (ex.: Loteria Federal) → resultado determinístico.
- Log de auditoria encadeado por hashes, relatório `.json` exportável e aba "Verificar sorteio" para conferência independente (inclui script Python).

## Leitura automática dos comentários (link da publicação)
Na etapa **2. Participantes**, cole o link da publicação da @tvtecjundiai e clique em **Buscar comentários no Instagram**. A leitura usa a API oficial do Instagram, sem sites de terceiros, e cada coleta fica registrada de forma imutável e pública no Supabase da TV TEC.

Configuração inicial (uma vez): veja [CONFIGURAR-INSTAGRAM.md](CONFIGURAR-INSTAGRAM.md).
