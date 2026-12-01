# Conectar o Instagram da @tvtecjundiai (uma vez só)

A ferramenta lê os comentários pela **API oficial do Instagram**. Para isso a emissora autoriza o acesso uma única vez. Nenhum site de terceiros é usado.

Tempo estimado: 15 minutos. Quem faz: alguém com o login da @tvtecjundiai e acesso ao Supabase da TV TEC.

## 1. Conta profissional
No app do Instagram, na conta @tvtecjundiai: **Configurações → Tipo de conta e ferramentas → Mudar para conta profissional** (Empresa ou Criador). Se já for profissional, pule.

## 2. Criar o app na Meta
1. Acesse **developers.facebook.com** → **Meus apps → Criar app**.
2. Nome: `Sorteio TVTEC`. Caso de uso: **"Gerenciar mensagens e conteúdo no Instagram"** (Instagram API).
3. Conclua a criação. Não é preciso enviar para revisão da Meta: o app só será usado pela própria emissora.

## 3. Gerar o token de acesso
1. No painel do app: **Instagram → Configuração da API com login do Instagram**.
2. Em **"Gerar tokens de acesso"**, clique em **Adicionar conta** e entre com a @tvtecjundiai.
   - Se pedir, adicione a conta em **Funções do app → Testadores do Instagram** e aceite o convite no Instagram (**Configurações → Apps e sites → Convites de testador**).
3. Autorize as permissões `instagram_business_basic` e `instagram_business_manage_comments`.
4. Clique em **Gerar token** e copie o token (vale 60 dias; a ferramenta renova sozinha enquanto for usada).

> O token é como uma senha: não envie por e-mail, WhatsApp ou chat. Cole apenas no Supabase (passo 4).

## 4. Guardar o token e criar a senha do operador no Supabase
1. Acesse **supabase.com** → projeto **redacao-tvtec** → **Edge Functions → Secrets**.
2. **Add new secret**: nome `IG_ACCESS_TOKEN`, valor = o token copiado. Salve.
3. **Add new secret**: nome `SORTEIO_PIN`, valor = uma senha escolhida pela equipe (ex.: 12+ caracteres). É ela que o operador digita na tela do sorteio. Sem essa senha ninguém consegue buscar participantes nem sortear; a consulta e a verificação dos resultados continuam públicas.

## 5. Testar
Abra no navegador:

https://qjedvtmoqcarhkkbausc.supabase.co/functions/v1/sorteio-instagram?acao=status

Deve aparecer: `{"conectado":true,"conta":"tvtecjundiai"}`.

Pronto. Na ferramenta:
1. Cole o link da publicação (pode ser o link copiado do app, com `?utm_source=...`).
2. Digite a senha do operador e clique em **Buscar participantes**.
3. Confira a lista e clique em **Sortear ganhador**.

O sorteio é feito no servidor, uma única vez por coleta, e fica registrado publicamente em "Sorteios realizados", com link de verificação.

## Como funciona por dentro
- `supabase/functions/sorteio-instagram`: localiza a publicação entre as mídias da conta, lê **todos** os comentários (paginação completa, sem limite) e, opcionalmente, as respostas.
- Cada leitura é gravada em `public.sorteio_coletas` com data, total e hash SHA-256. A tabela é **imutável** (gatilho bloqueia alteração e exclusão) e de **leitura pública**, para que qualquer pessoa possa verificar.
- A aba **Verificar sorteio** confere que a lista sorteada = quem comentou na coleta oficial − exclusões registradas com motivo.
- A API oficial **não informa quem segue o perfil**: a conferência de "seguir" é feita no ganhador, e uma eventual desclassificação fica registrada no log.
