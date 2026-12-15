// Função "sorteio-instagram"
// Lê os comentários de uma publicação da própria conta pela API oficial do Instagram,
// grava a coleta (imutável) e realiza o sorteio no servidor (resultado imutável e público).
//
// Operador (exige cabeçalho x-sorteio-pin):
//   GET ?url=<link da publicação>&respostas=1|0   -> coleta os comentários
//   POST ?importar=1 {permalink, conta, comentarios:[{username,text}]} -> registra lista colada
//   GET ?sortear=<coleta_id>&suplentes=0[&novo=1]  -> sorteia; sem novo=1 não repete o sorteio da mesma coleta;
//                                                     com novo=1 sorteia de novo, sem quem já foi sorteado na publicação
//                                                     decisoes={"r":[reinstalados],"m":[{"u":perfil,"m":motivo}]} = decisões sobre comentários impróprios
//   GET ?seguir=<coleta_id>&usuario=<perfil>       -> o perfil segue a conta? (quando a Meta permitir)
//   GET ?limpar=<coleta_id|->&sorteada=0|1        -> registra no log que a lista foi limpa
//   GET ?impedidos=listar|adicionar|remover[&usuarios=a,b&motivo=..|&usuario=a] -> lista oculta de perfis impedidos de participar
//   GET ?limparsorteios=1&motivo=<texto>           -> arquiva os sorteios realizados (nada é apagado)
// Público (auditoria):
//   GET ?auditoria=1&ultimos=30  |  ?auditoria=1&depois=<seq>&limite=500
// Público:
//   GET ?acao=status        -> conta conectada?
//   GET ?coleta=<id>        -> coleta completa (para verificação)
//   GET ?resultado=<id>     -> resultado (por id do resultado ou da coleta)
//   GET ?historico=1        -> últimos sorteios
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const IG = "https://graph.instagram.com";
const FB = "https://graph.facebook.com/v21.0";
// Conta do Instagram da emissora (usada quando o token vem do login do Facebook para Empresas)
const IG_USER_ID = Deno.env.get("IG_USER_ID") ?? "17841401151075544";
// Tokens do "login do Instagram" começam com IG; os do login unificado/Facebook começam com EAA
function apiDe(token: string): { base: string; id: string } {
  return token.startsWith("IG") ? { base: IG, id: "me" } : { base: FB, id: IG_USER_ID };
}
const ORIGENS = ["https://tecnica-tv-tec.github.io", "http://localhost:8765"];
const LIMITE_COLETAS_HORA = 20;
const ALG = "tvtec-sorteio-v1 (SHA-256, rejeição, Fisher-Yates parcial)";

const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

class Erro extends Error {
  constructor(public status: number, msg: string) { super(msg); }
}

function cors(req: Request): Record<string, string> {
  const o = req.headers.get("origin") ?? "";
  return {
    "Access-Control-Allow-Origin": ORIGENS.includes(o) ? o : ORIGENS[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, authorization, apikey, x-client-info, x-sorteio-pin",
    "Vary": "Origin",
  };
}

async function sha256(s: string): Promise<string> {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function hexAleatorio(n: number): string {
  const a = new Uint8Array(n); crypto.getRandomValues(a);
  return [...a].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// Identificação do operador no log: hash curto do IP (o IP em si nunca é gravado)
async function operadorDe(req: Request): Promise<string> {
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "desconhecido";
  return (await sha256(ip + "|" + (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""))).slice(0, 12);
}
// Grava um evento no registro de auditoria encadeado (nunca interrompe a ação principal)
async function registrar(evento: string, dados: Record<string, unknown>, req?: Request) {
  try {
    const d = { ...dados, operador: req ? await operadorDe(req) : undefined };
    const { error } = await sb.rpc("sorteio_log", { p_evento: evento, p_dados: JSON.stringify(d) });
    if (error) console.error("auditoria falhou:", error.message);
  } catch (e) { console.error("auditoria falhou:", e); }
}

async function exigirOperador(req: Request) {
  const pin = Deno.env.get("SORTEIO_PIN") ?? "";
  if (!pin) throw new Erro(503, "Senha do operador ainda não configurada (SORTEIO_PIN) no Supabase.");
  const dado = req.headers.get("x-sorteio-pin") ?? "";
  const [a, b] = await Promise.all([sha256(dado), sha256(pin)]);
  if (a !== b) {
    try { // no máximo 1 registro por minuto, para ninguém encher o log de tentativas
      const { data } = await sb.from("sorteio_auditoria").select("seq").eq("evento", "SENHA_INCORRETA")
        .gte("ts", new Date(Date.now() - 60000).toISOString()).limit(1);
      if (!data?.length) await registrar("SENHA_INCORRETA", { acao: [...new URL(req.url).searchParams.keys()][0] ?? "" }, req);
    } catch (_) { /* ignora */ }
    await new Promise((r) => setTimeout(r, 800));
    throw new Erro(401, "Senha do operador incorreta.");
  }
}

async function ig(url: string) {
  const r = await fetch(url);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) {
    const msg = String(j?.error?.message ?? `HTTP ${r.status}`);
    const codigo = j?.error?.code;
    if (/malformed|invalid oauth|session has expired|error validating access token|expired/i.test(msg) || codigo === 190) {
      throw new Erro(502, `O token do Instagram (IG_ACCESS_TOKEN no Supabase) foi recusado pela Meta: ${msg}. Gere um novo token e salve-o de novo no Supabase (Edge Functions → Secrets), colando só o token, sem espaços, aspas nem quebra de linha.`);
    }
    throw new Erro(502, `Instagram respondeu com erro: ${msg}`);
  }
  return j;
}

// Tira espaços, quebras de linha, aspas e "Bearer"/"access_token=" que costumam vir junto na colagem
function limparToken(t: string): string {
  let s = String(t || "").trim();
  s = s.replace(/^(?:bearer\s+|access_token\s*=\s*)/i, "").replace(/^["'`]+|["'`]+$/g, "");
  return s.replace(/\s+/g, "");
}

async function obterToken(): Promise<string> {
  const { data } = await sb.from("sorteio_ig_token").select("token, atualizado_em").eq("id", 1).maybeSingle();
  let token = limparToken(data?.token ?? Deno.env.get("IG_ACCESS_TOKEN") ?? "");
  if (!token) throw new Erro(503, "Conta do Instagram ainda não conectada: falta configurar o token (IG_ACCESS_TOKEN) no Supabase.");
  const idade = data ? Date.now() - Date.parse(data.atualizado_em) : Infinity;
  if (token.startsWith("IG") && idade > 7 * 864e5) {
    try {
      const r = await fetch(`${IG}/refresh_access_token?grant_type=ig_refresh_token&access_token=${encodeURIComponent(token)}`);
      const j = await r.json();
      if (j.access_token) {
        token = j.access_token;
        await sb.from("sorteio_ig_token").upsert({
          id: 1, token, atualizado_em: new Date().toISOString(),
          expira_em: new Date(Date.now() + (j.expires_in ?? 5184000) * 1000).toISOString(),
        });
      }
    } catch (_) { /* segue com o token atual */ }
  }
  return token;
}

function extrairShortcode(link: string): string {
  const m = link.match(/instagram\.com\/(?:[A-Za-z0-9._]+\/)?(?:p|reel|reels|tv)\/([A-Za-z0-9_-]+)/);
  if (!m) throw new Erro(400, "Link inválido. Use o link da publicação, ex.: https://www.instagram.com/reel/XXXXXXXX/");
  return m[1];
}

type Comentario = { id: string; username: string; text: string; timestamp: string; resposta: boolean; pai: string | null };

// ---- Filtro de comentários impróprios (mesmo código da página, para a verificação pública recalcular) ----
const FILTRO_VERSAO = "pt-BR-v1";
// [nível, categoria, termos]. Os termos já estão sem letras repetidas (porra -> pora), porque o texto
// é comparado depois de tirar letras repetidas. "auto" desclassifica sozinho; "revisar" só sinaliza.
const FILTRO_PADROES = [
  ["auto", "palavrão", "caralh(?:o|os|ao|oes)|carai|pora|merda|merdas|put(?:a|as|inha|inhas|aria)|pqp|fdp|vsf|tnc|vtnc|vtmnc|krl|cu|cus|cuzao|cuzinho|buceta|bucetas|xoxota|xereca|piroca|fode|foder|fodeu|fodido|fodida|fodidos|fodidas|fodase|fodasse|fodam|fodendo|fudeu|fuder|fudido|fudida|escroto|escrota|escrotos|escrotas"],
  ["auto", "ofensa", "arombad[oa]s?|babaca|babacas|idiota|idiotas|imbecil|imbecis|retardad[oa]s?|otari[oa]s?|desgracad[oa]s?|vagabund[oa]s?|canalha|canalhas|cretino|cretina|cretinos|maldito|maldita|malditos|mongol|mongoloide|corno|corna|cornos|viado|viada|viados|veado|veados|sapatao|traveco|vadia|vadias"],
  ["revisar", "possível ofensa", "foda|fodas|fodinha|cacete|nojent[oa]s?|safad[oa]s?|piranha|piranhas|prostituta|prostitutas|crioulo|crioula|lixo"],
  ["revisar", "possível acusação", "ladra|ladrao|ladroes|ladrona|corupt[oa]s?|corupcao|bandid[oa]s?|golpe|golpes|golpista|golpistas|estelionat[a-z]*|fraude|fraudes|fraudulent[oa]s?|criminos[oa]s?|asasin[oa]s?|trapaceir[oa]s?|picareta|picaretas|falcatrua|vigarist[a-z]*|charlat[a-z]*|pilantra|pilantras|roubo|roubou|roubam|roubando|roubada|rouba|propina|semvergonha"],
];
const FILTRO_RE = FILTRO_PADROES.map(p => ({ nivel: p[0], categoria: p[1], re: new RegExp("^(?:" + p[2] + ")$") }));
// minúsculas, sem acento, sem @menções nem links, números/símbolos parecidos com letras (c4ralh0, c@ralho),
// letras separadas (p u t a, p.u.t.a)
function filtroNormalizar(t: any): string {
  let s = String(t || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  s = s.replace(/(^|\s)@[a-z0-9._]+/g, " ").replace(/https?:\/\/\S+/g, " ");
  s = s.replace(/[@4]/g, "a").replace(/3/g, "e").replace(/1/g, "i").replace(/0/g, "o").replace(/5|\$/g, "s").replace(/7/g, "t");
  s = s.replace(/\b(?:[a-z][ .\-_*]){2,}[a-z]\b/g, (m: string) => m.replace(/[ .\-_*]/g, ""));
  return s;
}
function filtroComentario(texto: any): any[] {
  const hits: any[] = [];
  for (const tok of filtroNormalizar(texto).split(/[^a-z]+/)) {
    if (!tok) continue;
    const t1 = tok.replace(/(.)\1+/g, "$1");
    for (const p of FILTRO_RE) if (p.re.test(t1)) { hits.push({ nivel: p.nivel, categoria: p.categoria, termo: tok }); break; }
  }
  return hits;
}
// Perfis com comentário sinalizado (o perfil da própria conta nunca é sinalizado)
function analisarComentarios(dados: any, conta: any): any[] {
  const dono = String(conta || "").toLowerCase();
  const por = new Map();
  for (const c of dados) {
    const u = String(c.username || "").trim().replace(/^@+/, "").toLowerCase();
    if (!u || u === dono) continue;
    const h = filtroComentario(c.text);
    if (!h.length) continue;
    let e = por.get(u);
    if (!e) { e = { usuario: u, nivel: "revisar", categorias: [], termos: [], comentarios: [] }; por.set(u, e); }
    if (h.some((x: any) => x.nivel === "auto")) e.nivel = "auto";
    for (const x of h) {
      if (!e.termos.includes(x.termo)) e.termos.push(x.termo);
      if (!e.categorias.includes(x.categoria)) e.categorias.push(x.categoria);
    }
    e.comentarios.push({ id: c.id, text: String(c.text || "").slice(0, 300) });
  }
  return [...por.values()].sort((a: any, b: any) => (a.usuario < b.usuario ? -1 : a.usuario > b.usuario ? 1 : 0));
}
// ---- fim do filtro ----

const CAMPOS_C = "id,username,text,timestamp";
// Lê todos os comentários. Rápido: as respostas vêm junto de cada página de comentários
// (replies{...}), em vez de uma chamada por comentário. Se a Meta recusar, cai no modo
// antigo, mas com as respostas buscadas em paralelo.
async function lerComentarios(base: string, mediaId: string, tk: string, respostas: boolean, expandir = true): Promise<Comentario[]> {
  const out: Comentario[] = [];
  const add = (c: any, resposta: boolean, pai: string | null) =>
    out.push({ id: c.id, username: c.username ?? "", text: c.text ?? "", timestamp: c.timestamp ?? "", resposta, pai });
  const campos = encodeURIComponent(CAMPOS_C + (respostas && expandir ? `,replies.limit(100){${CAMPOS_C}}` : ""));
  let url: string | null = `${base}/${mediaId}/comments?fields=${campos}&limit=50&access_token=${tk}`;
  for (let pagina = 0; url && pagina < 5000; pagina++) {
    let j: any;
    try { j = await ig(url); }
    catch (e) { if (pagina === 0 && respostas && expandir) return lerComentarios(base, mediaId, tk, respostas, false); throw e; }
    const lote: string[] = [];
    for (const c of j.data ?? []) {
      add(c, false, null);
      if (!respostas) continue;
      if (expandir) {
        for (const r of c.replies?.data ?? []) add(r, true, c.id);
        let rn: string | null = c.replies?.paging?.next ?? null;
        while (rn) { const rj: any = await ig(rn); for (const r of rj.data ?? []) add(r, true, c.id); rn = rj.paging?.next ?? null; }
      } else lote.push(c.id);
    }
    // modo alternativo: respostas de vários comentários ao mesmo tempo, mantendo a ordem
    for (let i = 0; i < lote.length; i += 8) {
      const grupo = await Promise.all(lote.slice(i, i + 8).map(async (id) => {
        const lst: any[] = [];
        let rn: string | null = `${base}/${id}/replies?fields=${encodeURIComponent(CAMPOS_C)}&limit=100&access_token=${tk}`;
        while (rn) { const rj: any = await ig(rn); lst.push(...(rj.data ?? [])); rn = rj.paging?.next ?? null; }
        return { id, lst };
      }));
      for (const g of grupo) for (const r of g.lst) add(r, true, g.id);
    }
    url = j.paging?.next ?? null;
  }
  return out;
}

async function coletar(link: string, respostas: boolean, req: Request) {
  const t0 = Date.now();
  const { count } = await sb.from("sorteio_coletas").select("id", { count: "exact", head: true })
    .gte("coletado_em", new Date(Date.now() - 3600e3).toISOString());
  if ((count ?? 0) >= LIMITE_COLETAS_HORA) throw new Erro(429, "Muitas coletas na última hora. Aguarde alguns minutos.");

  const sc = extrairShortcode(link);
  const token = await obterToken();
  const A = apiDe(token);
  const tk = encodeURIComponent(token);
  const eu = await ig(`${A.base}/${A.id}?fields=id,username&access_token=${tk}`);

  const CAMPOS_M = "id,shortcode,permalink,timestamp,comments_count,caption";
  let media: any = null;
  // atalho: se esta publicação já foi coletada antes, vai direto pelo id (1 chamada)
  const { data: antes } = await sb.from("sorteio_coletas").select("media_id").eq("shortcode", sc).neq("media_id", "colagem")
    .order("coletado_em", { ascending: false }).limit(1);
  if (antes?.length) {
    try { media = await ig(`${A.base}/${antes[0].media_id}?fields=${CAMPOS_M}&access_token=${tk}`); } catch (_) { media = null; }
  }
  let next: string | null = `${A.base}/${A.id}/media?fields=${CAMPOS_M}&limit=100&access_token=${tk}`;
  for (let p = 0; !media && p < 60 && next; p++) {
    const j = await ig(next);
    media = (j.data ?? []).find((x: any) => x.shortcode === sc || (x.permalink ?? "").includes(`/${sc}/`)) ?? null;
    next = j.paging?.next ?? null;
  }
  if (!media) throw new Erro(404, `Publicação não encontrada na conta @${eu.username}. O link precisa ser de uma publicação desta conta.`);

  const out = await lerComentarios(A.base, media.id, tk, respostas);

  const hash = await sha256(JSON.stringify(out));
  const { data: ins, error } = await sb.from("sorteio_coletas").insert({
    conta: eu.username, permalink: media.permalink, shortcode: sc, media_id: media.id,
    comments_count_instagram: media.comments_count ?? null, total_coletado: out.length,
    inclui_respostas: respostas, hash, dados: out,
  }).select("id, coletado_em").single();
  if (error) throw new Erro(500, "Falha ao registrar a coleta: " + error.message);

  const sinal = analisarComentarios(out, eu.username);
  const imp = await impedidosNaLista(out, eu.username);
  const duracao = Date.now() - t0;
  await registrar("COLETA_REALIZADA", {
    fonte: "api", coleta_id: ins.id, conta: eu.username, permalink: media.permalink,
    total_lido: out.length, total_informado_instagram: media.comments_count ?? null,
    inclui_respostas: respostas, hash_coleta: hash, duracao_ms: duracao, impedidos: imp.length,
    sinalizados_automatico: sinal.filter((x: any) => x.nivel === "auto").length, sinalizados_revisar: sinal.filter((x: any) => x.nivel !== "auto").length,
  }, req);

  const sorteados = await jaSorteados(sc);
  return {
    coleta_id: ins.id, coletado_em: ins.coletado_em, conta: eu.username,
    media: { id: media.id, permalink: media.permalink, timestamp: media.timestamp, comments_count: media.comments_count ?? null, legenda: (media.caption ?? "").slice(0, 200) },
    inclui_respostas: respostas, total: out.length, hash, duracao_ms: duracao, sorteios_anteriores: sorteados.length, ja_sorteados: sorteados, sinalizados: sinal, impedidos: imp, filtro_versao: FILTRO_VERSAO, comentarios: out,
  };
}

// Sorteios arquivados ("Limpar sorteios realizados"): saem da lista e não excluem ninguém, mas continuam guardados
async function arquivadosSet(): Promise<Set<string>> {
  const { data } = await sb.from("sorteio_arquivados").select("resultado_id");
  return new Set((data ?? []).map((r: any) => String(r.resultado_id)));
}

// Perfis impedidos de participar (lista do operador; só o servidor lê e aplica)
async function impedidosMapa(): Promise<Map<string, string>> {
  const { data } = await sb.from("sorteio_impedidos").select("usuario, motivo");
  return new Map((data ?? []).map((r: any) => [String(r.usuario), String(r.motivo)] as [string, string]));
}
async function impedidosNaLista(dados: Comentario[], conta: string): Promise<string[]> {
  const mapa = await impedidosMapa();
  return listaElegivel(dados, conta).filter((u) => mapa.has(u));
}
async function gerirImpedidos(acao: string, q: URLSearchParams, req: Request) {
  const ok = (x: string) => /^[a-z0-9._]{1,30}$/.test(x);
  // o log de auditoria guarda só a quantidade e um hash da lista, nunca os nomes
  const resumo = async () => {
    const { data } = await sb.from("sorteio_impedidos").select("usuario").order("usuario", { ascending: true });
    const us = (data ?? []).map((r: any) => String(r.usuario));
    return { total: us.length, lista_hash: await sha256(us.join("\n")) };
  };
  if (acao === "listar") {
    const { data } = await sb.from("sorteio_impedidos").select("usuario, motivo, criado_em").order("usuario", { ascending: true });
    return data ?? [];
  }
  if (acao === "adicionar") {
    const motivo = (q.get("motivo") ?? "").trim().slice(0, 160);
    if (!motivo) throw new Erro(400, "Informe o motivo.");
    const todos = [...new Set((q.get("usuarios") ?? "").toLowerCase().split(/[\s,;]+/).map((x) => x.replace(/^@+/, "")).filter(Boolean))];
    const validos = todos.filter(ok).slice(0, 500), ignorados = todos.filter((x) => !ok(x));
    if (!validos.length) throw new Erro(400, "Nenhum perfil válido informado.");
    const { error } = await sb.from("sorteio_impedidos").upsert(validos.map((usuario) => ({ usuario, motivo })));
    if (error) throw new Erro(500, "Falha ao salvar a lista: " + error.message);
    await registrar("IMPEDIDOS_ALTERADOS", { acao: "adicionar", quantidade: validos.length, motivo, ...(await resumo()) }, req);
    return { adicionados: validos, ignorados };
  }
  if (acao === "remover") {
    const u = (q.get("usuario") ?? "").toLowerCase().replace(/^@+/, "");
    if (!ok(u)) throw new Erro(400, "Perfil inválido.");
    const { error } = await sb.from("sorteio_impedidos").delete().eq("usuario", u);
    if (error) throw new Erro(500, "Falha ao remover: " + error.message);
    await registrar("IMPEDIDOS_ALTERADOS", { acao: "remover", quantidade: 1, ...(await resumo()) }, req);
    return { removido: u };
  }
  throw new Erro(400, "Ação inválida.");
}

// Quem já foi sorteado (ganhador de cada sorteio ativo) nesta publicação
async function jaSorteados(sc: string) {
  const arq = await arquivadosSet();
  const { data } = await sb.from("sorteio_resultados").select("id, sorteio_numero, resultado")
    .eq("shortcode", sc).order("sorteio_numero", { ascending: true });
  return (data ?? []).filter((r: any) => !arq.has(String(r.id))).map((r: any) => ({ usuario: String(r.resultado?.[0] ?? ""), sorteio_numero: r.sorteio_numero, resultado_id: r.id }))
    .filter((x: any) => x.usuario);
}

// Registra uma lista de comentários colada pelo operador (texto copiado da publicação)
async function importar(corpo: any, req: Request) {
  const { count } = await sb.from("sorteio_coletas").select("id", { count: "exact", head: true })
    .gte("coletado_em", new Date(Date.now() - 3600e3).toISOString());
  if ((count ?? 0) >= LIMITE_COLETAS_HORA) throw new Erro(429, "Muitas coletas na última hora. Aguarde alguns minutos.");
  const link = String(corpo?.permalink ?? "");
  const sc = extrairShortcode(link);
  const conta = String(corpo?.conta ?? "tvtecjundiai").replace(/^@+/, "").toLowerCase();
  if (!/^[a-z0-9._]{1,30}$/.test(conta)) throw new Erro(400, "Perfil organizador inválido.");
  const lista = Array.isArray(corpo?.comentarios) ? corpo.comentarios : [];
  if (!lista.length) throw new Erro(400, "Nenhum comentário identificado no texto colado.");
  if (lista.length > 200000) throw new Erro(413, "Lista grande demais.");
  const out: Comentario[] = [];
  lista.forEach((c: any, i: number) => {
    const u = String(c?.username ?? "").replace(/^@+/, "").toLowerCase();
    if (/^[a-z0-9._]{1,30}$/.test(u)) out.push({ id: `c${i + 1}`, username: u, text: String(c?.text ?? "").slice(0, 2200), timestamp: "", resposta: false, pai: null });
  });
  if (!out.length) throw new Erro(400, "Nenhum usuário válido no texto colado.");
  const hash = await sha256(JSON.stringify(out));
  const permalink = `https://www.instagram.com/p/${sc}/`;
  const { data: ins, error } = await sb.from("sorteio_coletas").insert({
    conta, permalink, shortcode: sc, media_id: "colagem", comments_count_instagram: null,
    total_coletado: out.length, inclui_respostas: true, hash, dados: out, fonte: "colagem",
  }).select("id, coletado_em").single();
  if (error) throw new Erro(500, "Falha ao registrar a coleta: " + error.message);
  const sinal = analisarComentarios(out, conta);
  const imp = await impedidosNaLista(out, conta);
  await registrar("COLETA_REALIZADA", {
    fonte: "colagem", coleta_id: ins.id, conta, permalink, total_lido: out.length, hash_coleta: hash, impedidos: imp.length,
    sinalizados_automatico: sinal.filter((x: any) => x.nivel === "auto").length, sinalizados_revisar: sinal.filter((x: any) => x.nivel !== "auto").length,
  }, req);
  const sorteados = await jaSorteados(sc);
  return {
    coleta_id: ins.id, coletado_em: ins.coletado_em, conta, fonte: "colagem",
    media: { id: "colagem", permalink, timestamp: null, comments_count: null, legenda: "" },
    inclui_respostas: true, total: out.length, hash, sorteios_anteriores: sorteados.length, ja_sorteados: sorteados, sinalizados: sinal, impedidos: imp, filtro_versao: FILTRO_VERSAO, comentarios: out,
  };
}

// Verifica se o autor de um comentário segue a conta (campo is_user_follow_business da Meta).
// A Meta só responde em alguns casos; quando não der, devolve seguindo:null com o motivo.
async function verificarSeguidor(coletaId: string, usuario: string, req: Request) {
  const r = await verificarSeguidorSemLog(coletaId, usuario);
  await registrar("VERIFICACAO_SEGUIDOR", { coleta_id: coletaId, usuario: r.usuario, seguindo: r.seguindo, motivo: (r as any).motivo }, req);
  return r;
}
async function verificarSeguidorSemLog(coletaId: string, usuario: string) {
  const u = usuario.replace(/^@+/, "").toLowerCase();
  if (!/^[a-z0-9._]{1,30}$/.test(u)) throw new Erro(400, "Usuário inválido.");
  const { data: col } = await sb.from("sorteio_coletas").select("media_id, fonte").eq("id", coletaId).maybeSingle();
  if (!col) throw new Erro(404, "Coleta não encontrada.");
  if (col.fonte === "colagem") return { usuario: u, seguindo: null, motivo: "A lista foi colada manualmente; a verificação automática só funciona com a leitura pela API." };
  const token = await obterToken(); const A = apiDe(token); const tk = encodeURIComponent(token);
  try {
    let igsid: string | null = null;
    let next: string | null = `${A.base}/${col.media_id}/comments?fields=username,from&limit=50&access_token=${tk}`;
    for (let p = 0; p < 500 && next && !igsid; p++) {
      const j = await ig(next);
      for (const c of j.data ?? []) {
        if (String(c.username ?? "").toLowerCase() === u && c.from?.id) { igsid = c.from.id; break; }
      }
      next = j.paging?.next ?? null;
    }
    if (!igsid) {
      const ids: string[] = [];
      let n2: string | null = `${A.base}/${col.media_id}/comments?fields=id&limit=50&access_token=${tk}`;
      for (let p = 0; p < 100 && n2 && ids.length < 300; p++) { const j = await ig(n2); for (const c of j.data ?? []) ids.push(c.id); n2 = j.paging?.next ?? null; }
      for (const id of ids) {
        if (igsid) break;
        let rn: string | null = `${A.base}/${id}/replies?fields=username,from&limit=50&access_token=${tk}`;
        while (rn && !igsid) {
          const rj = await ig(rn);
          for (const r of rj.data ?? []) if (String(r.username ?? "").toLowerCase() === u && r.from?.id) { igsid = r.from.id; break; }
          rn = rj.paging?.next ?? null;
        }
      }
    }
    if (!igsid) return { usuario: u, seguindo: null, motivo: "O Instagram não informou o identificador deste usuário." };
    const perfil = await ig(`${A.base}/${igsid}?fields=username,is_user_follow_business&access_token=${tk}`);
    if (typeof perfil.is_user_follow_business === "boolean") return { usuario: u, seguindo: perfil.is_user_follow_business };
    return { usuario: u, seguindo: null, motivo: "O Instagram não informou se este usuário segue a conta." };
  } catch (e) {
    return { usuario: u, seguindo: null, motivo: e instanceof Error ? e.message : String(e) };
  }
}

// ---- mesmo algoritmo da ferramenta (verificável por qualquer pessoa) ----
export function listaElegivel(dados: Comentario[], conta: string): string[] {
  const s = new Set<string>();
  const dono = conta.toLowerCase();
  for (const c of dados) {
    const u = String(c.username ?? "").trim().replace(/^@+/, "").toLowerCase();
    if (u && u !== dono) s.add(u);
  }
  return [...s].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
async function sortearIndices(lista: string[], semente: string, k: number): Promise<string[]> {
  const N = lista.length; const DOIS256 = 1n << 256n; let c = 0;
  async function rnd(m: number) {
    const M = BigInt(m), lim = DOIS256 - (DOIS256 % M);
    for (;;) { const h = BigInt("0x" + await sha256(`${semente}:${c}`)); c++; if (h < lim) return Number(h % M); }
  }
  const a = new Map<number, number>(), out: string[] = [];
  for (let i = 0; i < k; i++) {
    const j = i + await rnd(N - i);
    const ai = a.has(i) ? a.get(i)! : i, aj = a.has(j) ? a.get(j)! : j;
    a.set(i, aj); a.set(j, ai); out.push(lista[aj]);
  }
  return out;
}

// Decisões do operador sobre comentários impróprios: r = perfis reinstalados, m = desclassificações manuais (com motivo)
function lerDecisoes(raw: string | null): { r: string[]; m: { usuario: string; motivo: string }[] } {
  try {
    const d = JSON.parse(raw || "{}");
    const ok = (x: string) => /^[a-z0-9._]{1,30}$/.test(x);
    const r = (Array.isArray(d.r) ? d.r : []).map((x: any) => String(x).toLowerCase()).filter(ok).slice(0, 500);
    const m = (Array.isArray(d.m) ? d.m : []).map((x: any) => ({ usuario: String(x?.u ?? "").toLowerCase(), motivo: String(x?.m ?? "").trim().slice(0, 160) }))
      .filter((x: any) => ok(x.usuario) && x.motivo).slice(0, 500);
    return { r, m };
  } catch (_) { return { r: [], m: [] }; }
}

async function sortear(coletaId: string, suplentes: number, novo: boolean, decisoes: { r: string[]; m: { usuario: string; motivo: string }[] }, req: Request) {
  const { data: col } = await sb.from("sorteio_coletas").select("id, conta, permalink, shortcode, dados").eq("id", coletaId).maybeSingle();
  if (!col) throw new Erro(404, "Coleta não encontrada.");
  const { data: prev } = await sb.from("sorteio_resultados").select("id, coleta_id, sorteio_numero, resultado")
    .eq("shortcode", col.shortcode).order("sorteio_numero", { ascending: true });
  const todosAnteriores: any[] = prev ?? [];
  const arq = await arquivadosSet();
  const anteriores: any[] = todosAnteriores.filter((r) => !arq.has(String(r.id)));
  // Sem "novo sorteio": se esta coleta já foi sorteada, devolve o resultado dela (evita sortear duas vezes sem querer)
  if (!novo) {
    const daColeta = anteriores.filter((r) => r.coleta_id === col.id);
    if (daColeta.length) {
      const { data: ultimo } = await sb.from("sorteio_resultados").select("*").eq("id", daColeta[daColeta.length - 1].id).maybeSingle();
      if (ultimo) return { ...ultimo, ja_existia: true };
    }
  }
  // Quem já foi sorteado nesta publicação não concorre de novo
  const sorteados = new Set(anteriores.map((r) => String(r.resultado?.[0] ?? "")).filter(Boolean));
  const todos = listaElegivel(col.dados as Comentario[], col.conta);
  // Comentários impróprios: ofensa clara desclassifica sozinha (o operador pode reinstalar); o resto só se o operador desclassificar
  const reinst = new Set(decisoes.r);
  const desclassificados: any[] = [], reinstalados: any[] = [];
  for (const sn of analisarComentarios(col.dados, col.conta)) {
    if (sn.nivel !== "auto") continue;
    if (reinst.has(sn.usuario)) reinstalados.push({ usuario: sn.usuario, termos: sn.termos });
    else desclassificados.push({ usuario: sn.usuario, origem: "automatico", motivo: sn.categorias.join(" + ") + ": " + sn.termos.join(", "), comentarios: sn.comentarios.map((c: any) => c.id) });
  }
  for (const m of decisoes.m) {
    if (todos.includes(m.usuario) && !desclassificados.some((d) => d.usuario === m.usuario)) desclassificados.push({ usuario: m.usuario, origem: "manual", motivo: m.motivo });
  }
  const impMapa = await impedidosMapa();
  const impedidos = todos.filter((u) => impMapa.has(u)).map((u) => ({ usuario: u, motivo: impMapa.get(u) }));
  const fora = new Set([...sorteados, ...desclassificados.map((d) => d.usuario), ...impedidos.map((i) => i.usuario)]);
  const lista = todos.filter((u) => !fora.has(u));
  const excluidos = todos.filter((u) => sorteados.has(u));
  if (!lista.length) throw new Erro(400, todos.length ? "Todos os participantes desta publicação já foram sorteados, desclassificados ou impedidos de participar." : "Nenhum participante nesta publicação.");
  const listaHash = await sha256(lista.join("\n"));
  const semente = hexAleatorio(32);
  const sementeFinal = await sha256(`${listaHash}|${semente}|${col.id}`);
  const k = Math.min(lista.length, 1 + Math.max(0, Math.min(20, suplentes)));
  const resultado = await sortearIndices(lista, sementeFinal, k);
  const numero = Math.max(0, ...todosAnteriores.map((r) => Number(r.sorteio_numero) || 0)) + 1;
  const { data: ins, error } = await sb.from("sorteio_resultados").insert({
    coleta_id: col.id, permalink: col.permalink, shortcode: col.shortcode, sorteio_numero: numero,
    total_participantes: lista.length, participantes: lista, lista_hash: listaHash, semente,
    semente_final: sementeFinal, quantidade: k, resultado, algoritmo: ALG,
    excluidos, anteriores: anteriores.map((r) => r.id),
    desclassificados, reinstalados, impedidos, filtro_versao: FILTRO_VERSAO,
  }).select("*").single();
  if (error) {
    // clique duplo ou dois operadores ao mesmo tempo: devolve o sorteio que já foi registrado com este número
    const { data: corrida } = await sb.from("sorteio_resultados").select("*").eq("shortcode", col.shortcode).eq("sorteio_numero", numero).maybeSingle();
    if (corrida && corrida.coleta_id === col.id) return { ...corrida, ja_existia: true };
    throw new Erro(500, "Falha ao registrar o sorteio: " + error.message);
  }
  await registrar("SORTEIO_REALIZADO", {
    resultado_id: ins.id, coleta_id: col.id, permalink: col.permalink, sorteio_numero: ins.sorteio_numero, novo_sorteio: novo,
    total_participantes: lista.length, ja_sorteados_excluidos: excluidos.length, desclassificados: desclassificados.length, reinstalados: reinstalados.length, impedidos: impedidos.length, lista_hash: listaHash, semente_final: sementeFinal, ganhador: resultado[0],
  }, req);
  return { ...ins, ja_existia: false };
}

// "Limpar sorteios realizados": arquiva todos os sorteios ativos (nada é apagado) e grava no log de auditoria
async function limparSorteios(motivo: string, req: Request) {
  const m = motivo.trim().slice(0, 200);
  if (!m) throw new Erro(400, "Informe o motivo da limpeza.");
  const arq = await arquivadosSet();
  const { data } = await sb.from("sorteio_resultados").select("id, shortcode, sorteio_numero, resultado").order("realizado_em", { ascending: true });
  const alvo = (data ?? []).filter((r: any) => !arq.has(String(r.id)));
  if (!alvo.length) return { arquivados: 0 };
  const { error } = await sb.from("sorteio_arquivados").insert(alvo.map((r: any) => ({ resultado_id: r.id, motivo: m })));
  if (error) throw new Erro(500, "Falha ao arquivar os sorteios: " + error.message);
  await registrar("SORTEIOS_LIMPOS", {
    quantidade: alvo.length, motivo: m,
    sorteios: alvo.map((r: any) => ({ id: r.id, publicacao: r.shortcode, numero: r.sorteio_numero, ganhador: r.resultado?.[0] })),
  }, req);
  return { arquivados: alvo.length };
}

// O operador limpou a lista na tela (a coleta continua guardada, imutável)
async function limparLista(coletaId: string | null, sorteada: boolean, req: Request) {
  let resumo: Record<string, unknown> = {};
  if (coletaId) {
    const { data } = await sb.from("sorteio_coletas").select("permalink, total_coletado").eq("id", coletaId).maybeSingle();
    if (data) resumo = { permalink: data.permalink, total_coletado: data.total_coletado };
  }
  await registrar("LISTA_LIMPA", { coleta_id: coletaId, sorteada, ...resumo }, req);
  return { ok: true };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

Deno.serve(async (req: Request) => {
  const h = { ...cors(req), "Content-Type": "application/json; charset=utf-8" };
  if (req.method === "OPTIONS") return new Response(null, { headers: h });
  try {
    const q = new URL(req.url).searchParams;
    let body: unknown;
    if (req.method === "POST" && q.get("importar")) {
      await exigirOperador(req);
      const corpo = await req.json().catch(() => { throw new Erro(400, "Corpo inválido."); });
      return new Response(JSON.stringify(await importar(corpo, req)), { headers: h });
    }
    if (req.method !== "GET") throw new Erro(405, "Método não permitido.");
    if (q.get("acao") === "status") {
      const token = await obterToken();
      const A = apiDe(token);
      const eu = await ig(`${A.base}/${A.id}?fields=id,username&access_token=${encodeURIComponent(token)}`);
      body = { conectado: true, conta: eu.username };
    } else if (q.get("auditoria")) {
      if (q.get("ultimos")) {
        const n = Math.min(200, parseInt(q.get("ultimos")!) || 30);
        const { data } = await sb.from("sorteio_auditoria").select("seq, ts_txt, evento, dados, prev_hash, hash")
          .order("seq", { ascending: false }).limit(n);
        body = data ?? [];
      } else {
        const depois = parseInt(q.get("depois") ?? "0") || 0;
        const lim = Math.min(500, parseInt(q.get("limite") ?? "200") || 200);
        const { data } = await sb.from("sorteio_auditoria").select("seq, ts_txt, evento, dados, prev_hash, hash")
          .gt("seq", depois).order("seq", { ascending: true }).limit(lim);
        body = data ?? [];
      }
    } else if (q.get("impedidos")) {
      await exigirOperador(req);
      body = await gerirImpedidos(q.get("impedidos")!, q, req);
    } else if (q.get("limparsorteios")) {
      await exigirOperador(req);
      body = await limparSorteios(q.get("motivo") ?? "", req);
    } else if (q.get("limpar")) {
      await exigirOperador(req);
      const v = q.get("limpar")!;
      body = await limparLista(UUID.test(v) ? v : null, q.get("sorteada") === "1", req);
    } else if (q.get("seguir")) {
      await exigirOperador(req);
      const id = q.get("seguir")!;
      if (!UUID.test(id)) throw new Erro(400, "Identificador inválido.");
      body = await verificarSeguidor(id, q.get("usuario") ?? "", req);
    } else if (q.get("coleta")) {
      const id = q.get("coleta")!;
      if (!UUID.test(id)) throw new Erro(400, "Identificador inválido.");
      const { data } = await sb.from("sorteio_coletas")
        .select("id, coletado_em, conta, permalink, media_id, comments_count_instagram, total_coletado, inclui_respostas, hash, fonte, dados")
        .eq("id", id).maybeSingle();
      if (!data) throw new Erro(404, "Coleta não encontrada.");
      body = data;
    } else if (q.get("resultado")) {
      const id = q.get("resultado")!;
      if (!UUID.test(id)) throw new Erro(400, "Identificador inválido.");
      let { data } = await sb.from("sorteio_resultados").select("*").eq("id", id).maybeSingle();
      if (!data) ({ data } = await sb.from("sorteio_resultados").select("*").eq("coleta_id", id).order("sorteio_numero", { ascending: false }).limit(1).maybeSingle());
      if (!data) throw new Erro(404, "Sorteio não encontrado.");
      const { data: arq } = await sb.from("sorteio_arquivados").select("arquivado_em, motivo").eq("resultado_id", data.id).maybeSingle();
      body = arq ? { ...data, arquivado_em: arq.arquivado_em, arquivado_motivo: arq.motivo } : data;
    } else if (q.get("historico")) {
      const arq = await arquivadosSet();
      const { data } = await sb.from("sorteio_resultados")
        .select("id, realizado_em, coleta_id, permalink, sorteio_numero, total_participantes, resultado")
        .order("realizado_em", { ascending: false }).limit(200);
      body = (data ?? []).filter((r: any) => !arq.has(String(r.id))).slice(0, 30);
    } else if (q.get("url")) {
      await exigirOperador(req);
      body = await coletar(q.get("url")!, q.get("respostas") !== "0", req);
    } else if (q.get("sortear")) {
      await exigirOperador(req);
      const id = q.get("sortear")!;
      if (!UUID.test(id)) throw new Erro(400, "Identificador inválido.");
      body = await sortear(id, parseInt(q.get("suplentes") ?? "0") || 0, q.get("novo") === "1", lerDecisoes(q.get("decisoes")), req);
    } else {
      throw new Erro(400, "Requisição inválida.");
    }
    return new Response(JSON.stringify(body), { headers: h });
  } catch (e) {
    const st = e instanceof Erro ? e.status : 500;
    return new Response(JSON.stringify({ erro: e instanceof Error ? e.message : String(e) }), { status: st, headers: h });
  }
});
