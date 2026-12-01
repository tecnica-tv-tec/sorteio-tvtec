// Função "sorteio-instagram" — lê os comentários de uma publicação da própria conta
// pela API oficial do Instagram (Instagram API with Instagram Login) e grava a coleta
// de forma imutável na tabela public.sorteio_coletas.
//
// GET ?acao=status                    -> conta conectada
// GET ?url=<link da publicação>&respostas=1|0 -> coleta os comentários
// GET ?coleta=<uuid>                  -> metadados + hash de uma coleta (verificação pública)
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const IG = "https://graph.instagram.com";
const ORIGENS = ["https://tecnica-tv-tec.github.io", "http://localhost:8765"];
const LIMITE_COLETAS_HORA = 20;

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
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, authorization, apikey, x-client-info",
    "Vary": "Origin",
  };
}

async function sha256(s: string): Promise<string> {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function ig(url: string) {
  const r = await fetch(url);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) {
    const m = j?.error?.message ?? `HTTP ${r.status}`;
    throw new Erro(502, `Instagram respondeu com erro: ${m}`);
  }
  return j;
}

async function obterToken(): Promise<string> {
  const { data } = await sb.from("sorteio_ig_token").select("token, atualizado_em").eq("id", 1).maybeSingle();
  let token = data?.token ?? Deno.env.get("IG_ACCESS_TOKEN") ?? "";
  if (!token) {
    throw new Erro(503, "Conta do Instagram ainda não conectada: falta configurar o token (IG_ACCESS_TOKEN) no Supabase.");
  }
  // Token de longa duração vale 60 dias; renova automaticamente a cada 7 dias de uso.
  const idade = data ? Date.now() - Date.parse(data.atualizado_em) : Infinity;
  if (idade > 7 * 864e5) {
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
  if (!m) throw new Erro(400, "Link inválido. Use o link da publicação, ex.: https://www.instagram.com/p/XXXXXXXX/");
  return m[1];
}

type Comentario = { id: string; username: string; text: string; timestamp: string; resposta: boolean; pai: string | null };

async function coletar(link: string, respostas: boolean) {
  const { count } = await sb.from("sorteio_coletas").select("id", { count: "exact", head: true })
    .gte("coletado_em", new Date(Date.now() - 3600e3).toISOString());
  if ((count ?? 0) >= LIMITE_COLETAS_HORA) throw new Erro(429, "Muitas coletas na última hora. Aguarde alguns minutos.");

  const sc = extrairShortcode(link);
  const tk = encodeURIComponent(await obterToken());
  const eu = await ig(`${IG}/me?fields=id,username&access_token=${tk}`);

  // Localiza a publicação entre as mídias da própria conta
  let media: any = null;
  let next: string | null = `${IG}/me/media?fields=id,shortcode,permalink,timestamp,comments_count,caption&limit=100&access_token=${tk}`;
  for (let p = 0; p < 60 && next && !media; p++) {
    const j = await ig(next);
    media = (j.data ?? []).find((x: any) => x.shortcode === sc || (x.permalink ?? "").includes(`/${sc}/`)) ?? null;
    next = j.paging?.next ?? null;
  }
  if (!media) throw new Erro(404, `Publicação não encontrada na conta @${eu.username}. O link precisa ser de uma publicação desta conta.`);

  // Lê todos os comentários (paginação completa) e, se pedido, as respostas
  const out: Comentario[] = [];
  next = `${IG}/${media.id}/comments?fields=id,username,text,timestamp&limit=50&access_token=${tk}`;
  let paginas = 0;
  while (next && paginas < 5000) {
    const j = await ig(next);
    paginas++;
    for (const c of j.data ?? []) {
      out.push({ id: c.id, username: c.username ?? "", text: c.text ?? "", timestamp: c.timestamp ?? "", resposta: false, pai: null });
      if (respostas) {
        let rn: string | null = `${IG}/${c.id}/replies?fields=id,username,text,timestamp&limit=50&access_token=${tk}`;
        while (rn) {
          const rj = await ig(rn);
          for (const r of rj.data ?? []) {
            out.push({ id: r.id, username: r.username ?? "", text: r.text ?? "", timestamp: r.timestamp ?? "", resposta: true, pai: c.id });
          }
          rn = rj.paging?.next ?? null;
        }
      }
    }
    next = j.paging?.next ?? null;
  }

  const hash = await sha256(JSON.stringify(out));
  const { data: ins, error } = await sb.from("sorteio_coletas").insert({
    conta: eu.username, permalink: media.permalink, shortcode: sc, media_id: media.id,
    comments_count_instagram: media.comments_count ?? null, total_coletado: out.length,
    inclui_respostas: respostas, hash, dados: out,
  }).select("id, coletado_em").single();
  if (error) throw new Erro(500, "Falha ao registrar a coleta: " + error.message);

  return {
    coleta_id: ins.id, coletado_em: ins.coletado_em, conta: eu.username,
    media: { id: media.id, permalink: media.permalink, timestamp: media.timestamp, comments_count: media.comments_count ?? null, legenda: (media.caption ?? "").slice(0, 200) },
    inclui_respostas: respostas, total: out.length, hash, comentarios: out,
  };
}

Deno.serve(async (req: Request) => {
  const h = { ...cors(req), "Content-Type": "application/json; charset=utf-8" };
  if (req.method === "OPTIONS") return new Response(null, { headers: h });
  try {
    if (req.method !== "GET") throw new Erro(405, "Método não permitido.");
    const u = new URL(req.url);
    let body: unknown;
    if (u.searchParams.get("acao") === "status") {
      const tk = encodeURIComponent(await obterToken());
      const eu = await ig(`${IG}/me?fields=id,username&access_token=${tk}`);
      body = { conectado: true, conta: eu.username };
    } else if (u.searchParams.get("coleta")) {
      const id = u.searchParams.get("coleta")!;
      if (!/^[0-9a-f-]{36}$/i.test(id)) throw new Erro(400, "Identificador de coleta inválido.");
      const { data } = await sb.from("sorteio_coletas")
        .select("id, coletado_em, conta, permalink, media_id, comments_count_instagram, total_coletado, inclui_respostas, hash, dados")
        .eq("id", id).maybeSingle();
      if (!data) throw new Erro(404, "Coleta não encontrada.");
      body = data;
    } else if (u.searchParams.get("url")) {
      body = await coletar(u.searchParams.get("url")!, u.searchParams.get("respostas") !== "0");
    } else {
      throw new Erro(400, "Informe ?url=<link da publicação>.");
    }
    return new Response(JSON.stringify(body), { headers: h });
  } catch (e) {
    const st = e instanceof Erro ? e.status : 500;
    const msg = e instanceof Error ? e.message : String(e);
    return new Response(JSON.stringify({ erro: msg }), { status: st, headers: h });
  }
});
