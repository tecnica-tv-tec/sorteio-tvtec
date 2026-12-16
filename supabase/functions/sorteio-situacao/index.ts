// Função "sorteio-situacao": marca cada ganhador como classificado ou desclassificado.
// Cada marcação é um evento no registro de auditoria encadeado; vale a mais recente.
//   GET                                           -> público: situação atual por sorteio
//   POST {resultado_id, status, motivo}           -> operador (cabeçalho x-sorteio-pin)
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const ORIGENS = ["https://tecnica-tv-tec.github.io", "http://localhost:8765"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

async function sha256(s: string): Promise<string> {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  const o = req.headers.get("origin") ?? "";
  const h = {
    "Access-Control-Allow-Origin": ORIGENS.includes(o) ? o : ORIGENS[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, x-sorteio-pin",
    "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8",
  };
  const responder = (corpo: unknown, status = 200) => new Response(JSON.stringify(corpo), { status, headers: h });
  if (req.method === "OPTIONS") return new Response(null, { headers: h });
  try {
    if (req.method === "GET") {
      const { data, error } = await sb.from("sorteio_auditoria").select("dados").eq("evento", "GANHADOR_SITUACAO")
        .order("seq", { ascending: true });
      if (error) return responder({ erro: error.message }, 500);
      const atual: Record<string, { status: string; motivo: string }> = {};
      for (const e of data ?? []) {
        const d = typeof e.dados === "string" ? JSON.parse(e.dados) : e.dados;
        atual[d.resultado_id] = { status: d.status, motivo: d.motivo ?? "" };
      }
      return responder(atual);
    }
    if (req.method !== "POST") return responder({ erro: "Método não permitido." }, 405);

    const pin = Deno.env.get("SORTEIO_PIN") ?? "";
    if (!pin) return responder({ erro: "Senha do operador ainda não configurada." }, 503);
    const [a, b] = await Promise.all([sha256(req.headers.get("x-sorteio-pin") ?? ""), sha256(pin)]);
    if (a !== b) {
      await new Promise((r) => setTimeout(r, 800));
      return responder({ erro: "Senha do operador incorreta." }, 401);
    }
    const c = await req.json().catch(() => ({}));
    const id = String(c.resultado_id ?? ""), status = String(c.status ?? "");
    const motivo = String(c.motivo ?? "").trim().slice(0, 200);
    if (!UUID.test(id)) return responder({ erro: "Identificador inválido." }, 400);
    if (status !== "classificado" && status !== "desclassificado") return responder({ erro: "Situação inválida." }, 400);
    if (status === "desclassificado" && !motivo) return responder({ erro: "Informe o motivo da desclassificação." }, 400);
    const { data: r } = await sb.from("sorteio_resultados").select("id, sorteio_numero, resultado").eq("id", id).maybeSingle();
    if (!r) return responder({ erro: "Sorteio não encontrado." }, 404);

    const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "desconhecido";
    const operador = (await sha256(ip + "|" + (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""))).slice(0, 12);
    const { error } = await sb.rpc("sorteio_log", {
      p_evento: "GANHADOR_SITUACAO",
      p_dados: JSON.stringify({ resultado_id: id, usuario: String(r.resultado?.[0] ?? ""), sorteio_numero: r.sorteio_numero, status, motivo, operador }),
    });
    if (error) return responder({ erro: "Falha ao registrar: " + error.message }, 500);
    return responder({ resultado_id: id, status, motivo });
  } catch (e) {
    return responder({ erro: e instanceof Error ? e.message : String(e) }, 500);
  }
});
