// Edge Function: analyze-contract
// يقرأ صورة عقد كراء عبر Gemini دون كشف المفتاح للمتصفح.
// الأسرار المطلوبة (Supabase → Edge Functions → Secrets):
//   GEMINI_API_KEY
// المتغيرات التالية تُحقن تلقائياً: SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
import { createClient } from "npm:@supabase/supabase-js@2";

const ALLOWED_ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "*";
const cors = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const ALLOWED_MIME = new Set(["image/jpeg", "image/png", "image/webp"]);
const MAX_B64_CHARS = 7_000_000; // ≈ 5 MB
const ALLOWED_ROLES = ["owner", "manager"]; // نفس صلاحيات cargo_contracts

const PROMPT = `استخرج بيانات عقد كراء سيارة من الصورة وأعد JSON فقط دون أي نص إضافي بهذه الحقول:
{
  "contract_no": "رقم العقد أو null",
  "contract_date": "YYYY-MM-DD أو null",
  "client_name": "اسم الحريف أو null",
  "vehicle_name": "السيارة أو رقم اللوحة أو null",
  "total_amount": رقم المبلغ الجملي بالدينار أو 0,
  "advance_amount": رقم التسبيق أو 0,
  "notes": "ملاحظة مختصرة حول وضوح الصورة أو الشروط"
}`;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json(405, { error: "method_not_allowed" });

  try {
    // 1) المصادقة: نستعمل JWT القادم من المتصفح
    const authHeader = req.headers.get("Authorization") ?? "";
    const userClient = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_ANON_KEY")!,
      { global: { headers: { Authorization: authHeader } } },
    );
    const { data: { user }, error: userErr } = await userClient.auth.getUser();
    if (userErr || !user) return json(401, { error: "unauthenticated" });

    // 2) التفويض: موظف نشط بدور owner أو manager (RLS تسمح للمستخدم بقراءة سطره)
    const { data: au, error: auErr } = await userClient
      .from("admin_users").select("active, role").eq("user_id", user.id).maybeSingle();
    if (auErr || !au || au.active !== true || !ALLOWED_ROLES.includes(au.role)) {
      return json(403, { error: "forbidden" });
    }

    // 3) التحقق من المدخلات
    let body: { image_base64?: string; mime?: string };
    try { body = await req.json(); } catch { return json(400, { error: "bad_json" }); }
    const mime = String(body.mime ?? "");
    const b64 = String(body.image_base64 ?? "");
    if (!ALLOWED_MIME.has(mime)) return json(400, { error: "unsupported_mime" });
    if (!b64 || b64.length > MAX_B64_CHARS || !/^[A-Za-z0-9+/=]+$/.test(b64)) {
      return json(400, { error: "invalid_image" });
    }

    const geminiKey = Deno.env.get("GEMINI_API_KEY");
    if (!geminiKey) return json(500, { error: "server_not_configured" });

    // 4) الاستدعاء (المفتاح في الترويسة لا في الرابط)
    const gRes = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-goog-api-key": geminiKey },
        body: JSON.stringify({
          contents: [{ parts: [{ text: PROMPT }, { inline_data: { mime_type: mime, data: b64 } }] }],
          generationConfig: { responseMimeType: "application/json" },
        }),
      },
    );
    const gData = await gRes.json().catch(() => ({}));
    if (!gRes.ok) return json(502, { error: "ai_upstream_error" });

    const rawText: string = gData?.candidates?.[0]?.content?.parts?.[0]?.text ?? "";
    const m = rawText.match(/\{[\s\S]*\}/);
    if (!m) return json(422, { error: "no_json_extracted" });
    let parsed: Record<string, unknown>;
    try { parsed = JSON.parse(m[0]); } catch { return json(422, { error: "invalid_json_from_ai" }); }

    // 5) سجل تدقيق (لا يُخزَّن محتوى الصورة)؛ فشله لا يوقف الطلب
    try {
      const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
      await admin.from("audit_logs").insert([{
        actor: user.id, actor_email: user.email ?? null, level: "info",
        action: "ai.contract_analyze", entity: "cargo_contracts",
        details: { mime, approx_bytes: Math.round(b64.length * 0.75) },
      }]);
    } catch (_) { /* ignore */ }

    return json(200, { ok: true, data: parsed });
  } catch (_) {
    return json(500, { error: "internal_error" });
  }
});
