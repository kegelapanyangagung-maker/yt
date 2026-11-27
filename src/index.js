const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Webhook-Secret",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") return new Response(null,{headers:CORS});

    // Create QRIS via PayKita. API key stays server-side.
    if (url.pathname === "/api/payment/create" && request.method === "POST") {
      try {
        const input = await request.json();
        const amount = Number(input.amount);
        if (!Number.isInteger(amount) || amount < 1000) {
          return json({success:false,message:"Nominal minimal Rp1.000"},400);
        }
        if (!env.PAYKITA_API_KEY) return json({success:false,message:"PAYKITA_API_KEY belum diset"},500);

        const reference = "WP-" + crypto.randomUUID().replaceAll("-","").slice(0,16).toUpperCase();
        const r = await fetch("https://pay.digikita.id/api/create-me", {
          method:"POST",
          headers:{
            "Content-Type":"application/json",
            "x-api-key":env.PAYKITA_API_KEY
          },
          body:JSON.stringify({
            amount,
            reference,
            webhook_url: `${url.origin}/webhook/paykita`
          })
        });

        const data = await r.json();
        if (!r.ok || data.status === "create_failed") {
          return json({success:false,message:data.message||"PayKita gagal membuat pembayaran",provider:data},502);
        }

        const transactionId = data.order_id || reference;
        if (env.DB) {
          await env.DB.prepare(`
            INSERT INTO transactions
            (transaction_id, amount, status, provider_reference, checkout_url, qris_string, raw_payload, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ON CONFLICT(transaction_id) DO UPDATE SET
              provider_reference=excluded.provider_reference,
              checkout_url=excluded.checkout_url,
              qris_string=excluded.qris_string,
              raw_payload=excluded.raw_payload
          `).bind(
            transactionId,
            Number(data.nominal || amount),
            "PENDING",
            data.trx_reference || "",
            data.checkout_url || "",
            data.qris_string || "",
            JSON.stringify(data)
          ).run();
        }

        return json({success:true, transaction_id:transactionId, payment:data});
      } catch(e) {
        return json({success:false,message:e.message},500);
      }
    }

    // PayKita webhook: verify HMAC-SHA256 over timestamp.rawBody.
    if (url.pathname === "/webhook/paykita" && request.method === "POST") {
      const raw = await request.text();
      const timestamp = request.headers.get("x-paykita-timestamp") || "";
      const signature = request.headers.get("x-paykita-signature") || "";

      if (env.PAYKITA_WEBHOOK_SECRET) {
        const expected = await hmacHex(env.PAYKITA_WEBHOOK_SECRET, `${timestamp}.${raw}`);
        const received = signature.startsWith("v1=") ? signature.slice(3) : signature;
        if (!timingSafeEqual(expected, received)) {
          return json({ok:false,message:"Invalid signature"},401);
        }
      }

      try {
        const event = JSON.parse(raw);
        if (event.event === "webhook.test") return json({ok:true});

        const d = event.data || {};
        const tx = d.reference || d.order_id;
        const status = normalizeStatus(d.status);

        if (tx && env.DB) {
          await env.DB.prepare(`
            UPDATE transactions
            SET status=?, provider_reference=?, raw_payload=?
            WHERE transaction_id=?
          `).bind(status, d.order_id || "", raw, tx).run();
        }

        return json({ok:true});
      } catch(e) {
        return json({ok:false,message:"Invalid JSON"},400);
      }
    }

    if (url.pathname === "/api/transactions" && request.method === "GET") {
      if (!env.DB) return json({success:true,transactions:[]});
      const r=await env.DB.prepare(`
        SELECT id,transaction_id,amount,status,provider_reference,checkout_url,created_at
        FROM transactions ORDER BY id DESC LIMIT 100
      `).all();
      return json({success:true,transactions:r.results||[]});
    }

    if (url.pathname === "/api/stats" && request.method === "GET") {
      if (!env.DB) return json({success:true,stats:{total:0,paid:0,pending:0,revenue:0}});
      const r=await env.DB.prepare(`
        SELECT COUNT(*) total,
        SUM(CASE WHEN status='PAID' THEN 1 ELSE 0 END) paid,
        SUM(CASE WHEN status='PENDING' THEN 1 ELSE 0 END) pending,
        COALESCE(SUM(CASE WHEN status='PAID' THEN amount ELSE 0 END),0) revenue
        FROM transactions
      `).first();
      return json({success:true,stats:r});
    }

    if (url.pathname === "/health") return json({app:"WannerPay",provider:"PayKita",status:"online"});

    return env.ASSETS ? env.ASSETS.fetch(request) : new Response("WannerPay",{status:404});
  }
};

function normalizeStatus(s){
  s=String(s||"").toLowerCase();
  if(s==="paid"||s==="success"||s==="settled") return "PAID";
  if(s==="expired") return "EXPIRED";
  if(s==="cancelled"||s==="canceled") return "CANCELLED";
  if(s==="failed") return "FAILED";
  return "PENDING";
}
async function hmacHex(secret,message){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
function timingSafeEqual(a,b){
  if(a.length!==b.length)return false;
  let x=0; for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i); return x===0;
}
function json(data,status=200){
  return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json",...CORS}});
}
