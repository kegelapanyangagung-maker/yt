const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, X-Webhook-Secret, x-paykita-timestamp, x-paykita-signature",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS,
      });
    }

    // =========================================================
    // CREATE PAYMENT
    // POST /api/payment/create
    // =========================================================
    if (
      url.pathname === "/api/payment/create" &&
      request.method === "POST"
    ) {
      try {
        let input;

        try {
          input = await request.json();
        } catch {
          return json(
            {
              success: false,
              message: "Request body harus berupa JSON",
            },
            400
          );
        }

        const amount = Number(input.amount);

        if (!Number.isInteger(amount) || amount < 1000) {
          return json(
            {
              success: false,
              message: "Nominal minimal Rp1.000",
            },
            400
          );
        }

        if (!env.PAYKITA_API_KEY) {
          return json(
            {
              success: false,
              message: "PAYKITA_API_KEY belum diset di Cloudflare",
            },
            500
          );
        }

        /*
         * Reference milik WannerPay.
         * Reference ini akan dikirim ke PayKita
         * dan dipakai kembali saat webhook.
         */
        const reference =
          "WP-" +
          crypto
            .randomUUID()
            .replaceAll("-", "")
            .slice(0, 16)
            .toUpperCase();

        const webhookUrl = `${url.origin}/webhook/paykita`;

        const providerResponse = await fetch(
          "https://pay.digikita.id/api/create-me",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json",
              "x-api-key": env.PAYKITA_API_KEY,
            },
            body: JSON.stringify({
              amount,
              reference,
              webhook_url: webhookUrl,
            }),
          }
        );

        /*
         * Jangan langsung response.json().
         * PayKita kadang dapat mengembalikan HTML/plain text.
         */
        const responseText = await providerResponse.text();

        let data;

        try {
          data = JSON.parse(responseText);
        } catch {
          return json(
            {
              success: false,
              message: "PayKita mengembalikan response bukan JSON",
              http_status: providerResponse.status,
              response: responseText.slice(0, 2000),
            },
            502
          );
        }

        /*
         * Tangani error dari HTTP maupun response PayKita.
         */
        if (!providerResponse.ok) {
          return json(
            {
              success: false,
              message:
                data.message ||
                data.error ||
                "PayKita gagal membuat pembayaran",
              http_status: providerResponse.status,
              provider: data,
            },
            502
          );
        }

        if (
          data.status === "create_failed" ||
          data.success === false ||
          data.error
        ) {
          return json(
            {
              success: false,
              message:
                data.message ||
                data.error ||
                "PayKita gagal membuat pembayaran",
              provider: data,
            },
            502
          );
        }

        /*
         * Prioritaskan order_id dari PayKita.
         * Jika tidak tersedia, gunakan reference WannerPay.
         */
        const transactionId =
          data.order_id ||
          data.transaction_id ||
          reference;

        const providerReference =
          data.trx_reference ||
          data.reference ||
          reference;

        /*
         * Simpan transaksi ke D1.
         */
        if (env.DB) {
          await env.DB.prepare(`
            INSERT INTO transactions
            (
              transaction_id,
              amount,
              status,
              provider_reference,
              checkout_url,
              qris_string,
              raw_payload,
              created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))

            ON CONFLICT(transaction_id) DO UPDATE SET
              amount=excluded.amount,
              provider_reference=excluded.provider_reference,
              checkout_url=excluded.checkout_url,
              qris_string=excluded.qris_string,
              raw_payload=excluded.raw_payload
          `)
            .bind(
              transactionId,
              Number(data.nominal || data.amount || amount),
              "PENDING",
              providerReference,
              data.checkout_url || "",
              data.qris_string || "",
              JSON.stringify(data)
            )
            .run();
        }

        return json({
          success: true,

          transaction_id: transactionId,

          reference,

          amount,

          payment: data,
        });
      } catch (error) {
        return json(
          {
            success: false,
            message: error?.message || "Internal server error",
          },
          500
        );
      }
    }

    // =========================================================
    // PAYKITA WEBHOOK
    // POST /webhook/paykita
    // =========================================================
    if (
      url.pathname === "/webhook/paykita" &&
      request.method === "POST"
    ) {
      const raw = await request.text();

      const timestamp =
        request.headers.get("x-paykita-timestamp") || "";

      const signature =
        request.headers.get("x-paykita-signature") || "";

      /*
       * Verifikasi HMAC jika secret tersedia.
       */
      if (env.PAYKITA_WEBHOOK_SECRET) {
        const expected = await hmacHex(
          env.PAYKITA_WEBHOOK_SECRET,
          `${timestamp}.${raw}`
        );

        const received = signature.startsWith("v1=")
          ? signature.slice(3)
          : signature;

        if (!timingSafeEqual(expected, received)) {
          return json(
            {
              ok: false,
              message: "Invalid signature",
            },
            401
          );
        }
      }

      let event;

      try {
        event = JSON.parse(raw);
      } catch {
        return json(
          {
            ok: false,
            message: "Invalid JSON",
          },
          400
        );
      }

      /*
       * Event test dari PayKita.
       */
      if (event.event === "webhook.test") {
        return json({
          ok: true,
          message: "Webhook test received",
        });
      }

      const d = event.data || event;

      /*
       * Ambil berbagai kemungkinan field reference.
       */
      const reference =
        d.reference ||
        d.merchant_reference ||
        d.external_id ||
        "";

      const orderId =
        d.order_id ||
        d.transaction_id ||
        d.id ||
        "";

      const providerReference =
        d.trx_reference ||
        d.reference ||
        orderId ||
        "";

      const status = normalizeStatus(
        d.status ||
        d.payment_status ||
        d.transaction_status
      );

      /*
       * Update transaksi.
       *
       * Pertama coba berdasarkan transaction_id.
       * Jika tidak ditemukan, coba provider_reference.
       */
      if (env.DB) {
        let result = null;

        if (reference) {
          result = await env.DB.prepare(`
            UPDATE transactions
            SET
              status=?,
              provider_reference=?,
              raw_payload=?
            WHERE transaction_id=?
               OR provider_reference=?
          `)
            .bind(
              status,
              providerReference,
              raw,
              reference,
              reference
            )
            .run();
        }

        /*
         * Jika reference tidak cocok,
         * coba order_id PayKita.
         */
        if (
          (!result || result.meta?.changes === 0) &&
          orderId
        ) {
          result = await env.DB.prepare(`
            UPDATE transactions
            SET
              status=?,
              provider_reference=?,
              raw_payload=?
            WHERE transaction_id=?
               OR provider_reference=?
          `)
            .bind(
              status,
              providerReference,
              raw,
              orderId,
              orderId
            )
            .run();
        }
      }

      return json({
        ok: true,
        status,
        reference,
        order_id: orderId,
      });
    }

    // =========================================================
    // GET TRANSACTIONS
    // GET /api/transactions
    // =========================================================
    if (
      url.pathname === "/api/transactions" &&
      request.method === "GET"
    ) {
      if (!env.DB) {
        return json({
          success: true,
          transactions: [],
        });
      }

      const result = await env.DB.prepare(`
        SELECT
          id,
          transaction_id,
          amount,
          status,
          provider_reference,
          checkout_url,
          created_at
        FROM transactions
        ORDER BY id DESC
        LIMIT 100
      `).all();

      return json({
        success: true,
        transactions: result.results || [],
      });
    }

    // =========================================================
    // GET STATS
    // GET /api/stats
    // =========================================================
    if (
      url.pathname === "/api/stats" &&
      request.method === "GET"
    ) {
      if (!env.DB) {
        return json({
          success: true,
          stats: {
            total: 0,
            paid: 0,
            pending: 0,
            revenue: 0,
          },
        });
      }

      const stats = await env.DB.prepare(`
        SELECT
          COUNT(*) AS total,

          SUM(
            CASE
              WHEN status='PAID'
              THEN 1
              ELSE 0
            END
          ) AS paid,

          SUM(
            CASE
              WHEN status='PENDING'
              THEN 1
              ELSE 0
            END
          ) AS pending,

          COALESCE(
            SUM(
              CASE
                WHEN status='PAID'
                THEN amount
                ELSE 0
              END
            ),
            0
          ) AS revenue

        FROM transactions
      `).first();

      return json({
        success: true,
        stats: stats || {
          total: 0,
          paid: 0,
          pending: 0,
          revenue: 0,
        },
      });
    }

    // =========================================================
    // HEALTH CHECK
    // GET /health
    // =========================================================
    if (
      url.pathname === "/health" &&
      request.method === "GET"
    ) {
      return json({
        app: "WannerPay",
        provider: "PayKita",
        status: "online",
        time: new Date().toISOString(),
      });
    }

    // =========================================================
    // FRONTEND
    // =========================================================
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("WannerPay", {
      status: 404,
      headers: CORS,
    });
  },
};


// =========================================================
// NORMALIZE PAYMENT STATUS
// =========================================================
function normalizeStatus(status) {
  const s = String(status || "")
    .trim()
    .toLowerCase();

  if (
    s === "paid" ||
    s === "success" ||
    s === "successful" ||
    s === "settled" ||
    s === "completed" ||
    s === "completed_payment"
  ) {
    return "PAID";
  }

  if (
    s === "expired" ||
    s === "expire"
  ) {
    return "EXPIRED";
  }

  if (
    s === "cancelled" ||
    s === "canceled" ||
    s === "cancel"
  ) {
    return "CANCELLED";
  }

  if (
    s === "failed" ||
    s === "failure"
  ) {
    return "FAILED";
  }

  return "PENDING";
}


// =========================================================
// HMAC SHA-256
// =========================================================
async function hmacHex(secret, message) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message)
  );

  return [...new Uint8Array(signature)]
    .map((byte) =>
      byte.toString(16).padStart(2, "0")
    )
    .join("");
}


// =========================================================
// TIMING SAFE STRING COMPARISON
// =========================================================
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  if (a.length !== b.length) {
    return false;
  }

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}


// =========================================================
// JSON RESPONSE
// =========================================================
function json(data, status = 200) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        ...CORS,
        "Content-Type": "application/json; charset=utf-8",
      },
    }
  );
}

Yang perlu kamu set di Cloudflare

Di Workers → Settings → Variables and Secrets, buat:

Key| Isi
"PAYKITA_API_KEY"| API key PayKita
"PAYKITA_WEBHOOK_SECRET"| Secret webhook PayKita

Keduanya sebaiknya dibuat sebagai Secret, bukan variable biasa.

Database D1 tetap menggunakan binding:

[[d1_databases]]
binding = "DB"
database_name = "wannerpay-db"
database_id = "DATABASE_ID_KAMU"

Endpoint WannerPay

Setelah deploy, endpoint utamanya:

POST /api/payment/create
GET  /api/transactions
GET  /api/stats
POST /webhook/paykita
GET  /health

Untuk membuat pembayaran, frontend mengirim:

{
  "amount": 10000
}

ke:

https://DOMAIN-WANNERPAY-KAMU/api/payment/create

Webhook PayKita diarahkan otomatis ke:

https://DOMAIN-WANNERPAY-KAMU/webhook/paykita

Catatan penting: saya mempertahankan endpoint PayKita "https://pay.digikita.id/api/create-me" dan format header yang ada di kode kamu. Kalau PayKita sebenarnya menggunakan format request/field webhook yang berbeda, kita perlu menyesuaikan berdasarkan dokumentasi atau contoh response webhook PayKita yang sebenarnya.

Setelah kode ini dipasang, jangan tes dari dashboard dulu. Tes "/health" terlebih dahulu, lalu "/api/payment/create".
