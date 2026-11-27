# WannerPay + PayKita

Integrasi server-side dengan PayKita (`pay.digikita.id`) dan Cloudflare Workers.

## Setup
1. `npx wrangler d1 create wannerpay-db`
2. Masukkan database_id ke wrangler.toml
3. `npx wrangler d1 execute wannerpay-db --remote --file=./schema.sql`
4. `npx wrangler secret put PAYKITA_API_KEY`
5. `npx wrangler secret put PAYKITA_WEBHOOK_SECRET`
6. `npx wrangler login`
7. `npx wrangler deploy`

Webhook:
`https://DOMAIN-WORKER/webhook/paykita`

API key dan webhook secret tidak ditaruh di GitHub/source code.
