# Amrut & Priyanka — PriyAmrut

A first implementation foundation for the wedding website. The original supplied HTML is preserved at `public/index.html` as the design reference.

## What is included in this first coding milestone

- Node/Express backend scaffold.
- Supabase PostgreSQL schema for dreams, contributors, contributions, letters and payment webhook events.
- Public summary API that returns only percentages, contributor count and supporter names (not amounts, targets or dream-to-person associations).
- Public letters submission/listing endpoints. New letters are pending moderation by default.
- Razorpay order creation, signature verification and webhook handling for captured, failed and refunded payments.
- Basic API rate limiting and environment-variable configuration.

## Important current status

This is the backend foundation, not a finished launch-ready website. The existing HTML has not yet been wired to these endpoints, and the admin authentication/moderation UI still needs implementation. Do not accept live payments yet. Use Razorpay test credentials until the full payment lifecycle and webhook configuration have been tested.

## Setup

1. Install Node.js 20+.
2. Copy `.env.example` to `.env` and fill in Supabase and Razorpay **test** credentials.
3. In Supabase SQL Editor, run `supabase/schema.sql`.
4. Run `npm install`.
5. Run `npm run dev`.
6. Open `http://localhost:3000`.

## Environment variables

See `.env.example`. Never put the Supabase service-role key, Razorpay secret or webhook secret in browser JavaScript or commit `.env` to Git.

## API endpoints

- `GET /api/health`
- `GET /api/public/summary`
- `GET /api/public/letters`
- `POST /api/public/letters` with `{ "name": "...", "message": "...", "consent": true }`
- `POST /api/payments/order` with `{ "dream": "honeymoon|home|car", "name": "...", "amount": 1000 }`
- `POST /api/payments/verify` with Razorpay checkout response fields
- `POST /api/payments/webhook` (configure this URL in Razorpay; raw-body signature verification is enabled)

## Before production

- Implement and test organiser authentication and admin-only APIs/UI.
- Wire the existing frontend to the public and payment endpoints.
- Add contributor identity deduplication with an explicit consent model.
- Configure and test Razorpay webhook events and refund reconciliation.
- Review privacy notice, payment-gateway terms, KYC and settlement account requirements.
- Add backups, monitoring, production rate limits and security review.
