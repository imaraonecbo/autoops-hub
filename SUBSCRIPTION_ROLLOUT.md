# Recurring billing rollout — do not enable until all gates pass

## PayPal Kenya availability

PayPal Kenya advertises Subscriptions as part of PayPal Checkout with no monthly/setup fee and transaction fees charged when paid. Merchant account eligibility, verification, supported currencies, account limitations and actual API access remain subject to PayPal's account checks. Source: https://www.paypal.com/ke/business/accept-payments/checkout/recurring?locale.x=en_KE

Official API reference: https://developer.paypal.com/api/subscriptions/v1
Create subscription request: https://developer.paypal.com/api/subscriptions/v1/definitions/subscription_request_post/
Subscription webhook events: https://developer.paypal.com/docs/subscriptions/reference/webhooks/

## Proposed monthly plans (validation prices, not yet active)

- Starter — USD 19/month — 30 jobs/month; 2,500 rows/file; CSV.
- Team — USD 49/month — 150 jobs/month; 25,000 rows/file; CSV, XLS/XLSX, JSON, log analysis.
- Operations — USD 99/month — 500 jobs/month; 250,000 rows/file; catalog/order/identity export processing.

Plan IDs must be generated in the same PayPal Live REST application as the existing live credentials. Store only PayPal plan IDs as environment variables:
- PAYPAL_PLAN_STARTER_ID
- PAYPAL_PLAN_TEAM_ID
- PAYPAL_PLAN_OPERATIONS_ID

Never add a client secret, webhook secret, access token or private key to Git. Do not replace the current PayPal Live credentials. The browser receives only the public client ID and PayPal plan IDs.

## Implementation requirements before live recurring checkout

1. Create one PayPal product and three monthly fixed-price billing plans. Confirm currency USD, billing interval one month, plan status ACTIVE, payment failure threshold and any trial/discount settings.
2. Register the existing webhook URL `https://autoops-hub-production.onrender.com/api/v1/payments/paypal-webhook` against the exact REST app that owns the current live credentials. Subscribe to:
   - BILLING.SUBSCRIPTION.CREATED
   - BILLING.SUBSCRIPTION.ACTIVATED
   - BILLING.SUBSCRIPTION.UPDATED
   - BILLING.SUBSCRIPTION.CANCELLED
   - BILLING.SUBSCRIPTION.SUSPENDED
   - BILLING.SUBSCRIPTION.EXPIRED
   - BILLING.SUBSCRIPTION.PAYMENT.FAILED
   - PAYMENT.SALE.COMPLETED
   - PAYMENT.SALE.REFUNDED
   - PAYMENT.SALE.REVERSED
3. Deploy the schema migration `20261201090000_autoops_recurring_subscriptions.sql` to the existing Supabase project before deploying code that calls its RPC.
4. Implement server-created subscriptions using `POST /v1/billing/subscriptions`, with the selected active plan ID, authenticated user ID as custom_id, HTTPS return/cancel URLs, and an idempotency key.
5. Verify every webhook using PayPal's signature verification API. Never trust browser callbacks as evidence of payment.
6. On activation, bind PayPal subscription ID to the server-created pending row and account. On each PAYMENT.SALE.COMPLETED, validate subscription ID, plan ID, currency and exact recurring amount; then call the idempotent database RPC to add one monthly allowance. Duplicate webhooks must not grant extra credits.
7. On failed payments, mark PAST_DUE and apply a clearly disclosed grace policy. On cancellation, suspension, expiry, refund or reversal, update access and entitlements according to a documented policy. A cancelled subscription should retain access only through a verified paid-through date.
8. Add authenticated customer endpoints to show subscription status, next billing date and cancellation instructions. Cancellation should call PayPal's subscription cancel API; never require a customer to email support to stop billing.
9. Update the UI to use the PayPal JS SDK with `vault=true&intent=subscription` and `createSubscription`; remove one-time price copy from customer-facing pages. Keep historical one-time capture endpoints for legacy records only.
10. Add tests for plan mapping, unauthenticated access, wrong user, plan mismatch, amount mismatch, webhook signature failure, duplicate sale IDs, failed renewal, cancel/expiry, refund/reversal, and monthly quota reset.

## Critical migration review

The existing code's one-time tiers are USD 79/149/299 and credits 30/300/1500. The proposed subscription tiers are USD 19/49/99 and credits 30/150/500. Do not mix these amounts or reuse the one-time checkout UI. The new migration is a database foundation only; it does not by itself implement a working subscription checkout. It must not be deployed as a claim that subscriptions are live.

## Launch verification

- Test only with a PayPal-approved testing path in a non-production environment before enabling live plans. Do not use fake capture events.
- Verify a real low-priced live subscription only after owner approval and clear disclosure of the charge.
- Confirm first payment, next-cycle renewal, duplicate webhook, failed payment, cancellation and paid-through access.
- Reconcile every PayPal sale ID to one subscription payment row and one quota grant.
- If any check fails, keep subscription checkout disabled; retain the existing production checkout until a verified cutover plan is approved.
