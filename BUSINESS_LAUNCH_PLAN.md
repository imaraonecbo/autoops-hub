# AutoOps Hub — Business Launch Plan

## Commercial purpose

AutoOps Hub is a self-serve data-operations product. Its first paid market is small and mid-sized ecommerce operators, agencies, and marketplace sellers who repeatedly receive inconsistent supplier/catalog/order exports and need clean, reviewable files before importing them into their store, ERP, accounting, or analytics workflow.

Do not claim direct Shopify/WooCommerce writes, ERP integrations, automated supplier ingestion, AI-powered correction, guaranteed data correctness, or compliance certification unless those capabilities are implemented and tested. Current processors are file-in/file-out operations.

## Initial customer and job to be done

Primary customer: an ecommerce operator or ecommerce agency handling multiple supplier spreadsheets each week.

Pain to validate:
- supplier files use inconsistent headers and column naming;
- duplicate product rows and inconsistent SKU/variant data;
- prices, currencies, quantities and blank values need review before import;
- order exports from different systems need normalization;
- operations teams lose time manually preparing CSV/XLSX/JSON files.

The first paid workflow should be: upload a supplier/catalog/order export, choose a documented operation, preview the output and quality report, download a clean file, and retain a private job history. The product must never silently overwrite an external store.

Secondary customer: software support/DevOps teams that need structured JSON and application logs parsed into a readable error report. This is a separate landing page and acquisition test, not a second product.

## Existing product capabilities (verified in source)

- CSV header and whitespace normalization.
- Removal of blank/duplicate rows on eligible tiers.
- XLS/XLSX workbook parsing and sheet consolidation.
- JSON formatting and optional anomaly filtering.
- Server log parsing.
- Merchant catalog normalization.
- Ecommerce order normalization.
- Identity export sanitization.
- Authenticated accounts, stored job history, usage credits and PayPal one-time capture.

Limitations to disclose: file-only processing; no direct write-back to Shopify/WooCommerce/ERP; no promise that inferred column meanings are correct; no live background supplier sync; no AI semantic repair; 20 MB upload ceiling in current routes; current subscription lifecycle is not implemented.

## Commercial model to test

Replace credit-pack positioning with monthly subscriptions only after subscription lifecycle code and PayPal plan IDs are configured and tested.

Suggested validation prices (not yet live):
- Starter: $9/month — 30 jobs, 2,500 rows/file, CSV cleanup and private report history.
- Team: $19/month — 150 jobs, 25,000 rows/file, XLSX consolidation, JSON formatting and log parsing.
- Operations: $49/month — 500 jobs, 250,000 rows/file, catalog/order/identity operations and priority processing limits.

These are lower-entry validation hypotheses, not proven market prices or active checkout offers. A public Shopify Community offer describes $15/month for recurring supplier CSV preparation, and another offers a $39 fixed-scope cleanup pilot. AutoOps currently lacks Shopify template mapping and variant grouping, so it should not charge above more complete competitors until it adds and validates those capabilities. Sources: https://community.shopify.com/t/rowmoss-turn-a-supplier-csv-into-shopify-draft-products-first-3-files-free/713063 and https://community.shopify.com/t/messy-supplier-csvs-before-import-free-checker-fixed-scope-cleanup-duplicate-skus-blank-variants/718381. Do not sell unlimited processing. Enforce per-plan job, row, file-size and fair-use limits server-side. Do not advertise monthly billing until PayPal subscription create, activation, renewal, failed-payment, cancellation, suspension, expiry, refund/dispute and idempotent webhook handling are tested.

A free evaluation should be bounded (e.g. two small jobs) and must not require a payment method. Do not collect card details directly. PayPal hosts payment approval.

## Live demand signals to investigate

These are public conversations, not confirmed buyers or endorsements:
- A Shopify Community operator described recurring supplier price/stock files, inconsistent SKUs, variant issues and repeated cleanup: https://community.shopify.com/t/whats-the-messiest-supplier-file-youve-ever-had-to-import/714937
- A Reddit thread asks how store owners handle messy supplier spreadsheets and repeated monthly preparation: https://www.reddit.com/r/shopify/comments/1y0cm2y/whats_your_actual_workflow_for_turning_messy/
- A Shopify Community offer describes a $39 fixed-scope cleanup pilot, suggesting a paid service alternative in this category: https://community.shopify.com/t/messy-supplier-csvs-before-import-free-checker-fixed-scope-cleanup-duplicate-skus-blank-variants/718381

The strongest gap to validate is not generic CSV cleaning. It is preserving SKU/variant integrity, producing a clear exception report, and safely preparing repeat supplier price/stock updates. Current AutoOps does not yet group variants or generate a Shopify-native update template, so the product page must disclose that limitation.

## Acquisition: online-only, zero-ad-spend validation

1. Publish focused public pages for:
   - supplier catalog CSV cleanup;
   - Shopify/WooCommerce import-file preparation (state clearly that the tool prepares files and does not write to stores);
   - multi-sheet Excel consolidation;
   - JSON/log triage for small software teams.
2. Each page must show a real before/after sample, a downloadable sample input/output, exact limits, a short workflow video or animated screen capture, privacy/retention policy, price, FAQ and a single call to action.
3. Create genuinely useful public tools/examples: header normalizer demo, CSV preflight checklist, sample supplier catalog template, and import-error troubleshooting guide. The free tool must not upload/store user data unless explicitly disclosed.
4. Find public requests for supplier-file cleanup and import problems in Shopify/WooCommerce communities, ecommerce subreddits, GitHub issues and relevant forums. Reply only where the product directly solves the stated problem. Disclose affiliation, do not mass-DM, scrape private groups, spam, or pretend to be a customer.
5. Offer a small, clearly scoped paid pilot to ecommerce agencies and operators online. Ask for a sanitized sample file first; return a preview and report. Never request passwords, API keys, customer PII or full live exports.
6. Build a public integration request page and collect consented email leads. No purchased lists, unsolicited bulk email or fake testimonials.
7. Use organic search intent and public problem-solving as the primary channel; do not buy ads, subscriptions, domains or influencer placements before revenue.

## Funnel and measurement

Track, with consent and privacy minimization:
- qualified landing-page visit;
- sample download/demo completion;
- signup;
- first successful job;
- repeat job within 7 days;
- checkout start;
- paid subscription activation;
- renewal success;
- cancellation/churn;
- refund/dispute;
- support request.

Owner dashboard should report conversion by page/source and cohort. Do not count PayPal order creation as revenue; count only verified successful captures/recurring payments. Do not count a page view as a lead.

## Zero-upfront-cost launch constraints

Keep the current Render static site/backend and Supabase free resources during validation if they remain within current free quotas and terms. Free web services can sleep, have resource and bandwidth limits, and are not a high-availability guarantee. Do not bypass provider billing, free-tier limits, identity checks or payment restrictions. No custom domain, paid ads, paid analytics, paid email platform or paid automation is required for the first validation cycle.

A production subscription product may still incur payment-processing fees and eventually hosting/database costs. Fees must be deducted from revenue before calling it profit.

## Go/no-go criteria

Do not spend weeks adding features. First obtain:
- 10 qualified conversations with operators who have the exact repeated file problem;
- 3 sanitized sample files that the current product can process correctly;
- 2 paid pilots or documented willingness to pay at the tested price;
- successful end-to-end subscription approval and recurring webhook test;
- successful renewal and cancellation tests;
- no critical security, tenant-isolation, data-retention or billing defects.

If these signals do not appear, revise the target workflow and offer before writing more code.
