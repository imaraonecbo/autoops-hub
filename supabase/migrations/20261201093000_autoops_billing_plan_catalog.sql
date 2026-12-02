create table if not exists public.autoops_billing_plans (
  tier public.subscription_tier primary key,
  paypal_product_id text not null,
  paypal_plan_id text not null unique,
  amount numeric(12,2) not null check (amount > 0),
  currency text not null default 'USD' check (currency = 'USD'),
  interval_unit text not null default 'MONTH' check (interval_unit = 'MONTH'),
  interval_count integer not null default 1 check (interval_count = 1),
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.autoops_billing_plans enable row level security;
revoke all on public.autoops_billing_plans from anon, authenticated;
grant select, insert, update, delete on public.autoops_billing_plans to service_role;
