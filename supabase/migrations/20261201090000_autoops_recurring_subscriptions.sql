-- AutoOps Hub recurring subscription lifecycle.
-- Apply after the existing PayPal/usage migrations. Never expose this table to anon/authenticated clients.
create table if not exists public.autoops_subscriptions (
  id uuid primary key default gen_random_uuid(),
  paypal_subscription_id text not null unique,
  paypal_plan_id text not null,
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  tier public.subscription_tier not null,
  status text not null default 'APPROVAL_PENDING'
    check (status in ('APPROVAL_PENDING','APPROVED','ACTIVE','PAST_DUE','SUSPENDED','CANCELLED','EXPIRED')),
  payer_email text,
  current_period_end timestamptz,
  cancelled_at timestamptz,
  last_event_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists autoops_subscriptions_user_status_idx
  on public.autoops_subscriptions(user_id, status, created_at desc);

alter table public.autoops_subscriptions enable row level security;
revoke all on public.autoops_subscriptions from anon, authenticated;
grant select, insert, update, delete on public.autoops_subscriptions to service_role;

create table if not exists public.autoops_subscription_payments (
  id uuid primary key default gen_random_uuid(),
  paypal_sale_id text not null unique,
  paypal_subscription_id text not null references public.autoops_subscriptions(paypal_subscription_id),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  tier public.subscription_tier not null,
  amount numeric(12,2) not null check (amount > 0),
  currency text not null check (currency = 'USD'),
  status text not null check (status in ('COMPLETED','REFUNDED','REVERSED','FAILED')),
  paid_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists autoops_subscription_payments_user_paid_idx
  on public.autoops_subscription_payments(user_id, paid_at desc);

alter table public.autoops_subscription_payments enable row level security;
revoke all on public.autoops_subscription_payments from anon, authenticated;
grant select, insert, update, delete on public.autoops_subscription_payments to service_role;

-- Idempotent renewal handler: a PayPal sale ID can grant a monthly allowance only once.
create or replace function public.apply_autoops_subscription_payment(
  p_paypal_subscription_id text,
  p_paypal_sale_id text,
  p_amount numeric,
  p_currency text,
  p_paid_at timestamptz default now()
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  sub public.autoops_subscriptions%rowtype;
  expected_amount numeric(12,2);
  credits integer;
  inserted_id uuid;
begin
  if coalesce(trim(p_paypal_subscription_id), '') = '' or coalesce(trim(p_paypal_sale_id), '') = '' then
    raise exception 'PayPal subscription and sale IDs are required';
  end if;
  if p_currency <> 'USD' then raise exception 'Unsupported subscription currency'; end if;

  select * into sub from public.autoops_subscriptions
   where paypal_subscription_id = p_paypal_subscription_id
   for update;
  if not found then raise exception 'Subscription is not registered to an AutoOps account'; end if;
  if sub.status not in ('ACTIVE','APPROVED','PAST_DUE') then
    raise exception 'Subscription is not eligible for renewal entitlement';
  end if;

  expected_amount := case sub.tier
    when 'tier_1_51' then 9.00
    when 'tier_2_83' then 19.00
    when 'tier_3_129' then 49.00
    else null end;
  credits := case sub.tier
    when 'tier_1_51' then 30
    when 'tier_2_83' then 150
    when 'tier_3_129' then 500
    else 0 end;

  if expected_amount is null or p_amount <> expected_amount then
    raise exception 'Subscription payment amount does not match the assigned plan';
  end if;

  insert into public.autoops_subscription_payments(
    paypal_sale_id, paypal_subscription_id, user_id, tier, amount, currency, status, paid_at
  ) values (
    p_paypal_sale_id, p_paypal_subscription_id, sub.user_id, sub.tier, p_amount, p_currency, 'COMPLETED', coalesce(p_paid_at, now())
  ) on conflict (paypal_sale_id) do nothing
  returning id into inserted_id;

  if inserted_id is null then
    return jsonb_build_object('success', true, 'duplicate', true, 'paypal_sale_id', p_paypal_sale_id);
  end if;

  update public.profiles
     set current_tier = sub.tier, status = 'active'
   where user_id = sub.user_id;
  if not found then raise exception 'AutoOps profile not found'; end if;

  update public.usage_ledger
     set monthly_credits_used = 0,
         job_credits_remaining = credits,
         last_reset_date = coalesce(p_paid_at, now())
   where profile_id = sub.user_id;
  if not found then raise exception 'AutoOps usage ledger not found'; end if;

  update public.autoops_subscriptions
     set status = 'ACTIVE', last_event_at = now(), updated_at = now()
   where paypal_subscription_id = p_paypal_subscription_id;

  return jsonb_build_object(
    'success', true, 'duplicate', false,
    'paypal_sale_id', p_paypal_sale_id,
    'tier', sub.tier, 'monthly_job_credits', credits
  );
end;
$$;

revoke all on function public.apply_autoops_subscription_payment(text,text,numeric,text,timestamptz)
  from public, anon, authenticated;
grant execute on function public.apply_autoops_subscription_payment(text,text,numeric,text,timestamptz)
  to service_role;
