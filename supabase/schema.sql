-- PriyAmrut initial database schema. Run in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.dreams (
  id text primary key check (id in ('honeymoon','home','car')),
  title text not null,
  target_paise bigint not null default 0 check (target_paise >= 0),
  active boolean not null default true,
  updated_at timestamptz not null default now()
);
insert into public.dreams (id,title,target_paise) values
 ('honeymoon','Honeymoon abroad',10000000),
 ('home','Our first home',10000000),
 ('car','A car of our own',10000000)
on conflict (id) do nothing;

create table if not exists public.contributors (
  id uuid primary key default gen_random_uuid(),
  display_name text not null,
  name_key text not null unique,
  show_name boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.contributions (
  id uuid primary key default gen_random_uuid(),
  provider_order_id text unique,
  provider_payment_id text unique,
  dream_id text not null references public.dreams(id),
  contributor_id uuid references public.contributors(id),
  contributor_name text not null,
  amount_paise bigint not null check (amount_paise > 0),
  status text not null default 'created' check (status in ('created','paid','failed','refunded')),
  created_at timestamptz not null default now(),
  paid_at timestamptz,
  refunded_at timestamptz
);

create table if not exists public.letters (
  id uuid primary key default gen_random_uuid(),
  name text,
  message text not null check (char_length(message) between 1 and 700),
  consent boolean not null default false,
  status text not null default 'pending' check (status in ('pending','approved','hidden')),
  created_at timestamptz not null default now()
);

create table if not exists public.payment_events (
  id uuid primary key default gen_random_uuid(),
  provider_event_id text unique,
  event_type text not null,
  payload jsonb not null,
  received_at timestamptz not null default now()
);

-- No direct public table access. All reads/writes go through the server using
-- the service-role key. Never expose that key in browser code.
alter table public.dreams enable row level security;
alter table public.contributors enable row level security;
alter table public.contributions enable row level security;
alter table public.letters enable row level security;
alter table public.payment_events enable row level security;
revoke all on public.dreams, public.contributors, public.contributions, public.letters, public.payment_events from anon, authenticated;
