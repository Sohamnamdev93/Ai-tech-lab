-- ============================================================================
-- AI TechLab – Lifetime Membership, UPI Payment & Admin Verification Schema
-- Run this complete script in your Supabase Dashboard -> SQL Editor
-- ============================================================================

-- 1. PROFILES TABLE
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  email text not null unique,
  role text not null default 'user' check (role in ('user', 'admin')),
  created_at timestamptz not null default now()
);

-- 2. SITE SETTINGS TABLE (Single-row global configuration)
create table if not exists public.site_settings (
  id integer primary key default 1 check (id = 1),
  payment_amount integer not null default 499 check (payment_amount > 0),
  upi_id text not null default 'aitechlab@upi',
  qr_code_url text not null default '',
  updated_at timestamptz not null default now()
);

insert into public.site_settings (id, payment_amount, upi_id, qr_code_url)
values (1, 499, 'aitechlab@upi', '')
on conflict (id) do nothing;

-- 3. PAYMENTS TABLE
create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  amount integer not null check (amount > 0),
  utr_number text not null unique,
  screenshot_url text not null,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  verified_at timestamptz,
  verified_by uuid references public.profiles(id)
);

create index if not exists idx_payments_user_id on public.payments(user_id);
create index if not exists idx_payments_status on public.payments(status);

-- 4. MEMBERSHIP TABLE
create table if not exists public.membership (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  access_status text not null default 'unpaid' check (access_status in ('unpaid', 'pending', 'active', 'rejected', 'revoked')),
  access_type text not null default 'lifetime' check (access_type in ('lifetime')),
  activated_at timestamptz,
  expires_at timestamptz default null
);

-- ============================================================================
-- HELPER FUNCTION: Check if current authenticated user is Admin
-- ============================================================================
create or replace function public.is_admin()
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select exists (
    select 1
    from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

-- ============================================================================
-- SIGNUP TRIGGER: Automatically create profile + unpaid membership on signup
-- ============================================================================
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, full_name, email, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email, '@', 1)),
    lower(new.email),
    'user'
  )
  on conflict (id) do nothing;

  insert into public.membership (user_id, access_status, access_type, expires_at)
  values (new.id, 'unpaid', 'lifetime', null)
  on conflict (user_id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- ============================================================================
alter table public.profiles enable row level security;
alter table public.site_settings enable row level security;
alter table public.payments enable row level security;
alter table public.membership enable row level security;

-- PROFILES: Users can read their own profile; Admins can read all profiles.
-- Users CANNOT change their own role.
drop policy if exists "profiles_select_own_or_admin" on public.profiles;
create policy "profiles_select_own_or_admin"
  on public.profiles for select
  using (auth.uid() = id or public.is_admin());

drop policy if exists "profiles_update_own_name" on public.profiles;
create policy "profiles_update_own_name"
  on public.profiles for update
  using (auth.uid() = id)
  with check (auth.uid() = id and role = (select role from public.profiles where id = auth.uid()));

-- SITE SETTINGS: Anyone authenticated (or anon on payment page) can read; ONLY admins can update.
drop policy if exists "site_settings_select_all" on public.site_settings;
create policy "site_settings_select_all"
  on public.site_settings for select
  using (true);

drop policy if exists "site_settings_admin_update" on public.site_settings;
create policy "site_settings_admin_update"
  on public.site_settings for update
  using (public.is_admin())
  with check (public.is_admin());

-- PAYMENTS:
-- Users can read only their own payments; Admins can read all payments.
drop policy if exists "payments_select_own_or_admin" on public.payments;
create policy "payments_select_own_or_admin"
  on public.payments for select
  using (auth.uid() = user_id or public.is_admin());

-- Users can ONLY insert a 'pending' payment for themselves (never 'approved'!).
drop policy if exists "payments_insert_own_pending" on public.payments;
create policy "payments_insert_own_pending"
  on public.payments for insert
  with check (
    auth.uid() = user_id
    and status = 'pending'
    and verified_at is null
    and verified_by is null
  );

-- Only Admins can update payment status (approve/reject).
drop policy if exists "payments_admin_update" on public.payments;
create policy "payments_admin_update"
  on public.payments for update
  using (public.is_admin())
  with check (public.is_admin());

-- MEMBERSHIP:
-- Users can ONLY read their own membership; Admins can read/update all.
-- Users can NEVER update their own membership directly!
drop policy if exists "membership_select_own_or_admin" on public.membership;
create policy "membership_select_own_or_admin"
  on public.membership for select
  using (auth.uid() = user_id or public.is_admin());

drop policy if exists "membership_admin_update" on public.membership;
create policy "membership_admin_update"
  on public.membership for update
  using (public.is_admin())
  with check (public.is_admin());

-- ============================================================================
-- SECURE SERVER-SIDE RPCs FOR PAYMENT SUBMISSION & ADMIN VERIFICATION
-- ============================================================================

-- User submits payment: inserts pending payment AND sets membership to 'pending'
create or replace function public.submit_payment_request(
  p_utr_number text,
  p_screenshot_url text
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_user_id uuid := auth.uid();
  v_amount integer;
  v_payment_id uuid;
  v_current_status text;
begin
  if v_user_id is null then
    raise exception 'Authentication required';
  end if;

  if length(trim(p_utr_number)) < 6 then
    raise exception 'Invalid UTR / Transaction ID';
  end if;

  select access_status into v_current_status
  from public.membership
  where user_id = v_user_id;

  if v_current_status = 'active' then
    raise exception 'Lifetime access is already active for this account';
  end if;

  if v_current_status = 'pending' then
    raise exception 'A payment verification request is already pending';
  end if;

  select payment_amount into v_amount from public.site_settings where id = 1;

  insert into public.payments (user_id, amount, utr_number, screenshot_url, status)
  values (v_user_id, v_amount, upper(trim(p_utr_number)), p_screenshot_url, 'pending')
  returning id into v_payment_id;

  update public.membership
  set access_status = 'pending'
  where user_id = v_user_id;

  return v_payment_id;
end;
$$;

-- Admin approves payment: sets payment 'approved' + activates lifetime membership
create or replace function public.admin_approve_payment(p_payment_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_admin_id uuid := auth.uid();
  v_target_user uuid;
begin
  if not public.is_admin() then
    raise exception 'Unauthorized: Admin access required';
  end if;

  update public.payments
  set status = 'approved',
      verified_at = now(),
      verified_by = v_admin_id
  where id = p_payment_id
  returning user_id into v_target_user;

  if v_target_user is null then
    raise exception 'Payment record not found';
  end if;

  update public.membership
  set access_status = 'active',
      access_type = 'lifetime',
      activated_at = now(),
      expires_at = null
  where user_id = v_target_user;
end;
$$;

-- Admin rejects payment: sets payment 'rejected' + keeps generator locked
create or replace function public.admin_reject_payment(p_payment_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_admin_id uuid := auth.uid();
  v_target_user uuid;
begin
  if not public.is_admin() then
    raise exception 'Unauthorized: Admin access required';
  end if;

  update public.payments
  set status = 'rejected',
      verified_at = now(),
      verified_by = v_admin_id
  where id = p_payment_id
  returning user_id into v_target_user;

  if v_target_user is null then
    raise exception 'Payment record not found';
  end if;

  update public.membership
  set access_status = 'rejected'
  where user_id = v_target_user;
end;
$$;

-- Admin revokes lifetime access (fraud / refund)
create or replace function public.admin_revoke_access(p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'Unauthorized: Admin access required';
  end if;

  update public.membership
  set access_status = 'revoked'
  where user_id = p_user_id;
end;
$$;

-- ============================================================================
-- PRIVATE STORAGE BUCKET FOR PAYMENT SCREENSHOTS & PUBLIC QR BUCKET
-- ============================================================================
insert into storage.buckets (id, name, public)
values ('payment-screenshots', 'payment-screenshots', false)
on conflict (id) do nothing;

insert into storage.buckets (id, name, public)
values ('site-assets', 'site-assets', true)
on conflict (id) do nothing;

-- Payment screenshots: users can upload ONLY into their own folder (<user_id>/...)
drop policy if exists "screenshots_user_upload" on storage.objects;
create policy "screenshots_user_upload"
  on storage.objects for insert
  with check (
    bucket_id = 'payment-screenshots'
    and auth.uid()::text = (storage.foldername(name))[1]
  );

-- Payment screenshots: users can view their own; admins can view all
drop policy if exists "screenshots_select_own_or_admin" on storage.objects;
create policy "screenshots_select_own_or_admin"
  on storage.objects for select
  using (
    bucket_id = 'payment-screenshots'
    and (auth.uid()::text = (storage.foldername(name))[1] or public.is_admin())
  );

-- Site assets (UPI QR code): public read, admin write
drop policy if exists "site_assets_public_read" on storage.objects;
create policy "site_assets_public_read"
  on storage.objects for select
  using (bucket_id = 'site-assets');

drop policy if exists "site_assets_admin_write" on storage.objects;
create policy "site_assets_admin_write"
  on storage.objects for insert
  with check (bucket_id = 'site-assets' and public.is_admin());

drop policy if exists "site_assets_admin_update" on storage.objects;
create policy "site_assets_admin_update"
  on storage.objects for update
  using (bucket_id = 'site-assets' and public.is_admin());
