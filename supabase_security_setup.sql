-- ============================================================================
-- مركز الدمشقي للصيانة - التهيئة الأمنية الكاملة (جداول منفصلة + RLS + ترحيل)
-- نفّذ هذا الملف مرة واحدة في SQL Editor داخل Supabase
-- ============================================================================

-- 1. جدول الملفات الشخصية والصلاحيات (profiles)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  name text not null,
  title text not null default 'فني صيانة',
  role text not null default 'employee' check (role in ('manager', 'employee')),
  active boolean not null default true,
  perms jsonb not null default '{"canReceive":true,"canMaintain":true,"canDeliver":true,"canEdit":false,"canDelete":false,"canViewDebt":false,"canShareReport":true,"canManageShowcase":false}'::jsonb,
  last_seen bigint not null default 0,
  created_at timestamptz not null default now()
);

-- 2. جدول الأجهزة (devices)
create table if not exists public.devices (
  receipt_id bigint primary key,
  track_code text not null,
  barcode text not null default '',
  name text not null,
  phone text not null default '',
  device_type text not null,
  customer_type text not null default 'زبون',
  issue text not null,
  work_done text not null default '',
  cost text not null default '',
  is_return boolean not null default false,
  return_count int not null default 0,
  history_log jsonb not null default '[]'::jsonb,
  status text not null default 'open' check (status in ('open', 'closed', 'delivered')),
  sub_stage text not null default '',
  payment_status text not null default '',
  date_in text not null default '',
  date_returned text not null default '',
  date_closed text not null default '',
  date_delivered text not null default '',
  received_by text not null default '',
  maintained_by text not null default '',
  delivered_by text not null default '',
  work_log jsonb not null default '[]'::jsonb,
  customer_approved boolean not null default false,
  customer_approved_at bigint not null default 0,
  customer_note text not null default '',
  updated_at bigint not null default 0
);
create index if not exists idx_devices_track_code on public.devices (upper(track_code));

-- 3. جدول التدقيق والمتابعة (للقراءة للمدير والإضافة فقط - ممنوع التعديل والحذف نهائياً)
create table if not exists public.audit_logs (
  id text primary key,
  ts bigint not null,
  date_str text not null default '',
  time_str text not null default '',
  user_name text not null default '',
  role_label text not null default '',
  category text not null default 'edit',
  action text not null,
  details text not null default '',
  receipt_id text not null default ''
);
create index if not exists idx_audit_logs_ts on public.audit_logs (ts desc);

-- 4. جدول الإعدادات العامة (app_settings)
create table if not exists public.app_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_at bigint not null default 0
);

-- 5. جدول صفحة الورشة والمنتجات العامة (workshop_showcase)
create table if not exists public.workshop_showcase (
  id text primary key default 'main',
  bio text not null default '',
  phone1 text not null default '',
  phone2 text not null default '',
  facebook text not null default '',
  instagram text not null default '',
  wa_group text not null default '',
  gallery jsonb not null default '[]'::jsonb,
  updated_at bigint not null default 0
);

-- 6. جدول حماية تتبع الرموز من التخمين (Rate Limiting)
create table if not exists public.track_rate_limits (
  bucket_key text primary key,
  attempts int not null default 0,
  window_start bigint not null default 0
);

-- ============================================================================
-- دوال التحقق من الصلاحيات من قاعدة البيانات (Server-Side RBAC)
-- ============================================================================
create or replace function public.is_active_staff()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and active = true
  );
$$;

create or replace function public.is_manager()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'manager' and active = true
  );
$$;

create or replace function public.has_staff_perm(p_perm text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and active = true
      and (role = 'manager' or coalesce((perms->>p_perm)::boolean, false) = true)
  );
$$;

-- تحديث حضور الموظف دون السماح له بتعديل دوره أو صلاحياته
create or replace function public.update_my_presence()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles
  set last_seen = (extract(epoch from now()) * 1000)::bigint
  where id = auth.uid() and active = true;
end;
$$;
grant execute on function public.update_my_presence() to authenticated;

-- مزامنة حسابات الموظفين المضافين من لوحة Supabase Auth (للمدير فقط)
create or replace function public.sync_auth_users_to_profiles()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_manager() then
    raise exception 'Unauthorized';
  end if;
  insert into public.profiles (id, email, name, title, role, active)
  select u.id, lower(u.email), split_part(u.email, '@', 1), 'فني صيانة', 'employee', true
  from auth.users u
  where u.email is not null
    and not exists (select 1 from public.profiles p where p.id = u.id)
  on conflict (id) do nothing;
end;
$$;
grant execute on function public.sync_auth_users_to_profiles() to authenticated;

-- ============================================================================
-- تفعيل RLS الصارم على جميع الجداول
-- ============================================================================
alter table public.profiles enable row level security;
alter table public.devices enable row level security;
alter table public.audit_logs enable row level security;
alter table public.app_settings enable row level security;
alter table public.workshop_showcase enable row level security;
alter table public.track_rate_limits enable row level security;

-- سياسات profiles
drop policy if exists "Staff read profiles" on public.profiles;
create policy "Staff read profiles" on public.profiles for select to authenticated using (public.is_active_staff() or id = auth.uid());

drop policy if exists "Manager insert profiles" on public.profiles;
create policy "Manager insert profiles" on public.profiles for insert to authenticated with check (public.is_manager());

drop policy if exists "Manager update profiles" on public.profiles;
create policy "Manager update profiles" on public.profiles for update to authenticated using (public.is_manager()) with check (public.is_manager());

drop policy if exists "Manager delete profiles" on public.profiles;
create policy "Manager delete profiles" on public.profiles for delete to authenticated using (public.is_manager() and id <> auth.uid());

-- سياسات devices
drop policy if exists "Staff read devices" on public.devices;
create policy "Staff read devices" on public.devices for select to authenticated using (public.is_active_staff());

drop policy if exists "Permitted insert devices" on public.devices;
create policy "Permitted insert devices" on public.devices for insert to authenticated with check (public.has_staff_perm('canReceive'));

drop policy if exists "Permitted update devices" on public.devices;
create policy "Permitted update devices" on public.devices for update to authenticated
  using (public.has_staff_perm('canMaintain') or public.has_staff_perm('canDeliver') or public.has_staff_perm('canEdit') or public.has_staff_perm('canViewDebt'))
  with check (public.has_staff_perm('canMaintain') or public.has_staff_perm('canDeliver') or public.has_staff_perm('canEdit') or public.has_staff_perm('canViewDebt'));

drop policy if exists "Permitted delete devices" on public.devices;
create policy "Permitted delete devices" on public.devices for delete to authenticated using (public.has_staff_perm('canDelete'));

-- سياسات audit_logs (إضافة فقط + قراءة للمدير فقط - ممنوع التعديل والحذف)
drop policy if exists "Manager read audit" on public.audit_logs;
create policy "Manager read audit" on public.audit_logs for select to authenticated using (public.is_manager());

drop policy if exists "Staff insert audit" on public.audit_logs;
create policy "Staff insert audit" on public.audit_logs for insert to authenticated with check (public.is_active_staff());

-- سياسات app_settings
drop policy if exists "Staff read settings" on public.app_settings;
create policy "Staff read settings" on public.app_settings for select to authenticated using (public.is_active_staff());

drop policy if exists "Staff write settings" on public.app_settings;
create policy "Staff write settings" on public.app_settings for all to authenticated using (public.is_active_staff()) with check (public.is_active_staff());

-- سياسات workshop_showcase
drop policy if exists "Public read showcase" on public.workshop_showcase;
create policy "Public read showcase" on public.workshop_showcase for select to public using (true);

drop policy if exists "Permitted write showcase" on public.workshop_showcase;
create policy "Permitted write showcase" on public.workshop_showcase for all to authenticated using (public.has_staff_perm('canManageShowcase')) with check (public.has_staff_perm('canManageShowcase'));

-- إغلاق الجدول القديم dimashqi_sync للمدير فقط إن وجد
do $$
begin
  if exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'dimashqi_sync') then
    execute 'drop policy if exists "Allow public read write" on public.dimashqi_sync';
    execute 'drop policy if exists "Authenticated users full access" on public.dimashqi_sync';
    execute 'create policy "Manager only legacy" on public.dimashqi_sync for all to authenticated using (public.is_manager()) with check (public.is_manager())';
  end if;
end $$;

-- ============================================================================
-- تخزين الصور (Supabase Storage) مقيد بالنوع والحجم والصلاحية
-- ============================================================================
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('workshop-gallery', 'workshop-gallery', true, 2097152, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set
  public = true,
  file_size_limit = 2097152,
  allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp'];

drop policy if exists "Public view workshop gallery" on storage.objects;
create policy "Public view workshop gallery" on storage.objects for select to public using (bucket_id = 'workshop-gallery');

drop policy if exists "Authenticated upload workshop gallery" on storage.objects;
create policy "Authenticated upload workshop gallery" on storage.objects for insert to authenticated
  with check (bucket_id = 'workshop-gallery' and public.has_staff_perm('canManageShowcase'));

drop policy if exists "Authenticated delete workshop gallery" on storage.objects;
create policy "Authenticated delete workshop gallery" on storage.objects for delete to authenticated
  using (bucket_id = 'workshop-gallery' and public.has_staff_perm('canManageShowcase'));

-- ============================================================================
-- دوال التتبع العامة المحمية بتحديد المحاولات (Rate Limiting)
-- ============================================================================
create or replace function public.check_track_rate_limit(p_bucket text default 'global')
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_rec record;
begin
  select * into v_rec from public.track_rate_limits where bucket_key = p_bucket;
  if v_rec is null or (v_now - v_rec.window_start) > 60000 then
    insert into public.track_rate_limits (bucket_key, attempts, window_start)
    values (p_bucket, 1, v_now)
    on conflict (bucket_key) do update set attempts = 1, window_start = v_now;
    return true;
  end if;
  if v_rec.attempts >= 25 then
    return false;
  end if;
  update public.track_rate_limits set attempts = attempts + 1 where bucket_key = p_bucket;
  return true;
end;
$$;

create or replace function public.get_workshop_public_info()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pub record;
  v_title text;
begin
  select value #>> '{}' into v_title from public.app_settings where key = 'appTitle' limit 1;
  select * into v_pub from public.workshop_showcase where id = 'main' limit 1;
  return jsonb_build_object(
    'appTitle', coalesce(v_title, 'مركز الدمشقي للصيانة'),
    'bio', coalesce(v_pub.bio, ''),
    'phone1', coalesce(v_pub.phone1, ''),
    'phone2', coalesce(v_pub.phone2, ''),
    'facebook', coalesce(v_pub.facebook, ''),
    'instagram', coalesce(v_pub.instagram, ''),
    'waGroup', coalesce(v_pub.wa_group, ''),
    'gallery', coalesce(v_pub.gallery, '[]'::jsonb)
  );
end;
$$;
grant execute on function public.get_workshop_public_info() to anon, authenticated;

create or replace function public.track_device_by_code(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_clean text := upper(trim(coalesce(p_code, '')));
  v_title text;
  v_match public.devices%rowtype;
  v_items jsonb := '[]'::jsonb;
begin
  if not public.check_track_rate_limit('track_lookup') then
    return jsonb_build_object('found', false, 'rate_limited', true, 'items', '[]'::jsonb);
  end if;
  if length(v_clean) < 6 then
    return jsonb_build_object('found', false, 'items', '[]'::jsonb);
  end if;

  select value #>> '{}' into v_title from public.app_settings where key = 'appTitle' limit 1;
  select * into v_match from public.devices where upper(track_code) = v_clean limit 1;
  if not found then
    return jsonb_build_object('found', false, 'items', '[]'::jsonb);
  end if;

  if v_match.customer_type = 'فني' then
    select coalesce(jsonb_agg(jsonb_build_object(
      'receiptId', d.receipt_id,
      'deviceType', d.device_type,
      'status', d.status,
      'subStage', d.sub_stage,
      'cost', d.cost,
      'dateIn', d.date_in,
      'dateClosed', d.date_closed,
      'trackCode', d.track_code,
      'customerNote', d.customer_note,
      'customerApproved', d.customer_approved
    ) order by d.receipt_id desc), '[]'::jsonb)
    into v_items
    from public.devices d
    where d.status <> 'delivered'
      and d.customer_type = 'فني'
      and lower(trim(d.name)) = lower(trim(v_match.name));
  else
    v_items := jsonb_build_array(jsonb_build_object(
      'receiptId', v_match.receipt_id,
      'deviceType', v_match.device_type,
      'status', v_match.status,
      'subStage', v_match.sub_stage,
      'cost', v_match.cost,
      'dateIn', v_match.date_in,
      'dateClosed', v_match.date_closed,
      'dateDelivered', v_match.date_delivered,
      'trackCode', v_match.track_code,
      'customerNote', v_match.customer_note,
      'customerApproved', v_match.customer_approved
    ));
  end if;

  return jsonb_build_object(
    'found', true,
    'appTitle', coalesce(v_title, 'مركز الدمشقي للصيانة'),
    'customerType', v_match.customer_type,
    'customerName', case when v_match.customer_type = 'فني' then v_match.name else '' end,
    'items', v_items
  );
end;
$$;
grant execute on function public.track_device_by_code(text) to anon, authenticated;

create or replace function public.approve_cost_by_code(p_code text, p_note text default '')
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_clean text := upper(trim(coalesce(p_code, '')));
  v_note text := left(trim(coalesce(p_note, '')), 250);
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_dev public.devices%rowtype;
begin
  if not public.check_track_rate_limit('track_approve') then
    return jsonb_build_object('ok', false, 'rate_limited', true);
  end if;

  select * into v_dev from public.devices
  where upper(track_code) = v_clean and status = 'open' and sub_stage = 'cost_check'
  limit 1;

  if not found then
    return jsonb_build_object('ok', false);
  end if;

  update public.devices
  set sub_stage = 'in_maintenance',
      customer_approved = true,
      customer_approved_at = v_now,
      customer_note = v_note,
      work_log = coalesce(work_log, '[]'::jsonb) || jsonb_build_array(jsonb_build_object(
        'user', 'الزبون (عبر الرابط)',
        'action', case when v_note <> '' then 'وافق على التكلفة (' || v_note || ')' else 'وافق على التكلفة وبدء الصيانة' end,
        'date', to_char(now(), 'DD / MM / YYYY'),
        'time', to_char(now(), 'HH24:MI')
      )),
      updated_at = v_now
  where receipt_id = v_dev.receipt_id;

  return jsonb_build_object('ok', true);
end;
$$;
grant execute on function public.approve_cost_by_code(text, text) to anon, authenticated;

-- ============================================================================
-- ترحيل البيانات السابقة تلقائياً من dimashqi_sync وتثبيت حساب المدير العام
-- ============================================================================
do $$
declare
  v_main jsonb;
  v_pub jsonb;
  v_elem jsonb;
  v_mgr_id uuid;
begin
  -- تثبيت المدير العام shashaabed0@gmail.com من auth.users
  select id into v_mgr_id from auth.users where lower(email) = 'shashaabed0@gmail.com' limit 1;
  if v_mgr_id is not null then
    insert into public.profiles (id, email, name, title, role, active, perms)
    values (
      v_mgr_id, 'shashaabed0@gmail.com', 'المدير العام', 'المدير العام', 'manager', true,
      '{"canReceive":true,"canMaintain":true,"canDeliver":true,"canEdit":true,"canDelete":true,"canViewDebt":true,"canShareReport":true,"canManageShowcase":true}'::jsonb
    )
    on conflict (id) do update set role = 'manager', active = true;
  end if;

  if exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'dimashqi_sync') then
    select data into v_main from public.dimashqi_sync where room_id = 'dimashqi_main' limit 1;
    if v_main is not null then
      if v_main->>'appTitle' is not null then
        insert into public.app_settings (key, value, updated_at)
        values ('appTitle', to_jsonb(v_main->>'appTitle'), (extract(epoch from now())*1000)::bigint)
        on conflict (key) do nothing;
      end if;

      for v_elem in select elem from jsonb_array_elements(coalesce(v_main->'devices', '[]'::jsonb)) as elem loop
        insert into public.devices (
          receipt_id, track_code, barcode, name, phone, device_type, customer_type,
          issue, work_done, cost, is_return, return_count, history_log, status,
          sub_stage, payment_status, date_in, date_returned, date_closed, date_delivered,
          received_by, maintained_by, delivered_by, work_log, customer_approved,
          customer_approved_at, customer_note, updated_at
        ) values (
          (v_elem->>'receiptId')::bigint,
          coalesce(nullif(v_elem->>'trackCode', ''), upper(substr(md5(random()::text), 1, 10))),
          coalesce(v_elem->>'barcode', ''),
          coalesce(v_elem->>'name', 'بدون اسم'),
          coalesce(v_elem->>'phone', ''),
          coalesce(v_elem->>'deviceType', 'جهاز'),
          coalesce(v_elem->>'customerType', 'زبون'),
          coalesce(v_elem->>'issue', '-'),
          coalesce(v_elem->>'workDone', ''),
          coalesce(v_elem->>'cost', ''),
          coalesce((v_elem->>'isReturn')::boolean, false),
          coalesce((v_elem->>'returnCount')::int, 0),
          coalesce(v_elem->'historyLog', '[]'::jsonb),
          coalesce(v_elem->>'status', 'open'),
          coalesce(v_elem->>'subStage', ''),
          coalesce(v_elem->>'paymentStatus', ''),
          coalesce(v_elem->>'dateIn', ''),
          coalesce(v_elem->>'dateReturned', ''),
          coalesce(v_elem->>'dateClosed', ''),
          coalesce(v_elem->>'dateDelivered', ''),
          coalesce(v_elem->>'receivedBy', ''),
          coalesce(v_elem->>'maintainedBy', ''),
          coalesce(v_elem->>'deliveredBy', ''),
          coalesce(v_elem->'workLog', '[]'::jsonb),
          coalesce((v_elem->>'customerApproved')::boolean, false),
          coalesce((v_elem->>'customerApprovedAt')::bigint, 0),
          coalesce(v_elem->>'customerNote', ''),
          coalesce((v_elem->>'updatedAt')::bigint, (extract(epoch from now())*1000)::bigint)
        )
        on conflict (receipt_id) do nothing;
      end loop;
    end if;

    select data into v_pub from public.dimashqi_sync where room_id = 'dimashqi_public_showcase' limit 1;
    if v_pub is not null then
      insert into public.workshop_showcase (id, bio, phone1, phone2, facebook, instagram, wa_group, gallery, updated_at)
      values (
        'main',
        coalesce(v_pub->>'bio', ''),
        coalesce(v_pub->>'phone1', ''),
        coalesce(v_pub->>'phone2', ''),
        coalesce(v_pub->>'facebook', ''),
        coalesce(v_pub->>'instagram', ''),
        coalesce(v_pub->>'waGroup', ''),
        coalesce(v_pub->'gallery', '[]'::jsonb),
        (extract(epoch from now())*1000)::bigint
      )
      on conflict (id) do nothing;
    end if;
  end if;
end $$;
