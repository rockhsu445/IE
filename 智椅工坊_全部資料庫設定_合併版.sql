-- ==========================================================
-- 智椅工坊：全部資料庫設定（合併版）
-- 執行順序已依相依性排列：
--   1. dual_camera_setup.sql
--   2. guest_auth_rls_fix.sql
--   3. guest_mode_data_center_patch.sql
--   4. guest_invite_setup.sql
-- 不刪除既有資料表、不清空資料、不開放 anon 公開寫入。
-- 請直接整份貼到 Supabase SQL Editor 執行即可。
-- ==========================================================

begin;


-- ----------------------------------------------------------
-- 1. 跨手機雙鏡頭計時資料表（來源：dual_camera_setup.sql）
-- ----------------------------------------------------------

-- 智椅工坊：跨手機雙鏡頭計時資料表
-- 只新增同步資料結構，不刪除既有資料、不重建現有資料表。
-- 兩支手機必須登入同一個 Supabase 帳號，才能共享同一個 owner 範圍。

create table if not exists public.station_sessions (
  id uuid primary key,
  owner uuid not null default auth.uid() references auth.users(id) on delete cascade,
  group_id text not null,
  round_id text not null,
  station_id text not null,
  product_id text not null,
  started_at timestamptz not null,
  finished_at timestamptz,
  status text not null default 'IN_PROGRESS'
    check (status in ('IN_PROGRESS','COMPLETED','REWORK')),
  source text not null default 'CAMERA_ENTRY'
    check (source in ('CAMERA_ENTRY','HANDOFF')),
  qc_result jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists station_sessions_lookup_idx
  on public.station_sessions(owner, group_id, round_id, station_id, status, created_at desc);

-- 同一個帳號、組別、場次、工站，同一時間只允許一件正在該站作業，避免雙手機重複開工。
create unique index if not exists station_sessions_one_active_per_station_idx
  on public.station_sessions(owner, group_id, round_id, station_id)
  where status = 'IN_PROGRESS';

alter table public.station_sessions enable row level security;
drop policy if exists station_sessions_owner_all on public.station_sessions;
create policy station_sessions_owner_all
  on public.station_sessions
  for all to authenticated
  using (owner = auth.uid())
  with check (owner = auth.uid());

grant select, insert, update, delete on public.station_sessions to authenticated;

-- 事件記錄引用對應的站內計時 session，讓完工上傳具備冪等性，避免重複建立事件。
alter table public.event
  add column if not exists station_session_id uuid;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'public.event'::regclass
      and conname = 'event_station_session_id_fkey'
  ) then
    alter table public.event
      add constraint event_station_session_id_fkey
      foreign key (station_session_id)
      references public.station_sessions(id)
      on delete set null;
  end if;
end $$;

create unique index if not exists event_station_session_id_unique_idx
  on public.event(station_session_id)
  where station_session_id is not null;

grant select, insert, update on public.event to authenticated;

-- 相容模式／混合備援：允許按鈕或 QR Code 作為本站開工來源。
-- 只調整來源欄位的 CHECK 範圍，不刪除任何資料。
alter table public.station_sessions
  drop constraint if exists station_sessions_source_check;
alter table public.station_sessions
  add constraint station_sessions_source_check
  check (source in ('CAMERA_ENTRY','HANDOFF','BUTTON_START','QR_SCAN'));

-- 重新載入 PostgREST schema cache。


-- ----------------------------------------------------------
-- 2. 訪客 Anonymous Auth 基礎權限與 RLS（來源：guest_auth_rls_fix.sql）
-- ----------------------------------------------------------

-- 智椅工坊：訪客 Anonymous Auth 權限修正（不刪資料、不開放 anon 公開寫入）
-- 先在 Supabase Dashboard > Authentication > Sign In / Providers 啟用 Anonymous Sign-Ins。
-- Supabase Anonymous Auth 的資料庫角色是 authenticated，不是 anon。
-- 這份 SQL 只為現有 owner 欄位建立 user-owned RLS，並提供必要的 authenticated 權限。

do $$
declare
  t text;
  policy_name text := 'guest_auth_owner_access';
  tbls text[] := array[
    'event', 'station_flow', 'station_wip', 'user_settings',
    'sim_result', 'flow_share', 'sim_bom', 'station_sessions'
  ];
begin
  foreach t in array tbls loop
    if to_regclass('public.' || t) is null then
      continue;
    end if;

    if not exists (
      select 1 from information_schema.columns
      where table_schema='public' and table_name=t and column_name='owner'
    ) then
      raise exception '資料表 public.% 缺少 owner 欄位；為避免開放跨帳號存取，已停止更新。請先確認該表的 owner/auth_setup 設定。', t;
    end if;

    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists %I on public.%I', policy_name, t);
    execute format(
      'create policy %I on public.%I for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid())',
      policy_name, t
    );
    -- Restrictive guard 會與其他 permissive policies 以 AND 結合，避免舊政策意外放寬跨帳號讀寫。
    execute format('drop policy if exists guest_auth_owner_guard on public.%I', t);
    execute format(
      'create policy guest_auth_owner_guard on public.%I as restrictive for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid())',
      t
    );
    execute format('grant select, insert, update, delete on table public.%I to authenticated', t);
    execute format('revoke insert, update, delete on table public.%I from anon', t);

    -- 限制匿名訪客不能直接刪除資料；一般帳號仍依 owner RLS 與原有管理功能運作。
    execute format('drop policy if exists guest_auth_no_delete on public.%I', t);
    execute format(
      'create policy guest_auth_no_delete on public.%I as restrictive for delete to authenticated using ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'')',
      t
    );
  end loop;
end $$;

-- station_sessions 是雙手機共用的計時資料；只允許同一 owner 讀寫自己的 Session。


-- ----------------------------------------------------------
-- 3. Data Center 訪客標籤相容性更新（來源：guest_mode_data_center_patch.sql）
-- ----------------------------------------------------------

-- ==========================================================
-- 智椅工坊：訪客模式 Data Center 相容性更新
-- 不刪除資料表、不清空資料、不修改生產紀錄。
--
-- Supabase Anonymous Auth 使用 authenticated role，不是 anon role。
-- event.owner 保留訪客 UUID；本 SQL 只在管理員查詢結果補上訪客標籤。
-- ==========================================================

create or replace function public.admin_data_center_overview()
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_table text;
  v_label text;
  v_exists boolean;
  v_count bigint;
  v_columns jsonb;
  v_items jsonb := '[]'::jsonb;
begin
  if auth.uid() is null then
    raise exception '請先登入';
  end if;
  if not exists (
    select 1 from public.data_center_admins a
    where a.user_id = auth.uid()
  ) then
    raise exception 'FORBIDDEN: 此帳號不是 Data Center 管理員';
  end if;

  for v_table, v_label in
    select * from (values
      ('event','生產計時紀錄'),
      ('station_flow','工站流程'),
      ('station_wip','在製品 WIP'),
      ('sim_result','數位孿生模擬結果'),
      ('user_settings','使用者設定'),
      ('flow_share','流程分享'),
      ('sim_bom','模擬零件 BOM')
    ) as t(table_name, label)
  loop
    v_exists := to_regclass(format('public.%I', v_table)) is not null;
    v_count := 0;
    v_columns := '[]'::jsonb;

    if v_exists then
      execute format('select count(*) from public.%I', v_table)
        into v_count;

      select coalesce(
        jsonb_agg(
          jsonb_build_object(
            'name', column_name,
            'type', data_type,
            'nullable', is_nullable = 'YES',
            'ordinal', ordinal_position
          ) order by ordinal_position
        ),
        '[]'::jsonb
      )
      into v_columns
      from information_schema.columns
      where table_schema = 'public'
        and table_name = v_table;

      if v_table = 'event' then
        v_columns := v_columns || jsonb_build_array(
          jsonb_build_object('name','user_email','type','text','nullable',true,'ordinal',9998),
          jsonb_build_object('name','user_type','type','text','nullable',false,'ordinal',9999)
        );
      end if;
    end if;

    v_items := v_items || jsonb_build_array(
      jsonb_build_object(
        'name', v_table,
        'label', v_label,
        'exists', v_exists,
        'count', v_count,
        'columns', v_columns
      )
    );
  end loop;

  return jsonb_build_object('generated_at', now(), 'tables', v_items);
end;
$$;

create or replace function public.admin_data_center_table(
  p_table text,
  p_limit integer default 100,
  p_offset integer default 0
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_total bigint;
  v_rows jsonb;
  v_columns jsonb;
begin
  if auth.uid() is null then
    raise exception '請先登入';
  end if;
  if not exists (
    select 1 from public.data_center_admins a
    where a.user_id = auth.uid()
  ) then
    raise exception 'FORBIDDEN: 此帳號不是 Data Center 管理員';
  end if;

  if p_table not in (
    'event','station_flow','station_wip',
    'sim_result','user_settings','flow_share','sim_bom'
  ) then
    raise exception '不允許讀取此資料表';
  end if;

  if to_regclass(format('public.%I', p_table)) is null then
    return jsonb_build_object(
      'table', p_table, 'exists', false, 'total', 0,
      'rows', '[]'::jsonb, 'columns', '[]'::jsonb
    );
  end if;

  p_limit := greatest(1, least(coalesce(p_limit,100),1000));
  p_offset := greatest(0, coalesce(p_offset,0));

  execute format('select count(*) from public.%I', p_table)
    into v_total;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'name', column_name,
        'type', data_type,
        'nullable', is_nullable = 'YES',
        'ordinal', ordinal_position
      ) order by ordinal_position
    ),
    '[]'::jsonb
  )
  into v_columns
  from information_schema.columns
  where table_schema = 'public' and table_name = p_table;

  if p_table = 'event' then
    v_columns := v_columns || jsonb_build_array(
      jsonb_build_object('name','user_email','type','text','nullable',true,'ordinal',9998),
      jsonb_build_object('name','user_type','type','text','nullable',false,'ordinal',9999)
    );

    execute
      'select coalesce(
         jsonb_agg(
           to_jsonb(q) ||
           jsonb_build_object(
             ''user_email'',
             case when coalesce(u.is_anonymous,false)
                  then ''訪客模式''
                  else coalesce(u.email,''未提供'') end,
             ''user_type'',
             case when coalesce(u.is_anonymous,false)
                  then ''GUEST'' else ''ACCOUNT'' end
           )
         ),
         ''[]''::jsonb
       )
       from (
         select * from public.event
         order by ctid
         limit $1 offset $2
       ) q
       left join auth.users u on u.id = q.owner'
    into v_rows
    using p_limit, p_offset;
  else
    execute format(
      'select coalesce(jsonb_agg(to_jsonb(q)), ''[]''::jsonb)
       from (
         select * from public.%I
         order by ctid
         limit $1 offset $2
       ) q',
      p_table
    )
    into v_rows
    using p_limit, p_offset;
  end if;

  return jsonb_build_object(
    'table', p_table,
    'exists', true,
    'total', v_total,
    'offset', p_offset,
    'limit', p_limit,
    'rows', v_rows,
    'columns', v_columns
  );
end;
$$;

create or replace function public.admin_data_center_events()
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare result jsonb;
begin
  if auth.uid() is null then
    raise exception '請先登入';
  end if;
  if not exists (
    select 1 from public.data_center_admins a
    where a.user_id = auth.uid()
  ) then
    raise exception 'FORBIDDEN: 此帳號不是 Data Center 管理員';
  end if;

  select coalesce(
    jsonb_agg(
      to_jsonb(e) ||
      jsonb_build_object(
        'user_email',
        case when coalesce(u.is_anonymous,false)
             then '訪客模式' else coalesce(u.email,'未提供') end,
        'user_type',
        case when coalesce(u.is_anonymous,false)
             then 'GUEST' else 'ACCOUNT' end
      )
      order by e.start_time desc nulls last
    ),
    '[]'::jsonb
  )
  into result
  from public.event e
  left join auth.users u on u.id = e.owner;

  return result;
end;
$$;

revoke all on function public.admin_data_center_overview() from public, anon;
revoke all on function public.admin_data_center_table(text,integer,integer) from public, anon;
revoke all on function public.admin_data_center_events() from public, anon;

grant execute on function public.admin_data_center_overview() to authenticated;
grant execute on function public.admin_data_center_table(text,integer,integer) to authenticated;
grant execute on function public.admin_data_center_events() to authenticated;

-- 不要開放 public.anon 角色直接 INSERT。
-- 訪客經 Anonymous Auth 取得 authenticated JWT，現有 owner = auth.uid()
-- 的 RLS policies 就能讓訪客只寫入、讀取自己的資料。


-- ----------------------------------------------------------
-- 4. 訪客 6 碼邀請碼（指定帳號數據紀錄）（來源：guest_invite_setup.sql）
-- ----------------------------------------------------------

-- ==========================================================
-- 智椅工坊：訪客邀請碼（指定帳號數據紀錄）
-- 安全原則：
--   1. 不刪除既有資料表、不清空資料、不開放 anon 公開寫入。
--   2. 訪客仍透過 Supabase Anonymous Auth 取得 authenticated JWT。
--   3. 管理員登入後可產生邀請碼（預設綁定自己帳號；Data Center 管理員可指定其他帳號）。
--   4. 訪客輸入邀請碼後，其寫入的計時事件（event）、在製品（station_wip）、
--      雙鏡頭 Session（station_sessions）會自動歸屬至目標帳號（owner = target_owner），
--      且可讀取目標帳號的工站流程（station_flow）與設定（user_settings）。
--   5. 訪客仍不可刪除資料，亦不可修改目標帳號的工站流程與設定；
--      管理員停用邀請碼或過期後，訪客權限立即失效。
-- ==========================================================

-- 1. 邀請碼主表
create table if not exists public.guest_invites (
  code text primary key,
  owner uuid not null references auth.users(id) on delete cascade,
  owner_email text,
  created_by uuid not null default auth.uid() references auth.users(id) on delete cascade,
  label text not null default '',
  group_id text,
  round_id text,
  active boolean not null default true,
  expires_at timestamptz,
  max_uses integer check (max_uses is null or max_uses > 0),
  use_count integer not null default 0,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
alter table public.guest_invites add column if not exists round_id text;

create index if not exists guest_invites_owner_idx
  on public.guest_invites(owner, created_at desc);
create index if not exists guest_invites_created_by_idx
  on public.guest_invites(created_by, created_at desc);

alter table public.guest_invites enable row level security;
drop policy if exists guest_invites_owner_read on public.guest_invites;
create policy guest_invites_owner_read
  on public.guest_invites
  for select to authenticated
  using (
    (auth.jwt() ->> 'is_anonymous') is distinct from 'true'
    and (owner = auth.uid() or created_by = auth.uid())
  );

revoke all on table public.guest_invites from anon;
grant select on table public.guest_invites to authenticated;

-- 2. 訪客與目標帳號綁定表
create table if not exists public.guest_invite_sessions (
  guest_user_id uuid primary key references auth.users(id) on delete cascade,
  invite_code text not null references public.guest_invites(code) on delete cascade,
  target_owner uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists guest_invite_sessions_code_idx
  on public.guest_invite_sessions(invite_code);
create index if not exists guest_invite_sessions_target_idx
  on public.guest_invite_sessions(target_owner);

alter table public.guest_invite_sessions enable row level security;
drop policy if exists guest_invite_sessions_self_read on public.guest_invite_sessions;
create policy guest_invite_sessions_self_read
  on public.guest_invite_sessions
  for select to authenticated
  using (guest_user_id = auth.uid());

revoke all on table public.guest_invite_sessions from anon;
grant select on table public.guest_invite_sessions to authenticated;

-- 3. 取得目前有效 owner：若為已綁定有效邀請碼的訪客，回傳目標帳號 UUID；否則回傳 auth.uid()
create or replace function public.effective_owner()
returns uuid
language sql
stable
security definer
set search_path = public, auth, pg_catalog
as $$
  select coalesce(
    (
      select s.target_owner
      from public.guest_invite_sessions s
      join public.guest_invites i on i.code = s.invite_code
      where s.guest_user_id = auth.uid()
        and i.active = true
        and (i.expires_at is null or i.expires_at > now())
      limit 1
    ),
    auth.uid()
  );
$$;

create or replace function public.has_valid_guest_invite()
returns boolean
language sql
stable
security definer
set search_path = public, auth, pg_catalog
as $$
  select exists (
    select 1
    from public.guest_invite_sessions s
    join public.guest_invites i on i.code = s.invite_code
    where s.guest_user_id = auth.uid()
      and i.active = true
      and (i.expires_at is null or i.expires_at > now())
  );
$$;

-- 4. 檢查是否為 Data Center 系統管理員（若無 data_center_admins 表則安全回傳 false）
create or replace function public.is_dc_admin(p_uid uuid default auth.uid())
returns boolean
language plpgsql
stable
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_ok boolean := false;
begin
  if p_uid is null or to_regclass('public.data_center_admins') is null then
    return false;
  end if;
  execute 'select exists(select 1 from public.data_center_admins where user_id = $1)'
    into v_ok
    using p_uid;
  return coalesce(v_ok, false);
end;
$$;

-- 5. BEFORE INSERT 觸發器：寫入 event / station_wip / station_sessions 時自動套用 effective_owner()
create or replace function public.assign_effective_owner()
returns trigger
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_eff uuid;
begin
  if auth.uid() is not null then
    v_eff := public.effective_owner();
    if new.owner is null or new.owner = auth.uid() then
      new.owner := v_eff;
    end if;
  end if;
  return new;
end;
$$;

-- 6. 更新相關資料表的 RLS 與觸發器
do $$
declare
  t text;
  rw_tbls text[] := array['event', 'station_wip', 'station_sessions'];
  ro_tbls text[] := array['station_flow', 'user_settings'];
begin
  -- 可由受邀訪客讀取與紀錄數據的資料表（仍禁止匿名刪除）
  foreach t in array rw_tbls loop
    if to_regclass('public.' || t) is null then
      continue;
    end if;

    if not exists (
      select 1 from information_schema.columns
      where table_schema = 'public' and table_name = t and column_name = 'owner'
    ) then
      raise exception '資料表 public.% 缺少 owner 欄位，已停止更新。', t;
    end if;

    execute format('alter table public.%I enable row level security', t);

    -- 移除舊的僅限 auth.uid() 之 policy（保留非預期以外的安全限制）
    execute format('drop policy if exists guest_auth_owner_access on public.%I', t);
    execute format('drop policy if exists guest_auth_owner_guard on public.%I', t);
    execute format('drop policy if exists station_sessions_owner_all on public.%I', t);
    execute format('drop policy if exists guest_invite_rw_access on public.%I', t);
    execute format('drop policy if exists guest_invite_rw_guard on public.%I', t);

    execute format(
      'create policy guest_invite_rw_access on public.%I for all to authenticated using (owner = public.effective_owner()) with check (owner = public.effective_owner())',
      t
    );
    execute format(
      'create policy guest_invite_rw_guard on public.%I as restrictive for all to authenticated using (owner = public.effective_owner()) with check (owner = public.effective_owner())',
      t
    );

    -- 匿名訪客仍禁止刪除任何紀錄
    execute format('drop policy if exists guest_auth_no_delete on public.%I', t);
    execute format(
      'create policy guest_auth_no_delete on public.%I as restrictive for delete to authenticated using ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'')',
      t
    );

    -- 匿名訪客必須綁定有效邀請碼才能寫入／更新數據
    execute format('drop policy if exists guest_require_invite_insert on public.%I', t);
    execute format(
      'create policy guest_require_invite_insert on public.%I as restrictive for insert to authenticated with check ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'' or public.has_valid_guest_invite())',
      t
    );
    execute format('drop policy if exists guest_require_invite_update on public.%I', t);
    execute format(
      'create policy guest_require_invite_update on public.%I as restrictive for update to authenticated using ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'' or public.has_valid_guest_invite()) with check ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'' or public.has_valid_guest_invite())',
      t
    );

    -- 自動填入 effective_owner() 的 BEFORE INSERT 觸發器
    execute format('drop trigger if exists trg_assign_effective_owner on public.%I', t);
    execute format(
      'create trigger trg_assign_effective_owner before insert on public.%I for each row execute function public.assign_effective_owner()',
      t
    );

    execute format('grant select, insert, update, delete on table public.%I to authenticated', t);
    execute format('revoke insert, update, delete on table public.%I from anon', t);
  end loop;

  -- 受邀訪客僅可讀取目標帳號設定／流程（不可修改目標帳號的設定與流程）
  foreach t in array ro_tbls loop
    if to_regclass('public.' || t) is null then
      continue;
    end if;

    if not exists (
      select 1 from information_schema.columns
      where table_schema = 'public' and table_name = t and column_name = 'owner'
    ) then
      raise exception '資料表 public.% 缺少 owner 欄位，已停止更新。', t;
    end if;

    execute format('alter table public.%I enable row level security', t);

    execute format('drop policy if exists guest_auth_owner_access on public.%I', t);
    execute format('drop policy if exists guest_auth_owner_guard on public.%I', t);
    execute format('drop policy if exists guest_invite_ro_select on public.%I', t);
    execute format('drop policy if exists guest_invite_ro_select_guard on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write_upd on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write_del on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write_guard on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write_upd_guard on public.%I', t);
    execute format('drop policy if exists guest_invite_self_write_del_guard on public.%I', t);

    -- SELECT 允許讀取 effective_owner()
    execute format(
      'create policy guest_invite_ro_select on public.%I for select to authenticated using (owner = public.effective_owner())',
      t
    );
    execute format(
      'create policy guest_invite_ro_select_guard on public.%I as restrictive for select to authenticated using (owner = public.effective_owner())',
      t
    );

    -- INSERT / UPDATE / DELETE 僅允許寫入自己 auth.uid()（保護目標帳號設定與流程）
    execute format(
      'create policy guest_invite_self_write on public.%I for insert to authenticated with check (owner = auth.uid())',
      t
    );
    execute format(
      'create policy guest_invite_self_write_upd on public.%I for update to authenticated using (owner = auth.uid()) with check (owner = auth.uid())',
      t
    );
    execute format(
      'create policy guest_invite_self_write_del on public.%I for delete to authenticated using (owner = auth.uid())',
      t
    );
    execute format(
      'create policy guest_invite_self_write_guard on public.%I as restrictive for insert to authenticated with check (owner = auth.uid())',
      t
    );
    execute format(
      'create policy guest_invite_self_write_upd_guard on public.%I as restrictive for update to authenticated using (owner = auth.uid()) with check (owner = auth.uid())',
      t
    );
    execute format(
      'create policy guest_invite_self_write_del_guard on public.%I as restrictive for delete to authenticated using (owner = auth.uid())',
      t
    );

    -- 匿名訪客仍禁止刪除
    execute format('drop policy if exists guest_auth_no_delete on public.%I', t);
    execute format(
      'create policy guest_auth_no_delete on public.%I as restrictive for delete to authenticated using ((auth.jwt() ->> ''is_anonymous'') is distinct from ''true'')',
      t
    );

    execute format('grant select, insert, update, delete on table public.%I to authenticated', t);
    execute format('revoke insert, update, delete on table public.%I from anon', t);
  end loop;
end $$;

-- 7. RPC：建立邀請碼（僅已登入一般帳號可用；綁定指定組別與測試場次；Data Center 管理員可選指定目標帳號 Email）
drop function if exists public.create_guest_invite(text, text, integer, integer, text);
create or replace function public.create_guest_invite(
  p_label text default '',
  p_group_id text default null,
  p_round_id text default null,
  p_expires_hours integer default null,
  p_max_uses integer default null,
  p_target_email text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_target_uid uuid;
  v_target_email text;
  v_self_email text;
  v_alphabet text := '0123456789';
  v_code text;
  v_exp timestamptz := null;
  v_group text := null;
  v_round text := null;
  v_i integer;
  v_try integer;
  v_row public.guest_invites%rowtype;
begin
  if v_uid is null then
    raise exception '請先登入一般帳號';
  end if;
  if (auth.jwt() ->> 'is_anonymous') = 'true' then
    raise exception '訪客模式無法建立邀請碼，請使用一般帳號登入';
  end if;

  select u.email into v_self_email from auth.users u where u.id = v_uid;

  if p_target_email is not null and btrim(p_target_email) <> '' and lower(btrim(p_target_email)) <> lower(coalesce(v_self_email, '')) then
    if not public.is_dc_admin(v_uid) then
      raise exception '只有系統管理員可以為其他指定帳號建立邀請碼';
    end if;
    select u.id, u.email
      into v_target_uid, v_target_email
      from auth.users u
      where lower(u.email) = lower(btrim(p_target_email))
        and coalesce(u.is_anonymous, false) = false
      limit 1;
    if v_target_uid is null then
      raise exception '找不到指定帳號 Email：%', btrim(p_target_email);
    end if;
  else
    v_target_uid := v_uid;
    v_target_email := v_self_email;
  end if;

  if p_expires_hours is not null and p_expires_hours > 0 then
    v_exp := now() + make_interval(hours => least(p_expires_hours, 8760));
  end if;

  if p_group_id is not null and btrim(p_group_id) <> '' then
    v_group := upper(btrim(p_group_id));
  end if;

  if p_round_id is not null and btrim(p_round_id) <> '' then
    v_round := upper(btrim(p_round_id));
  end if;

  for v_try in 1..20 loop
    v_code := '';
    for v_i in 1..6 loop
      v_code := v_code || substr(v_alphabet, 1 + floor(random() * 10)::integer, 1);
    end loop;
    begin
      insert into public.guest_invites (
        code, owner, owner_email, created_by, label, group_id, round_id, expires_at, max_uses
      ) values (
        v_code,
        v_target_uid,
        v_target_email,
        v_uid,
        left(coalesce(btrim(p_label), ''), 80),
        v_group,
        v_round,
        v_exp,
        case when p_max_uses is not null and p_max_uses > 0 then p_max_uses else null end
      )
      returning * into v_row;
      exit;
    exception when unique_violation then
      if v_try = 20 then
        raise exception '邀請碼生成碰撞，請重試';
      end if;
    end;
  end loop;

  return to_jsonb(v_row);
end;
$$;

-- 8. RPC：列出我的邀請碼（以及 Data Center 管理員可選擇的帳號清單）
create or replace function public.list_guest_invites()
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_dc boolean := false;
  v_invites jsonb := '[]'::jsonb;
  v_accounts jsonb := '[]'::jsonb;
begin
  if v_uid is null then
    raise exception '請先登入一般帳號';
  end if;
  if (auth.jwt() ->> 'is_anonymous') = 'true' then
    raise exception '訪客模式無法檢視邀請碼管理';
  end if;

  v_dc := public.is_dc_admin(v_uid);

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'code', i.code,
        'owner', i.owner,
        'owner_email', coalesce(i.owner_email, u.email),
        'label', i.label,
        'group_id', i.group_id,
        'round_id', i.round_id,
        'active', i.active,
        'expired', (i.expires_at is not null and i.expires_at <= now()),
        'expires_at', i.expires_at,
        'max_uses', i.max_uses,
        'use_count', i.use_count,
        'active_guests', (
          select count(*) from public.guest_invite_sessions s where s.invite_code = i.code
        ),
        'created_at', i.created_at,
        'revoked_at', i.revoked_at
      )
      order by i.created_at desc
    ),
    '[]'::jsonb
  )
  into v_invites
  from public.guest_invites i
  left join auth.users u on u.id = i.owner
  where i.owner = v_uid or i.created_by = v_uid;

  if v_dc then
    select coalesce(
      jsonb_agg(
        jsonb_build_object('id', u.id, 'email', u.email)
        order by u.email asc
      ),
      '[]'::jsonb
    )
    into v_accounts
    from auth.users u
    where coalesce(u.is_anonymous, false) = false
      and u.email is not null;
  end if;

  return jsonb_build_object(
    'is_dc_admin', v_dc,
    'accounts', v_accounts,
    'invites', v_invites
  );
end;
$$;

-- 9. RPC：停用邀請碼並中斷已綁定訪客的寫入權限
create or replace function public.revoke_guest_invite(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_code text := upper(btrim(coalesce(p_code, '')));
  v_cnt integer := 0;
begin
  if v_uid is null then
    raise exception '請先登入一般帳號';
  end if;
  if (auth.jwt() ->> 'is_anonymous') = 'true' then
    raise exception '訪客模式無法停用邀請碼';
  end if;

  update public.guest_invites
     set active = false,
         revoked_at = now()
   where code = v_code
     and (owner = v_uid or created_by = v_uid);

  get diagnostics v_cnt = row_count;
  if v_cnt = 0 then
    raise exception '找不到此邀請碼或沒有權限停用';
  end if;

  delete from public.guest_invite_sessions where invite_code = v_code;

  return jsonb_build_object('ok', true, 'code', v_code);
end;
$$;

-- 10. RPC：訪客使用邀請碼綁定至指定帳號
create or replace function public.redeem_guest_invite(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_code text := regexp_replace(coalesce(p_code, ''), '[^0-9]', '', 'g');
  v_is_anon boolean := false;
  v_inv public.guest_invites%rowtype;
  v_existing_code text;
begin
  if v_uid is null then
    raise exception '請先建立訪客連線再輸入邀請碼';
  end if;
  select (coalesce(u.is_anonymous, false) or u.email is null)
    into v_is_anon
    from auth.users u
   where u.id = v_uid;
  if not coalesce(v_is_anon, (auth.jwt() ->> 'is_anonymous') = 'true', false) then
    raise exception '目前為一般帳號登入狀態，不需使用訪客邀請碼（若要測試請先登出）';
  end if;
  if length(v_code) <> 6 then
    raise exception '請輸入 6 位數字邀請碼';
  end if;

  select * into v_inv
    from public.guest_invites
   where code = v_code
   limit 1;

  if not found then
    raise exception '找不到這組邀請碼，請確認輸入是否正確';
  end if;
  if not v_inv.active then
    raise exception '這組邀請碼已被管理員停用';
  end if;
  if v_inv.expires_at is not null and v_inv.expires_at <= now() then
    raise exception '這組邀請碼已過期，請向管理員索取新的邀請碼';
  end if;

  select invite_code into v_existing_code
    from public.guest_invite_sessions
   where guest_user_id = v_uid;

  if v_inv.max_uses is not null and v_existing_code is distinct from v_inv.code and v_inv.use_count >= v_inv.max_uses then
    raise exception '這組邀請碼已達使用人數上限';
  end if;

  insert into public.guest_invite_sessions (guest_user_id, invite_code, target_owner, updated_at)
  values (v_uid, v_inv.code, v_inv.owner, now())
  on conflict (guest_user_id) do update
    set invite_code = excluded.invite_code,
        target_owner = excluded.target_owner,
        updated_at = now();

  if v_existing_code is distinct from v_inv.code then
    update public.guest_invites
       set use_count = use_count + 1
     where code = v_inv.code;
  end if;

  return jsonb_build_object(
    'code', v_inv.code,
    'owner', v_inv.owner,
    'owner_email', coalesce(v_inv.owner_email, (select email from auth.users where id = v_inv.owner)),
    'label', v_inv.label,
    'group_id', v_inv.group_id,
    'round_id', v_inv.round_id,
    'expires_at', v_inv.expires_at
  );
end;
$$;

-- 11. RPC：查詢訪客目前綁定的邀請碼狀態
create or replace function public.get_my_guest_invite()
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_res jsonb;
begin
  if v_uid is null then
    return null;
  end if;

  select jsonb_build_object(
    'code', i.code,
    'owner', i.owner,
    'owner_email', coalesce(i.owner_email, u.email),
    'label', i.label,
    'group_id', i.group_id,
    'round_id', i.round_id,
    'expires_at', i.expires_at
  )
  into v_res
  from public.guest_invite_sessions s
  join public.guest_invites i on i.code = s.invite_code
  left join auth.users u on u.id = i.owner
  where s.guest_user_id = v_uid
    and i.active = true
    and (i.expires_at is null or i.expires_at > now())
  limit 1;

  return v_res;
end;
$$;

-- 12. RPC：訪客解除邀請碼綁定（回復為獨立訪客帳號）
create or replace function public.leave_guest_invite()
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
begin
  if auth.uid() is null then
    return jsonb_build_object('ok', true);
  end if;
  delete from public.guest_invite_sessions where guest_user_id = auth.uid();
  return jsonb_build_object('ok', true);
end;
$$;

-- 12-b. RPC：永久刪除邀請碼（同時中斷已綁定訪客）
create or replace function public.delete_guest_invite(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth, pg_catalog
as $$
declare
  v_uid uuid := auth.uid();
  v_code text := upper(btrim(coalesce(p_code, '')));
  v_cnt integer := 0;
begin
  if v_uid is null then
    raise exception '請先登入一般帳號';
  end if;
  if (auth.jwt() ->> 'is_anonymous') = 'true' then
    raise exception '訪客模式無法刪除邀請碼';
  end if;

  delete from public.guest_invites
   where code = v_code
     and (owner = v_uid or created_by = v_uid);

  get diagnostics v_cnt = row_count;
  if v_cnt = 0 then
    raise exception '找不到此邀請碼或沒有權限刪除';
  end if;

  return jsonb_build_object('ok', true, 'code', v_code);
end;
$$;

-- 13. 函式權限設定（僅開放 authenticated，禁止 anon）
revoke all on function public.effective_owner() from public, anon;
revoke all on function public.has_valid_guest_invite() from public, anon;
revoke all on function public.is_dc_admin(uuid) from public, anon;
revoke all on function public.create_guest_invite(text, text, text, integer, integer, text) from public, anon;
revoke all on function public.list_guest_invites() from public, anon;
revoke all on function public.revoke_guest_invite(text) from public, anon;
revoke all on function public.delete_guest_invite(text) from public, anon;
revoke all on function public.redeem_guest_invite(text) from public, anon;
revoke all on function public.get_my_guest_invite() from public, anon;
revoke all on function public.leave_guest_invite() from public, anon;

grant execute on function public.effective_owner() to authenticated;
grant execute on function public.has_valid_guest_invite() to authenticated;
grant execute on function public.create_guest_invite(text, text, text, integer, integer, text) to authenticated;
grant execute on function public.list_guest_invites() to authenticated;
grant execute on function public.revoke_guest_invite(text) to authenticated;
grant execute on function public.delete_guest_invite(text) to authenticated;
grant execute on function public.redeem_guest_invite(text) to authenticated;
grant execute on function public.get_my_guest_invite() to authenticated;
grant execute on function public.leave_guest_invite() to authenticated;


-- 14. 啟用 Supabase Realtime 即時推播（取代 3 秒輪詢）
do $$
declare
  t text;
  rt_tbls text[] := array['event', 'station_wip', 'station_flow', 'station_sessions'];
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach t in array rt_tbls loop
      if to_regclass('public.' || t) is null then
        continue;
      end if;
      execute format('alter table public.%I replica identity full', t);
      if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime'
          and schemaname = 'public'
          and tablename = t
      ) then
        execute format('alter publication supabase_realtime add table public.%I', t);
      end if;
    end loop;
  end if;
end $$;

-- 15. 允許受邀訪客唯讀目標帳號的 vision Storage（AI 模型與椅腳檢查區域設定）
do $$
begin
  if to_regclass('storage.objects') is not null then
    drop policy if exists guest_invite_vision_read on storage.objects;
    create policy guest_invite_vision_read
      on storage.objects
      for select to authenticated
      using (
        bucket_id = 'vision'
        and public.has_valid_guest_invite()
        and name like ('u/' || public.effective_owner()::text || '/%')
      );
  end if;
exception when insufficient_privilege then
  null;
end $$;

notify pgrst, 'reload schema';

commit;
