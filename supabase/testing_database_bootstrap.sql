-- FIRST-TIME setup for AgentGuard-AI-Testing only (gqkozhhhzeeoctxqvgbf).
-- Run in that project's SQL Editor, never against the original production project.
-- Existing tables cause the transaction to fail; no reset, no real data copied.
begin;

CREATE TABLE public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public.scan_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    scan_type TEXT NOT NULL,
    risk_score FLOAT,
    verdict TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_history ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.profiles FROM anon, authenticated;
REVOKE ALL ON public.scan_history FROM anon, authenticated;

GRANT SELECT, UPDATE(full_name) ON public.profiles TO authenticated;
GRANT SELECT ON public.scan_history TO authenticated;

CREATE POLICY profile_read
ON public.profiles FOR SELECT TO authenticated
USING ((SELECT auth.uid()) = id);

CREATE POLICY profile_update
ON public.profiles FOR UPDATE TO authenticated
USING ((SELECT auth.uid()) = id)
WITH CHECK ((SELECT auth.uid()) = id);

CREATE POLICY history_read
ON public.scan_history FOR SELECT TO authenticated
USING ((SELECT auth.uid()) = user_id);

CREATE FUNCTION public.create_user_profile()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
    INSERT INTO public.profiles(id) VALUES (NEW.id);
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.create_user_profile() FROM PUBLIC;

CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.create_user_profile();

INSERT INTO public.profiles(id)
SELECT id FROM auth.users
ON CONFLICT (id) DO NOTHING;

CREATE INDEX scan_history_user_idx
ON public.scan_history(user_id, created_at DESC);

-- 1. Secure scan history
REVOKE INSERT, UPDATE, DELETE
ON public.scan_history
FROM PUBLIC, anon, authenticated;

GRANT INSERT ON public.scan_history
TO service_role;

-- 2. Individual daily scan limits
CREATE TABLE public.agentguard_daily_usage (
    user_id UUID NOT NULL
        REFERENCES auth.users(id) ON DELETE CASCADE,
    usage_date DATE NOT NULL,
    scans INTEGER NOT NULL DEFAULT 0
        CHECK (scans BETWEEN 0 AND 10),
    PRIMARY KEY (user_id, usage_date)
);

ALTER TABLE public.agentguard_daily_usage
ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.agentguard_daily_usage
FROM PUBLIC, anon, authenticated;

GRANT SELECT, INSERT, UPDATE
ON public.agentguard_daily_usage
TO service_role;

CREATE FUNCTION public.agentguard_consume_scan(
    p_user_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
    v_count INTEGER;
BEGIN
    INSERT INTO public.agentguard_daily_usage AS q
        (user_id, usage_date, scans)
    VALUES (
        p_user_id,
        (now() AT TIME ZONE 'UTC')::date,
        1
    )
    ON CONFLICT (user_id, usage_date)
    DO UPDATE SET scans = q.scans + 1
    WHERE q.scans < 10
    RETURNING scans INTO v_count;

    RETURN v_count IS NOT NULL;
END;
$$;

REVOKE ALL ON FUNCTION
public.agentguard_consume_scan(UUID)
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION
public.agentguard_consume_scan(UUID)
TO service_role;

-- 3. Protected administrator membership
CREATE TABLE public.agentguard_admins (
    user_id UUID PRIMARY KEY
        REFERENCES auth.users(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.agentguard_admins
ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.agentguard_admins
FROM PUBLIC, anon, authenticated;

GRANT SELECT, INSERT, DELETE
ON public.agentguard_admins
TO service_role;

-- Permission validation
DO $$
BEGIN
    IF has_function_privilege(
        'authenticated',
        'public.agentguard_consume_scan(uuid)',
        'EXECUTE'
    ) OR has_table_privilege(
        'authenticated',
        'public.agentguard_admins',
        'INSERT'
    ) OR has_table_privilege(
        'authenticated',
        'public.scan_history',
        'INSERT'
    ) THEN
        RAISE EXCEPTION 'Security permission check failed';
    END IF;
END;
$$;

-- Review-only migration. No live execution service or public write API.
-- Operator records only completed fixed fixtures after verified shutdown.

create table public.agentguard_sandbox_fixture_receipts (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  provider_session_id text not null unique check (length(provider_session_id) between 1 and 128),
  result text not null check (result in ('PASS','FAIL')),
  cleanup_confirmed boolean not null check (cleanup_confirmed is true),
  created_at timestamptz not null default now()
);
alter table public.agentguard_sandbox_fixture_receipts enable row level security;
revoke all on public.agentguard_sandbox_fixture_receipts from public, anon, authenticated;
grant select (id,owner_id,result,created_at)
  on public.agentguard_sandbox_fixture_receipts to authenticated;
grant select, insert on public.agentguard_sandbox_fixture_receipts to service_role;
create policy sandbox_receipt_owner_read
  on public.agentguard_sandbox_fixture_receipts for select to authenticated
  using ((select auth.uid()) = owner_id);
create index sandbox_fixture_receipts_owner_created
  on public.agentguard_sandbox_fixture_receipts (owner_id, created_at desc);

-- Single-run quota activation and verification. First-time migration ONLY.
-- If quota was already installed, run sandbox_fixture_quota_verify.sql instead.
-- No quota reset, no execution, no user/session impersonation.
-- Restricted fixed-fixture pilot only. No public execution API.
-- Non-renewing global budget: 2 reservations; per administrator: 1 per UTC day.
-- Reservation is consumed before allocation. Failures are not refunded.

create table public.agentguard_fixture_budget (
    singleton boolean primary key check (singleton),
    reserved integer not null default 0 check (reserved between 0 and 2)
);
insert into public.agentguard_fixture_budget(singleton,reserved) values(true,0);
create table public.agentguard_fixture_reservations (
    user_id uuid not null references auth.users(id) on delete cascade,
    usage_date date not null,
    primary key(user_id,usage_date)
);
alter table public.agentguard_fixture_budget enable row level security;
alter table public.agentguard_fixture_reservations enable row level security;
revoke all on public.agentguard_fixture_budget,public.agentguard_fixture_reservations
    from public,anon,authenticated,service_role;
grant select,update on public.agentguard_fixture_budget to service_role;
grant select,insert on public.agentguard_fixture_reservations to service_role;

create function public.agentguard_reserve_fixture(p_user_id uuid)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
    v_reserved integer;
    v_day date;
    v_inserted uuid;
begin
    if p_user_id is null or not exists (
        select 1 from public.agentguard_admins where user_id=p_user_id
    ) then
        return false;
    end if;
    -- All instances serialize reservations on the same database row.
    select reserved into v_reserved
        from public.agentguard_fixture_budget where singleton=true for update;
    if v_reserved is null or v_reserved >= 2 then
        return false;
    end if;
    v_day := (pg_catalog.clock_timestamp() at time zone 'UTC')::date;
    insert into public.agentguard_fixture_reservations(user_id,usage_date)
        values(p_user_id,v_day)
        on conflict(user_id,usage_date) do nothing
        returning user_id into v_inserted;
    if v_inserted is null then
        return false;
    end if;
    update public.agentguard_fixture_budget
        set reserved=reserved+1 where singleton=true;
    return true;
end;
$$;
revoke all on function public.agentguard_reserve_fixture(uuid)
    from public,anon,authenticated,service_role;
grant execute on function public.agentguard_reserve_fixture(uuid) to service_role;
do $$
begin
    if pg_catalog.has_function_privilege('anon','public.agentguard_reserve_fixture(uuid)','EXECUTE')
        or pg_catalog.has_function_privilege('authenticated','public.agentguard_reserve_fixture(uuid)','EXECUTE')
        or not pg_catalog.has_function_privilege('service_role','public.agentguard_reserve_fixture(uuid)','EXECUTE')
    then
        raise exception 'Fixture quota permission check failed';
    end if;
end;
$$;
-- Verify quota restrictions before committing. Fail closed on a mismatch.
do $$
begin
    if not (select count(*)=1 and coalesce(bool_and(reserved=0),false)
            from public.agentguard_fixture_budget)
       or not (select count(*)=2 and bool_and(relrowsecurity)
               from pg_catalog.pg_class where oid in (
                 'public.agentguard_fixture_budget'::regclass,
                 'public.agentguard_fixture_reservations'::regclass))
       or has_any_column_privilege('authenticated','public.agentguard_fixture_budget','UPDATE')
       or has_any_column_privilege('authenticated','public.agentguard_fixture_reservations','INSERT')
       or has_any_column_privilege('anon','public.agentguard_fixture_budget','SELECT')
       or has_any_column_privilege('anon','public.agentguard_fixture_reservations','SELECT')
    then
        raise exception 'Quota activation safety check failed';
    end if;
end;
$$;

-- Read-only catalog verification. Does not consume quota or return user records.
select
    (select count(*)=1 from public.agentguard_fixture_budget) as singleton_present,
    (select reserved from public.agentguard_fixture_budget where singleton=true) as reserved_attempts,
    2 as lifetime_limit,
    not has_function_privilege('anon','public.agentguard_reserve_fixture(uuid)','EXECUTE') as anonymous_rpc_denied,
    not has_function_privilege('authenticated','public.agentguard_reserve_fixture(uuid)','EXECUTE') as regular_user_rpc_denied,
    has_function_privilege('service_role','public.agentguard_reserve_fixture(uuid)','EXECUTE') as service_rpc_allowed,
    not has_any_column_privilege('authenticated','public.agentguard_fixture_budget','UPDATE') as budget_mutation_denied,
    not has_any_column_privilege('authenticated','public.agentguard_fixture_reservations','INSERT') as reservation_mutation_denied,
    (select bool_and(relrowsecurity) from pg_class where oid in (
        'public.agentguard_fixture_budget'::regclass,
        'public.agentguard_fixture_reservations'::regclass
    )) as quota_rls_enabled;

-- Explicit least-privilege grants are required with automatic API grants disabled.
revoke all on public.profiles, public.scan_history from public, anon;
revoke all on public.agentguard_sandbox_fixture_receipts from service_role;
grant select, insert on public.agentguard_sandbox_fixture_receipts to service_role;

do $$
begin
  if (select count(*) from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname in ('profiles','scan_history','agentguard_daily_usage','agentguard_admins','agentguard_sandbox_fixture_receipts','agentguard_fixture_budget','agentguard_fixture_reservations') and c.relrowsecurity) <> 7 then
    raise exception 'Expected seven RLS-enabled tables';
  end if;
  if has_column_privilege('authenticated','public.agentguard_sandbox_fixture_receipts','provider_session_id','SELECT') or has_any_column_privilege('authenticated','public.agentguard_sandbox_fixture_receipts','INSERT') or has_any_column_privilege('anon','public.agentguard_sandbox_fixture_receipts','SELECT') then
    raise exception 'Receipt permissions check failed';
  end if;
end;
$$;
commit;
select 'PASS: testing schema installed' as status,
  (select reserved from public.agentguard_fixture_budget where singleton=true) as reserved_attempts,
  2 as lifetime_limit;
