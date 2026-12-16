-- Single-run quota activation and verification. First-time migration ONLY.
-- If quota was already installed, run sandbox_fixture_quota_verify.sql instead.
-- No quota reset, no execution, no user/session impersonation.
-- Restricted fixed-fixture pilot only. No public execution API.
-- Non-renewing global budget: 2 reservations; per administrator: 1 per UTC day.
-- Reservation is consumed before allocation. Failures are not refunded.
begin;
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
commit;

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
