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
