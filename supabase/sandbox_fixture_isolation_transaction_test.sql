-- Run once in the project's own administrator SQL Editor after migration.
-- Replace the two email placeholders with two existing TEST accounts you control.
-- No public account sessions are impersonated. These are database-only RLS role
-- simulations in a single transaction. No test receipt or role change is committed.
-- Do not use actual customer accounts. No sandbox execution is performed here.
begin;

do $test$
declare
    account_a uuid;
    account_b uuid;
    receipt_a uuid := gen_random_uuid();
    receipt_b uuid := gen_random_uuid();
    table_oid regclass := 'public.agentguard_sandbox_fixture_receipts'::regclass;
    own_count integer;
    other_count integer;
    total_count integer;
    saved_sub text := coalesce(current_setting('request.jwt.claim.sub', true), '');
    saved_claims text := coalesce(current_setting('request.jwt.claims', true), '');
begin
    select id into strict account_a from auth.users
        where email = 'REPLACE_WITH_TEST_ACCOUNT_A_EMAIL';
    select id into strict account_b from auth.users
        where email = 'REPLACE_WITH_TEST_ACCOUNT_B_EMAIL';
    if account_a = account_b then
        raise exception 'Use two distinct existing test accounts';
    end if;

    if not exists (
        select 1 from pg_class
        where oid = table_oid and relrowsecurity
    ) then
        raise exception 'FAIL: Row-level security is not enabled';
    end if;

    if not has_column_privilege('authenticated', table_oid, 'id', 'SELECT')
       or has_column_privilege('authenticated', table_oid, 'provider_session_id', 'SELECT')
       or has_any_column_privilege('anon', table_oid, 'SELECT')
       or has_any_column_privilege('authenticated', table_oid, 'INSERT')
       or has_any_column_privilege('authenticated', table_oid, 'UPDATE')
       or has_table_privilege('authenticated', table_oid, 'DELETE')
    then
        raise exception 'FAIL: Receipt privileges are not restricted as expected';
    end if;

    -- Insert two synthetic rows only inside this transaction. The provider
    -- identifiers are deliberately marked TEST; they are not real receipts.
    insert into public.agentguard_sandbox_fixture_receipts
        (id, owner_id, provider_session_id, result, cleanup_confirmed)
    values
        (receipt_a, account_a, 'rls-rollback-test-' || receipt_a::text, 'PASS', true),
        (receipt_b, account_b, 'rls-rollback-test-' || receipt_b::text, 'PASS', true);

    -- Test PostgreSQL's authenticated role and auth.uid() using a local
    -- transaction claim. This does NOT test a real signed-in HTTP session.
    execute 'set local role authenticated';
    perform set_config('request.jwt.claim.sub', account_a::text, true);
    perform set_config('request.jwt.claims',
        jsonb_build_object('sub', account_a::text, 'role', 'authenticated')::text, true);
    if auth.uid() is distinct from account_a then
        raise exception 'FAIL: Database test identity A mismatch';
    end if;
    select count(id) into own_count from public.agentguard_sandbox_fixture_receipts where id=receipt_a;
    select count(id) into other_count from public.agentguard_sandbox_fixture_receipts where id=receipt_b;
    select count(id) into total_count from public.agentguard_sandbox_fixture_receipts
        where id in (receipt_a,receipt_b);
    if own_count<>1 or other_count<>0 or total_count<>1 then
        raise exception 'FAIL: Test account A cannot read exactly its own fixture';
    end if;

    perform set_config('request.jwt.claim.sub', account_b::text, true);
    perform set_config('request.jwt.claims',
        jsonb_build_object('sub', account_b::text, 'role', 'authenticated')::text, true);
    if auth.uid() is distinct from account_b then
        raise exception 'FAIL: Database test identity B mismatch';
    end if;
    select count(id) into own_count from public.agentguard_sandbox_fixture_receipts where id=receipt_b;
    select count(id) into other_count from public.agentguard_sandbox_fixture_receipts where id=receipt_a;
    select count(id) into total_count from public.agentguard_sandbox_fixture_receipts
        where id in (receipt_a,receipt_b);
    if own_count<>1 or other_count<>0 or total_count<>1 then
        raise exception 'FAIL: Test account B cannot read exactly its own fixture';
    end if;

    execute 'reset role';
    perform set_config('request.jwt.claim.sub', saved_sub, true);
    perform set_config('request.jwt.claims', saved_claims, true);
    perform set_config('agentguard.isolation_test',
        'PASS: RLS enabled; A own-only; B own-only; anonymous read denied; user mutations denied; provider session IDs hidden; rollback required', true);
    raise notice 'PASS: Both database role simulations and restricted privileges verified. No real account login or sandbox execution was tested.';
end
$test$;

select current_setting('agentguard.isolation_test', true) as database_isolation_result;

rollback;
