-- Review-only migration. No live execution service or public write API.
-- Operator records only completed fixed fixtures after verified shutdown.
begin;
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
commit;
