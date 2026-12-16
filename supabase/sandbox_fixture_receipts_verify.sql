-- Run AFTER sandbox_fixture_receipts_review.sql has committed.
-- Read-only catalog checks: no account data, credentials or receipt contents returned.
select
  c.relrowsecurity as rls_enabled,
  exists (select 1 from pg_policies p where p.schemaname='public'
    and p.tablename=c.relname and p.policyname='sandbox_receipt_owner_read'
    and p.cmd='SELECT' and p.roles=array['authenticated']::name[]) as owner_policy_present,
  (select p.qual from pg_policies p where p.schemaname='public'
    and p.tablename=c.relname and p.policyname='sandbox_receipt_owner_read') as owner_policy_expression,
  has_column_privilege('authenticated',c.oid,'id','SELECT') as owner_receipt_read_granted,
  not has_column_privilege('authenticated',c.oid,'provider_session_id','SELECT') as session_id_hidden,
  not has_any_column_privilege('anon',c.oid,'SELECT') as anonymous_read_denied,
  not has_any_column_privilege('authenticated',c.oid,'INSERT') as user_insert_denied,
  not has_any_column_privilege('authenticated',c.oid,'UPDATE') as user_update_denied,
  not has_table_privilege('authenticated',c.oid,'DELETE') as user_delete_denied
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname='public' and c.relname='agentguard_sandbox_fixture_receipts';
