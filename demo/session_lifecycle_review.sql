-- Additive migration; no changes to auth tables or their grants.
set local lock_timeout='3s';
set local statement_timeout='15s';
do $$
begin
 if exists(select 1 from pg_namespace where nspname='agentguard_session_private') or to_regprocedure('public.agentguard_session_is_active()') is not null then raise exception 'Session check already exists'; end if;
 if not has_table_privilege(current_user,'auth.sessions','SELECT') then raise exception 'Migration session read prerequisite missing'; end if;
end $$;
create schema agentguard_session_private;
revoke all on schema agentguard_session_private from public,anon,authenticated,service_role;
grant usage on schema agentguard_session_private to authenticated;
create function agentguard_session_private.current_session_active() returns boolean
language plpgsql stable security definer set search_path='' as $fn$
declare uid uuid; sid uuid;
begin
 if (auth.jwt()->>'role') is distinct from 'authenticated' then return false; end if;
 uid:=auth.uid(); sid:=(auth.jwt()->>'session_id')::uuid;
 if uid is null or sid is null then return false; end if;
 return exists(select 1 from auth.sessions s where s.id=sid and s.user_id=uid and (s.not_after is null or s.not_after>statement_timestamp()));
exception when invalid_text_representation then return false;
end $fn$;
revoke all on function agentguard_session_private.current_session_active() from public,anon,authenticated,service_role;
grant execute on function agentguard_session_private.current_session_active() to authenticated;
create function public.agentguard_session_is_active() returns boolean
language sql stable security invoker set search_path='' as $$select agentguard_session_private.current_session_active()$$;
revoke all on function public.agentguard_session_is_active() from public,anon,authenticated,service_role;
grant execute on function public.agentguard_session_is_active() to authenticated;
