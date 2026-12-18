-- Apply ONLY to AgentGuard-AI-Testing. Separate 20-scan lifetime pilot budget.
begin;
create table public.agentguard_extension_stage_budget (
 singleton boolean primary key check(singleton),
 reserved integer not null default 0 check(reserved between 0 and 20)
);
alter table public.agentguard_extension_stage_budget enable row level security;
revoke all on public.agentguard_extension_stage_budget from public, anon, authenticated;
grant select, update on public.agentguard_extension_stage_budget to service_role;
insert into public.agentguard_extension_stage_budget(singleton,reserved) values(true,0);

create function public.agentguard_reserve_extension_stage(p_user_id uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare n integer;
begin
 if p_user_id is null then return false; end if;
 select reserved into n from public.agentguard_extension_stage_budget
 where singleton=true for update;
 if n is null or n>=20 then return false; end if;
 if public.agentguard_consume_scan(p_user_id) is not true then return false; end if;
 update public.agentguard_extension_stage_budget set reserved=reserved+1 where singleton=true;
 return true;
end $$;
revoke all on function public.agentguard_reserve_extension_stage(uuid) from public, anon, authenticated;
grant execute on function public.agentguard_reserve_extension_stage(uuid) to service_role;
commit;
