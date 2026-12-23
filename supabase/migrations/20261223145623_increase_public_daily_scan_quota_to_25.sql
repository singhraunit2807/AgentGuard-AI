DO $migration$
DECLARE f regprocedure; old_definition text; new_definition text; before_acl aclitem[]; after_acl aclitem[];
BEGIN
  FOREACH f IN ARRAY ARRAY['public.agentguard_account_policy(uuid)'::regprocedure,'public.agentguard_consume_scan(uuid)'::regprocedure] LOOP
    SELECT pg_get_functiondef(f::oid), proacl INTO old_definition,before_acl FROM pg_proc WHERE oid=f::oid;
    IF (length(old_definition)-length(replace(old_definition,'else 10 end','')))/length('else 10 end') <> 1
      OR position('when ''administrator'' then 100 when ''leader'' then 100 when ''member'' then 50' in old_definition)=0
      OR position('Asia/Kolkata' in old_definition)=0
      OR has_function_privilege('anon',f::oid,'EXECUTE')
      OR has_function_privilege('authenticated',f::oid,'EXECUTE')
      OR NOT has_function_privilege('service_role',f::oid,'EXECUTE') THEN
      RAISE EXCEPTION 'Quota policy guard failed';
    END IF;
    new_definition := replace(old_definition,'else 10 end','else 25 end');
    EXECUTE new_definition;
    SELECT proacl INTO after_acl FROM pg_proc WHERE oid=f::oid;
    IF before_acl IS DISTINCT FROM after_acl OR pg_get_functiondef(f::oid)<>new_definition THEN
      RAISE EXCEPTION 'Unexpected function metadata or permission change';
    END IF;
  END LOOP;
END $migration$;
