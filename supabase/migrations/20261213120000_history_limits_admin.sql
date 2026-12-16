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
