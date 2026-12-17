"""Review-only isolation policy. No runtime launch or privilege changes."""
REQUIRED = {
    "runtime": "runsc",
    "network": "none",
    "readonly_rootfs": True,
    "privileged": False,
    "no_new_privileges": True,
    "drop_all_capabilities": True,
    "host_mounts": False,
    "host_namespaces": False,
    "seccomp_enforced": True,
    "non_root": True,
    "resource_limits": True,
}

def check_policy(config):
    if type(config) is not dict or set(config) != set(REQUIRED):
        return {"policy_matches":False,"execution_enabled":False}
    matches = all(type(config[k]) is type(v) and config[k] == v for k,v in REQUIRED.items())
    return {"policy_matches":matches,"execution_enabled":False}

def pre_run_review(lock_result, config):
    """Policy matching and lock verification are prerequisites, never runtime attestation."""
    policy = check_policy(config)
    lock_ok = type(lock_result) is dict and lock_result.get("lock_verified") is True and lock_result.get("execution_enabled") is False
    reasons = []
    if not lock_ok:
        reasons.append("SIGNED_LOCK_NOT_VERIFIED")
    if not policy["policy_matches"]:
        reasons.append("ISOLATION_POLICY_MISMATCH")
    reasons.append("LIVE_SANDBOX_ATTESTATION_REQUIRED")
    return {"status":"DENIED","reasons":reasons,"execution_enabled":False}
