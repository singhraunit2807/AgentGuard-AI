"""Operator-only, one-shot cloud fixture pilot; NOT a public execution API."""
import asyncio
from datetime import timedelta
from threading import Lock
from uuid import UUID
from backend.api import account_security as security

_lock = Lock()
_used = False
_MARKER = b'AGENTGUARD_FIXED_FIXTURE_OK'


async def _fixed_cloud_fixture():
    # SDK dependency is installed separately from the existing public scanner.
    from vercel import sandbox
    from vercel.sandbox import NetworkPolicy, SandboxResources
    async with sandbox.create_sandbox(
        persistent=False,
        ports=[],
        network_policy=NetworkPolicy.deny_all(),
        execution_time_limit=timedelta(seconds=60),
        resources=SandboxResources(vcpus=1, memory=2048),
    ) as box:
        result = await box.run_command(
            'echo', [_MARKER.decode('ascii')],
            kill_after=5, capture_output=True, check=True,
        )
        if result.returncode != 0 or result.stdout.strip() != _MARKER:
            raise RuntimeError('Fixed fixture failed')
    # Success is returned only after the SDK context manager exits successfully.
    return True


async def allocate_once(authorization: str, *, operator_approved: bool = False):
    """Internal trusted operator call only. No client-controlled code or config."""
    global _used
    if operator_approved is not True:
        raise PermissionError('Explicit operator approval required')
    uid = await asyncio.to_thread(security.verify_user, authorization)
    uid = str(UUID(uid))
    if await asyncio.to_thread(security.require_admin, uid) is not True:
        raise PermissionError('Administrator approval required')
    # Never retry automatically, even if allocation or cleanup fails.
    with _lock:
        if _used:
            raise RuntimeError('One-shot pilot already consumed')
        _used = True
    reserved = await asyncio.to_thread(
        security.request, '/rest/v1/rpc/agentguard_reserve_fixture',
        method='POST', data={'p_user_id': uid}, privileged=True,
    )
    if reserved is not True:
        raise RuntimeError('Fixture quota unavailable or exhausted')
    if await _fixed_cloud_fixture() is not True:
        raise RuntimeError('Fixture not verified')
    return {'operation': 'FIXED_FIXTURE', 'result': 'PASS',
            'public_execution_enabled': False}
