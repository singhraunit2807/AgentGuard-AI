"""Operator-only, one-shot cloud fixture pilot; NOT a public execution API."""
import asyncio
import re
from datetime import timedelta
from threading import Lock
from uuid import UUID
from backend.api import account_security as security

_lock = Lock()
_used = False
_MARKER = b'AGENTGUARD_FIXED_FIXTURE_OK'
_SESSION = re.compile(r'sbx_[A-Za-z0-9_-]{1,124}\Z')


async def _fixed_cloud_fixture():
    from vercel import sandbox
    from vercel.sandbox import NetworkPolicy, SandboxResources, SandboxStatus
    async with sandbox.create_sandbox(
        persistent=False,
        ports=[],
        network_policy=NetworkPolicy.deny_all(),
        execution_time_limit=timedelta(seconds=60),
        resources=SandboxResources(vcpus=1, memory=2048),
    ) as box:
        # Pin the exact provider session; never resume or attach to another session.
        session = box.current_session
        if session is None or session.status != SandboxStatus.RUNNING:
            raise RuntimeError('Expected a fresh running fixture session')
        session_id = session.id
        if not isinstance(session_id, str) or not _SESSION.fullmatch(session_id):
            raise RuntimeError('Invalid provider session identity')
        result = await session.run_command(
            'echo', [_MARKER.decode('ascii')],
            kill_after=5, capture_output=True, check=True,
        )
        if result.returncode != 0 or result.stdout.strip() != _MARKER:
            raise RuntimeError('Fixed fixture failed')
    # Pinned SDK v1.1.0 updates the session handle during managed cleanup.
    # Never emit a receipt if cleanup raises or exact-session STOPPED is absent.
    if session.id != session_id or session.status != SandboxStatus.STOPPED:
        raise RuntimeError('Fixture cleanup not confirmed')
    return session_id


async def allocate_once(authorization: str, *, operator_approved: bool = False):
    """Internal trusted operator call only. No client-controlled code or config."""
    global _used
    if operator_approved is not True:
        raise PermissionError('Explicit operator approval required')
    uid = await asyncio.to_thread(security.verify_user, authorization)
    uid = str(UUID(uid))
    if await asyncio.to_thread(security.require_admin, uid) is not True:
        raise PermissionError('Administrator approval required')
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
    session_id = await _fixed_cloud_fixture()
    if not isinstance(session_id, str) or not _SESSION.fullmatch(session_id):
        raise RuntimeError('Fixture not verified')
    # No receipt on failure. Bind only the verified UID and exact stopped session.
    # Existing receipt uniqueness prevents duplicate successful records.
    await asyncio.to_thread(
        security.request, '/rest/v1/agentguard_sandbox_fixture_receipts',
        method='POST', data={'owner_id': uid, 'provider_session_id': session_id,
                             'result': 'PASS', 'cleanup_confirmed': True}, privileged=True,
    )
    return {'operation': 'FIXED_FIXTURE', 'result': 'PASS',
            'public_execution_enabled': False}
