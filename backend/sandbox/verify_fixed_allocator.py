import asyncio
import sys
import types
from unittest.mock import AsyncMock, Mock, patch
from datetime import timedelta

# Isolate test dependencies; never access real credentials or cloud resources.
security = types.ModuleType('backend.api.account_security')
security.verify_user = Mock()
security.require_admin = Mock()
security.request = Mock(return_value=True)
for name in ('backend', 'backend.api'):
    sys.modules[name] = types.ModuleType(name)
sys.modules['backend.api.account_security'] = security
sys.modules['backend.api'].account_security = security
import fixed_sandbox_allocator as m

async def run():
    A = '00000000-0000-4000-8000-000000000001'
    security.verify_user.return_value = A
    security.require_admin.return_value = True
    calls = []
    class Box:
        async def run_command(self, cmd, args, **kw):
            assert (cmd, args) == ('echo', ['AGENTGUARD_FIXED_FIXTURE_OK'])
            assert kw == dict(kill_after=5,capture_output=True,check=True)
            calls.append('fixture')
            return types.SimpleNamespace(returncode=0,stdout=b'AGENTGUARD_FIXED_FIXTURE_OK\n')
    class Context:
        async def __aenter__(self):
            calls.append('create'); return Box()
        async def __aexit__(self,*args):
            calls.append('cleanup')
    def create(**kw):
        assert kw == dict(persistent=False,ports=[],network_policy='deny-all',execution_time_limit=timedelta(seconds=60),resources=(1,2048))
        return Context()
    sdk = types.ModuleType('vercel.sandbox')
    sdk.create_sandbox = create
    sdk.NetworkPolicy = types.SimpleNamespace(deny_all=lambda:'deny-all')
    sdk.SandboxResources = lambda *,vcpus,memory:(vcpus,memory)
    vercel=types.ModuleType('vercel'); vercel.sandbox=sdk
    sys.modules['vercel']=vercel; sys.modules['vercel.sandbox']=sdk
    async def denied(call, error):
        try: await call
        except error: return
        raise AssertionError('Expected denial')
    await denied(m.allocate_once('synthetic'),PermissionError)
    assert not security.verify_user.called and calls==[]
    security.verify_user.side_effect=ValueError('invalid synthetic session')
    await denied(m.allocate_once('synthetic',operator_approved=True),ValueError)
    assert calls==[]
    security.verify_user.side_effect=None
    security.require_admin.return_value=False
    await denied(m.allocate_once('synthetic',operator_approved=True),PermissionError)
    assert calls==[]
    security.require_admin.return_value=True
    assert not security.request.called
    for invalid in (False, None, 1, 'true', {'allowed':True}):
        m._used=False
        security.request.return_value=invalid
        await denied(m.allocate_once('synthetic',operator_approved=True),RuntimeError)
        assert calls==[]
    m._used=False
    security.request.side_effect=OSError('quota service unavailable')
    await denied(m.allocate_once('synthetic',operator_approved=True),OSError)
    assert calls==[]
    m._used=False
    security.request.side_effect=None
    security.request.return_value=True
    security.request.reset_mock()
    response=await m.allocate_once('synthetic',operator_approved=True)
    security.request.assert_called_once_with('/rest/v1/rpc/agentguard_reserve_fixture',method='POST',data={'p_user_id':A},privileged=True)
    assert response=={'operation':'FIXED_FIXTURE','result':'PASS','public_execution_enabled':False}
    assert calls==['create','fixture','cleanup']
    await denied(m.allocate_once('synthetic',operator_approved=True),RuntimeError)
    assert calls==['create','fixture','cleanup']
    assert security.request.call_count==1
    m._used=False
    with patch.object(m,'_fixed_cloud_fixture',AsyncMock(side_effect=RuntimeError('cleanup failed'))) as failed:
        await denied(m.allocate_once('synthetic',operator_approved=True),RuntimeError)
        await denied(m.allocate_once('synthetic',operator_approved=True),RuntimeError)
        assert failed.await_count==1
    print('PASS: existing fixture checks plus quota grant, denial, malformed responses, service failure and no repeat reservation (mock services only)')
asyncio.run(run())
