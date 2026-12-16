import asyncio
import sys
import types
from datetime import timedelta
from unittest.mock import Mock

# No real Supabase, Vercel credentials, cloud sessions or execution.
security = types.ModuleType('backend.api.account_security')
security.verify_user = Mock()
security.require_admin = Mock()
security.request = Mock()
for name in ('backend', 'backend.api'):
    sys.modules[name] = types.ModuleType(name)
sys.modules['backend.api.account_security'] = security
sys.modules['backend.api'].account_security = security
import fixed_sandbox_allocator as m

A = '00000000-0000-4000-8000-000000000001'
B = '00000000-0000-4000-8000-000000000002'
RESERVE = '/rest/v1/rpc/agentguard_reserve_fixture'
RECEIPT = '/rest/v1/agentguard_sandbox_fixture_receipts'
status = types.SimpleNamespace(RUNNING='running', STOPPED='stopped')

async def run():
    calls = []
    flags = {}
    class Session:
        id = 'sbx_synthetic_fixture'
        def __init__(self): self.status = status.RUNNING
        async def run_command(self, cmd, args, **kw):
            assert (cmd, args) == ('echo', ['AGENTGUARD_FIXED_FIXTURE_OK'])
            assert kw == dict(kill_after=5,capture_output=True,check=True)
            calls.append('fixture')
            return types.SimpleNamespace(returncode=0, stdout=b'WRONG' if flags.get('bad_output') else b'AGENTGUARD_FIXED_FIXTURE_OK\n')
    class Context:
        async def __aenter__(self):
            calls.append('create'); self.session=Session()
            if flags.get('bad_id'): self.session.id='invalid'
            return types.SimpleNamespace(current_session=self.session)
        async def __aexit__(self,*args):
            calls.append('cleanup')
            if flags.get('cleanup_error'): raise RuntimeError('cleanup failed')
            if not flags.get('not_stopped'): self.session.status=status.STOPPED
            if flags.get('changed_id'): self.session.id='sbx_other'
    def create(**kw):
        assert kw == dict(persistent=False,ports=[],network_policy='deny-all',execution_time_limit=timedelta(seconds=60),resources=(1,2048))
        return Context()
    sdk = types.ModuleType('vercel.sandbox')
    sdk.create_sandbox=create; sdk.SandboxStatus=status
    sdk.NetworkPolicy=types.SimpleNamespace(deny_all=lambda:'deny-all')
    sdk.SandboxResources=lambda *,vcpus,memory:(vcpus,memory)
    vercel=types.ModuleType('vercel'); vercel.sandbox=sdk
    sys.modules['vercel']=vercel; sys.modules['vercel.sandbox']=sdk
    def reset():
        m._used=False; calls.clear(); flags.clear()
        security.verify_user.reset_mock(side_effect=True); security.verify_user.return_value=A
        security.require_admin.reset_mock(side_effect=True); security.require_admin.return_value=True
        security.request.reset_mock(side_effect=True); security.request.side_effect=request
    def request(path, **kw):
        assert kw['privileged'] is True and kw['method']=='POST'
        if path==RESERVE:
            calls.append('reserve')
            assert kw['data']=={'p_user_id':security.verify_user.return_value}
            if flags.get('quota_error'): raise OSError('unavailable')
            return flags.get('quota',True)
        assert path==RECEIPT
        calls.append('receipt')
        assert calls[-2]=='cleanup'
        assert kw['data']=={'owner_id':security.verify_user.return_value,'provider_session_id':'sbx_synthetic_fixture','result':'PASS','cleanup_confirmed':True}
        if flags.get('receipt_error'): raise OSError('unavailable')
        return None
    async def denied(coro, error):
        try: await coro
        except error: return
        raise AssertionError('Expected denial')
    async def invoke(): return await m.allocate_once('synthetic',operator_approved=True)
    checks=0
    reset(); await denied(m.allocate_once('synthetic'),PermissionError); assert not security.verify_user.called and calls==[]; checks+=1
    reset(); security.verify_user.side_effect=ValueError('invalid'); await denied(invoke(),ValueError); assert calls==[]; checks+=1
    reset(); security.require_admin.return_value=False; await denied(invoke(),PermissionError); assert calls==[]; checks+=1
    for bad in (False,None,1,'true',{'allowed':True}):
        reset(); flags['quota']=bad; await denied(invoke(),RuntimeError); assert calls==['reserve']; checks+=1
    reset(); flags['quota_error']=True; await denied(invoke(),OSError); assert calls==['reserve']; checks+=1
    for bad in ('bad_id','bad_output','cleanup_error','not_stopped','changed_id'):
        reset(); flags[bad]=True; await denied(invoke(),RuntimeError); assert 'receipt' not in calls; checks+=1
    reset(); result=await invoke(); assert result=={'operation':'FIXED_FIXTURE','result':'PASS','public_execution_enabled':False}; assert calls==['reserve','create','fixture','cleanup','receipt']; checks+=1
    await denied(invoke(),RuntimeError); assert calls==['reserve','create','fixture','cleanup','receipt']; checks+=1
    reset(); security.verify_user.return_value=B; await invoke(); assert calls==['reserve','create','fixture','cleanup','receipt']; checks+=1
    reset(); flags['receipt_error']=True; await denied(invoke(),OSError); await denied(invoke(),RuntimeError); assert calls.count('receipt')==1; checks+=1
    print(f'PASS: {checks}/{checks} mock lifecycle cases; no cloud or database access')
asyncio.run(run())
