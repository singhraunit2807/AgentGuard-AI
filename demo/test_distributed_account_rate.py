import asyncio
import json
import os
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from fastapi import HTTPException
from backend.api import global_quota as q
from backend.api import api_guard as g

UID = "00000000-0000-4000-8000-000000000001"
ORIGIN = "https://fixture.invalid"

class Unit(unittest.TestCase):
    def test_isolated_key_and_original_budget(self):
        with patch.object(q, "_eval", return_value=1) as evaluate:
            self.assertEqual(q.reserve_user_rate(UID),1)
            script,key,limit,window=evaluate.call_args.args
            self.assertEqual(script,q.USER_RATE_SCRIPT)
            self.assertTrue(key.startswith(q.USER_RATE_PREFIX))
            self.assertNotIn(UID,key)
            self.assertEqual((limit,window),(10,60000))
            self.assertEqual(q.reserve(),1)
            evaluate.assert_called_with(q.SCRIPT,q.KEY,100)
    def test_invalid_identity(self):
        with patch.object(q,"_eval") as evaluate:
            self.assertEqual(q.reserve_user_rate("invalid"),-1)
            evaluate.assert_not_called()
    def test_missing_config_fails_closed(self):
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(q.reserve_user_rate(UID),-1)
            self.assertEqual(q.reserve(),-1)

class Guard(unittest.IsolatedAsyncioTestCase):
    async def request(self, rate, identity=UID):
        called=[]
        async def app(scope,receive,send):
            called.append(scope.get("agentguard_verified_uid"))
        middleware=g.APIGuard(app, enabled=True, origin=ORIGIN)
        scope={"type":"http","method":"POST","path":"/api/v1/package","headers":[(b"origin",ORIGIN.encode()),(b"content-type",b"application/zip"),(b"authorization",b"Bearer fixture-only")]}
        async def receive(): return {"type":"http.request","body":b"","more_body":False}
        messages=[]
        async def send(msg): messages.append(msg)
        with patch.object(g.security,"verify_scan_user",side_effect=identity if isinstance(identity,Exception) else None,return_value=UID),patch.object(g,"reserve_user_rate",return_value=rate) as limiter,patch.object(g,"reserve",return_value=1) as budget:
            await middleware(scope,receive,send)
            return (messages,called,limiter.call_count,budget.call_count)
    async def test_rate_denial_preserves_budget(self):
        messages,called,r,b=await self.request(0)
        self.assertEqual((messages[0]["status"],called,r,b),(429,[],1,0))
    async def test_redis_failure_preserves_budget(self):
        messages,called,r,b=await self.request(-1)
        self.assertEqual((messages[0]["status"],called,r,b),(503,[],1,0))
    async def test_identity_failure_never_reserves(self):
        messages,called,r,b=await self.request(1,HTTPException(403,"MFA required"))
        self.assertEqual((messages[0]["status"],called,r,b),(403,[],0,0))
    async def test_allowed_then_global_budget(self):
        messages,called,r,b=await self.request(1)
        self.assertEqual((messages,called,r,b),([],[UID],1,1))

@unittest.skipUnless(os.environ.get("AG_TEST_LOCAL_REDIS")=="1","isolated Redis runner required")
class RedisIntegration(unittest.TestCase):
    # All commands target a dedicated ephemeral loopback Redis process, never production.
    def command(self,*args):
        return subprocess.check_output(["redis-cli","-h","127.0.0.1","-p","16379","--raw",*map(str,args)],text=True).strip()
    def evaluate(self,key,limit=10,window=60000):
        return int(self.command("EVAL",q.USER_RATE_SCRIPT,1,key,limit,window))
    def setUp(self):
        self.assertEqual(self.command("PING"),"PONG")
        self.keys=["fixture:account:a","fixture:account:b","fixture:malformed","fixture:noexpiry","fixture:expires","fixture:launch"]
        self.command("DEL",*self.keys)
    def test_concurrent_atomic_and_isolation(self):
        with ThreadPoolExecutor(max_workers=12) as pool:
            values=list(pool.map(lambda _:self.evaluate(self.keys[0]),range(32)))
        self.assertEqual(values.count(1),10)
        self.assertEqual(values.count(0),22)
        self.assertEqual(self.command("GET",self.keys[0]),"10")
        self.assertGreater(int(self.command("PTTL",self.keys[0])),0)
        self.assertEqual(self.evaluate(self.keys[1]),1)
    def test_expiry_and_malformed_state(self):
        self.assertEqual(self.evaluate(self.keys[4],1,120),1)
        self.assertEqual(self.evaluate(self.keys[4],1,120),0)
        time.sleep(.3)
        self.assertEqual(self.evaluate(self.keys[4],1,120),1)
        self.command("SET",self.keys[2],"bad","PX",60000)
        self.assertEqual(self.evaluate(self.keys[2]),-1)
        self.command("SET",self.keys[3],"1")
        self.assertEqual(self.evaluate(self.keys[3]),-1)
    def test_launch_script_unchanged(self):
        key=self.keys[5]
        self.assertEqual(self.command("EVAL",q.SCRIPT,1,key,100),"-1")
        self.command("SET",key,"99")
        self.assertEqual(self.command("EVAL",q.SCRIPT,1,key,100),"1")
        self.assertEqual(self.command("EVAL",q.SCRIPT,1,key,100),"0")
        self.assertEqual(self.command("GET",key),"100")

if __name__=="__main__":
    unittest.main()
