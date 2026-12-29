"""Cross-process local acceptance using only ephemeral keys and inert fixtures."""
import http.client
import multiprocessing
import secrets
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lockfile.checkpoint_authority import CheckpointAuthority
from backend.lockfile.persistent_review_keys import PersistentReviewKeys
from backend.lockfile.worker_review_service import serve_fixture, verify_remote, ROUTE
from backend.lockfile.signed_approval import issue_lock
from backend.lockfile.file_integrity import hash_snapshot

NOW = datetime(2026,12,30,12,tzinfo=timezone.utc)
SCOPE = "worker-review"
FILES = {"SKILL.md": b"Organize study notes by subject."}

def worker(pipe, port, token):
    try:
        while True:
            raw = pipe.recv_bytes()
            if raw == b"":
                break
            pipe.send(verify_remote(port, token, raw))
    finally:
        pipe.close()

class WorkerAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.registry_path = Path(tmp.name) / "registry.db"
        self.authority_path = Path(tmp.name) / "authority.db"
        self.old = Ed25519PrivateKey.generate()
        self.new = Ed25519PrivateKey.generate()
        registry = PersistentReviewKeys(self.registry_path, SCOPE)
        cp = registry.initialize(self.old.public_key())
        self.authority = CheckpointAuthority(self.authority_path, registry)
        self.authority.initialize(cp)
        files = MappingProxyType(dict(FILES))
        self.snapshot = MappingProxyType({"files": files, "file_count": len(files),
                                          "total_size": sum(map(len,files.values()))})
        self.report = {"execution_enabled":False,"analysis_incomplete":False,
                       "verdict":"REVIEW","file_hashes":hash_snapshot(self.snapshot)}
        self.ctx = multiprocessing.get_context("spawn")
        self.tokens = [secrets.token_hex(32), secrets.token_hex(32)]
        self.start_service()

    def start_service(self):
        receiver, sender = self.ctx.Pipe(duplex=False)
        stop = self.ctx.Event()
        process = self.ctx.Process(target=serve_fixture, args=(
            str(self.authority_path),str(self.registry_path),SCOPE,FILES,
            self.tokens,NOW,sender,stop))
        process.start()
        sender.close()
        self.addCleanup(self.stop_process, process, stop)
        try:
            self.assertTrue(receiver.poll(15), "Service did not start")
            self.port, = receiver.recv()
        finally:
            receiver.close()
        self.service = process
        self.stop = stop

    @staticmethod
    def stop_process(process, stop):
        stop.set()
        process.join(8)
        if process.is_alive():
            process.terminate()
            process.join(5)

    def start_worker(self, token):
        parent, child = self.ctx.Pipe()
        process = self.ctx.Process(target=worker,args=(child,self.port,token))
        process.start()
        child.close()
        self.addCleanup(self.stop_worker,parent,process)
        return parent, process

    @staticmethod
    def stop_worker(pipe, process):
        try:
            if process.is_alive():
                pipe.send_bytes(b"")
        except (BrokenPipeError, EOFError, OSError):
            pass
        finally:
            pipe.close()
        process.join(8)
        if process.is_alive():
            process.terminate()
            process.join(5)

    def signed(self,key):
        return issue_lock(self.snapshot,key,SCOPE,manual_approval=True,
                          scan_report=self.report,now=NOW)

    def ask(self, client, raw):
        pipe, process = client
        self.assertTrue(process.is_alive())
        pipe.send_bytes(raw)
        self.assertTrue(pipe.poll(15), "Worker response timeout")
        result = pipe.recv()
        self.assertIs(result["execution_enabled"],False)
        return result

    def test_live_two_workers_rotation_and_revocation(self):
        a = self.start_worker(self.tokens[0])
        b = self.start_worker(self.tokens[1])
        self.assertNotEqual(a[1].pid,b[1].pid)
        self.assertNotIn(self.service.pid,(a[1].pid,b[1].pid))
        old, new = self.signed(self.old), self.signed(self.new)
        for client in (a,b):
            self.assertTrue(self.ask(client,old)["lock_verified"])
        self.authority.change(expected_revision=1,replacement=self.new.public_key())
        for client in (a,b):
            self.assertFalse(self.ask(client,old)["lock_verified"])
            self.assertEqual(self.ask(client,new)["authority_revision"],2)
        self.authority.change(expected_revision=2)
        for client in (a,b):
            self.assertFalse(self.ask(client,new)["lock_verified"])

    def test_unapproved_worker_denied(self):
        unauthorized = self.start_worker(secrets.token_hex(32))
        self.assertFalse(self.ask(unauthorized,self.signed(self.old))["lock_verified"])

    def test_unavailable_authority_and_service_deny(self):
        client = self.start_worker(self.tokens[0])
        raw = self.signed(self.old)
        self.assertTrue(self.ask(client,raw)["lock_verified"])
        self.authority_path.unlink()
        self.assertFalse(self.ask(client,raw)["lock_verified"])
        self.stop_process(self.service,self.stop)
        self.assertFalse(self.ask(client,raw)["lock_verified"])

    def test_service_restart_preserves_revocation(self):
        self.authority.change(expected_revision=1)
        self.stop_process(self.service,self.stop)
        self.start_service()
        client = self.start_worker(self.tokens[0])
        self.assertFalse(self.ask(client,self.signed(self.old))["lock_verified"])

    def test_bad_contract_and_no_management_route(self):
        client = self.start_worker(self.tokens[0])
        self.assertFalse(self.ask(client,b"{}")["lock_verified"])
        conn = http.client.HTTPConnection("127.0.0.1",self.port,timeout=4)
        try:
            conn.request("POST","/review/change",body=b"{}",headers={
                "Authorization":"Bearer "+self.tokens[0],
                "Content-Type":"application/octet-stream"})
            response=conn.getresponse()
            self.assertEqual(response.status,404)
            response.read()
        finally:
            conn.close()
        self.assertTrue(self.ask(client,self.signed(self.old))["lock_verified"])

if __name__=="__main__":
    unittest.main()
