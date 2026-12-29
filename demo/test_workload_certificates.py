"""Workload identity lifecycle tests against real local mTLS connections."""
import secrets
import tempfile
import threading
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import MappingProxyType

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from backend.lockfile.checkpoint_authority import CheckpointAuthority
from backend.lockfile.persistent_review_keys import PersistentReviewKeys
from backend.lockfile.signed_approval import issue_lock
from backend.lockfile.file_integrity import hash_snapshot
from backend.lockfile.tls_review_service import make_lifecycle_tls_server, verify_tls
from backend.lockfile.workload_certificates import WorkloadCertificates, PREFIX
from test_tls_review_service import certificate

NOW = datetime(2026,12,30,12,tzinfo=timezone.utc)

def leaf(ca, identity, *, before=None, after=None, uri=None):
    key=ec.generate_private_key(ec.SECP256R1())
    actual=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder()
          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture worker")]))
          .issuer_name(ca[0].subject).public_key(key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(before if before is not None else actual-timedelta(minutes=5))
          .not_valid_after(after if after is not None else actual+timedelta(hours=2))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[1].public_key()),critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                         key_encipherment=False,data_encipherment=False,key_agreement=False,
                         key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),critical=True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
          .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
                         uri if uri is not None else PREFIX+identity)]),critical=False)
          .sign(ca[1],hashes.SHA256()))
    return cert,key

class LifecycleAcceptance(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.ca=certificate("lifecycle fixture CA",ca=True)
        self.ca_file=self.root/"ca.pem"
        self.ca_file.write_bytes(self.ca[0].public_bytes(serialization.Encoding.PEM))
        self.a=leaf(self.ca,"worker-a")
        self.b=leaf(self.ca,"worker-b")
        self.replacement=leaf(self.ca,"worker-a")
        self.tokens={"worker-a":secrets.token_hex(32),"worker-b":secrets.token_hex(32)}
        self.time=datetime.now(timezone.utc)
        self.policy=WorkloadCertificates(self.tokens,clock=lambda:self.time)
        self.policy.rotate("worker-a",self.a[0],expected_revision=0)
        self.policy.rotate("worker-b",self.b[0],expected_revision=1)
        reg=PersistentReviewKeys(self.root/"registry.db","identity-test")
        self.key=ed25519.Ed25519PrivateKey.generate()
        self.authority=CheckpointAuthority(self.root/"authority.db",reg)
        self.authority.initialize(reg.initialize(self.key.public_key()))
        files=MappingProxyType({"SKILL.md":b"Organize study notes."})
        self.snapshot=MappingProxyType({"files":files,"file_count":1,"total_size":len(files["SKILL.md"])})
        report={"execution_enabled":False,"analysis_incomplete":False,"verdict":"REVIEW",
                "file_hashes":hash_snapshot(self.snapshot)}
        self.raw=issue_lock(self.snapshot,self.key,"identity-test",manual_approval=True,
                            scan_report=report,now=NOW)
        sc,sk=self.write_pair(certificate("lifecycle server",issuer=self.ca,server=True))
        server=make_lifecycle_tls_server(self.authority,self.snapshot,self.policy,
                   ca_file=self.ca_file,cert_file=sc,key_file=sk,now=NOW)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        self.addCleanup(self.stop,server,thread)
        self.port=server.server_port

    @staticmethod
    def stop(server,thread):
        server.shutdown()
        thread.join(5)
        server.server_close()

    def write_pair(self,pair):
        name=secrets.token_hex(8)
        cert,key=self.root/(name+".pem"),self.root/(name+".key")
        cert.write_bytes(pair[0].public_bytes(serialization.Encoding.PEM))
        key.write_bytes(pair[1].private_bytes(serialization.Encoding.PEM,
                     serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return cert,key

    def ask(self,pair,identity):
        cert,key=self.write_pair(pair)
        result=verify_tls(self.port,self.tokens[identity],self.raw,
                          ca_file=self.ca_file,cert_file=cert,key_file=key)
        self.assertIs(result["execution_enabled"],False)
        return result["lock_verified"]

    def test_live_rotation_invalidates_old_leaf(self):
        self.assertTrue(self.ask(self.a,"worker-a"))
        self.assertFalse(self.ask(self.replacement,"worker-a"))
        self.policy.rotate("worker-a",self.replacement[0],expected_revision=2)
        self.assertFalse(self.ask(self.a,"worker-a"))
        self.assertTrue(self.ask(self.replacement,"worker-a"))
        self.assertTrue(self.ask(self.b,"worker-b"))

    def test_live_revocation_and_no_reuse(self):
        self.policy.revoke("worker-a",expected_revision=2)
        self.assertFalse(self.ask(self.a,"worker-a"))
        self.assertTrue(self.ask(self.b,"worker-b"))
        with self.assertRaises(ValueError):
            self.policy.rotate("worker-a",self.a[0],expected_revision=3)
        self.policy.rotate("worker-a",self.replacement[0],expected_revision=3)
        self.assertTrue(self.ask(self.replacement,"worker-a"))

    def test_identity_and_token_are_bound(self):
        self.assertFalse(self.ask(self.a,"worker-b"))
        with self.assertRaises(ValueError):
            self.policy.rotate("worker-b",self.replacement[0],expected_revision=2)

    def test_expiry_at_request_time(self):
        self.assertTrue(self.ask(self.a,"worker-a"))
        # Advance the policy clock only; TLS still uses real time.
        self.time=self.a[0].not_valid_after_utc
        self.assertFalse(self.ask(self.a,"worker-a"))

    def test_expired_and_future_leaf_cannot_enroll(self):
        for before,after in ((self.time-timedelta(hours=2),self.time-timedelta(hours=1)),
                             (self.time+timedelta(hours=1),self.time+timedelta(hours=2)),
                             (self.time-timedelta(minutes=1),self.time+timedelta(days=2))):
            pair=leaf(self.ca,"worker-a",before=before,after=after)
            with self.assertRaises(ValueError):
                self.policy.rotate("worker-a",pair[0],expected_revision=2)

    def test_unknown_identity_or_wrong_domain_rejected(self):
        for pair in (leaf(self.ca,"unknown"),leaf(self.ca,"worker-a",uri="spiffe://other.test/worker/worker-a")):
            with self.assertRaises(ValueError):
                self.policy.rotate("worker-a",pair[0],expected_revision=2)
            self.assertFalse(self.ask(pair,"worker-a"))

    def test_stale_revision_denied_and_status_no_secrets(self):
        with self.assertRaises(ValueError):
            self.policy.revoke("worker-a",expected_revision=1)
        state=self.policy.status()
        self.assertFalse(state["durable"])
        self.assertEqual(state["revision"],2)
        for token in self.tokens.values():
            self.assertNotIn(token,repr(state))
        self.assertTrue(self.ask(self.a,"worker-a"))

    def test_non_workload_certificate_cannot_enroll(self):
        with self.assertRaises(ValueError):
            self.policy.rotate("worker-a",certificate("server",issuer=self.ca,server=True)[0],expected_revision=2)

if __name__=="__main__":
    unittest.main()
