"""Real TLS handshake acceptance with disposable local certificates."""
import hashlib
import http.client
import ipaddress
import secrets
import ssl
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
from backend.lockfile.tls_review_service import make_tls_server, verify_tls
from backend.lockfile.worker_review_service import ROUTE, verify_remote

NOW = datetime(2026,12,30,12,tzinfo=timezone.utc)

def certificate(name, *, issuer=None, ca=False, server=False, wrong_name=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    actual = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer[0].subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(actual-timedelta(minutes=5))
               .not_valid_after(actual+timedelta(hours=2))
               .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   issuer[1].public_key() if issuer else key.public_key()),critical=False)
               .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                  key_encipherment=False,data_encipherment=False,key_agreement=False,
                  key_cert_sign=ca,crl_sign=ca,encipher_only=None,decipher_only=None),critical=True))
    if not ca:
        usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]),critical=False)
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.2" if wrong_name else "127.0.0.1"))]),critical=False)
    return builder.sign(issuer[1] if issuer else key,hashes.SHA256()),key

class TLSAcceptance(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.ca=certificate("fixture CA",ca=True)
        self.other_ca=certificate("untrusted fixture CA",ca=True)
        self.ca_file=self.write_ca("ca",self.ca)
        self.other_ca_file=self.write_ca("other",self.other_ca)
        self.server_cert=self.write_pair("server",certificate("review server",issuer=self.ca,server=True))
        self.a=self.write_pair("worker-a",certificate("worker a",issuer=self.ca))
        self.b=self.write_pair("worker-b",certificate("worker b",issuer=self.ca))
        self.unbound=self.write_pair("unbound",certificate("unbound worker",issuer=self.ca))
        self.foreign=self.write_pair("foreign",certificate("foreign worker",issuer=self.other_ca))
        self.tokens=[secrets.token_hex(32),secrets.token_hex(32)]
        self.bindings={self.a[2]:self.tokens[0],self.b[2]:self.tokens[1]}
        self.old=ed25519.Ed25519PrivateKey.generate()
        self.new=ed25519.Ed25519PrivateKey.generate()
        reg=PersistentReviewKeys(self.root/"registry.db","tls-test")
        self.authority=CheckpointAuthority(self.root/"authority.db",reg)
        self.authority.initialize(reg.initialize(self.old.public_key()))
        files=MappingProxyType({"SKILL.md":b"Organize study notes."})
        self.snapshot=MappingProxyType({"files":files,"file_count":1,"total_size":len(files["SKILL.md"])})
        self.report={"execution_enabled":False,"analysis_incomplete":False,
                     "verdict":"REVIEW","file_hashes":hash_snapshot(self.snapshot)}
        self.start(self.server_cert)

    def write_ca(self,name,pair):
        path=self.root/(name+".pem")
        path.write_bytes(pair[0].public_bytes(serialization.Encoding.PEM))
        return path

    def write_pair(self,name,pair):
        cert=self.write_ca(name,pair)
        key=self.root/(name+".key")
        key.write_bytes(pair[1].private_bytes(serialization.Encoding.PEM,
                 serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        fingerprint=hashlib.sha256(pair[0].public_bytes(serialization.Encoding.DER)).hexdigest()
        return cert,key,fingerprint

    def start(self,pair):
        server=make_tls_server(self.authority,self.snapshot,self.bindings,
                   ca_file=self.ca_file,cert_file=pair[0],key_file=pair[1],now=NOW)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        self.addCleanup(self.shutdown,server,thread)
        self.port=server.server_port

    @staticmethod
    def shutdown(server,thread):
        server.shutdown()
        thread.join(5)
        server.server_close()

    def signed(self,key):
        return issue_lock(self.snapshot,key,"tls-test",manual_approval=True,
                          scan_report=self.report,now=NOW)

    def ask(self,pair,token,raw=None,ca=None):
        result=verify_tls(self.port,token,raw if raw is not None else self.signed(self.old),
                         ca_file=ca or self.ca_file,cert_file=pair[0],key_file=pair[1])
        self.assertIs(result["execution_enabled"],False)
        return result

    def test_valid_mutual_tls_and_live_rotation_revocation(self):
        self.assertTrue(self.ask(self.a,self.tokens[0])["lock_verified"])
        self.assertTrue(self.ask(self.b,self.tokens[1])["lock_verified"])
        self.authority.change(expected_revision=1,replacement=self.new.public_key())
        new=self.signed(self.new)
        for pair,token in zip((self.a,self.b),self.tokens):
            self.assertFalse(self.ask(pair,token)["lock_verified"])
            self.assertEqual(self.ask(pair,token,new)["authority_revision"],2)
        self.authority.change(expected_revision=2)
        self.assertFalse(self.ask(self.a,self.tokens[0],new)["lock_verified"])

    def test_cross_worker_token_rejected(self):
        self.assertFalse(self.ask(self.a,self.tokens[1])["lock_verified"])

    def test_unbound_trusted_certificate_rejected(self):
        self.assertFalse(self.ask(self.unbound,self.tokens[0])["lock_verified"])

    def test_untrusted_client_rejected(self):
        self.assertFalse(self.ask(self.foreign,self.tokens[0])["lock_verified"])

    def test_untrusted_server_ca_rejected(self):
        self.assertFalse(self.ask(self.a,self.tokens[0],ca=self.other_ca_file)["lock_verified"])

    def test_server_identity_mismatch_rejected(self):
        pair=self.write_pair("wrong-server",certificate("wrong server",issuer=self.ca,server=True,wrong_name=True))
        self.start(pair)
        self.assertFalse(self.ask(self.a,self.tokens[0])["lock_verified"])

    def test_missing_client_certificate_rejected(self):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.ca_file))
        conn=http.client.HTTPSConnection("127.0.0.1",self.port,context=ctx,timeout=4)
        try:
            with self.assertRaises((OSError,http.client.HTTPException)):
                conn.request("POST",ROUTE,body=self.signed(self.old),headers={
                    "Authorization":"Bearer "+self.tokens[0],"Content-Type":"application/octet-stream"})
                conn.getresponse()
        finally:
            conn.close()

    def test_plaintext_not_accepted(self):
        self.assertFalse(verify_remote(self.port,self.tokens[0],self.signed(self.old))["lock_verified"])

    def test_authority_unavailable_denies_over_tls(self):
        self.authority.path.unlink()
        self.assertFalse(self.ask(self.a,self.tokens[0])["lock_verified"])

if __name__=="__main__":
    unittest.main()
