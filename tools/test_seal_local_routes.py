import base64
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from seal_local_routes import MAX_BLOB_BYTES, MAX_RAW_BYTES, seal


def _encode(der):
    return base64.urlsafe_b64encode(der).decode("ascii").rstrip("=")


def _der(key, kind=serialization.PublicFormat.SubjectPublicKeyInfo):
    return key.public_bytes(serialization.Encoding.DER, kind)


class SealLocalRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receiver = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.spki = _der(cls.receiver.public_key())
        cls.recipient = _encode(cls.spki)

    def _unwrap(self, blob):
        return self.receiver.decrypt(blob[8:392], padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

    def test_exact_bytes_limits_and_independent_envelopes(self):
        for raw in (b"0", '{"route": "Тест 🌐"}\n'.encode(), b"{}" + b" " * (MAX_RAW_BYTES - 2)):
            blob = seal(self.recipient, raw)
            self.assertEqual(len(blob), len(raw) + 420)
            self.assertEqual(blob[:8], b"SYN443R1")
            material = self._unwrap(blob)
            self.assertEqual(len(material), 32)
            opened = AESGCM(material).decrypt(blob[392:404], blob[404:], blob[:404] + self.spki)
            self.assertTrue(opened == raw)
            second = seal(self.recipient, raw)
            self.assertTrue(second[392:404] != blob[392:404])
            self.assertTrue(self._unwrap(second) != material)
        self.assertEqual(len(blob), MAX_BLOB_BYTES)
        self.assertEqual(MAX_BLOB_BYTES, 262_564)

    def test_header_recipient_and_payload_are_authenticated(self):
        blob = seal(self.recipient, b"{}")
        aes = AESGCM(self._unwrap(blob))
        nonce = blob[392:404]
        for associated in (blob[:404], blob[:404] + self.spki[:-1], b"X" + blob[1:404] + self.spki):
            with self.assertRaises(InvalidTag):
                aes.decrypt(nonce, blob[404:], associated)
        with self.assertRaises(InvalidTag):
            aes.decrypt(nonce, blob[404:-1] + bytes([blob[-1] ^ 1]), blob[:404] + self.spki)

    def test_rejects_noncanonical_spki_wrong_key_or_size_without_echo(self):
        foreign = ec.generate_private_key(ec.SECP256R1()).public_key()
        small = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        for recipient in ("", "sensitive input", "X" * 601, self.recipient + "=", self.recipient + "\n",
                          _encode(self.spki + b"extension"), _encode(_der(foreign)), _encode(_der(small)),
                          _encode(_der(self.receiver.public_key(), serialization.PublicFormat.PKCS1))):
            with self.assertRaisesRegex(ValueError, "^invalid_local_route_envelope$") as caught:
                seal(recipient, b"{}")
            self.assertIsNone(caught.exception.__context__)
        for bad in (b"", b"x" * (MAX_RAW_BYTES + 1), "{}", bytearray(b"{}")):
            with self.assertRaisesRegex(ValueError, "^invalid_local_route_envelope$"):
                seal(self.recipient, bad)


# Called explicitly in the hosted JDK job. Only this constant source is written.
# A transient Java recipient and the real Python sender exchange bytes over pipes.
_JCA_SOURCE = r'''
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

class RouteInterop {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        byte[] der = pair.getPublic().getEncoded();
        Process sender = new ProcessBuilder(args).start();
        try (var input = sender.getOutputStream()) {
            input.write(Base64.getUrlEncoder().withoutPadding().encode(der));
        }
        byte[] file = sender.getInputStream().readAllBytes();
        if (sender.waitFor() != 0 || !Arrays.equals(Arrays.copyOf(file, 8),
                "SYN443R1".getBytes(StandardCharsets.US_ASCII))) throw new AssertionError();
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPPadding");
        oaep.init(Cipher.DECRYPT_MODE, pair.getPrivate(), new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        byte[] material = oaep.doFinal(file, 8, 384);
        if (material.length != 32) throw new AssertionError();
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(material, "AES"), new GCMParameterSpec(128, file, 392, 12));
        Arrays.fill(material, (byte) 0);
        gcm.updateAAD(file, 0, 404);
        gcm.updateAAD(der);
        byte[] opened = gcm.doFinal(file, 404, file.length - 404);
        if (!Arrays.equals(opened, "{\"fixture\":true}".getBytes(StandardCharsets.UTF_8))) throw new AssertionError();
        System.out.print("verified");
    }
}
'''


def verify_jca_interop():
    sender = ("import sys; from seal_local_routes import seal; "
              "sys.stdout.buffer.write(seal(sys.stdin.read(), b'{\"fixture\":true}'))")
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "RouteInterop.java"
        source.write_text(_JCA_SOURCE, encoding="utf-8")
        result = subprocess.run(["java", str(source), sys.executable, "-B", "-c", sender],
                                cwd=Path(__file__).resolve().parent, capture_output=True, timeout=90)
    if result.returncode or result.stdout != b"verified":
        raise RuntimeError("Python to JCA route envelope interoperability check failed")
