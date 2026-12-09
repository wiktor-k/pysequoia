import os
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from pysequoia import (
    ArmorKind,
    Cert,
    CipherSuite,
    EncryptionAlgorithm,
    Notation,
    Profile,
    Sig,
    SignatureMode,
    SigningAlgorithm,
    Tsk,
    armor,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
    sign,
    sign_file,
    verify,
)
from pysequoia.packet import HashAlgorithm, PacketPile, PublicKeyAlgorithm, Tag

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture_path(name):
    return os.path.join(FIXTURES, name)


@pytest.fixture
def signing_key():
    return Cert.from_file(fixture_path("signing-key.asc"))


@pytest.fixture
def signing_tsk():
    return Tsk.from_file(fixture_path("signing-key.asc"))


@pytest.fixture
def wiktor_key():
    return Cert.from_file(fixture_path("wiktor.asc"))


@pytest.fixture
def wiktor_fresh_key():
    return Cert.from_file(fixture_path("wiktor-fresh.asc"))


class TestSign:
    def test_inline(self, signing_tsk):
        signed = sign(signing_tsk.signer(), b"data to be signed")
        assert "PGP MESSAGE" in str(signed)

    def test_detached(self, signing_tsk):
        detached = sign(
            signing_tsk.signer(),
            b"data to be signed",
            mode=SignatureMode.DETACHED,
        )
        assert "PGP SIGNATURE" in str(detached)

    def test_clear(self, signing_tsk):
        clear = sign(
            signing_tsk.signer(),
            b"data to be signed",
            mode=SignatureMode.CLEAR,
        )
        assert "PGP SIGNED MESSAGE" in str(clear)


HASH_ALGORITHMS = [HashAlgorithm.SHA256, HashAlgorithm.SHA384, HashAlgorithm.SHA512]


class TestSignHashAlgorithm:
    @pytest.mark.parametrize("hash_algorithm", HASH_ALGORITHMS)
    def test_inline(self, signing_tsk, hash_algorithm):
        signed = sign(
            signing_tsk.signer(),
            b"data to be signed",
            armor=False,
            hash_algorithm=hash_algorithm,
        )

        signatures = [
            p for p in PacketPile.from_bytes(signed) if p.tag == Tag.Signature
        ]
        assert [s.hash_algorithm for s in signatures] == [hash_algorithm]

    @pytest.mark.parametrize("hash_algorithm", HASH_ALGORITHMS)
    def test_detached(self, signing_tsk, hash_algorithm):
        detached = sign(
            signing_tsk.signer(),
            b"data to be signed",
            mode=SignatureMode.DETACHED,
            hash_algorithm=hash_algorithm,
        )

        assert Sig.from_bytes(detached).hash_algorithm == hash_algorithm

    def test_clear(self, signing_tsk):
        clear = sign(
            signing_tsk.signer(),
            b"data to be signed",
            mode=SignatureMode.CLEAR,
            hash_algorithm=HashAlgorithm.SHA384,
        )

        assert b"Hash: SHA384" in clear

    def test_default_is_unchanged(self, signing_tsk):
        explicit = sign(signing_tsk.signer(), b"data", mode=SignatureMode.DETACHED)
        sig = Sig.from_bytes(explicit)

        assert sig.hash_algorithm in HASH_ALGORITHMS

    def test_verifies(self, signing_key, signing_tsk):
        signed = sign(
            signing_tsk.signer(),
            b"data to be signed",
            hash_algorithm=HashAlgorithm.SHA384,
        )

        result = verify(bytes=signed, store=lambda key_ids: [signing_key])
        assert result.bytes == b"data to be signed"

    def test_sign_file(self, signing_tsk, tmp_path):
        input_path = tmp_path / "input.txt"
        input_path.write_bytes(b"data to be signed")
        output_path = tmp_path / "output.sig"

        sign_file(
            signing_tsk.signer(),
            str(input_path),
            str(output_path),
            mode=SignatureMode.DETACHED,
            armor=False,
            hash_algorithm=HashAlgorithm.SHA384,
        )

        sig = Sig.from_bytes(output_path.read_bytes())
        assert sig.hash_algorithm == HashAlgorithm.SHA384


class TestSignFile:
    def test_inline_file(self, signing_tsk):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as inp:
            inp.write(b"data to be signed")
            input_path = inp.name

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pgp") as out:
            output_path = out.name

        try:
            sign_file(signing_tsk.signer(), input_path, output_path)
            assert b"PGP MESSAGE" in open(output_path, "rb").read()
        finally:
            os.unlink(input_path)
            os.unlink(output_path)

    def test_detached_file(self, signing_tsk):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as inp:
            inp.write(b"data to be signed")
            input_path = inp.name

        with tempfile.NamedTemporaryFile(delete=False, suffix=".sig") as out:
            detached_path = out.name

        try:
            sign_file(
                signing_tsk.signer(),
                input_path,
                detached_path,
                mode=SignatureMode.DETACHED,
            )
            assert b"PGP SIGNATURE" in open(detached_path, "rb").read()
        finally:
            os.unlink(input_path)
            os.unlink(detached_path)


SIGNING_KEY_FPR = "afcf5405e8f49dbcd5dc548a86375b854b86acf9"


class TestVerify:
    def _store(self, signing_key):
        def get_certs(key_ids):
            return [signing_key]

        return get_certs

    @staticmethod
    def _sha1_signed_data():
        return (
            b"-----BEGIN PGP MESSAGE-----\n\n"
            b"xA0DAAIWhjdbhUuGrPkByxdiAAAAAABkYXRhIHRvIGJlIHNpZ25lZMK9BAAWAgBv\n"
            b"BYJqvsrPCRCGN1uFS4as+UcUAAAAAAAeACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lh\n"
            b"LXBncC5vcmcoyfuuVlRK0JvJ6aFwUo4IW6jTEtTHEHmGufmi94FnYhYhBK/PVAXo\n"
            b"9J281dxUioY3W4VLhqz5AAA79gEAwyCjhP+HEHaVIVxYVAP1w/JAcK2lvPzaeYmh\n"
            b"CTaRULYBAK7jhU5GWrWLZZ6wQ02XcmOAQM4kaptVSN3kfSV4p7cI\n"
            b"=YkAx\n"
            b"-----END PGP MESSAGE-----\n"
        )

    def test_inline_verify(self, signing_key, signing_tsk):
        signed = sign(signing_tsk.signer(), b"data to be signed")
        result = verify(signed, self._store(signing_key))
        assert result.bytes.decode("utf8") == "data to be signed"
        assert result.valid_sigs[0].certificate == SIGNING_KEY_FPR
        assert result.valid_sigs[0].signing_key == SIGNING_KEY_FPR

    def test_detached_verify_bytes(self, signing_key, signing_tsk):
        data = b"data to be signed"
        detached = sign(signing_tsk.signer(), data, mode=SignatureMode.DETACHED)
        signature = Sig.from_bytes(detached)
        result = verify(bytes=data, store=self._store(signing_key), signature=signature)
        assert result.valid_sigs[0].certificate == SIGNING_KEY_FPR
        assert result.valid_sigs[0].signing_key == SIGNING_KEY_FPR

    def test_detached_verify_file(self, signing_key, signing_tsk):
        data = b"data to be signed"
        detached = sign(signing_tsk.signer(), data, mode=SignatureMode.DETACHED)
        signature = Sig.from_bytes(detached)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(data)
            tmp.close()

            try:
                result = verify(
                    file=tmp.name,
                    store=self._store(signing_key),
                    signature=signature,
                )
                assert result.valid_sigs[0].certificate == SIGNING_KEY_FPR
                assert result.valid_sigs[0].signing_key == SIGNING_KEY_FPR
            finally:
                os.unlink(tmp.name)

    def test_sha1_signature_requires_policy_override(self, signing_key):
        from pysequoia import Policy

        signed = self._sha1_signed_data()

        with pytest.raises(Exception):
            verify(signed, self._store(signing_key))

        policy = Policy.default()
        assert repr(policy) == "<Policy default>"
        with pytest.raises(Exception):
            verify(signed, self._store(signing_key), policy=policy)

    def test_policy_config(self, signing_key, tmp_path, monkeypatch):
        from pysequoia import Policy

        config = tmp_path / "policy.toml"
        config.write_text(
            '[hash_algorithms]\nsha1.second_preimage_resistance = "always"\n'
        )
        policy = Policy.from_sequoia_config_file(config)
        assert repr(policy) == f'<Policy config="{config}">'
        with pytest.raises(Exception):
            verify(self._sha1_signed_data(), self._store(signing_key), policy=policy)

        config.write_text('[hash_algorithms]\nsha1 = "always"\n')
        policy = Policy.from_sequoia_config_file(config)
        result = verify(
            self._sha1_signed_data(), self._store(signing_key), policy=policy
        )
        assert result.bytes == b"data to be signed"

        monkeypatch.setenv("SEQUOIA_CRYPTO_POLICY", str(config))
        policy = Policy.from_sequoia_config_file()
        assert repr(policy) == f'<Policy config="{config}">'
        result = verify(
            self._sha1_signed_data(), self._store(signing_key), policy=policy
        )
        assert result.bytes == b"data to be signed"

        with pytest.raises(Exception):
            Policy.from_sequoia_config_file(tmp_path / "missing.toml")

    def test_verify_compressed_signature(self):
        pubkey = Cert.from_file(fixture_path("compressed-pubkey.pgp"))
        sig_bytes = open(fixture_path("compressed-sig.pgp"), "rb").read()

        def store(key_ids):
            return [pubkey]

        verify(bytes=sig_bytes, store=store)

    def test_verify_inline_armored_message(self):
        signing_key = Cert.from_file(fixture_path("signing-key.asc"))
        message = (
            b"-----BEGIN PGP MESSAGE-----\n"
            b"\n"
            b"xA0DAAoWhjdbhUuGrPkByxdiAAAAAABkYXRhIHRvIGJlIHNpZ25lZMK9BAAWCgBv\n"
            b"BYJp6ftzCRCGN1uFS4as+UcUAAAAAAAeACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lh\n"
            b"LXBncC5vcmc3UxaVh0GrzpGDSqwKe1nVnBGmDiTYQC/rYRhi3yQ/2BYhBK/PVAXo\n"
            b"9J281dxUioY3W4VLhqz5AAD9hAEA1HX+UXFdqAwgRXH0g3+qN85spOnG1aiuML1N\n"
            b"lXgKeTwBAO2QVu2VLjpFnFu8zZ12V0iRqA1xLUxkZyqburTeTlMM\n"
            b"=y77Y\n"
            b"-----END PGP MESSAGE-----\n"
        )

        def store(key_ids):
            return [signing_key]

        result = verify(bytes=message, store=store)
        assert result.bytes.decode("utf8") == "data to be signed"


class TestEncryptDecrypt:
    def test_encrypt_decrypt_no_signature(self):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")
        content = "Red Green Blue"

        encrypted = encrypt(
            recipients=[receiver.extract_certificate()], bytes=content.encode("utf8")
        )
        decrypted = decrypt(decryptor=receiver.decryptor(), bytes=encrypted)

        assert decrypted.bytes.decode("utf8") == content
        assert len(decrypted.valid_sigs) == 0

    def test_encrypt_to_cert_without_features_uses_seipdv1(self):
        # The fixture's self-signatures have no Features subpacket, so the
        # certificate does not state v2 SEIPD support (RFC 9580, section
        # 5.2.3.32): the message must use a v3 PKESK and v1 SEIPD.
        receiver = Tsk.from_file(fixture_path("no-features-key.asc"))
        content = b"to a key without a Features subpacket"

        encrypted = encrypt(
            recipients=[receiver.extract_certificate()], bytes=content, armor=False
        )
        packets = list(PacketPile.from_bytes(encrypted))
        assert [(p.tag, p.body[0]) for p in packets[:2]] == [
            (Tag.PKESK, 3),
            (Tag.SEIP, 1),
        ]

        decrypted = decrypt(decryptor=receiver.decryptor(), bytes=encrypted)
        assert decrypted.bytes == content

    def test_encrypt_to_cert_with_seipdv2_feature_uses_seipdv2(self):
        receiver = Tsk.generate("Receiver <receiver@example.com>")

        encrypted = encrypt(
            recipients=[receiver.extract_certificate()], bytes=b"data", armor=False
        )
        packets = list(PacketPile.from_bytes(encrypted))
        assert [(p.tag, p.body[0]) for p in packets[:2]] == [
            (Tag.PKESK, 6),
            (Tag.SEIP, 2),
        ]

    def test_encrypt_decrypt_with_signature(self):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")
        content = "Red Green Blue"

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=content.encode("utf8"),
        )

        def store(key_ids):
            return [sender.extract_certificate()]

        decrypted = decrypt(
            decryptor=receiver.decryptor(),
            bytes=encrypted,
            store=store,
        )

        assert decrypted.bytes.decode("utf8") == content
        assert (
            decrypted.valid_sigs[0].certificate
            == sender.extract_certificate().fingerprint
        )

    def test_decrypt_gnupg_signed_compressed_message(self):
        # Created with `gpg --sign --encrypt`: GnuPG compresses by default,
        # so the signature is nested as encryption -> compression -> signature.
        # See: https://github.com/wiktor-k/pysequoia/issues/100
        sender = Cert.from_file(fixture_path("gnupg-signer-cert.asc"))
        receiver = Tsk.from_file(fixture_path("gnupg-recipient-key.asc"))
        encrypted = open(
            fixture_path("gnupg-signed-encrypted-compressed.asc"), "rb"
        ).read()

        decrypted = decrypt(decryptor=receiver.decryptor(), bytes=encrypted)
        assert decrypted.bytes == b"Hello from GnuPG\n"
        assert len(decrypted.valid_sigs) == 0

        def store(key_ids):
            return [sender]

        decrypted = decrypt(
            decryptor=receiver.decryptor(),
            bytes=encrypted,
            store=store,
        )
        assert decrypted.bytes == b"Hello from GnuPG\n"
        assert len(decrypted.valid_sigs) == 1
        assert decrypted.valid_sigs[0].certificate == sender.fingerprint

        def wrong_store(key_ids):
            return [receiver.extract_certificate()]

        with pytest.raises(Exception, match="no valid signatures"):
            decrypt(
                decryptor=receiver.decryptor(),
                bytes=encrypted,
                store=wrong_store,
            )

    def test_symmetric_encrypt_decrypt(self):
        content = "content to encrypt"
        encrypted = encrypt(passwords=["sekrit"], bytes=content.encode("utf8"))
        decrypted = decrypt(passwords=["sekrit"], bytes=encrypted)
        assert decrypted.bytes.decode("utf8") == content


class TestEncryptHashAlgorithm:
    @pytest.mark.parametrize("hash_algorithm", HASH_ALGORITHMS)
    def test_encrypt_signed_with_hash_algorithm(self, hash_algorithm):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=b"Red Green Blue",
            armor=False,
            hash_algorithm=hash_algorithm,
        )

        decrypted = decrypt(
            decryptor=receiver.decryptor(),
            bytes=encrypted,
            store=lambda key_ids: [sender.extract_certificate()],
        )
        assert decrypted.bytes == b"Red Green Blue"
        assert (
            decrypted.valid_sigs[0].certificate
            == sender.extract_certificate().fingerprint
        )

    def test_encrypt_file_signed_with_hash_algorithm(self, tmp_path):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")
        input_path = tmp_path / "input.txt"
        input_path.write_bytes(b"content to encrypt")
        output_path = tmp_path / "output.pgp"

        encrypt_file(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            input=str(input_path),
            output=str(output_path),
            armor=False,
            hash_algorithm=HashAlgorithm.SHA384,
        )

        decrypted = decrypt(
            decryptor=receiver.decryptor(),
            bytes=output_path.read_bytes(),
            store=lambda key_ids: [sender.extract_certificate()],
        )
        assert decrypted.bytes == b"content to encrypt"
        assert len(decrypted.valid_sigs) == 1


class TestEncryptDecryptFile:
    def test_encrypt_file(self):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")

        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as inp:
            inp.write(b"content to encrypt")
            input_path = inp.name

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pgp") as out:
            output_path = out.name

        try:
            encrypt_file(
                signer=sender.signer(),
                recipients=[receiver.extract_certificate()],
                input=input_path,
                output=output_path,
            )
            assert b"PGP MESSAGE" in open(output_path, "rb").read()
        finally:
            os.unlink(input_path)
            os.unlink(output_path)

    def test_decrypt_file_no_signature(self):
        receiver = Tsk.generate("Receiver <receiver@example.com>")
        content = "Red Green Blue"

        encrypted = encrypt(
            recipients=[receiver.extract_certificate()], bytes=content.encode("utf8")
        )

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pgp") as inp:
            inp.write(encrypted)
            input_path = inp.name

        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as out:
            output_path = out.name

        try:
            decrypted = decrypt_file(
                decryptor=receiver.decryptor(),
                input=input_path,
                output=output_path,
            )
            assert decrypted.bytes is None
            assert open(output_path, "rb").read().decode("utf8") == content
            assert len(decrypted.valid_sigs) == 0
        finally:
            os.unlink(input_path)
            os.unlink(output_path)

    def test_decrypt_file_with_signature(self):
        sender = Tsk.generate("Sender <sender@example.com>")
        receiver = Tsk.generate("Receiver <receiver@example.com>")
        content = "Red Green Blue"

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=content.encode("utf8"),
        )

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pgp") as inp:
            inp.write(encrypted)
            input_path = inp.name

        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as out:
            output_path = out.name

        def store(key_ids):
            return [sender.extract_certificate()]

        try:
            decrypted = decrypt_file(
                decryptor=receiver.decryptor(),
                input=input_path,
                output=output_path,
                store=store,
            )
            assert open(output_path, "rb").read().decode("utf8") == content
            assert (
                decrypted.valid_sigs[0].certificate
                == sender.extract_certificate().fingerprint
            )
        finally:
            os.unlink(input_path)
            os.unlink(output_path)


class TestCreationTime:
    @pytest.mark.parametrize(
        "creation_time, error",
        [
            pytest.param("2020-01-01", TypeError, id="string"),
            pytest.param(datetime(2020, 1, 1), TypeError, id="naive-datetime"),
            pytest.param(
                datetime(1969, 12, 31, tzinfo=timezone.utc),
                ValueError,
                id="before-unix-epoch",
            ),
            pytest.param(
                datetime(2106, 2, 7, 6, 28, 16, tzinfo=timezone.utc),
                ValueError,
                id="after-openpgp-timestamp-limit",
            ),
        ],
    )
    def test_invalid_creation_time(self, creation_time, error):
        """Invalid, naive and out-of-range timestamps should raise Python errors."""

        with pytest.raises(error):
            Tsk.generate(creation_time=creation_time)

    def test_creation_time_keyword_only(self):
        """Passing a creation time positionally should fail because it is keyword-only."""
        with pytest.raises(TypeError):
            Tsk.generate(None, None, None, None, None, datetime.now(timezone.utc))

    @pytest.mark.parametrize("profile", [Profile.RFC4880, Profile.RFC9580])
    @pytest.mark.parametrize("offset", [0, 5])
    def test_consistent_packet_times(self, profile, offset):
        """UTC and offset datetimes should timestamp every key and binding consistently."""

        created = datetime(2020, 1, 1, tzinfo=timezone(timedelta(hours=offset)))
        tsk = Tsk.generate(
            user_ids=["First", "Second"], profile=profile, creation_time=created
        )
        packets = list(PacketPile.from_bytes(bytes(tsk)))
        keys = [p.key_created for p in packets if p.key_created is not None]
        signatures = [
            p.signature_created for p in packets if p.signature_created is not None
        ]
        assert len(keys) == 3
        assert signatures
        assert all(t == created for t in keys + signatures)
        assert len(tsk.extract_certificate().user_ids) == 2
        assert tsk.extract_certificate().expiration is None

    @pytest.mark.parametrize(
        "local, fold, expected_utc",
        [
            pytest.param(
                datetime(2024, 1, 15, 12, 0),
                0,
                datetime(2024, 1, 15, 11, 0),
                id="winter-cet",
            ),
            pytest.param(
                datetime(2024, 7, 15, 12, 0),
                0,
                datetime(2024, 7, 15, 10, 0),
                id="summer-cest",
            ),
            # 2024-10-27 02:30 happens twice in Amsterdam; fold picks which one.
            pytest.param(
                datetime(2024, 10, 27, 2, 30),
                0,
                datetime(2024, 10, 27, 0, 30),
                id="dst-fold-0",
            ),
            pytest.param(
                datetime(2024, 10, 27, 2, 30),
                1,
                datetime(2024, 10, 27, 1, 30),
                id="dst-fold-1",
            ),
        ],
    )
    def test_zoneinfo_creation_time(self, local, fold, expected_utc):
        """IANA zones (not just fixed offsets) should be accepted, honouring DST and fold."""
        zoneinfo = pytest.importorskip("zoneinfo")

        created = local.replace(
            tzinfo=zoneinfo.ZoneInfo("Europe/Amsterdam"), fold=fold
        )
        tsk = Tsk.generate("Zoned <zoned@example.com>", creation_time=created)
        packets = list(PacketPile.from_bytes(bytes(tsk)))
        keys = [p.key_created for p in packets if p.key_created is not None]
        assert len(keys) == 3
        assert all(t == expected_utc.replace(tzinfo=timezone.utc) for t in keys)

    def test_zoneinfo_now(self):
        """Regression test for creating key with a time that has timezone."""
        zoneinfo = pytest.importorskip("zoneinfo")

        created = datetime.now(tz=zoneinfo.ZoneInfo("Europe/Amsterdam"))
        tsk = Tsk.generate("Now <now@example.com>", creation_time=created)
        assert tsk.extract_certificate().user_ids
        packets = list(PacketPile.from_bytes(bytes(tsk)))
        keys = [p.key_created for p in packets if p.key_created is not None]
        assert all(t == created.replace(microsecond=0) for t in keys)

    def test_expired_public_roundtrip(self):
        """Backdated expired keys should retain expiration, UID and fingerprint in public exports."""

        now = datetime.now(timezone.utc).replace(microsecond=0)
        created = now - timedelta(days=365)
        validity = timedelta(days=335)
        tsk = Tsk.generate(
            "Expired <expired@example.com>",
            validity_seconds=int(validity.total_seconds()),
            creation_time=created,
        )
        cert = tsk.extract_certificate()
        assert cert.expiration == created + validity < now
        public = str(cert)
        assert "PGP PUBLIC KEY BLOCK" in public
        packets = list(PacketPile.from_bytes(public.encode()))
        assert not any(p.tag in (Tag.SecretKey, Tag.SecretSubkey) for p in packets)
        parsed = Cert.from_bytes(public.encode())
        assert parsed.fingerprint == cert.fingerprint
        assert parsed.expiration == cert.expiration
        assert str(parsed.user_ids[0]) == "Expired <expired@example.com>"


class TestTsk:
    def test_generate_and_export(self):
        tsk = Tsk.generate("Test <test@example.com>")
        assert len(str(tsk)) > 0
        assert len(bytes(tsk)) > 0

    def test_generate_multiple_user_ids(self):
        tsk = Tsk.generate(user_ids=["First", "Second", "Third"])
        cert = tsk.extract_certificate()
        assert len(cert.user_ids) == 3

    def test_generate_rfc9580(self):
        tsk = Tsk.generate("Modern <modern@example.com>", profile=Profile.RFC9580)
        cert = tsk.extract_certificate()
        assert len(cert.fingerprint) > 0

    def test_expiration_with_validity(self):
        tsk = Tsk.generate(user_id="test", validity_seconds=3600)
        cert = tsk.extract_certificate()
        assert cert.expiration is not None

    def test_from_bytes_roundtrip(self):
        tsk = Tsk.generate("Test <test@example.com>")
        parsed = Tsk.from_bytes(bytes(tsk))
        assert (
            tsk.extract_certificate().fingerprint
            == parsed.extract_certificate().fingerprint
        )
        assert (
            str(parsed.extract_certificate().user_ids[0]) == "Test <test@example.com>"
        )

    def test_from_file(self, tmp_path):
        tsk = Tsk.generate("Test <test@example.com>")
        keyfile = tmp_path / "key.pgp"
        keyfile.write_bytes(bytes(tsk))
        loaded = Tsk.from_file(str(keyfile))
        assert (
            tsk.extract_certificate().fingerprint
            == loaded.extract_certificate().fingerprint
        )

    def test_from_file_fixture(self):
        tsk = Tsk.from_file(fixture_path("signing-key.asc"))
        assert len(str(tsk)) > 0

    def test_from_packets(self):
        tsk = Tsk.generate("Test <test@example.com>")
        packets = list(PacketPile.from_bytes(bytes(tsk)))
        rebuilt = Tsk.from_packets(packets)
        assert (
            tsk.extract_certificate().fingerprint
            == rebuilt.extract_certificate().fingerprint
        )

    def test_signer(self):
        tsk = Tsk.generate("Test <test@example.com>")
        signed = sign(tsk.signer(), b"hello")
        assert "PGP MESSAGE" in str(signed)

    def test_certifier(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        updated = cert.add_user_id(
            value="Test <test@other.com>",
            certifier=tsk.certifier(),
        )
        assert len(updated.user_ids) == 2

    def test_decryptor(self):
        tsk = Tsk.generate("Test <test@example.com>")
        content = b"secret data"
        encrypted = encrypt(recipients=[tsk.extract_certificate()], bytes=content)
        decrypted = decrypt(decryptor=tsk.decryptor(), bytes=encrypted)
        assert decrypted.bytes == content

    def test_repr(self):
        tsk = Tsk.generate("Test <test@example.com>")
        assert repr(tsk).startswith("<Tsk fingerprint=")


class TestCert:
    def test_reader_policy_applies_to_certificates(self, tmp_path):
        from pysequoia import Policy

        config = tmp_path / "policy.toml"
        config.write_text('[hash_algorithms]\nsha256 = "never"\n')
        policy = Policy.from_sequoia_config_file(config)
        key = open(fixture_path("signing-key.asc"), "rb").read()

        assert len(Cert.from_file(fixture_path("signing-key.asc")).user_ids) == 1
        certs = [
            Cert.from_file(fixture_path("signing-key.asc"), policy=policy),
            Cert.from_bytes(key, policy=policy),
            Cert.from_packets(list(PacketPile.from_bytes(key)), policy=policy),
            Cert.split_bytes(key, policy=policy)[0],
            Cert.split_file(fixture_path("signing-key.asc"), policy=policy)[0],
            Tsk.from_file(fixture_path("signing-key.asc"), policy=policy)
            .extract_certificate(),
            Tsk.from_bytes(key, policy=policy).extract_certificate(),
            Tsk.from_packets(list(PacketPile.from_bytes(key)), policy=policy)
            .extract_certificate(),
        ]
        for cert in certs:
            with pytest.raises(Exception, match="No binding signature"):
                cert.user_ids

    def test_parse_roundtrip(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        parsed = Cert.from_bytes(bytes(cert))
        assert str(parsed.user_ids[0]) == "Test <test@example.com>"

    def test_fingerprint(self):
        tsk = Tsk.generate("Test <test@example.com>")
        assert len(tsk.extract_certificate().fingerprint) > 0

    def test_user_ids(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        assert len(cert.user_ids) == 1
        assert str(cert.user_ids[0]) == "Test <test@example.com>"

    def test_expiration_none(self):
        tsk = Tsk.generate(user_id="test", validity_seconds=None)
        cert = tsk.extract_certificate()
        assert cert.expiration is None

    def test_default_does_not_have_expiration(self):
        tsk = Tsk.generate("test")
        cert = tsk.extract_certificate()
        assert cert.expiration is None

    def test_is_revoked(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        assert not cert.is_revoked

    def test_split_file(self, tmp_path):
        certs = [Tsk.generate(f"Test {i}").extract_certificate() for i in range(3)]
        keyring = tmp_path / "keyring.pgp"
        keyring.write_bytes(b"".join(bytes(c) for c in certs))
        split = Cert.split_file(str(keyring))
        assert len(split) == 3

    def test_split_bytes(self):
        certs = [Tsk.generate(f"Test {i}").extract_certificate() for i in range(3)]
        combined = b"".join(bytes(c) for c in certs)
        split = Cert.split_bytes(combined)
        assert len(split) == 3

    def test_merge(self, wiktor_key, wiktor_fresh_key):
        merged = wiktor_key.merge(wiktor_fresh_key)
        assert merged is not None

    def test_user_id_listing(self, wiktor_key):
        assert str(wiktor_key.user_ids[0]).startswith("Wiktor Kwapisiewicz")

    def test_add_user_id(self):
        tsk = Tsk.generate("Alice <alice@example.com>")
        cert = tsk.extract_certificate()
        assert len(cert.user_ids) == 1
        cert = cert.add_user_id(
            value="Alice <alice@company.invalid>",
            certifier=tsk.certifier(),
        )
        assert len(cert.user_ids) == 2

    def test_add_user_id_keeps_direct_key_metadata(self):
        tsk = Tsk.generate(validity_seconds=365 * 24 * 60 * 60)
        cert = tsk.extract_certificate()
        updated = cert.add_user_id(value="Added", certifier=tsk.certifier())

        assert updated.expiration == cert.expiration
        packets = list(PacketPile.from_bytes(bytes(updated)))
        added_index = next(
            i for i, packet in enumerate(packets) if packet.user_id == "Added"
        )
        assert packets[added_index + 1].key_flags is None
        assert packets[added_index + 1].key_validity_period is None

    def test_add_user_id_keeps_user_id_key_expiration(self):
        # This GnuPG key stores its expiration on the User ID binding.
        tsk = Tsk.from_file(fixture_path("signing-key-expiring.asc"))
        cert = tsk.extract_certificate()
        updated = cert.add_user_id(value="Added", certifier=tsk.certifier())

        assert cert.expiration is not None
        assert updated.expiration == cert.expiration

    def test_revoke_user_id(self):
        tsk = Tsk.generate("Bob <bob@example.com>")
        cert = tsk.extract_certificate()
        cert = cert.add_user_id(
            value="Bob <bob@company.invalid>",
            certifier=tsk.certifier(),
        )
        assert len(cert.user_ids) == 2

        revocation = cert.revoke_user_id(
            user_id=cert.user_ids[1], certifier=tsk.certifier()
        )
        cert = Cert.from_bytes(bytes(cert) + bytes(revocation))
        assert len(cert.user_ids) == 1


class TestNotations:
    def test_read_notation(self, wiktor_key):
        notation = wiktor_key.user_ids[0].notations[0]
        assert notation.key == "proof@metacode.biz"
        assert notation.value == "dns:metacode.biz?type=TXT"

    def test_add_notation(self, signing_key, signing_tsk):
        assert len(signing_key.user_ids[0].notations) == 0
        cert = signing_key.set_notations(
            signing_tsk.certifier(),
            [Notation("proof@metacode.biz", "dns:metacode.biz")],
        )
        assert len(cert.user_ids[0].notations) == 1
        notation = cert.user_ids[0].notations[0]
        assert notation.key == "proof@metacode.biz"
        assert notation.value == "dns:metacode.biz"


class TestKeyExpiration:
    def test_no_expiration(self, signing_key):
        assert signing_key.expiration is None

    def test_has_expiration(self, wiktor_key):
        assert str(wiktor_key.expiration) == "2022-12-31 12:00:02+00:00"

    def test_set_expiration(self, signing_key, signing_tsk):
        assert signing_key.expiration is None
        expiration = datetime.fromisoformat("2021-11-04T00:05:23+00:00")
        updated = signing_key.set_expiration(
            expiration=expiration, certifier=signing_tsk.certifier()
        )
        assert str(updated.expiration) == "2021-11-04 00:05:23+00:00"


class TestKeyRevocation:
    def test_revoke(self):
        tsk = Tsk.generate("Test Revocation <revoke@example.com>")
        cert = tsk.extract_certificate()
        revocation = cert.revoke(certifier=tsk.certifier())
        assert not cert.is_revoked

        revoked = Cert.from_bytes(bytes(cert) + bytes(revocation))
        assert revoked.is_revoked


class TestSig:
    def test_parse_from_file(self):
        sig = Sig.from_file(fixture_path("sig.pgp"))
        assert sig.issuer_fingerprint == "e8f23996f23218640cb44cbe75cf5ac418b8e74c"
        assert sig.issuer_key_id == "75cf5ac418b8e74c"
        assert sig.created == datetime.fromisoformat("2023-07-19T18:14:01+00:00")
        assert sig.expiration is None
        assert sig.signers_user_id is None
        assert sig.version == 4


class TestRFC9580:
    def test_sign_verify_roundtrip(self):
        tsk = Tsk.generate("V6 <v6@example.com>", profile=Profile.RFC9580)
        data = b"v6 signed data"
        signed = sign(tsk.signer(), data)

        def store(key_ids):
            return [tsk.extract_certificate()]

        result = verify(signed, store)
        assert result.bytes == data

    def test_detached_signature(self):
        tsk = Tsk.generate("V6 <v6@example.com>", profile=Profile.RFC9580)
        detached = sign(tsk.signer(), b"data", mode=SignatureMode.DETACHED)
        sig = Sig.from_bytes(detached)
        assert sig.version == 6

    def test_encrypt_decrypt_roundtrip(self):
        sender = Tsk.generate("V6 Sender <s@example.com>", profile=Profile.RFC9580)
        receiver = Tsk.generate("V6 Receiver <r@example.com>", profile=Profile.RFC9580)
        content = b"v6 encrypted data"

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=content,
        )
        decrypted = decrypt(decryptor=receiver.decryptor(), bytes=encrypted)
        assert decrypted.bytes == content


class TestPQC:
    def test_generate_pqc_cert(self):
        tsk = Tsk.generate(
            "PQC <pqc@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        cert = tsk.extract_certificate()
        assert len(cert.fingerprint) > 0
        assert str(cert.user_ids[0]) == "PQC <pqc@example.com>"

    def test_pqc_sign_verify_roundtrip(self):
        tsk = Tsk.generate(
            "PQC <pqc@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        data = b"post-quantum signed data"
        signed = sign(tsk.signer(), data)

        def store(key_ids):
            return [tsk.extract_certificate()]

        result = verify(signed, store)
        assert result.bytes == data

    def test_pqc_encrypt_decrypt_roundtrip(self):
        sender = Tsk.generate(
            "PQC Sender <s@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        receiver = Tsk.generate(
            "PQC Receiver <r@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        content = b"post-quantum encrypted data"

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=content,
        )

        def store(key_ids):
            return [sender.extract_certificate()]

        decrypted = decrypt(
            decryptor=receiver.decryptor(),
            bytes=encrypted,
            store=store,
        )
        assert decrypted.bytes == content
        assert decrypted.valid_sigs[0].certificate == sender.extract_certificate().fingerprint

    def test_pqc_detached_signature(self):
        tsk = Tsk.generate(
            "PQC <pqc@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        detached = sign(tsk.signer(), b"data", mode=SignatureMode.DETACHED)
        sig = Sig.from_bytes(detached)
        assert sig.version == 6

    def test_pqc_requires_rfc9580(self):
        with pytest.raises(Exception):
            Tsk.generate(
                "PQC <pqc@example.com>",
                cipher_suite=CipherSuite.MLDSA65_Ed25519,
            )

    def test_pqc_key_algorithm_introspection(self):
        tsk = Tsk.generate(
            "PQC <pqc@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        pile = PacketPile.from_bytes(bytes(tsk.extract_certificate()))
        key_algorithms = [
            p.key_algorithm
            for p in pile
            if p.tag in (Tag.PublicKey, Tag.PublicSubkey)
        ]
        assert PublicKeyAlgorithm.MLDSA65_Ed25519 in key_algorithms
        assert PublicKeyAlgorithm.MLKEM768_X25519 in key_algorithms

    def test_pqc_mldsa87_ed448(self):
        tsk = Tsk.generate(
            "PQC87 <pqc87@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA87_Ed448,
        )
        data = b"higher security PQC"
        signed = sign(tsk.signer(), data)

        def store(key_ids):
            return [tsk.extract_certificate()]

        result = verify(signed, store)
        assert result.bytes == data

    def test_pqc_cross_encrypt_classical_to_pqc(self):
        classical = Tsk.generate(
            "Classical <classical@example.com>",
            profile=Profile.RFC9580,
        )
        pqc = Tsk.generate(
            "PQC <pqc@example.com>",
            profile=Profile.RFC9580,
            cipher_suite=CipherSuite.MLDSA65_Ed25519,
        )
        content = b"cross-algorithm message"

        encrypted = encrypt(
            signer=classical.signer(),
            recipients=[pqc.extract_certificate()],
            bytes=content,
        )

        def store(key_ids):
            return [classical.extract_certificate()]

        decrypted = decrypt(
            decryptor=pqc.decryptor(),
            bytes=encrypted,
            store=store,
        )
        assert decrypted.bytes == content


class TestAlgorithmSelection:
    def test_slhdsa_signing(self):
        tsk = Tsk.generate(
            "SLH <slh@example.com>",
            profile=Profile.RFC9580,
            signing_algorithm=SigningAlgorithm.SLHDSA128f,
        )
        data = b"slh-dsa signed data"
        signed = sign(tsk.signer(), data)

        def store(key_ids):
            return [tsk.extract_certificate()]

        result = verify(signed, store)
        assert result.bytes == data

    def test_mixed_pqc_encryption_classical_signing(self):
        tsk = Tsk.generate(
            "Mixed <mixed@example.com>",
            profile=Profile.RFC9580,
            encryption_algorithm=EncryptionAlgorithm.MLKEM768_X25519,
        )
        data = b"mixed algorithm message"
        signed = sign(tsk.signer(), data)

        def store(key_ids):
            return [tsk.extract_certificate()]

        result = verify(signed, store)
        assert result.bytes == data

        encrypted = encrypt(recipients=[tsk.extract_certificate()], bytes=data)
        decrypted = decrypt(decryptor=tsk.decryptor(), bytes=encrypted)
        assert decrypted.bytes == data

    def test_slhdsa_with_default_encryption(self):
        tsk = Tsk.generate(
            "SLH <slh@example.com>",
            profile=Profile.RFC9580,
            signing_algorithm=SigningAlgorithm.SLHDSA128s,
        )
        pile = PacketPile.from_bytes(bytes(tsk.extract_certificate()))
        key_algorithms = [
            p.key_algorithm
            for p in pile
            if p.tag in (Tag.PublicKey, Tag.PublicSubkey)
        ]
        assert PublicKeyAlgorithm.SLHDSA128s in key_algorithms
        assert PublicKeyAlgorithm.X25519 in key_algorithms

    def test_slhdsa_detached_sig_version(self):
        tsk = Tsk.generate(
            "SLH <slh@example.com>",
            profile=Profile.RFC9580,
            signing_algorithm=SigningAlgorithm.SLHDSA128f,
        )
        detached = sign(tsk.signer(), b"data", mode=SignatureMode.DETACHED)
        sig = Sig.from_bytes(detached)
        assert sig.version == 6

    def test_signing_algorithm_variants_exist(self):
        assert SigningAlgorithm.MLDSA65_Ed25519 is not None
        assert SigningAlgorithm.MLDSA87_Ed448 is not None
        assert SigningAlgorithm.SLHDSA128s is not None
        assert SigningAlgorithm.SLHDSA128f is not None
        assert SigningAlgorithm.SLHDSA256s is not None
        assert SigningAlgorithm.Ed25519 is not None
        assert SigningAlgorithm.Ed448 is not None

    def test_encryption_algorithm_variants_exist(self):
        assert EncryptionAlgorithm.MLKEM768_X25519 is not None
        assert EncryptionAlgorithm.MLKEM1024_X448 is not None
        assert EncryptionAlgorithm.X25519 is not None
        assert EncryptionAlgorithm.X448 is not None


class TestCipherSuite:
    def test_generate_rsa4k(self):
        tsk = Tsk.generate("RSA <rsa@example.com>", cipher_suite=CipherSuite.RSA4k)
        cert = tsk.extract_certificate()
        assert len(cert.fingerprint) > 0

    def test_generate_default_cipher_suite(self):
        tsk = Tsk.generate("Default <default@example.com>")
        cert = tsk.extract_certificate()
        assert len(cert.fingerprint) > 0

    def test_all_cipher_suite_variants_exist(self):
        assert CipherSuite.Cv25519 is not None
        assert CipherSuite.Cv448 is not None
        assert CipherSuite.RSA2k is not None
        assert CipherSuite.RSA3k is not None
        assert CipherSuite.RSA4k is not None
        assert CipherSuite.P256 is not None
        assert CipherSuite.P384 is not None
        assert CipherSuite.P521 is not None
        assert CipherSuite.MLDSA65_Ed25519 is not None
        assert CipherSuite.MLDSA87_Ed448 is not None


class TestPacketPile:
    def test_iterate_public_packets(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        pile = PacketPile.from_bytes(bytes(cert))
        tags = [p.tag for p in pile]
        assert Tag.PublicKey in tags
        assert Tag.UserID in tags
        assert Tag.Signature in tags

    def test_iterate_secret_packets(self):
        tsk = Tsk.generate("Test <test@example.com>")
        pile = PacketPile.from_bytes(bytes(tsk))
        tags = [p.tag for p in pile]
        assert Tag.SecretKey in tags
        assert Tag.SecretSubkey in tags
        assert Tag.UserID in tags
        assert Tag.Signature in tags

    def test_packet_body(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        packet = list(PacketPile.from_bytes(bytes(cert)))[0]
        assert packet.tag == Tag.PublicKey
        body = packet.body
        assert len(body) > 0
        assert body[0] in (4, 6)

    def test_packet_body_excludes_header(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        for packet in PacketPile.from_bytes(bytes(cert)):
            body = packet.body
            full = bytes(packet)
            assert len(full) > len(body)
            assert full[-len(body) :] == body

    def test_packet_bytes_roundtrip(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        packets = list(PacketPile.from_bytes(bytes(cert)))
        reassembled = b"".join(bytes(p) for p in packets)
        reparsed = Cert.from_bytes(reassembled)
        assert reparsed.fingerprint == cert.fingerprint


class TestArmor:
    def test_armor_public_key(self):
        tsk = Tsk.generate("Test <test@example.com>")
        cert = tsk.extract_certificate()
        armored = armor(bytes(cert), ArmorKind.PublicKey)
        assert "-----BEGIN PGP PUBLIC KEY BLOCK-----" in armored
        assert "-----END PGP PUBLIC KEY BLOCK-----" in armored

    def test_armor_message(self):
        armored = armor(b"dummy data", ArmorKind.Message)
        assert "BEGIN PGP MESSAGE" in armored

    def test_armor_signature(self):
        armored = armor(b"dummy data", ArmorKind.Signature)
        assert "BEGIN PGP SIGNATURE" in armored


class TestPasswordProtectedKeys:
    def test_sign_with_password(self):
        tsk = Tsk.generate("PW <pw@example.com>")
        signed = sign(tsk.signer(), b"hello")
        assert "PGP MESSAGE" in str(signed)

    def test_encrypt_decrypt_with_password(self):
        sender = Tsk.generate("Sender <s@example.com>")
        receiver = Tsk.generate("Receiver <r@example.com>")
        content = b"secret message"

        encrypted = encrypt(
            signer=sender.signer(),
            recipients=[receiver.extract_certificate()],
            bytes=content,
        )
        decrypted = decrypt(decryptor=receiver.decryptor(), bytes=encrypted)
        assert decrypted.bytes == content

    def test_decrypt_wrong_password_fails(self):
        content = b"secret"
        encrypted = encrypt(passwords=["correct"], bytes=content)
        with pytest.raises(Exception):
            decrypt(passwords=["wrong"], bytes=encrypted)

    def test_decrypt_wrong_key_fails(self):
        alice = Tsk.generate("Alice <alice@example.com>")
        bob = Tsk.generate("Bob <bob@example.com>")
        encrypted = encrypt(
            recipients=[alice.extract_certificate()], bytes=b"for alice only"
        )
        with pytest.raises(Exception):
            decrypt(decryptor=bob.decryptor(), bytes=encrypted)


class TestPublicKeyAlgorithm:
    def test_pqc_algorithm_variants_exist(self):
        assert PublicKeyAlgorithm.MLDSA65_Ed25519 is not None
        assert PublicKeyAlgorithm.MLDSA87_Ed448 is not None
        assert PublicKeyAlgorithm.SLHDSA128s is not None
        assert PublicKeyAlgorithm.SLHDSA128f is not None
        assert PublicKeyAlgorithm.SLHDSA256s is not None
        assert PublicKeyAlgorithm.MLKEM768_X25519 is not None
        assert PublicKeyAlgorithm.MLKEM1024_X448 is not None

    def test_pqc_and_classical_are_distinct(self):
        assert PublicKeyAlgorithm.MLDSA65_Ed25519 != PublicKeyAlgorithm.Ed25519
        assert PublicKeyAlgorithm.MLKEM768_X25519 != PublicKeyAlgorithm.X25519

    def test_pqc_repr(self):
        assert "MLDSA65_Ed25519" in repr(PublicKeyAlgorithm.MLDSA65_Ed25519)
        assert "MLKEM768_X25519" in repr(PublicKeyAlgorithm.MLKEM768_X25519)


class TestErrorCases:
    def test_verify_with_wrong_key(self, signing_tsk):
        wrong_key = Tsk.generate("Wrong <wrong@example.com>")
        signed = sign(signing_tsk.signer(), b"data")

        def store(key_ids):
            return [wrong_key.extract_certificate()]

        with pytest.raises(Exception):
            verify(signed, store)

    def test_verify_missing_store(self):
        with pytest.raises(Exception):
            verify(bytes=b"not a real message")

    def test_verify_bytes_and_file_mutually_exclusive(self, signing_tsk, tmp_path):
        data = b"data"
        signed = sign(signing_tsk.signer(), data, mode=SignatureMode.DETACHED)
        signature = Sig.from_bytes(signed)
        f = tmp_path / "data.bin"
        f.write_bytes(data)

        def store(key_ids):
            return [signing_tsk.extract_certificate()]

        with pytest.raises(Exception):
            verify(bytes=data, file=str(f), store=store, signature=signature)

    def test_verify_no_bytes_or_file(self):
        def store(key_ids):
            return []

        with pytest.raises(Exception):
            verify(store=store)
