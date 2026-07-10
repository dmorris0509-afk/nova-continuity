import pytest
from backend.ledger.crypto import canonical_json_bytes, sha256_hex, chain_hash, LocalSigner
from nacl.signing import VerifyKey

def test_canonical_json_bytes_and_hash():
    obj = {"b": 2, "a": 1}
    b1 = canonical_json_bytes(obj)
    b2 = canonical_json_bytes({"a":1,"b":2})
    assert b1 == b2
    h = sha256_hex(b1)
    assert isinstance(h, str) and len(h) == 64

def test_chain_hash_consistency():
    payload_hash = "ab" * 32
    prev = None
    ch1 = chain_hash(prev, payload_hash, 1, "2026-01-01T00:00:00+00:00")
    ch2 = chain_hash(prev, payload_hash, 1, "2026-01-01T00:00:00+00:00")
    assert ch1 == ch2
    assert len(ch1) == 64

def test_local_signer_sign_and_verify(test_signing_key_hex):
    signer = LocalSigner(test_signing_key_hex)
    data_hex = "01" * 32  # 32 bytes hex
    sig = signer.sign(data_hex)
    assert isinstance(sig, (bytes, bytearray))
    # verify using VerifyKey
    vk_hex = signer.public_key_hex()
    vk = VerifyKey(bytes.fromhex(vk_hex))
    msg = bytes.fromhex(data_hex)
    vk.verify(msg, sig)
