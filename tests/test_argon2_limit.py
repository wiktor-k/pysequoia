import time

import pytest

from pysequoia import decrypt

# A password-encrypted message (SKESK v6 + SEIPD v2) whose Argon2 string-to-key asks for 2^22 KiB (4 GiB) of
# memory. The packet was hand-built from a valid message by changing only the Argon2 `m` parameter; the
# password below is correct, so the message is only unreadable because the parameters are rejected.
HUGE_ARGON2_MESSAGE = bytes.fromhex(
    "c358062609021404000102030405060708090a0b0c0d0e0f010116202bb09ad2"
    "c122b27883e7c518036ba578762cc1bfe1f1e74f6b3af7618c1fd876dc20260e"
    "f19a13a8e57a0ff610f7cbd7b2739c2a433a5bf16f096c34ac81d25102090206"
    "5244d4c86ba77a1ba2a838ee8ca4e4b96507da6e5798529c512a1c17ca775837"
    "624aa7c3f2527b789c1b15a4c9c6068491e36833499c85280226b463a5a84230"
    "4468eeaa7528d0728aba65f452"
)


def test_decrypt_rejects_excessive_argon2_parameters_without_deriving_a_key():
    started = time.perf_counter()
    with pytest.raises(RuntimeError, match="No key to decrypt message"):
        decrypt(bytes=HUGE_ARGON2_MESSAGE, passwords=["hunter2"])
    # The policy refuses the parameters up front. Deriving the key anyway takes seconds and gigabytes of memory.
    assert time.perf_counter() - started < 1.5
