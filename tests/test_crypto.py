from global_vpn.common.crypto import decrypt_frame, derive_key, encrypt_frame
from global_vpn.common.protocol import MSG_DATA, pack_message, unpack_message


def test_frame_roundtrip():
    key = derive_key("a-long-random-password")
    plaintext = pack_message(MSG_DATA, b"hello world")
    frame = encrypt_frame(key, plaintext)
    assert decrypt_frame(key, frame) == plaintext
    assert unpack_message(decrypt_frame(key, frame)).payload == b"hello world"


def test_random_nonce_each_time():
    key = derive_key("another-password")
    plaintext = pack_message(MSG_DATA, b"same bytes")
    assert encrypt_frame(key, plaintext) != encrypt_frame(key, plaintext)


def test_wrong_key_fails():
    frame = encrypt_frame(derive_key("right"), b"secret")
    try:
        decrypt_frame(derive_key("wrong"), frame)
    except Exception:
        return
    raise AssertionError("decryption with the wrong key should fail")
