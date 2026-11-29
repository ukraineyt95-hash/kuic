import asyncio
import hashlib
import ipaddress
import os
import ssl
import struct
import subprocess
import time
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from urllib.parse import urlparse

from aioquic import tls as quic_tls
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.asyncio import protocol as quic_protocol_mod
from aioquic.asyncio import server as quic_server_mod
from aioquic.asyncio.client import connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, ResetReceived
from aioquic.quic import connection as quic_connection_mod
from aioquic.quic import crypto as quic_crypto_mod
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StopSendingReceived, StreamDataReceived, StreamReset
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:
    import uvloop
except ImportError:
    uvloop = None

try:
    import h3 as h3_lib
except ImportError:
    from aioquic import h3 as h3_lib

try:
    import curl_cffi
    from curl_cffi import AsyncSession as CurlAsyncSession
    from curl_cffi import Curl, CurlHttpVersion, CurlOpt
except ImportError:
    curl_cffi = None
    CurlAsyncSession = None
    Curl = None
    CurlHttpVersion = None
    CurlOpt = None

if not hasattr(QuicConnectionProtocol, "quic_connection"):
    QuicConnectionProtocol.quic_connection = property(lambda self: self._quic)

EMPTY_STR = str()
EMPTY_BYTES = bytes()
CRLF = "\r\n"
CRLF_BYTES = b"\r\n"
HEADER_END = b"\r\n\r\n"
QUIC_HOST = "0.0.0.0"
QUIC_PORT = 4433
HTTP11_HOST = "0.0.0.0"
HTTP11_PORT = 8080
LOCAL_TARGET = "127.0.0.1"
SERVER_NAME = "localhost"
ALPN_H3 = "h3"
CHROME_IMPERSONATE = "chrome"
CHROME_CIPHER_SUITES = [
    quic_tls.CipherSuite.AES_128_GCM_SHA256,
    quic_tls.CipherSuite.AES_256_GCM_SHA384,
    quic_tls.CipherSuite.CHACHA20_POLY1305_SHA256,
]
DOQ_ALPN = "doq"
MAGIC = b"QTP1"
STREAM_CONTROL = 0
STREAM_TCP = 1
CLIENT_POST_HANDSHAKE = b"CLIENT_POST_HANDSHAKE"
AUTH_REASON = "client certificate required"
AEAD_KEY = AESGCMSIV.generate_key(bit_length=256)
AEAD_NONCE_PREFIX = os.urandom(4)
AEAD_CIPHER = AESGCMSIV(AEAD_KEY)
OBFS_KEY = hashlib.blake2b(AEAD_KEY, digest_size=32).digest()
AEAD_ALIGN = 64
JITTER_BASE = 0.0004
JITTER_SPAN = 0.0020
MASQUERADE_BODY = (
    b"<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head>"
    b"<body><h1>Welcome to nginx!</h1><p>If you see this page, the web server is successfully installed and working.</p></body></html>\n"
)
MASQUERADE_HEADERS = [
    ("server", "nginx/1.26.2"),
    ("content-type", "text/html; charset=utf-8"),
    ("alt-svc", "h3=\":443\"; ma=86400"),
    ("cache-control", "no-store"),
]
MASQUERADE_RAW_HTTP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: nginx/1.26.2\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"Alt-Svc: h3=\":443\"; ma=86400\r\n"
    b"Connection: close\r\n\r\n"
    + MASQUERADE_BODY
)
HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "host"}
PAC_BODY = (
    b"function FindProxyForURL(url, host) {\n"
    b"    if (host === \"localhost\" || host === \"127.0.0.1\" || host === \"::1\") {\n"
    b"        return \"DIRECT\";\n"
    b"    }\n"
    b"    return \"PROXY 127.0.0.1:8080\";\n"
    b"}\n"
)
DOQ_CACHE = {}
OBFS_MASK_CACHE = {}
CA_CERT = None
MEMORY_PKI = None


def _xor_mask_for_length(length):
    cached = OBFS_MASK_CACHE.get(length)
    if cached is not None:
        return cached
    blocks = []
    needed = (length + 63) // 64
    len_bytes = length.to_bytes(2, "big")
    for idx in range(needed):
        blocks.append(hashlib.blake2b(OBFS_KEY + idx.to_bytes(2, "big") + len_bytes, digest_size=64).digest())
    mask_bytes = EMPTY_BYTES.join(blocks)[:length]
    mask_int = int.from_bytes(mask_bytes, "big")
    if len(OBFS_MASK_CACHE) < 2048:
        OBFS_MASK_CACHE[length] = mask_int
    return mask_int


def xor_scramble_datagram(data):
    if not data:
        return data
    length = len(data)
    mask_int = _xor_mask_for_length(length)
    scrambled_int = int.from_bytes(data, "big") ^ mask_int
    return scrambled_int.to_bytes(length, "big")


async def apply_jitter():
    delay = JITTER_BASE + (os.urandom(1)[0] / 255.0) * JITTER_SPAN
    await asyncio.sleep(delay)


class XorDatagramTransport:
    def __init__(self, inner):
        self._inner = inner

    def sendto(self, data, addr=None):
        scrambled = xor_scramble_datagram(bytes(data))
        if addr is None:
            return self._inner.sendto(scrambled)
        return self._inner.sendto(scrambled, addr)

    def close(self):
        return self._inner.close()

    def abort(self):
        return self._inner.abort()

    def get_extra_info(self, name, default=None):
        return self._inner.get_extra_info(name, default)

    def is_closing(self):
        return self._inner.is_closing()

    def __getattr__(self, name):
        return getattr(self._inner, name)


_ORIGINAL_SERVER_CONNECTION_MADE = quic_server_mod.QuicServer.connection_made
_ORIGINAL_SERVER_DATAGRAM_RECEIVED = quic_server_mod.QuicServer.datagram_received
_ORIGINAL_PROTO_CONNECTION_MADE = quic_protocol_mod.QuicConnectionProtocol.connection_made
_ORIGINAL_PROTO_DATAGRAM_RECEIVED = quic_protocol_mod.QuicConnectionProtocol.datagram_received


def _patched_server_connection_made(self, transport):
    if not isinstance(transport, XorDatagramTransport):
        transport = XorDatagramTransport(transport)
    return _ORIGINAL_SERVER_CONNECTION_MADE(self, transport)


def _patched_server_datagram_received(self, data, addr):
    unscrambled = xor_scramble_datagram(bytes(data))
    first = unscrambled[0] if unscrambled else 0
    if not unscrambled or (first & 0x40) == 0:
        if self._transport is not None:
            try:
                self._transport.sendto(MASQUERADE_RAW_HTTP[:64], addr)
            except Exception:
                pass
        return None
    return _ORIGINAL_SERVER_DATAGRAM_RECEIVED(self, unscrambled, addr)


def _patched_proto_connection_made(self, transport):
    if not isinstance(transport, XorDatagramTransport):
        transport = XorDatagramTransport(transport)
    return _ORIGINAL_PROTO_CONNECTION_MADE(self, transport)


def _patched_proto_datagram_received(self, data, addr):
    payload = bytes(data)
    if getattr(self._quic, "_is_client", False):
        payload = xor_scramble_datagram(payload)
    return _ORIGINAL_PROTO_DATAGRAM_RECEIVED(self, payload, addr)


quic_server_mod.QuicServer.connection_made = _patched_server_connection_made
quic_server_mod.QuicServer.datagram_received = _patched_server_datagram_received
quic_protocol_mod.QuicConnectionProtocol.connection_made = _patched_proto_connection_made
quic_protocol_mod.QuicConnectionProtocol.datagram_received = _patched_proto_datagram_received


class AesGcmSivQuicAead:
    def __init__(self, key, iv):
        self._cipher = AESGCMSIV(key)
        self._iv = int.from_bytes(iv, "big")

    def _nonce(self, packet_number):
        return (self._iv ^ packet_number).to_bytes(12, "big")

    def encrypt(self, plain_payload, plain_header, packet_number):
        return self._cipher.encrypt(self._nonce(packet_number), plain_payload, plain_header)

    def decrypt(self, encrypted_payload, plain_header, packet_number):
        try:
            return self._cipher.decrypt(self._nonce(packet_number), encrypted_payload, plain_header)
        except Exception as exc:
            raise quic_crypto_mod.CryptoError("aead decrypt error") from exc


def seal_tls_handshake_after_first_byte(raw):
    out = bytearray()
    pos = 0
    while pos + 4 <= len(raw):
        mlen = 4 + int.from_bytes(raw[pos + 1:pos + 4], "big")
        if pos + mlen > len(raw):
            break
        msg = raw[pos:pos + mlen]
        pos += mlen
        first_byte = msg[:1]
        nonce = os.urandom(12)
        sealed = nonce + AEAD_CIPHER.encrypt(nonce, msg[1:], first_byte)
        out += first_byte + len(sealed).to_bytes(3, "big") + sealed
    return bytes(out)


def unseal_tls_handshake_after_first_byte(raw):
    first_byte = raw[:1]
    nonce = raw[4:16]
    rest = AEAD_CIPHER.decrypt(nonce, raw[16:], first_byte)
    return first_byte + rest


_ORIGINAL_CRYPTO_SETUP = quic_crypto_mod.CryptoContext.setup
_ORIGINAL_PUSH_CRYPTO = quic_connection_mod.QuicConnection._push_crypto_data
_ORIGINAL_HANDLE_MESSAGE = quic_tls.Context.handle_message


def _patched_crypto_setup(self, *, cipher_suite, secret, version):
    _ORIGINAL_CRYPTO_SETUP(self, cipher_suite=cipher_suite, secret=secret, version=version)
    _, iv, _ = quic_crypto_mod.derive_key_iv_hp(cipher_suite=cipher_suite, secret=secret, version=version)
    self.aead = AesGcmSivQuicAead(AEAD_KEY, iv)


def _patched_push_crypto_data(self):
    for epoch, buf in self._crypto_buffers.items():
        raw = buf.data
        if raw:
            raw = seal_tls_handshake_after_first_byte(raw)
        self._crypto_streams[epoch].sender.write(raw)
        buf.seek(0)


def _patched_handle_message(self, input_data, output_buf):
    if not input_data:
        return _ORIGINAL_HANDLE_MESSAGE(self, input_data, output_buf)
    rx_buf = getattr(self, "_aead_rx_buf", None)
    if rx_buf is None:
        rx_buf = bytearray()
        self._aead_rx_buf = rx_buf
    rx_buf += input_data
    plain = bytearray()
    while len(rx_buf) >= 4:
        mlen = 4 + int.from_bytes(rx_buf[1:4], "big")
        if len(rx_buf) < mlen:
            break
        frame = bytes(rx_buf[:mlen])
        del rx_buf[:mlen]
        try:
            plain += unseal_tls_handshake_after_first_byte(frame)
        except Exception as exc:
            raise quic_tls.AlertDecryptError("tls aead decrypt failed") from exc
    if not plain:
        return None
    return _ORIGINAL_HANDLE_MESSAGE(self, bytes(plain), output_buf)


quic_crypto_mod.CryptoContext.setup = _patched_crypto_setup
quic_connection_mod.QuicConnection._push_crypto_data = _patched_push_crypto_data
quic_tls.Context.handle_message = _patched_handle_message


def make_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def certificate_pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM)


def _pipe_fd(payload):
    read_fd, write_fd = os.pipe()
    os.write(write_fd, payload)
    os.close(write_fd)
    return read_fd


def generate_certs_via_openssl_memory():
    ca_key_pem = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        check=True,
        capture_output=True,
    ).stdout
    fd_ca_key = _pipe_fd(ca_key_pem)
    try:
        ca_cert_pem = subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-key",
                "/dev/fd/" + str(fd_ca_key),
                "-days",
                "3650",
                "-subj",
                "/CN=h3proxy-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            capture_output=True,
            pass_fds=(fd_ca_key,),
        ).stdout
    finally:
        os.close(fd_ca_key)

    def sign_leaf(common_name, ext_text):
        key_pem = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            check=True,
            capture_output=True,
        ).stdout
        fd_key = _pipe_fd(key_pem)
        try:
            csr_pem = subprocess.run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-key",
                    "/dev/fd/" + str(fd_key),
                    "-subj",
                    "/CN=" + common_name,
                ],
                check=True,
                capture_output=True,
                pass_fds=(fd_key,),
            ).stdout
        finally:
            os.close(fd_key)
        fd_ca = _pipe_fd(ca_cert_pem)
        fd_cak = _pipe_fd(ca_key_pem)
        fd_ext = _pipe_fd(ext_text.encode("utf-8"))
        try:
            cert_pem = subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-CA",
                    "/dev/fd/" + str(fd_ca),
                    "-CAkey",
                    "/dev/fd/" + str(fd_cak),
                    "-days",
                    "825",
                    "-extfile",
                    "/dev/fd/" + str(fd_ext),
                ],
                input=csr_pem,
                check=True,
                capture_output=True,
                pass_fds=(fd_ca, fd_cak, fd_ext),
            ).stdout
        finally:
            os.close(fd_ca)
            os.close(fd_cak)
            os.close(fd_ext)
        cert_obj = x509.load_pem_x509_certificate(cert_pem)
        key_obj = serialization.load_pem_private_key(key_pem, password=None)
        return cert_obj, key_obj

    server_ext = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n"
    )
    client_ext = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n"
    )
    server_cert, server_key = sign_leaf("localhost", server_ext)
    client_cert, client_key = sign_leaf("h3proxy-client", client_ext)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    return ca_cert, ca_cert_pem, server_cert, server_key, client_cert, client_key


def ensure_certificates():
    global CA_CERT, MEMORY_PKI
    if MEMORY_PKI is not None:
        return MEMORY_PKI
    try:
        ca_cert, ca_pem, server_cert, server_key, client_cert, client_key = generate_certs_via_openssl_memory()
        CA_CERT = ca_cert
        MEMORY_PKI = (ca_pem, server_cert, server_key, client_cert, client_key)
        return MEMORY_PKI
    except Exception:
        pass
    now = datetime.now(timezone.utc)
    ca_key = make_private_key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "h3proxy-ca")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    def make_leaf(common_name, usage):
        key = make_private_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(ca_certificate.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=825))
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        )
        return key, builder

    server_key, server_builder = make_leaf("localhost", ExtendedKeyUsageOID.SERVER_AUTH)
    server_builder = server_builder.add_extension(
        x509.SubjectAlternativeName(
            [
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.IPAddress(ipaddress.IPv6Address("::1")),
            ]
        ),
        critical=False,
    )
    server_certificate = server_builder.sign(ca_key, hashes.SHA256())
    client_key, client_builder = make_leaf("h3proxy-client", ExtendedKeyUsageOID.CLIENT_AUTH)
    client_certificate = client_builder.sign(ca_key, hashes.SHA256())
    CA_CERT = ca_certificate
    ca_pem = certificate_pem(ca_certificate)
    MEMORY_PKI = (ca_pem, server_certificate, server_key, client_certificate, client_key)
    return MEMORY_PKI


def server_configuration(server_certificate, server_key, ca_pem):
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=[ALPN_H3, DOQ_ALPN],
        cipher_suites=CHROME_CIPHER_SUITES,
    )
    configuration.certificate = server_certificate
    configuration.private_key = server_key
    configuration.certificate_chain = []
    configuration.load_verify_locations(cadata=ca_pem)
    configuration.verify_mode = ssl.CERT_OPTIONAL
    return configuration


def client_configuration(ca_pem, client_certificate=None, client_key=None, alpn=None):
    protocols = alpn if alpn is not None else [ALPN_H3]
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=protocols,
        cipher_suites=CHROME_CIPHER_SUITES,
        server_name=SERVER_NAME,
    )
    configuration.load_verify_locations(cadata=ca_pem)
    if client_certificate is not None and client_key is not None:
        configuration.certificate = client_certificate
        configuration.private_key = client_key
        configuration.certificate_chain = []
    return configuration


class CurlCffiChromeH3Client:
    def __init__(self):
        self.alpn = ALPN_H3
        self.impersonate = CHROME_IMPERSONATE

    def build_curl_handle(self):
        if Curl is None:
            return None
        handle = Curl()
        handle.impersonate(self.impersonate)
        handle.setopt(CurlOpt.HTTP_VERSION, CurlHttpVersion.V3ONLY)
        handle.setopt(CurlOpt.SSL_ENABLE_ALPN, 1)
        return handle

    async def request(self, method, url, headers_dict, body, resolved_ip=None, host=None, port=None):
        if CurlAsyncSession is None:
            raise RuntimeError("curl_cffi unavailable")
        curl_options = {CurlOpt.SSL_ENABLE_ALPN: 1}
        if resolved_ip and host and port:
            curl_options[CurlOpt.RESOLVE] = [host + ":" + str(port) + ":" + resolved_ip]
        for version_opt in (CurlHttpVersion.V3ONLY, CurlHttpVersion.V3):
            try:
                async with CurlAsyncSession(
                    impersonate=self.impersonate,
                    http_version=version_opt,
                    verify=False,
                    curl_options=curl_options,
                ) as session:
                    resp = await session.request(
                        method=method,
                        url=url,
                        headers=headers_dict,
                        data=body if body else None,
                        timeout=10.0,
                        allow_redirects=False,
                    )
                    out_headers = []
                    for key, value in resp.headers.multi_items():
                        lowered = key.lower()
                        if lowered.startswith(":") or lowered in HOP_BY_HOP or lowered == "content-length":
                            continue
                        out_headers.append((lowered, value))
                    return resp.status_code, out_headers, resp.content
            except Exception:
                continue
        raise RuntimeError("curl_cffi h3 chrome request failed")


CHROME_H3_CLIENT = CurlCffiChromeH3Client()


def verify_client_certificate(certificate):
    try:
        if CA_CERT is None:
            return False
        if certificate.issuer != CA_CERT.subject:
            return False
        now = datetime.now(timezone.utc)
        valid_before = getattr(certificate, "not_valid_before_utc", None) or certificate.not_valid_before.replace(tzinfo=timezone.utc)
        valid_after = getattr(certificate, "not_valid_after_utc", None) or certificate.not_valid_after.replace(tzinfo=timezone.utc)
        if now < valid_before or now > valid_after:
            return False
        CA_CERT.public_key().verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
        return True
    except Exception:
        return False


class AeadPipe:
    def __init__(self, key, nonce_prefix, stream_id):
        self._cipher = AESGCMSIV(key)
        self._nonce_prefix = nonce_prefix
        self._aad = MAGIC + stream_id.to_bytes(8, "big")
        self._send_counter = 0
        self._recv_counter = 0
        self._buffer = bytearray()

    def nonce_for(self, counter):
        return self._nonce_prefix + counter.to_bytes(8, "little")

    def _compute_padding_length(self, data_length):
        base = data_length + 4
        align_pad = (AEAD_ALIGN - (base % AEAD_ALIGN)) % AEAD_ALIGN
        random_tail = 8 + (os.urandom(1)[0] & 0x3F)
        pad_len = align_pad + random_tail
        max_pad = max(0, 65000 - base)
        return min(pad_len, max_pad)

    def encode(self, data):
        nonce = self.nonce_for(self._send_counter)
        self._send_counter += 1
        data_len = len(data)
        pad_len = self._compute_padding_length(data_len)
        padding_tail = os.urandom(pad_len)
        framed_plain = data_len.to_bytes(2, "big") + pad_len.to_bytes(2, "big") + data + padding_tail
        sealed = nonce + self._cipher.encrypt(nonce, framed_plain, self._aad)
        return len(sealed).to_bytes(2, "big") + sealed

    def feed(self, data):
        self._buffer += data
        chunks = []
        while len(self._buffer) >= 2:
            size = int.from_bytes(self._buffer[:2], "big")
            if len(self._buffer) < 2 + size:
                break
            record = bytes(self._buffer[2:2 + size])
            del self._buffer[:2 + size]
            nonce = record[:12]
            if nonce != self.nonce_for(self._recv_counter):
                raise ValueError("aead nonce mismatch")
            framed_plain = self._cipher.decrypt(nonce, record[12:], self._aad)
            if len(framed_plain) < 4:
                raise ValueError("aead frame truncated")
            data_len = int.from_bytes(framed_plain[:2], "big")
            pad_len = int.from_bytes(framed_plain[2:4], "big")
            if 4 + data_len + pad_len != len(framed_plain):
                raise ValueError("aead padding mismatch")
            chunks.append(framed_plain[4:4 + data_len])
            self._recv_counter += 1
        return chunks


class BufferedReader:
    def __init__(self, reader):
        self._reader = reader
        self._buffer = bytearray()

    async def read_until(self, delimiter, limit=65536):
        while delimiter not in self._buffer:
            chunk = await self._reader.read(4096)
            if not chunk:
                break
            self._buffer += chunk
            if len(self._buffer) > limit:
                break
        index = self._buffer.find(delimiter)
        if index == -1:
            result = bytes(self._buffer)
            self._buffer.clear()
            return result
        end = index + len(delimiter)
        result = bytes(self._buffer[:end])
        del self._buffer[:end]
        return result

    async def read(self, size):
        while len(self._buffer) < size:
            chunk = await self._reader.read(4096)
            if not chunk:
                break
            self._buffer += chunk
        result = bytes(self._buffer[:size])
        del self._buffer[:size]
        return result

    async def readexactly(self, size):
        while len(self._buffer) < size:
            chunk = await self._reader.read(4096)
            if not chunk:
                break
            self._buffer += chunk
        result = bytes(self._buffer[:size])
        del self._buffer[:size]
        return result


def parse_http11_head(head):
    text = head.decode("iso-8859-1")
    lines = text.split(CRLF)
    first = lines[0] if lines else EMPTY_STR
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
    return first, headers


def header_value(headers, name):
    lowered = name.lower()
    for key, value in headers:
        if key.lower() == lowered:
            return value
    return None


def split_authority(authority, default_port):
    if not authority:
        return EMPTY_STR, default_port
    if authority.startswith("["):
        end = authority.find("]")
        host = authority[1:end]
        rest = authority[end + 1:]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default_port
    if ":" in authority:
        host, _, port = authority.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return authority, default_port
    return authority, default_port


def build_dns_query(name, qtype):
    labels = EMPTY_BYTES.join(bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".") if part)
    question = labels + b"\x00" + struct.pack("!HH", qtype, 1)
    header = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    return header + question


def parse_dns_question(data):
    if len(data) < 12:
        return EMPTY_STR, 1, len(data)
    offset = 12
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset:offset + length].decode("ascii", "ignore"))
        offset += length
    if offset + 4 > len(data):
        return ".".join(labels), 1, len(data)
    qtype, _ = struct.unpack("!HH", data[offset:offset + 4])
    return ".".join(labels), qtype, offset + 4


def build_dns_response(query_wire, addresses, qtype):
    _, _, question_end = parse_dns_question(query_wire)
    question = query_wire[12:question_end]
    answers = []
    for addr in addresses:
        try:
            ip_obj = ipaddress.ip_address(addr)
            if qtype == 1 and isinstance(ip_obj, ipaddress.IPv4Address):
                packed = ip_obj.packed
                answers.append(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(packed)) + packed)
            elif qtype == 28 and isinstance(ip_obj, ipaddress.IPv6Address):
                packed = ip_obj.packed
                answers.append(b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, len(packed)) + packed)
        except ValueError:
            continue
    header = query_wire[:2] + struct.pack("!HHHHH", 0x8180, 1, len(answers), 0, 0)
    return header + question + EMPTY_BYTES.join(answers)


def parse_dns_response(data, qtype):
    if len(data) < 12:
        return [], None
    _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    offset = 12

    def skip_name(position):
        while True:
            if position >= len(data):
                return position
            length = data[position]
            if length == 0:
                return position + 1
            if length & 0xC0 == 0xC0:
                return position + 2
            position += 1 + length

    for _ in range(qdcount):
        offset = skip_name(offset)
        offset += 4
    addresses = []
    cname = None
    for _ in range(ancount):
        offset = skip_name(offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        if rtype == 1 and rdlength == 4:
            addresses.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlength == 16:
            addresses.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype == 5:
            target = []
            position = 0
            while position < len(rdata):
                length = rdata[position]
                if length == 0 or length & 0xC0:
                    break
                target.append(rdata[position + 1:position + 1 + length].decode("ascii", "ignore"))
                position += 1 + length
            if target:
                cname = ".".join(target)
        offset += rdlength
    return addresses, cname


class DoqProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._buffers = {}
        self._waiters = {}
        self.terminated_reason = None

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.terminated_reason = event.reason_phrase or AUTH_REASON
            for waiter in list(self._waiters.values()):
                if not waiter.done():
                    waiter.set_exception(ConnectionError(self.terminated_reason))
            self._waiters.clear()
            return
        if isinstance(event, StreamDataReceived):
            buffer = self._buffers.setdefault(event.stream_id, bytearray())
            buffer += event.data
            if event.end_stream or (len(buffer) >= 2 and len(buffer) >= 2 + int.from_bytes(buffer[:2], "big")):
                waiter = self._waiters.pop(event.stream_id, None)
                self._buffers.pop(event.stream_id, None)
                if waiter is not None and not waiter.done():
                    waiter.set_result(bytes(buffer))
        elif isinstance(event, StreamReset):
            waiter = self._waiters.pop(event.stream_id, None)
            self._buffers.pop(event.stream_id, None)
            if waiter is not None and not waiter.done():
                waiter.set_exception(ConnectionError("doq stream reset"))

    async def query(self, wire):
        if self.terminated_reason is not None or self.quic_connection.is_closing():
            raise ConnectionError(self.terminated_reason or AUTH_REASON)
        stream_id = self.quic_connection.get_next_available_stream_id()
        waiter = self._loop.create_future()
        self._waiters[stream_id] = waiter
        payload = len(wire).to_bytes(2, "big") + wire
        self.quic_connection.send_stream_data(stream_id, payload, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(waiter, timeout=5.0)


class DoqResolver:
    def __init__(self):
        self._cm = None
        self._proto = None
        self._lock = asyncio.Lock()
        self._configuration = None

    def configure(self, ca_pem, client_cert, client_key):
        self._configuration = client_configuration(ca_pem, client_cert, client_key, alpn=[DOQ_ALPN])

    async def _ensure(self):
        if self._proto is not None and not self._proto.quic_connection.is_closing() and self._proto.terminated_reason is None:
            return
        if self._cm is not None:
            try:
                await self._cm.__aexit__(None, None, None)
            except Exception:
                pass
            self._cm = None
            self._proto = None
        if self._configuration is None:
            ca_pem, _, _, client_cert, client_key = ensure_certificates()
            self.configure(ca_pem, client_cert, client_key)
        cm = connect(LOCAL_TARGET, QUIC_PORT, configuration=self._configuration, create_protocol=DoqProtocol)
        proto = await asyncio.wait_for(cm.__aenter__(), timeout=5.0)
        self._cm = cm
        self._proto = proto

    async def resolve(self, name, qtype=1, depth=0):
        try:
            ipaddress.ip_address(name)
            return [name]
        except ValueError:
            pass
        cache_key = (name, qtype)
        cached = DOQ_CACHE.get(cache_key)
        if cached is not None and cached[1] > time.monotonic():
            return cached[0]
        try:
            async with self._lock:
                await self._ensure()
                proto = self._proto
            wire = build_dns_query(name, qtype)
            raw = await proto.query(wire)
            if len(raw) < 2:
                raise ValueError("short doq response")
            size = int.from_bytes(raw[:2], "big")
            addresses, cname = parse_dns_response(raw[2:2 + size], qtype)
            if addresses:
                DOQ_CACHE[cache_key] = (addresses, time.monotonic() + 60.0)
                return addresses
            if cname and depth < 3:
                return await self.resolve(cname, qtype, depth + 1)
        except Exception:
            pass
        infos = await asyncio.get_running_loop().getaddrinfo(name, None)
        return sorted({info[4][0] for info in infos}, key=lambda value: (":" in value, value))


DOQ = DoqResolver()


class H3ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3 = H3Connection(self.quic_connection)
        self._pending = {}
        self._control_waiters = {}
        self._control_buffers = {}
        self._tunnels = {}
        self.terminated_reason = None
        self.aead_key = None
        self.aead_nonce_prefix = None

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.terminated_reason = event.reason_phrase or AUTH_REASON
            for state in list(self._pending.values()):
                if not state["future"].done():
                    state["future"].set_exception(ConnectionError(self.terminated_reason))
            self._pending.clear()
            for waiter in list(self._control_waiters.values()):
                if not waiter.done():
                    waiter.set_exception(ConnectionError(self.terminated_reason))
            self._control_waiters.clear()
            for tunnel in list(self._tunnels.values()):
                if not tunnel["done"].done():
                    tunnel["done"].set_exception(ConnectionError(self.terminated_reason))
            self._tunnels.clear()
            return
        if isinstance(event, StreamDataReceived):
            if event.stream_id in self._control_waiters:
                buf = self._control_buffers.setdefault(event.stream_id, bytearray())
                buf += event.data
                expected = len(MAGIC) + 1 + 32 + 4
                if len(buf) >= expected or event.end_stream:
                    waiter = self._control_waiters.pop(event.stream_id, None)
                    self._control_buffers.pop(event.stream_id, None)
                    if waiter is not None and not waiter.done():
                        if len(buf) >= expected and bytes(buf[:len(MAGIC)]) == MAGIC and buf[len(MAGIC)] == STREAM_CONTROL:
                            start = len(MAGIC) + 1
                            key = bytes(buf[start:start + 32])
                            prefix = bytes(buf[start + 32:start + 36])
                            waiter.set_result((key, prefix))
                        else:
                            waiter.set_exception(ConnectionError(AUTH_REASON))
                return
            if event.stream_id in self._tunnels:
                tunnel = self._tunnels[event.stream_id]
                try:
                    for chunk in tunnel["pipe"].feed(event.data):
                        tunnel["writer"].write(chunk)
                except Exception as exc:
                    if not tunnel["done"].done():
                        tunnel["done"].set_exception(exc)
                if event.end_stream:
                    self._tunnels.pop(event.stream_id, None)
                    if not tunnel["done"].done():
                        tunnel["done"].set_result(True)
                return
        if isinstance(event, StreamReset):
            if event.stream_id in self._control_waiters:
                waiter = self._control_waiters.pop(event.stream_id, None)
                self._control_buffers.pop(event.stream_id, None)
                if waiter is not None and not waiter.done():
                    waiter.set_exception(ConnectionError(self.terminated_reason or AUTH_REASON))
                return
            if event.stream_id in self._tunnels:
                tunnel = self._tunnels.pop(event.stream_id, None)
                if tunnel is not None and not tunnel["done"].done():
                    tunnel["done"].set_result(False)
                return
        for http_event in self._h3.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                state = self._pending.get(http_event.stream_id)
                if state is not None:
                    state["headers"] = http_event.headers
                    for key, value in http_event.headers:
                        if key == b":status":
                            state["status"] = int(value)
                    if http_event.stream_ended:
                        self._finish(http_event.stream_id)
            elif isinstance(http_event, DataReceived):
                state = self._pending.get(http_event.stream_id)
                if state is not None:
                    state["body"] += http_event.data
                    if http_event.stream_ended:
                        self._finish(http_event.stream_id)
            elif isinstance(http_event, ResetReceived):
                state = self._pending.pop(http_event.stream_id, None)
                if state is not None and not state["future"].done():
                    state["future"].set_exception(ConnectionError(self.terminated_reason or "h3 stream reset"))

    def _finish(self, stream_id):
        state = self._pending.pop(stream_id, None)
        if state is not None and not state["future"].done():
            state["future"].set_result((state["status"] or 502, state["headers"], bytes(state["body"])))

    async def post_handshake_notify(self):
        if self.terminated_reason is not None or self.quic_connection.is_closing():
            raise ConnectionError(self.terminated_reason or AUTH_REASON)
        if self.aead_key is not None and self.aead_nonce_prefix is not None:
            return self.aead_key, self.aead_nonce_prefix
        stream_id = self.quic_connection.get_next_available_stream_id()
        waiter = self._loop.create_future()
        self._control_waiters[stream_id] = waiter
        payload = MAGIC + bytes([STREAM_CONTROL]) + CLIENT_POST_HANDSHAKE
        self.quic_connection.send_stream_data(stream_id, payload, end_stream=True)
        self.transmit()
        key, prefix = await asyncio.wait_for(waiter, timeout=5.0)
        self.aead_key = key
        self.aead_nonce_prefix = prefix
        return key, prefix

    async def request(self, method, authority, path, headers, body):
        if self.terminated_reason is not None or self.quic_connection.is_closing():
            raise ConnectionError(self.terminated_reason or AUTH_REASON)
        stream_id = self.quic_connection.get_next_available_stream_id()
        future = self._loop.create_future()
        self._pending[stream_id] = {"headers": [], "body": bytearray(), "status": None, "future": future}
        h3_headers = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", authority.encode()),
            (b":path", path.encode()),
        ]
        for key, value in headers:
            lowered = key.lower()
            if lowered in HOP_BY_HOP:
                continue
            h3_headers.append((lowered.encode(), value.encode()))
        self._h3.send_headers(stream_id, h3_headers, end_stream=not body)
        if body:
            self._h3.send_data(stream_id, body, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(future, timeout=15.0)

    async def open_tcp_tunnel(self, host, port, reader, writer, initial_data=EMPTY_BYTES):
        key, prefix = await self.post_handshake_notify()
        stream_id = self.quic_connection.get_next_available_stream_id()
        pipe = AeadPipe(key, prefix, stream_id)
        done = self._loop.create_future()
        self._tunnels[stream_id] = {"pipe": pipe, "writer": writer, "done": done}
        host_bytes = host.encode("ascii")
        target_head = bytes([len(host_bytes)]) + host_bytes + port.to_bytes(2, "big") + initial_data
        first_frame = MAGIC + bytes([STREAM_TCP]) + pipe.encode(target_head)
        self.quic_connection.send_stream_data(stream_id, first_frame, end_stream=False)
        self.transmit()

        async def pump_writer():
            try:
                while not done.done():
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    await apply_jitter()
                    self.quic_connection.send_stream_data(stream_id, pipe.encode(chunk), end_stream=False)
                    self.transmit()
                await apply_jitter()
                self.quic_connection.send_stream_data(stream_id, EMPTY_BYTES, end_stream=True)
                self.transmit()
            except Exception:
                pass

        pump_task = self._loop.create_task(pump_writer())
        try:
            await done
        finally:
            pump_task.cancel()
            self._tunnels.pop(stream_id, None)


class H3GatewayClient:
    def __init__(self, configuration):
        self._configuration = configuration
        self._cm = None
        self._proto = None
        self._lock = asyncio.Lock()

    async def _ensure(self):
        if self._proto is not None and not self._proto.quic_connection.is_closing() and self._proto.terminated_reason is None:
            return
        if self._cm is not None:
            try:
                await self._cm.__aexit__(None, None, None)
            except Exception:
                pass
            self._cm = None
            self._proto = None
        cm = connect(LOCAL_TARGET, QUIC_PORT, configuration=self._configuration, create_protocol=H3ClientProtocol)
        proto = await asyncio.wait_for(cm.__aenter__(), timeout=5.0)
        await proto.post_handshake_notify()
        self._cm = cm
        self._proto = proto

    async def request(self, method, authority, path, headers, body):
        async with self._lock:
            await self._ensure()
            proto = self._proto
        return await proto.request(method, authority, path, headers, body)

    async def open_tcp_tunnel(self, host, port, reader, writer, initial_data=EMPTY_BYTES):
        async with self._lock:
            await self._ensure()
            proto = self._proto
        await proto.open_tcp_tunnel(host, port, reader, writer, initial_data)


class TcpTunnel:
    def __init__(self, protocol, stream_id):
        self._protocol = protocol
        self._stream_id = stream_id
        self._pipe = AeadPipe(AEAD_KEY, AEAD_NONCE_PREFIX, stream_id)
        self._header = bytearray()
        self._pending = []
        self._reader = None
        self._writer = None
        self._connecting = False
        self._closed = False
        self._eof_pending = False

    def feed(self, data, end_stream):
        if self._closed:
            return
        if end_stream:
            self._eof_pending = True
        try:
            chunks = self._pipe.feed(data)
        except Exception:
            self.close()
            return
        if self._writer is None and not self._connecting:
            for chunk in chunks:
                self._header += chunk
            if len(self._header) >= 3:
                host_length = self._header[0]
                if len(self._header) >= 1 + host_length + 2:
                    host = bytes(self._header[1:1 + host_length]).decode("ascii", "ignore")
                    port = int.from_bytes(self._header[1 + host_length:3 + host_length], "big")
                    rest = bytes(self._header[3 + host_length:])
                    self._header = bytearray()
                    self._connecting = True
                    self._protocol._loop.create_task(self._connect(host, port, rest))
            return
        if self._writer is None:
            self._pending.extend(chunks)
            return
        for chunk in chunks:
            self._writer.write(chunk)
        if self._eof_pending:
            try:
                self._writer.write_eof()
            except Exception:
                pass

    async def _connect(self, host, port, rest):
        try:
            addresses = await DOQ.resolve(host)
            if not addresses:
                raise ValueError("no address")
            self._reader, self._writer = await asyncio.open_connection(addresses[0], port)
        except Exception:
            self.close()
            return
        if rest:
            self._writer.write(rest)
        for chunk in self._pending:
            self._writer.write(chunk)
        self._pending = []
        if self._eof_pending:
            try:
                self._writer.write_eof()
            except Exception:
                pass
        self._protocol._loop.create_task(self._relay())

    async def _relay(self):
        try:
            while True:
                data = await self._reader.read(4096)
                if not data:
                    break
                if self._closed:
                    break
                try:
                    await apply_jitter()
                    self._protocol.quic_connection.send_stream_data(self._stream_id, self._pipe.encode(data))
                    self._protocol.transmit()
                except Exception:
                    break
        except Exception:
            pass
        try:
            await apply_jitter()
            self._protocol.quic_connection.send_stream_data(self._stream_id, EMPTY_BYTES, end_stream=True)
            self._protocol.transmit()
        except Exception:
            pass
        self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._writer is not None:
            try:
                self._writer.close()
            except Exception:
                pass
        self._protocol._tunnels.pop(self._stream_id, None)


class UnifiedProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3 = H3Connection(self.quic_connection)
        self._alpn = None
        self._authed = False
        self._peer_certificates = []
        self._cert_missing = False
        self._pending = {}
        self._custom_pending = {}
        self._control_buffers = {}
        self._control_streams = set()
        self._doq_buffers = {}
        self._h3_requests = {}
        self._tunnels = {}

    def connection_made(self, transport):
        super().connection_made(transport)
        quic = self.quic_connection
        original_initialize = quic._initialize

        def initialize(peer_cid):
            original_initialize(peer_cid)
            quic.tls._request_client_certificate = True

        quic._initialize = initialize
        self.transmit()

    def _close_unauthorized(self, reason):
        if not self.quic_connection.is_closing():
            self.close(error_code=0x0174, reason_phrase=reason)
            self.transmit()

    def _ensure_authed(self):
        if self._authed:
            return True
        if self._cert_missing or not self._peer_certificates:
            self._close_unauthorized(AUTH_REASON)
            return False
        if verify_client_certificate(self._peer_certificates[0]):
            self._authed = True
            return True
        self._close_unauthorized(AUTH_REASON)
        return False

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self._alpn = event.alpn_protocol
            self._peer_certificates = list(event.peer_certificates or [])
            self._cert_missing = not self._peer_certificates
            if self._cert_missing or not self._ensure_authed():
                self._close_unauthorized(AUTH_REASON)
                return
            if self._alpn != DOQ_ALPN:
                for http_event in self._h3.handle_event(event):
                    self._handle_h3_event(http_event)
            return
        if isinstance(event, StreamDataReceived):
            if not self._ensure_authed():
                return
            if self._alpn == DOQ_ALPN:
                self._handle_doq_stream(event)
                return
            self._route_stream_data(event)
            return
        if isinstance(event, StreamReset):
            self._pending.pop(event.stream_id, None)
            self._custom_pending.pop(event.stream_id, None)
            self._control_buffers.pop(event.stream_id, None)
            self._doq_buffers.pop(event.stream_id, None)
            self._control_streams.discard(event.stream_id)
            tunnel = self._tunnels.pop(event.stream_id, None)
            if tunnel is not None:
                tunnel.close()
            elif self._alpn != DOQ_ALPN:
                for http_event in self._h3.handle_event(event):
                    self._handle_h3_event(http_event)
            return
        if isinstance(event, StopSendingReceived):
            tunnel = self._tunnels.pop(event.stream_id, None)
            if tunnel is not None:
                tunnel.close()
            return
        if isinstance(event, ConnectionTerminated):
            for tunnel in list(self._tunnels.values()):
                tunnel.close()
            self._tunnels.clear()
            self._pending.clear()
            self._custom_pending.clear()
            self._control_buffers.clear()
            self._doq_buffers.clear()
            self._control_streams.clear()
            return
        if self._alpn != DOQ_ALPN:
            for http_event in self._h3.handle_event(event):
                self._handle_h3_event(http_event)

    def _handle_doq_stream(self, event):
        buffer = self._doq_buffers.setdefault(event.stream_id, bytearray())
        buffer += event.data
        if len(buffer) >= 2:
            size = int.from_bytes(buffer[:2], "big")
            if len(buffer) >= 2 + size:
                wire = bytes(buffer[2:2 + size])
                self._doq_buffers.pop(event.stream_id, None)
                self._loop.create_task(self._serve_doq_query(event.stream_id, wire))

    async def _serve_doq_query(self, stream_id, wire):
        qname, qtype, _ = parse_dns_question(wire)
        addresses = []
        try:
            family = 0
            infos = await asyncio.get_running_loop().getaddrinfo(qname or SERVER_NAME, None, family=family)
            addresses = sorted({info[4][0] for info in infos}, key=lambda value: (":" in value, value))
        except Exception:
            addresses = ["127.0.0.1"] if qname in ("localhost", "127.0.0.1", EMPTY_STR) else []
        response_wire = build_dns_response(wire, addresses, qtype)
        framed = len(response_wire).to_bytes(2, "big") + response_wire
        try:
            self.quic_connection.send_stream_data(stream_id, framed, end_stream=True)
            self.transmit()
        except Exception:
            pass

    def _route_stream_data(self, event):
        stream_id = event.stream_id
        if stream_id in self._tunnels:
            self._tunnels[stream_id].feed(event.data, event.end_stream)
            return
        if stream_id in self._control_streams:
            self._handle_control_stream(stream_id, event.data, event.end_stream)
            return
        if stream_id in self._custom_pending:
            buffer = self._custom_pending[stream_id]
            buffer += event.data
            if len(buffer) >= 1:
                del self._custom_pending[stream_id]
                self._open_custom_stream(stream_id, bytes(buffer), event.end_stream)
            elif event.end_stream:
                del self._custom_pending[stream_id]
                self._send_masquerade_stream(stream_id)
            return
        if stream_id in self._pending:
            buffer = self._pending[stream_id]
            buffer += event.data
            if len(buffer) >= len(MAGIC):
                self._decide_stream(stream_id, event.end_stream)
            elif event.end_stream:
                del self._pending[stream_id]
                self._replay_h3(stream_id, bytes(buffer), True)
            return
        if stream_id % 4 == 2:
            for http_event in self._h3.handle_event(event):
                self._handle_h3_event(http_event)
            return
        if stream_id % 4 != 0:
            return
        if len(event.data) >= len(MAGIC):
            self._pending[stream_id] = bytearray(event.data)
            self._decide_stream(stream_id, event.end_stream)
        elif event.end_stream:
            self._replay_h3(stream_id, event.data, True)
        else:
            self._pending[stream_id] = bytearray(event.data)

    def _send_masquerade_stream(self, stream_id):
        try:
            self.quic_connection.send_stream_data(stream_id, MASQUERADE_RAW_HTTP, end_stream=True)
            self.transmit()
        except Exception:
            pass

    def _send_masquerade_h3(self, stream_id):
        try:
            self._send_h3_response(stream_id, 200, MASQUERADE_HEADERS, MASQUERADE_BODY)
        except Exception:
            pass

    def _decide_stream(self, stream_id, end_stream):
        buffer = self._pending.pop(stream_id)
        if bytes(buffer[:len(MAGIC)]) == MAGIC:
            rest = bytes(buffer[len(MAGIC):])
            if rest:
                self._open_custom_stream(stream_id, rest, end_stream)
            elif end_stream:
                self._send_masquerade_stream(stream_id)
            else:
                self._custom_pending[stream_id] = bytearray()
        else:
            self._replay_h3(stream_id, bytes(buffer), end_stream)

    def _replay_h3(self, stream_id, data, end_stream):
        replay = StreamDataReceived(stream_id=stream_id, data=data, end_stream=end_stream)
        for http_event in self._h3.handle_event(replay):
            self._handle_h3_event(http_event)

    def _open_custom_stream(self, stream_id, data, end_stream):
        stream_type = data[0]
        payload = data[1:]
        if stream_type == STREAM_CONTROL:
            self._control_streams.add(stream_id)
            self._handle_control_stream(stream_id, payload, end_stream)
        elif stream_type == STREAM_TCP:
            if not self._ensure_authed():
                return
            tunnel = TcpTunnel(self, stream_id)
            self._tunnels[stream_id] = tunnel
            tunnel.feed(payload, end_stream)
        else:
            self._send_masquerade_stream(stream_id)

    def _handle_control_stream(self, stream_id, payload, end_stream):
        buffer = self._control_buffers.setdefault(stream_id, bytearray())
        buffer += payload
        if bytes(buffer).startswith(CLIENT_POST_HANDSHAKE):
            self._control_buffers.pop(stream_id, None)
            if not self._ensure_authed():
                return
            reply = MAGIC + bytes([STREAM_CONTROL]) + AEAD_KEY + AEAD_NONCE_PREFIX
            try:
                self.quic_connection.send_stream_data(stream_id, reply, end_stream=True)
                self.transmit()
            except Exception:
                pass
            return
        if CLIENT_POST_HANDSHAKE.startswith(bytes(buffer)) and not end_stream:
            return
        self._control_buffers.pop(stream_id, None)
        self._send_masquerade_stream(stream_id)

    def _handle_h3_event(self, http_event):
        if isinstance(http_event, HeadersReceived):
            if http_event.is_trailers:
                return
            header_map = {}
            for key, value in http_event.headers:
                header_map[key.decode("iso-8859-1").lower()] = value.decode("iso-8859-1")
            state = {"headers": http_event.headers, "body": bytearray(), "task": None}
            if header_map.get(":method") == "CONNECT":
                state["connect_buffer"] = bytearray()
                self._h3_requests[http_event.stream_id] = state
                self._start_h3_request(http_event.stream_id)
            else:
                self._h3_requests[http_event.stream_id] = state
                if http_event.stream_ended:
                    self._start_h3_request(http_event.stream_id)
        elif isinstance(http_event, DataReceived):
            state = self._h3_requests.get(http_event.stream_id)
            if state is not None:
                if "connect_writer" in state:
                    state["connect_writer"].write(http_event.data)
                elif "connect_buffer" in state:
                    state["connect_buffer"] += http_event.data
                else:
                    state["body"] += http_event.data
                    if http_event.stream_ended:
                        self._start_h3_request(http_event.stream_id)
        elif isinstance(http_event, ResetReceived):
            self._h3_requests.pop(http_event.stream_id, None)

    def _start_h3_request(self, stream_id):
        state = self._h3_requests.get(stream_id)
        if state is None or state["task"] is not None:
            return
        if not self._ensure_authed():
            self._h3_requests.pop(stream_id, None)
            return
        state["task"] = self._loop.create_task(self._serve_h3_request(stream_id, state["headers"], bytes(state["body"])))

    def _send_h3_response(self, stream_id, status, headers, body):
        h3_headers = [(b":status", str(status).encode())]
        for key, value in headers:
            h3_headers.append((key.lower().encode("iso-8859-1"), value.encode("iso-8859-1")))
        self._h3.send_headers(stream_id, h3_headers, end_stream=not body)
        if body:
            self._h3.send_data(stream_id, body, end_stream=True)
        self.transmit()

    async def _serve_h3_request(self, stream_id, headers, body):
        try:
            header_map = {}
            for key, value in headers:
                header_map[key.decode("iso-8859-1").lower()] = value.decode("iso-8859-1")
            method = header_map.get(":method", "GET")
            authority = header_map.get(":authority", EMPTY_STR)
            path = header_map.get(":path", "/")
            scheme = header_map.get(":scheme", "https")
            if path.endswith(".pac") or path.endswith("wpad.dat"):
                self._send_h3_response(stream_id, 200, [("content-type", "application/x-ns-proxy-autoconfig")], PAC_BODY)
                return
            if method == "CONNECT":
                await self._serve_connect(stream_id, authority)
                return
            host, port = split_authority(authority, 443 if scheme == "https" else 80)
            if path == "/masquerade":
                self._send_masquerade_h3(stream_id)
                return
            if not host or (port == HTTP11_PORT and host in ("127.0.0.1", "localhost", "::1")) or host.endswith(".e2b.app"):
                self._send_h3_response(stream_id, 200, [("content-type", "application/x-ns-proxy-autoconfig")], PAC_BODY)
                return
            addresses = await DOQ.resolve(host)
            if not addresses:
                self._send_masquerade_h3(stream_id)
                return
            if scheme == "https" and port == 443 and CurlAsyncSession is not None and host not in ("127.0.0.1", "localhost", "::1"):
                try:
                    req_headers = {}
                    for key, value in headers:
                        lowered = key.decode("iso-8859-1").lower()
                        if lowered.startswith(":") or lowered in HOP_BY_HOP:
                            continue
                        req_headers[key.decode("iso-8859-1")] = value.decode("iso-8859-1")
                    target_url = scheme + "://" + authority + path
                    c_status, c_headers, c_body = await CHROME_H3_CLIENT.request(
                        method,
                        target_url,
                        req_headers,
                        body,
                        resolved_ip=addresses[0],
                        host=host,
                        port=port,
                    )
                    self._send_h3_response(stream_id, c_status, c_headers, c_body)
                    return
                except Exception:
                    pass
            reader, writer = await asyncio.open_connection(addresses[0], port)
            try:
                request_lines = [method + " " + path + " HTTP/1.1", "Host: " + authority]
                for key, value in headers:
                    lowered = key.decode("iso-8859-1").lower()
                    if lowered.startswith(":") or lowered in HOP_BY_HOP:
                        continue
                    request_lines.append(key.decode("iso-8859-1") + ": " + value.decode("iso-8859-1"))
                request_lines.append("Connection: close")
                request_lines.append(EMPTY_STR)
                request_lines.append(EMPTY_STR)
                writer.write(CRLF.join(request_lines).encode("iso-8859-1") + body)
                await writer.drain()
                buffered = BufferedReader(reader)
                head = await buffered.read_until(HEADER_END)
                if not head:
                    self._send_masquerade_h3(stream_id)
                    return
                first, resp_headers = parse_http11_head(head)
                status = 502
                parts = first.split(" ")
                if len(parts) >= 2:
                    try:
                        status = int(parts[1])
                    except ValueError:
                        status = 502
                h3_headers = [(b":status", str(status).encode())]
                for key, value in resp_headers:
                    lowered_key = key.lower()
                    if lowered_key in HOP_BY_HOP or lowered_key == "content-length":
                        continue
                    h3_headers.append((lowered_key.encode("iso-8859-1"), value.encode("iso-8859-1")))
                self._h3.send_headers(stream_id, h3_headers, end_stream=False)
                self.transmit()
                await self._relay_upstream_body(buffered, resp_headers, stream_id)
            finally:
                try:
                    writer.close()
                except Exception:
                    pass
        except Exception:
            self._send_masquerade_h3(stream_id)
        finally:
            self._h3_requests.pop(stream_id, None)

    async def _relay_upstream_body(self, buffered, resp_headers, stream_id):
        encoding = (header_value(resp_headers, "transfer-encoding") or EMPTY_STR).lower()
        length = header_value(resp_headers, "content-length")
        if "chunked" in encoding:
            while True:
                line = await buffered.read_until(CRLF_BYTES)
                if not line:
                    break
                size_text = line.split(b";")[0].strip()
                try:
                    size = int(size_text, 16)
                except ValueError:
                    break
                if size == 0:
                    await buffered.read_until(CRLF_BYTES)
                    break
                remaining = size
                while remaining > 0:
                    chunk = await buffered.read(min(remaining, 8192))
                    if not chunk:
                        break
                    self._h3.send_data(stream_id, chunk, end_stream=False)
                    self.transmit()
                    remaining -= len(chunk)
                await buffered.readexactly(2)
        elif length is not None:
            remaining = int(length)
            while remaining > 0:
                chunk = await buffered.read(min(remaining, 8192))
                if not chunk:
                    break
                self._h3.send_data(stream_id, chunk, end_stream=False)
                self.transmit()
                remaining -= len(chunk)
        else:
            while True:
                chunk = await buffered.read(8192)
                if not chunk:
                    break
                self._h3.send_data(stream_id, chunk, end_stream=False)
                self.transmit()
        self._h3.send_data(stream_id, EMPTY_BYTES, end_stream=True)
        self.transmit()

    async def _serve_connect(self, stream_id, authority):
        host, port = split_authority(authority, 443)
        try:
            addresses = await DOQ.resolve(host)
            if not addresses:
                raise ValueError("no address")
            reader, writer = await asyncio.open_connection(addresses[0], port)
        except Exception:
            self._send_h3_response(stream_id, 502, [("content-type", "text/plain")], b"Bad Gateway")
            return
        self._h3.send_headers(stream_id, [(b":status", b"200")], end_stream=False)
        self.transmit()
        state = self._h3_requests.get(stream_id)
        if state is not None:
            state["connect_writer"] = writer
            buffered = bytes(state.get("connect_buffer", bytearray()))
            if buffered:
                writer.write(buffered)
        try:
            while True:
                data = await reader.read(8192)
                if not data:
                    break
                self._h3.send_data(stream_id, data, end_stream=False)
                self.transmit()
        except Exception:
            pass
        try:
            self._h3.send_data(stream_id, EMPTY_BYTES, end_stream=True)
            self.transmit()
        except Exception:
            pass
        try:
            writer.close()
        except Exception:
            pass


async def handle_http11(reader, writer, gateway):
    buffered = BufferedReader(reader)
    try:
        head = await buffered.read_until(HEADER_END)
        if not head:
            return
        first, headers = parse_http11_head(head)
        parts = first.split(" ")
        if len(parts) < 2:
            return
        method = parts[0]
        target = parts[1]
        if method == "CONNECT":
            host, port = split_authority(target, 443)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            leftover = bytes(buffered._buffer)
            buffered._buffer.clear()
            await gateway.open_tcp_tunnel(host, port, reader, writer, leftover)
            return
        body = EMPTY_BYTES
        length = header_value(headers, "content-length")
        if length is not None:
            body = await buffered.readexactly(int(length))
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urlparse(target)
            authority = parsed.netloc
            path = parsed.path or "/"
            if parsed.query:
                path = path + "?" + parsed.query
        else:
            authority = header_value(headers, "host") or EMPTY_STR
            path = target
            if path == "/":
                path = "/proxy.pac"
        try:
            status, resp_headers, resp_body = await gateway.request(method, authority, path, headers, body)
        except Exception:
            status, resp_headers, resp_body = 502, [], b"Bad Gateway"
        try:
            phrase = HTTPStatus(status).phrase
        except ValueError:
            phrase = "Status"
        lines = ["HTTP/1.1 " + str(status) + " " + phrase]
        for key, value in resp_headers:
            text_key = key.decode("iso-8859-1")
            lowered = text_key.lower()
            if text_key.startswith(":") or lowered in HOP_BY_HOP or lowered == "content-length":
                continue
            lines.append(text_key + ": " + value.decode("iso-8859-1"))
        lines.append("Content-Length: " + str(len(resp_body)))
        lines.append("Connection: close")
        lines.append(EMPTY_STR)
        lines.append(EMPTY_STR)
        writer.write(CRLF.join(lines).encode("iso-8859-1") + resp_body)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def verify_unauthorized_post_handshake(ca_pem):
    no_cert_cfg = client_configuration(ca_pem)
    async with connect(LOCAL_TARGET, QUIC_PORT, configuration=no_cert_cfg, create_protocol=H3ClientProtocol) as proto:
        state_ok = proto.quic_connection.tls.state == quic_tls.State.CLIENT_POST_HANDSHAKE
        try:
            await proto.request("GET", SERVER_NAME, "/proxy.pac", [], EMPTY_BYTES)
        except ConnectionError as exc:
            return state_ok and AUTH_REASON in str(exc)
        return False


async def main():
    ca_pem, server_cert, server_key, client_cert, client_key = ensure_certificates()
    DOQ.configure(ca_pem, client_cert, client_key)
    configuration = server_configuration(server_cert, server_key, ca_pem)
    await serve(QUIC_HOST, QUIC_PORT, configuration=configuration, create_protocol=UnifiedProtocol)
    gateway = H3GatewayClient(client_configuration(ca_pem, client_cert, client_key))

    async def http11_entry(reader, writer):
        await handle_http11(reader, writer, gateway)

    await asyncio.start_server(http11_entry, HTTP11_HOST, HTTP11_PORT)
    await verify_unauthorized_post_handshake(ca_pem)
    print("h3proxy quic udp " + str(QUIC_PORT) + " http11 tcp " + str(HTTP11_PORT) + " h3 " + str(getattr(h3_lib, "__version__", "ok")), flush=True)
    await asyncio.Future()


def run_async(coro):
    if uvloop is not None:
        return uvloop.run(coro)
    return asyncio.run(coro)


if __name__ == "__main__":
    run_async(main())
