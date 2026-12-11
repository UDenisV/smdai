"""Выпуск сертификатов TLS и рукопожатие с проверкой цепочки доверия."""

import socket
import ssl
import threading

import pytest
from cryptography import x509

from smdai.tls import DEFAULT_HOSTS, generate


@pytest.fixture
def certs(tmp_path):
    assert generate(tmp_path, ["smdai.corp.local", *DEFAULT_HOSTS])
    return tmp_path


def test_certificate_contents(certs):
    ca = x509.load_pem_x509_certificate((certs / "ca.crt").read_bytes())
    cert = x509.load_pem_x509_certificate((certs / "server.crt").read_bytes())
    cert.verify_directly_issued_by(ca)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert {"smdai.corp.local", "app", "db", "nginx", "localhost"} <= set(san.get_values_for_type(x509.DNSName))
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert (certs / "db.key").read_bytes() == (certs / "server.key").read_bytes()


def test_generation_is_idempotent(certs):
    before = (certs / "server.crt").read_bytes()
    assert not generate(certs, DEFAULT_HOSTS)
    assert (certs / "server.crt").read_bytes() == before
    assert generate(certs, DEFAULT_HOSTS, force=True)
    assert (certs / "server.crt").read_bytes() != before


@pytest.mark.parametrize("hostname", ["app", "db", "localhost"])
def test_tls_handshake_with_verification(certs, hostname):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(certs / "server.crt", certs / "server.key")
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        with server_ctx.wrap_socket(conn, server_side=True) as s:
            s.sendall(b"ok")

    threading.Thread(target=serve, daemon=True).start()
    client_ctx = ssl.create_default_context(cafile=certs / "ca.crt")
    with socket.create_connection(("127.0.0.1", port)) as raw, client_ctx.wrap_socket(raw, server_hostname=hostname) as s:
        assert s.version() in ("TLSv1.2", "TLSv1.3")
        assert s.recv(2) == b"ok"
    listener.close()


def test_untrusted_name_rejected(certs):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certs / "server.crt", certs / "server.key")
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        try:
            server_ctx.wrap_socket(conn, server_side=True).close()
        except ssl.SSLError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    client_ctx = ssl.create_default_context(cafile=certs / "ca.crt")
    with socket.create_connection(("127.0.0.1", port)) as raw, pytest.raises(ssl.SSLCertVerificationError):
        client_ctx.wrap_socket(raw, server_hostname="evil.example")
    listener.close()
