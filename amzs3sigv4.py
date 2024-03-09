"""AWS Signature Version 4 signing for Amazon S3, from scratch.

SigV4 (the Authorization-header variant) on top of raw sockets and a small
HTTP/1.1 client. Standard library only, no requests or boto3.
A learning project; use boto3 for real work.

AWS reference:
https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import quote, urlparse
import hmac
import socket
import ssl

__all__ = ['SimpleTCPClient', 'SimpleRESTClient', 'AwsSigV4Signer',
           'AmzSigV4Request']


class SimpleTCPClient:
    """Minimal blocking TCP client with optional TLS.

    Sends a payload and reads until the peer closes the connection, so
    callers should set "Connection: close".
    """

    def __init__(self, host: str, port: int, *, use_ssl: bool = False,
                 timeout: float = 10.0):
        self._host = host
        self._port = port
        self._timeout = timeout
        self._use_ssl = use_ssl or port == 443

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self._host, self._port),
                                        timeout=self._timeout)
        if self._use_ssl:
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=self._host)
        return sock

    def _send(self, payload: bytes) -> bytes:
        sock = self._connect()
        try:
            sock.sendall(payload)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            return b''.join(chunks)
        finally:
            sock.close()

    def __call__(self, payload: bytes) -> bytes:
        return self._send(payload)


class SimpleRESTClient(SimpleTCPClient):
    """Minimal HTTP/1.1 client built on SimpleTCPClient."""

    def __init__(self, method: str, url: str, headers: dict | None = None,
                 body: bytes = b''):
        parsed = urlparse(url)
        if not parsed.hostname:
            raise ValueError(f'URL has no host: {url!r}')

        if parsed.port is not None:
            port = parsed.port
        elif parsed.scheme in ('http', ''):
            port = 80
        elif parsed.scheme == 'https':
            port = 443
        else:
            raise ValueError(f'Unrecognized scheme: {parsed.scheme!r}')

        self._method = method.upper()
        self._path = parsed.path or '/'
        self._query = parsed.query
        self._headers = headers or {}
        self._body = bytes(body)

        super().__init__(parsed.hostname, port,
                         use_ssl=parsed.scheme == 'https')

    @property
    def headers(self) -> dict:
        return {name.lower(): value for name, value in self._headers.items()}

    @property
    def query_string(self) -> str:
        return self._query

    def __call__(self) -> bytes:
        return self._send(self._build_request())

    def _request_target(self) -> str:
        return f'{self._path}?{self._query}' if self._query else self._path

    def _build_request(self) -> bytes:
        lines = [f'{self._method} {self._request_target()} HTTP/1.1']

        headers = dict(self.headers)
        headers.setdefault('connection', 'close')
        if self._body:
            headers.setdefault('content-length', str(len(self._body)))
        lines += [f'{name}: {value}' for name, value in headers.items()]

        head = '\r\n'.join(lines) + '\r\n\r\n'
        return head.encode('utf-8') + self._body


class AwsSigV4Signer:
    """Builds the SigV4 Authorization header for an S3 request.

    Does no I/O. Pass a fixed timestamp to get reproducible output.
    """

    SERVICE = 's3'
    ALGORITHM = 'AWS4-HMAC-SHA256'

    def __init__(self, *, method: str, uri: str, region: str, access_key: str,
                 secret_access_key: str, host: str | None = None,
                 headers: dict | None = None, query_string: str = '',
                 body: bytes = b'', algorithm: str = ALGORITHM,
                 is_streaming: bool = False, has_trailer: bool = False,
                 timestamp: datetime | None = None):
        self._method = method.upper()
        self._uri = uri
        self._region = region
        self._access_key = access_key
        self._secret_access_key = secret_access_key
        self._host = host
        self._algorithm = algorithm
        self._is_streaming = is_streaming
        self._has_trailer = has_trailer
        self._body = bytes(body)
        self._timestamp = timestamp or datetime.now(timezone.utc)

        self._canonical_query_string = self._canonicalize_query(query_string)
        self._headers = self._canonicalize_headers(headers or {})

    @staticmethod
    def _uri_encode(value: str, *, is_path: bool = False) -> str:
        # RFC 3986 percent-encoding. S3 paths are encoded once, keeping '/'.
        return quote(value, safe='/' if is_path else '')

    def _canonicalize_query(self, query_string: str) -> str:
        if not query_string:
            return ''
        pairs = []
        for item in query_string.split('&'):
            key, _, value = item.partition('=')
            pairs.append((self._uri_encode(key), self._uri_encode(value)))
        pairs.sort()
        return '&'.join(f'{key}={value}' for key, value in pairs)

    def _canonicalize_headers(self, headers: dict) -> dict:
        # Lowercase names; trim values and collapse inner spaces (Trimall).
        trimmed = {name.lower(): ' '.join(str(value).split())
                   for name, value in headers.items()}
        trimmed.setdefault('host', self._host)
        trimmed.setdefault('x-amz-date', self.amz_date)
        trimmed.setdefault('x-amz-content-sha256', self.payload_hash)
        if trimmed.get('host') is None:
            raise ValueError('host header is required but was not provided')
        return {name: trimmed[name] for name in sorted(trimmed)}

    @property
    def date(self) -> str:
        return self._timestamp.strftime('%Y%m%d')

    @property
    def amz_date(self) -> str:
        return self._timestamp.strftime('%Y%m%dT%H%M%SZ')

    @property
    def payload_hash(self) -> str:
        if self._is_streaming:
            suffix = '-TRAILER' if self._has_trailer else ''
            return f'STREAMING-{self._algorithm}-PAYLOAD{suffix}'
        return sha256(self._body).hexdigest()

    @property
    def canonical_uri(self) -> str:
        return self._uri_encode(self._uri, is_path=True)

    @property
    def canonical_query_string(self) -> str:
        return self._canonical_query_string

    @property
    def signed_headers(self) -> str:
        return ';'.join(self._headers)

    @property
    def canonical_headers(self) -> str:
        return ''.join(
            f'{name}:{value}\n' for name, value in self._headers.items())

    @property
    def canonical_request(self) -> str:
        return '\n'.join([
            self._method,
            self.canonical_uri,
            self.canonical_query_string,
            self.canonical_headers,  # each entry already ends with '\n'
            self.signed_headers,
            self.payload_hash,
        ])

    @property
    def credential_scope(self) -> str:
        return '/'.join(
            [self.date, self._region, self.SERVICE, 'aws4_request'])

    @property
    def string_to_sign(self) -> str:
        return '\n'.join([
            self._algorithm,
            self.amz_date,
            self.credential_scope,
            sha256(self.canonical_request.encode('utf-8')).hexdigest(),
        ])

    @staticmethod
    def _hmac(key: bytes, message: str) -> bytes:
        return hmac.new(key, message.encode('utf-8'), sha256).digest()

    @property
    def signing_key(self) -> bytes:
        key = self._hmac(f'AWS4{self._secret_access_key}'.encode('utf-8'),
                         self.date)
        key = self._hmac(key, self._region)
        key = self._hmac(key, self.SERVICE)
        return self._hmac(key, 'aws4_request')

    @property
    def signature(self) -> str:
        return hmac.new(self.signing_key,
                        self.string_to_sign.encode('utf-8'),
                        sha256).hexdigest()

    @property
    def authorization(self) -> str:
        return (f'{self._algorithm} '
                f'Credential={self._access_key}/{self.credential_scope}, '
                f'SignedHeaders={self.signed_headers}, '
                f'Signature={self.signature}')

    @property
    def headers(self) -> dict:
        """Signed headers (lowercased, sorted) to send with the request."""
        return dict(self._headers)


class AmzSigV4Request(SimpleRESTClient):
    """An HTTP/1.1 request to Amazon S3, signed with AWS SigV4.

    Calling the instance sends the request and returns the raw response.
    """

    def __init__(self, method: str, url: str, region: str, access_key: str,
                 secret_access_key: str, headers: dict | None = None,
                 body: bytes = b'', algorithm: str = AwsSigV4Signer.ALGORITHM,
                 is_streaming: bool = False, has_trailer: bool = False,
                 timestamp: datetime | None = None):
        super().__init__(method, url, headers, body)
        self._signer = AwsSigV4Signer(
            method=self._method,
            uri=self._path,
            region=region,
            access_key=access_key,
            secret_access_key=secret_access_key,
            host=self._host,
            headers=headers,
            query_string=self._query,
            body=self._body,
            algorithm=algorithm,
            is_streaming=is_streaming,
            has_trailer=has_trailer,
            timestamp=timestamp,
        )

    @property
    def signer(self) -> AwsSigV4Signer:
        return self._signer

    @property
    def headers(self) -> dict:
        headers = self._signer.headers
        headers['Authorization'] = self._signer.authorization
        return headers

    def _request_target(self) -> str:
        # The request line must carry the same path that was signed.
        target = self._signer.canonical_uri
        if self._signer.canonical_query_string:
            target += f'?{self._signer.canonical_query_string}'
        return target


def _demo() -> None:
    """Sign AWS's documented "GET Object" example (no network I/O)."""
    signer = AwsSigV4Signer(
        method='GET',
        uri='/test.txt',
        region='us-east-1',
        access_key='AKIAIOSFODNN7EXAMPLE',
        secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        host='examplebucket.s3.amazonaws.com',
        headers={'Range': 'bytes=0-9'},
        timestamp=datetime(2013, 5, 24, tzinfo=timezone.utc),
    )
    print('Canonical request')
    print('-----------------')
    print(signer.canonical_request)
    print()
    print('Authorization')
    print('-------------')
    print(signer.authorization)


if __name__ == '__main__':
    _demo()
