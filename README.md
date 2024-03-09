# amzs3sigv4

AWS Signature Version 4 request signing for Amazon S3. Standard library only:
raw sockets and a small HTTP/1.1 client, no `requests`, no `boto3`.
(Python 3.7+.)

A learning project to understand how SigV4 works: how the canonical request
is built, how the signing key is derived, and what the server verifies. The
tests pin the signer to the example signatures in the AWS docs.

Not for production use; use boto3 for that. Retries, credential discovery,
multipart upload, and most error handling are out of scope.

## Usage

Sign a request and print the headers:

```python
from amzs3sigv4 import AwsSigV4Signer

signer = AwsSigV4Signer(
    method="GET",
    uri="/test.txt",
    region="us-east-1",
    access_key="AKIA...",
    secret_access_key="...",
    host="my-bucket.s3.amazonaws.com",
    headers={"Range": "bytes=0-9"},
)
print(signer.authorization)
```

Send a real request (opens a socket):

```python
from amzs3sigv4 import AmzSigV4Request

request = AmzSigV4Request(
    "GET", "https://my-bucket.s3.amazonaws.com/test.txt",
    region="us-east-1", access_key="AKIA...", secret_access_key="...",
)
response = request()  # raw HTTP response bytes
```

`python amzs3sigv4.py` prints the canonical request and Authorization header
for the "GET Object" example in the AWS docs, without real credentials.

## How SigV4 works

1. **Canonical request** - method, encoded path, sorted query string, sorted
   headers, and a SHA-256 of the payload.
2. **String to sign** - algorithm, timestamp, credential scope, and a hash of
   the canonical request.
3. **Signing key** - HMAC-SHA256 chained over the secret key, date, region,
   service, and `aws4_request`.
4. **Signature** - HMAC-SHA256 of the string to sign with that key.

Details that matter: header values are trimmed, the S3 path is
percent-encoded exactly once, the query string is sorted, and the signed path
must be the path actually sent. This is why `AmzSigV4Request` puts the
encoded path on the request line.

## Tests

```
pip install pytest
pytest
```

Covers the GET / PUT / list-objects examples from the AWS docs, plus encoding
and trimming edge cases.

## Layout

- `amzs3sigv4.py` - socket client, HTTP client, and signer
- `tests/test_sigv4.py` - AWS example vectors and edge cases
