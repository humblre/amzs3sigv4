"""Signer tests against the documented AWS SigV4 examples.

Expected values are from:
https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html
"""
from datetime import datetime, timezone

import pytest

from amzs3sigv4 import AmzSigV4Request, AwsSigV4Signer

ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
HOST = "examplebucket.s3.amazonaws.com"
WHEN = datetime(2013, 5, 24, tzinfo=timezone.utc)


def signer(**overrides):
    params = dict(region="us-east-1", access_key=ACCESS_KEY,
                  secret_access_key=SECRET_KEY, host=HOST, timestamp=WHEN)
    params.update(overrides)
    return AwsSigV4Signer(**params)


# AWS documented examples

def test_get_object_signature():
    s = signer(method="GET", uri="/test.txt", headers={"Range": "bytes=0-9"})
    assert s.signature == \
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"


def test_get_object_canonical_request():
    s = signer(method="GET", uri="/test.txt", headers={"Range": "bytes=0-9"})
    assert s.canonical_request == (
        "GET\n"
        "/test.txt\n"
        "\n"
        "host:examplebucket.s3.amazonaws.com\n"
        "range:bytes=0-9\n"
        "x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        "x-amz-date:20130524T000000Z\n"
        "\n"
        "host;range;x-amz-content-sha256;x-amz-date\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_get_object_authorization_header():
    s = signer(method="GET", uri="/test.txt", headers={"Range": "bytes=0-9"})
    assert s.authorization == (
        "AWS4-HMAC-SHA256 "
        "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )


def test_put_object_signature():
    s = signer(method="PUT", uri="/test$file.text",
               headers={"Date": "Fri, 24 May 2013 00:00:00 GMT",
                        "x-amz-storage-class": "REDUCED_REDUNDANCY"},
               body=b"Welcome to Amazon S3.")
    assert s.signature == \
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"


def test_list_objects_signature():
    s = signer(method="GET", uri="/", query_string="max-keys=2&prefix=J")
    assert s.signature == \
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"


# Canonicalization details

def test_query_string_is_sorted_and_encoded():
    s = signer(method="GET", uri="/", query_string="b=2&a=1&c=hello world")
    assert s.canonical_query_string == "a=1&b=2&c=hello%20world"


def test_query_param_without_value():
    s = signer(method="GET", uri="/", query_string="acl")
    assert s.canonical_query_string == "acl="


def test_path_is_percent_encoded():
    s = signer(method="GET", uri="/my folder/a+b.txt")
    assert s.canonical_uri == "/my%20folder/a%2Bb.txt"


def test_header_value_is_trimmed():
    s = signer(method="GET", uri="/", headers={"X-Amz-Meta": "  a   b  "})
    assert "x-amz-meta:a b\n" in s.canonical_headers


def test_streaming_payload_hash():
    s = signer(method="PUT", uri="/big", is_streaming=True)
    assert s.payload_hash == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"


def test_streaming_payload_hash_with_trailer():
    s = signer(method="PUT", uri="/big", is_streaming=True, has_trailer=True)
    assert s.payload_hash == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"


def test_missing_host_raises():
    with pytest.raises(ValueError):
        AwsSigV4Signer(method="GET", uri="/", region="us-east-1",
                       access_key=ACCESS_KEY, secret_access_key=SECRET_KEY,
                       timestamp=WHEN)


# Request assembly

def test_request_line_carries_the_signed_path():
    req = AmzSigV4Request(
        "PUT", f"https://{HOST}/test$file.text", region="us-east-1",
        access_key=ACCESS_KEY, secret_access_key=SECRET_KEY,
        headers={"Date": "Fri, 24 May 2013 00:00:00 GMT",
                 "x-amz-storage-class": "REDUCED_REDUNDANCY"},
        body=b"Welcome to Amazon S3.", timestamp=WHEN)
    request_line = req._build_request().split(b"\r\n", 1)[0]
    assert request_line == b"PUT /test%24file.text HTTP/1.1"
