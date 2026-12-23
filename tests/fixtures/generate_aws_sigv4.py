#!/usr/bin/env python3
"""Regenerates aws_sigv4.json with botocore (pip install botocore).

Uses AWS's documented example keys and a fixed time. `url` is what an agent
might send, `sent` what the broker must sign and send for it.
"""

import datetime
import json
from pathlib import Path

import botocore
import botocore.auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

NOW = datetime.datetime(2026, 1, 2, 3, 4, 5)
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SESSION_TOKEN = "IQoJb3JpZ2luX2VjEXAMPLE//token+with/special=="

CASES = [
    {
        "name": "GET with a query",
        "method": "GET",
        "url": "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions?Marker=b&MaxItems=5&FunctionVersion=ALL",
        "sent": "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions?FunctionVersion=ALL&Marker=b&MaxItems=5",
        "service": "lambda",
    },
    {
        "name": "query value with a space and a plus",
        "method": "GET",
        "url": "https://s3.eu-west-1.amazonaws.com/my-bucket?prefix=a%20b%2Bc&list-type=2&delimiter=%2F&start-after=x+y",
        "sent": "https://s3.eu-west-1.amazonaws.com/my-bucket?delimiter=%2F&list-type=2&prefix=a%20b%2Bc&start-after=x%20y",
        "service": "s3",
        "region": "eu-west-1",
    },
    {
        "name": "query in byte order, not locale order",
        "method": "GET",
        "url": "https://lambda.us-east-1.amazonaws.com/2025-09-09/microvms?b=1&B=2&a=3&_=4",
        "sent": "https://lambda.us-east-1.amazonaws.com/2025-09-09/microvms?B=2&_=4&a=3&b=1",
        "service": "lambda",
    },
    {
        "name": "JSON body with x-amz-target",
        "method": "POST",
        "url": "https://logs.us-east-1.amazonaws.com/",
        "headers": {
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "Logs_20140328.FilterLogEvents",
        },
        "body": '{"logGroupName":"/aws/lambda/my-fn","limit":5}',
        "service": "logs",
    },
    {
        "name": "form body",
        "method": "POST",
        "url": "https://sts.us-east-1.amazonaws.com/",
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": "Action=GetCallerIdentity&Version=2011-06-15",
        "service": "sts",
    },
    {
        "name": "S3 key with spaces and non-ASCII characters",
        "method": "PUT",
        "url": "https://s3.us-east-1.amazonaws.com/my-bucket/folder/caf\u00e9 (1)+\u65e5\u672c.txt",
        "sent": "https://s3.us-east-1.amazonaws.com/my-bucket/folder/caf%C3%A9%20%281%29%2B%E6%97%A5%E6%9C%AC.txt",
        "headers": {
            "content-type": "application/octet-stream",
            "content-md5": "XrY7u+Ae7tCTyyK7j1rNww==",
        },
        "body": "hello world",
        "service": "s3",
    },
    {
        "name": "session token",
        "method": "GET",
        "url": "https://lambda.us-east-1.amazonaws.com/2025-09-09/microvm-images",
        "service": "lambda",
        "token": True,
    },
    {
        "name": "S3 with a session token and a range",
        "method": "GET",
        "url": "https://s3.us-east-1.amazonaws.com/my-bucket/a/b.bin",
        "headers": {"range": "bytes=0-99"},
        "service": "s3",
        "token": True,
    },
    {
        "name": "path that is escaped twice when signing",
        "method": "GET",
        "url": "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:my-fn/configuration",
        "sent": "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A123456789012%3Afunction%3Amy-fn/configuration",
        "service": "lambda",
    },
    {
        "name": "global IAM signed for us-east-1",
        "method": "POST",
        "url": "https://iam.amazonaws.com/",
        "headers": {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
        "body": "Action=GetRole&RoleName=a%20b&Version=2010-05-08",
        "service": "iam",
    },
]

botocore.auth.get_current_datetime = lambda *a, **k: NOW

vectors = []
for case in CASES:
    region = case.get("region", "us-east-1")
    sent = case.get("sent", case["url"])
    body = case.get("body")
    request = AWSRequest(
        method=case["method"],
        url=sent,
        headers=dict(case.get("headers", {})),
        data=body.encode() if body else b"",
    )
    request.context["payload_signing_enabled"] = True
    token = SESSION_TOKEN if case.get("token") else None
    signer = (
        botocore.auth.S3SigV4Auth
        if case["service"] == "s3"
        else botocore.auth.SigV4Auth
    )
    signer(Credentials(ACCESS_KEY, SECRET_KEY, token), case["service"], region).add_auth(
        request
    )
    assert request.headers["X-Amz-Date"] == NOW.strftime("%Y%m%dT%H%M%SZ")
    vectors.append(
        {
            "name": case["name"],
            "method": case["method"],
            "url": case["url"],
            "sent": sent,
            "headers": case.get("headers", {}),
            "body": body,
            "service": case["service"],
            "region": region,
            "sessionToken": token,
            "expected": {k.lower(): v for k, v in request.headers.items()},
        }
    )

out = Path(__file__).with_name("aws_sigv4.json")
out.write_text(
    json.dumps(
        {
            "botocore": botocore.__version__,
            "now": NOW.isoformat() + "Z",
            "accessKeyId": ACCESS_KEY,
            "secretAccessKey": SECRET_KEY,
            "vectors": vectors,
        },
        indent=2,
        ensure_ascii=False,
    )
    + "\n"
)
