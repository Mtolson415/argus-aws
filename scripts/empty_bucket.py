#!/usr/bin/env python3
"""Empty a versioned, Object-Locked S3 bucket so terraform destroy can remove it.

Uses BypassGovernanceRetention (the lab bucket uses GOVERNANCE-mode Object Lock).
Requires s3:BypassGovernanceRetention permission on the bucket.
"""
from __future__ import annotations

import sys

import boto3


def empty_bucket(bucket: str, region: str) -> int:
    s3 = boto3.client("s3", region_name=region)
    paginator = s3.get_paginator("list_object_versions")
    deleted = 0
    for page in paginator.paginate(Bucket=bucket):
        objects = [
            {"Key": item["Key"], "VersionId": item["VersionId"]}
            for item in page.get("Versions", [])
        ]
        objects += [
            {"Key": item["Key"], "VersionId": item["VersionId"]}
            for item in page.get("DeleteMarkers", [])
        ]
        if not objects:
            continue
        response = s3.delete_objects(
            Bucket=bucket,
            Delete={"Objects": objects, "Quiet": True},
            BypassGovernanceRetention=True,
        )
        for error in response.get("Errors", []):
            print(f"delete error: {error}", file=sys.stderr)
        deleted += len(objects)
    print(f"emptied {bucket}: {deleted} object versions removed")
    return deleted


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: empty_bucket.py <bucket> [region]", file=sys.stderr)
        return 2
    bucket = sys.argv[1]
    region = sys.argv[2] if len(sys.argv) > 2 else "us-east-1"
    empty_bucket(bucket, region)
    return 0


if __name__ == "__main__":
    sys.exit(main())
