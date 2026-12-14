---
source_id: aws-s3-versioning
title: Retaining multiple versions of objects with S3 Versioning
url: https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html
accessed_date: 2026-12-14
resource_types:
  - AWS::S3::Bucket
categories:
  - s3_versioning
---

Amazon S3 Versioning retains multiple variants of an object within the same bucket so teams can preserve, retrieve, and restore prior object versions after accidental deletion, overwrites, or application errors. Versioning is disabled by default on new buckets and must be explicitly enabled at the bucket level. When enabled, deleting an object inserts a delete marker rather than permanently removing data, and overwriting an object creates a new version with a unique version ID. Once enabled, a bucket cannot return to an unversioned state, though versioning can later be suspended.
