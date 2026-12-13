---
source_id: aws-s3-block-public-access
title: Blocking public access to your Amazon S3 storage
url: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
accessed_date: 2026-12-14
resource_types:
  - AWS::S3::Bucket
categories:
  - s3_public_access
---

Amazon S3 Block Public Access provides four independent controls (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`) that can be enabled at the bucket, access point, account, or AWS Organizations level. Although new buckets do not allow public access by default, bucket policies, ACLs, or access point policies can later grant public exposure. S3 Block Public Access overrides those permissions and rejects requests that violate an enabled block setting, applying the most restrictive combination across organization, account, access point, and bucket levels. AWS recommends turning on all four Block Public Access settings to prevent unintended public access to buckets and objects.
