---
source_id: aws-s3-server-access-logging
title: Logging requests with server access logging
url: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html
accessed_date: 2026-12-14
resource_types:
  - AWS::S3::Bucket
categories:
  - s3_logging
---

Amazon S3 server access logging records detailed request logs for a bucket to support security posture analysis and operational auditing. S3 periodically consolidates access log records and delivers them on a best-effort basis either to an Amazon S3 general purpose bucket in the same AWS Region and account (with no delivery charge beyond storage) or to Amazon CloudWatch Logs (structured logs that can be queried with CloudWatch Logs Insights and encrypted with AWS KMS). Because delivery is best-effort, server access logs are intended to show the nature of bucket traffic rather than guarantee a complete accounting of every request.
