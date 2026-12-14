---
source_id: aws-rds-encryption
title: Encrypting Amazon RDS resources
url: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
categories:
  - rds_encryption
---

Amazon RDS encryption protects data at rest using AES-256 on the database host, covering underlying DB instance storage, logs, automated backups, read replicas, and snapshots. Encryption is backed by AWS KMS using either the AWS managed key for RDS or a customer managed KMS key (which supports custom key policies and CloudTrail auditing). After encryption is enabled, RDS handles authentication and decryption transparently with minimal performance overhead and no changes required in database client applications.
