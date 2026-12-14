---
source_id: aws-ebs-encryption
title: Amazon EBS encryption
url: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
accessed_date: 2026-12-14
resource_types:
  - AWS::EC2::Volume
categories:
  - ebs_encryption
---

Amazon EBS encryption protects both data at rest on EBS volumes and snapshots and data in transit between EC2 instances and their attached EBS storage, without requiring custom key management infrastructure. Encryption uses AWS KMS symmetric keys (either the default account KMS key or a specified KMS key) and is supported across all EC2 instance types. Encryption can be enabled per volume at creation time or turned on by default for the account and Region. Snapshots created from an encrypted volume and volumes restored from those snapshots inherit encryption automatically, and encryption cannot be removed from an encrypted volume.
