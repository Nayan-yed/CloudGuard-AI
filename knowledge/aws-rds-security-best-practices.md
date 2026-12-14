---
source_id: aws-rds-security-best-practices
title: Security best practices for Amazon RDS
url: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_BestPractices.Security.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
categories:
  - rds_public_access
  - hardcoded_secret
  - secret_management
---

AWS recommends controlling access to Amazon RDS administrative operations (creating, modifying, deleting, backing up, or restoring DB instances and security groups) with individual IAM identities rather than AWS root credentials, granting each principal only the minimum required permissions and rotating credentials regularly. For database credentials, AWS recommends storing master user passwords in AWS Secrets Manager with automatic rotation enabled and retrieving them programmatically rather than managing static passwords. AWS Security Hub CSPM can also be used to evaluate RDS resource configurations against security best practices.
