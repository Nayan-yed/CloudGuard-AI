---
source_id: aws-rds-iam-auth
title: IAM database authentication for MariaDB, MySQL, and PostgreSQL
url: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
categories:
  - rds_iam_auth
---

IAM database authentication lets MariaDB, MySQL, and PostgreSQL clients authenticate to an Amazon RDS DB instance using short-lived AWS Signature Version 4 authentication tokens (valid for 15 minutes) instead of static database passwords. This centralizes database access management in IAM, encrypts network traffic with SSL/TLS, and allows EC2 workloads to authenticate via IAM instance profile credentials rather than embedding passwords in application code.
