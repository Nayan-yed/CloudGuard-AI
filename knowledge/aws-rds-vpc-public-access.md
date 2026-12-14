---
source_id: aws-rds-vpc-public-access
title: Working with a DB instance in a VPC
url: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
categories:
  - rds_public_access
---

Amazon RDS DB instances run inside an Amazon VPC, which logically isolates database resources from other virtual networks in AWS. Placing a DB instance in private subnets without internet exposure hides the database from the public internet while allowing controlled access from application tiers inside the VPC. AWS recommends defining a DB subnet group spanning at least two Availability Zones in the Region to support security isolation and future Multi-AZ failover.
