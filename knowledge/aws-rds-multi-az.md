---
source_id: aws-rds-multi-az
title: Configuring and managing a Multi-AZ deployment for Amazon RDS
url: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
categories:
  - rds_high_availability
---

Amazon RDS Multi-AZ deployments provision standby database capacity in separate Availability Zones to improve availability and resilience. A Multi-AZ DB instance deployment maintains one synchronous standby instance for automatic failover support (without serving read traffic), while a Multi-AZ DB cluster deployment maintains two standby instances across three zones that provide both failover support and read scaling.
