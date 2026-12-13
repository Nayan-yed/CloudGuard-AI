---
source_id: aws-cfn-dynamic-references
title: Get values stored in other services using dynamic references
url: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/dynamic-references.html
accessed_date: 2026-12-14
resource_types:
  - AWS::RDS::DBInstance
  - AWS::SecretsManager::Secret
categories:
  - hardcoded_secret
  - secret_management
---

AWS CloudFormation dynamic references decouple sensitive values such as database passwords from infrastructure-as-code templates by retrieving them at stack or change-set time from external services. For sensitive data, AWS recommends storing values in AWS Secrets Manager or as SecureString parameters in AWS Systems Manager Parameter Store so they remain encrypted at rest, restricting access to authorized IAM principals, and enabling automatic rotation in Secrets Manager. Sensitive dynamic references should never be placed in resource properties that form a resource's primary identifier because CloudFormation may expose primary identifiers in outputs or logs.
