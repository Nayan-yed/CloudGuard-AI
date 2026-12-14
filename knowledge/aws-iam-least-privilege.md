---
source_id: aws-iam-least-privilege
title: Security best practices in IAM
url: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html
accessed_date: 2026-12-14
resource_types:
  - AWS::IAM::Role
  - AWS::IAM::Policy
  - AWS::IAM::ManagedPolicy
categories:
  - iam_wildcard
---

AWS Identity and Access Management (IAM) security best practices emphasize applying least-privilege permissions—granting only the specific actions and resources needed rather than broad wildcard permissions—and restricting access further with IAM policy conditions. Workloads should use IAM roles with temporary credentials instead of long-term access keys, and human users should use federated temporary credentials with MFA. AWS recommends using IAM Access Analyzer to validate policies, detect unintended public or cross-account access, generate least-privilege policies from observed activity, and regularly remove unused roles, policies, and credentials.
