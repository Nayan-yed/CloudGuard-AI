---
source_id: aws-ec2-sg-rules
title: Security group rules
url: https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
accessed_date: 2026-12-14
resource_types:
  - AWS::EC2::SecurityGroup
categories:
  - network_open_ssh
---

Security group rules are allow-only (deny rules are not supported). A newly created security group starts with no inbound rules, blocking all inbound traffic until rules are explicitly added, and includes a default allow-all outbound rule that can be removed and replaced with specific outbound rules. Rules should authorize only specific trusted sources or destinations (such as a specific CIDR range or another security group) rather than broad unrestricted ingress, and changes to rules take effect automatically across associated resources.
