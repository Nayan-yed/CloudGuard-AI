---
source_id: aws-ec2-security-groups
title: Control traffic to your AWS resources using security groups
url: https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html
accessed_date: 2026-12-14
resource_types:
  - AWS::EC2::SecurityGroup
categories:
  - network_open_ssh
---

An Amazon VPC security group acts as a virtual firewall that controls inbound and outbound network traffic for associated AWS resources such as EC2 instances. Each inbound rule specifies an allowed source, port range, and protocol, and only traffic explicitly permitted by security group rules can reach the resource. Restricting inbound administrative ports such as SSH to trusted source ranges ensures unauthorized hosts on the internet cannot connect to the instance.
