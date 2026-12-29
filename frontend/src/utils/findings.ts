import type { Finding, Severity } from '../types/api'

export const MAX_FILE_BYTES = 1_048_576

export const SEVERITIES: Severity[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
  'UNRATED',
]

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
  UNRATED: 0,
}

export type AwsIconKey = 's3' | 'ebs' | 'rds' | 'iam' | 'sg' | 'secrets' | 'stack'

export interface SampleTemplateItem {
  name: string
  label: string
  service: string
  iconKey: AwsIconKey
  summary: string
  kind: 'vulnerable' | 'clean'
}

export const SAMPLE_TEMPLATES: SampleTemplateItem[] = [
  {
    name: 'vuln_public_s3.yaml',
    label: 'Public S3 Bucket',
    service: 'Amazon S3',
    iconKey: 's3',
    summary: 'Object storage bucket with public ACL & disabled public-access block.',
    kind: 'vulnerable',
  },
  {
    name: 'vuln_unencrypted_ebs.yaml',
    label: 'Unencrypted EBS',
    service: 'Amazon EBS',
    iconKey: 'ebs',
    summary: 'EC2 block volume provisioned with encryption at rest disabled.',
    kind: 'vulnerable',
  },
  {
    name: 'vuln_rds_unencrypted_public.yaml',
    label: 'Public & Unencrypted RDS',
    service: 'Amazon RDS',
    iconKey: 'rds',
    summary: 'PostgreSQL DB instance exposed publicly without storage encryption.',
    kind: 'vulnerable',
  },
  {
    name: 'vuln_wildcard_iam.yaml',
    label: 'Wildcard IAM',
    service: 'AWS IAM',
    iconKey: 'iam',
    summary: 'Service role inline policy granting unrestricted * actions and resources.',
    kind: 'vulnerable',
  },
  {
    name: 'vuln_open_ssh.yaml',
    label: 'Open SSH',
    service: 'VPC Security Group',
    iconKey: 'sg',
    summary: 'Security group permitting SSH (TCP 22) ingress from 0.0.0.0/0.',
    kind: 'vulnerable',
  },
  {
    name: 'vuln_hardcoded_password.yaml',
    label: 'Hardcoded Password',
    service: 'RDS / Secrets',
    iconKey: 'secrets',
    summary: 'Database template embedding a fake plaintext MasterUserPassword.',
    kind: 'vulnerable',
  },
  {
    name: 'clean_s3_private.yaml',
    label: 'Clean S3',
    service: 'Amazon S3',
    iconKey: 's3',
    summary: 'Encrypted, versioned, logged private bucket with full public-access block.',
    kind: 'clean',
  },
  {
    name: 'clean_sg_iam.yaml',
    label: 'Clean SG & IAM',
    service: 'VPC + IAM',
    iconKey: 'stack',
    summary: 'Restricted HTTPS security group and least-privilege IAM role.',
    kind: 'clean',
  },
]

export const CATEGORY_TITLES: Record<string, string> = {
  s3_public_access: 'S3 bucket allows public access',
  ebs_encryption: 'EBS volume is not encrypted at rest',
  rds_public_access: 'RDS database is publicly accessible',
  rds_encryption: 'RDS database storage is not encrypted',
  iam_wildcard: 'IAM policy grants wildcard permissions',
  network_open_ssh: 'Security group allows SSH (port 22) from anywhere',
  hardcoded_secret: 'Hard-coded password found in template',
  secret_management: 'Use dynamic references instead of parameters for secrets',
  s3_logging: 'S3 bucket access logging is not enabled',
  s3_versioning: 'S3 bucket versioning is not enabled',
  rds_monitoring: 'RDS enhanced monitoring is not enabled',
  rds_high_availability: 'RDS Multi-AZ deployment is not enabled',
  rds_iam_auth: 'RDS IAM database authentication is not enabled',
  iam_privilege_escalation: 'IAM role allows PassRole privilege escalation',
  iam_public_trust_policy: 'IAM role trust policy allows public AssumeRole',
  network_open_database: 'Security group exposes database port 5432 to anywhere',
  cfn_correctness: 'CloudFormation template correctness check',
}

export function getDisplayTitle(finding: Finding): string {
  return CATEGORY_TITLES[finding.category] ?? finding.title
}
