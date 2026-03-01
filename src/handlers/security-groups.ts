// SPDX-License-Identifier: Apache-2.0
import {
  DescribeSecurityGroupsCommand,
  SecurityGroup,
  IpPermission,
} from '@aws-sdk/client-ec2';
import { EC2Config } from '../types.js';
import { createEC2Client } from '../utils/api.js';

export interface DescribeSecurityGroupsArgs {
  region?: string;
  groupIds?: string[];
  groupNames?: string[];
  vpcId?: string;
  includeNonCompliantOnly?: boolean;
}

const DANGEROUS_PORTS: Record<number, string> = {
  22: 'SSH',
  3389: 'RDP',
  23: 'Telnet',
  21: 'FTP',
  445: 'SMB',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  1521: 'Oracle DB',
  27017: 'MongoDB',
  6379: 'Redis',
  9200: 'Elasticsearch',
  9300: 'Elasticsearch transport',
  2181: 'ZooKeeper',
  8080: 'HTTP-alt',
  8443: 'HTTPS-alt',
  5900: 'VNC',
};

function isPublicCidr(cidr: string): boolean {
  return cidr === '0.0.0.0/0' || cidr === '::/0';
}

function formatPermission(perm: IpPermission, direction: 'IN' | 'OUT'): string[] {
  const lines: string[] = [];

  const proto = perm.IpProtocol === '-1' ? 'ALL' : (perm.IpProtocol ?? '?').toUpperCase();
  const portRange =
    perm.IpProtocol === '-1'
      ? 'ALL PORTS'
      : perm.FromPort === perm.ToPort
      ? `port ${perm.FromPort}`
      : `ports ${perm.FromPort ?? 0}–${perm.ToPort ?? 65535}`;

  const dangPort =
    perm.FromPort !== undefined && perm.ToPort !== undefined
      ? Object.entries(DANGEROUS_PORTS).find(
          ([p]) => Number(p) >= (perm.FromPort ?? 0) && Number(p) <= (perm.ToPort ?? 0)
        )
      : undefined;

  const allIpv4 = perm.IpRanges?.filter((r) => isPublicCidr(r.CidrIp ?? '')).length ?? 0;
  const allIpv6 = perm.Ipv6Ranges?.filter((r) => isPublicCidr(r.CidrIpv6 ?? '')).length ?? 0;
  const isOpenToAll = allIpv4 + allIpv6 > 0;

  const isDangerous =
    isOpenToAll && (proto === 'ALL' || dangPort !== undefined);

  const icon = isDangerous ? '🔴' : isOpenToAll ? '🟡' : '🔵';

  const sources: string[] = [];
  for (const r of perm.IpRanges ?? []) {
    const pub = isPublicCidr(r.CidrIp ?? '');
    sources.push(`${pub ? '🌍 ' : ''}${r.CidrIp}${r.Description ? ` (${r.Description})` : ''}`);
  }
  for (const r of perm.Ipv6Ranges ?? []) {
    const pub = isPublicCidr(r.CidrIpv6 ?? '');
    sources.push(`${pub ? '🌍 ' : ''}${r.CidrIpv6}${r.Description ? ` (${r.Description})` : ''}`);
  }
  for (const r of perm.UserIdGroupPairs ?? []) {
    sources.push(`SG:${r.GroupId ?? r.GroupName ?? '?'}${r.Description ? ` (${r.Description})` : ''}`);
  }
  for (const r of perm.PrefixListIds ?? []) {
    sources.push(`PL:${r.PrefixListId}`);
  }

  const sourcesStr = sources.length > 0 ? sources.join(', ') : '(no sources)';

  lines.push(
    `    ${icon} [${direction}] ${proto} ${portRange} ← ${sourcesStr}` +
    (dangPort && isOpenToAll ? `  ⚠️  EXPOSED ${dangPort[1]} TO INTERNET` : '') +
    (proto === 'ALL' && isOpenToAll ? `  ⚠️  ALL TRAFFIC OPEN TO INTERNET` : '')
  );

  return lines;
}

function analyzeSecurityGroup(sg: SecurityGroup): {
  lines: string[];
  riskLevel: 'HIGH' | 'MEDIUM' | 'LOW';
} {
  const lines: string[] = [];
  let highRisk = false;
  let mediumRisk = false;

  lines.push(`SG: ${sg.GroupId} — ${sg.GroupName}`);
  if (sg.Description) lines.push(`  Description: ${sg.Description}`);
  lines.push(`  VPC: ${sg.VpcId ?? 'EC2-Classic'}`);

  const allPerms = [
    ...(sg.IpPermissions ?? []).map((p) => ({ p, dir: 'IN' as const })),
  ];

  for (const { p, dir } of allPerms) {
    const permLines = formatPermission(p, dir);
    lines.push(...permLines);
    if (permLines.some((l) => l.includes('⚠️'))) highRisk = true;
    else if (permLines.some((l) => l.includes('🟡'))) mediumRisk = true;
  }

  // Egress
  const egressPerms = sg.IpPermissionsEgress ?? [];
  const hasFullEgress = egressPerms.some(
    (p) => p.IpProtocol === '-1' && p.IpRanges?.some((r) => r.CidrIp === '0.0.0.0/0')
  );
  lines.push(
    `  Egress: ${hasFullEgress ? '🟡 All traffic allowed outbound (default)' : `${egressPerms.length} rule(s)`}`
  );

  // Tags
  const nameTag = sg.Tags?.find((t) => t.Key === 'Name')?.Value;
  if (nameTag) lines.push(`  Tag[Name]: ${nameTag}`);

  return {
    lines,
    riskLevel: highRisk ? 'HIGH' : mediumRisk ? 'MEDIUM' : 'LOW',
  };
}

export async function handleDescribeSecurityGroups(
  config: EC2Config,
  args: DescribeSecurityGroupsArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createEC2Client(config, region);

  const filters = [];
  if (args.vpcId) filters.push({ Name: 'vpc-id', Values: [args.vpcId] });

  const resp = await client.send(
    new DescribeSecurityGroupsCommand({
      GroupIds: args.groupIds?.length ? args.groupIds : undefined,
      GroupNames: args.groupNames?.length ? args.groupNames : undefined,
      Filters: filters.length ? filters : undefined,
    })
  );

  const groups = resp.SecurityGroups ?? [];
  if (groups.length === 0) {
    return ['Security Groups', `Region: ${region}`, '', 'No security groups found.'].join('\n');
  }

  const results = groups.map((sg) => analyzeSecurityGroup(sg));

  const filtered = args.includeNonCompliantOnly
    ? results.filter((r) => r.riskLevel !== 'LOW')
    : results;

  const lines: string[] = [];
  lines.push(`Security Group Analysis (${groups.length} groups)`);
  lines.push(`Region: ${region}`);
  lines.push('');

  const highCount = results.filter((r) => r.riskLevel === 'HIGH').length;
  const medCount = results.filter((r) => r.riskLevel === 'MEDIUM').length;
  lines.push(`Risk Summary: 🔴 ${highCount} HIGH  🟡 ${medCount} MEDIUM  🔵 ${results.length - highCount - medCount} LOW`);
  lines.push('');
  lines.push('Legend: 🔴 dangerous port open to internet  🟡 open to internet  🔵 restricted  🌍 public CIDR');
  lines.push('');

  for (const { lines: sgLines, riskLevel } of filtered) {
    const prefix = riskLevel === 'HIGH' ? '🔴' : riskLevel === 'MEDIUM' ? '🟡' : '🔵';
    lines.push(`${prefix} ──────────────────────────`);
    lines.push(...sgLines);
    lines.push('');
  }

  if (highCount > 0) {
    lines.push('⚠️  HIGH RISK FINDINGS:');
    lines.push(
      '  Dangerous ports (SSH/RDP/DB) exposed to 0.0.0.0/0 allow any attacker to attempt access.'
    );
    lines.push(
      '  Recommend: restrict inbound rules to known IP ranges or VPN CIDR blocks.'
    );
  }

  return lines.join('\n');
}
