// SPDX-License-Identifier: Apache-2.0
import {
  DescribeInstancesCommand,
  DescribeInstanceAttributeCommand,
  Instance,
  Filter,
} from '@aws-sdk/client-ec2';
import { EC2Config } from '../types.js';
import { createEC2Client } from '../utils/api.js';

export interface DescribeInstancesArgs {
  region?: string;
  instanceIds?: string[];
  filters?: { name: string; values: string[] }[];
  maxResults?: number;
  includeUserData?: boolean;
}

function formatInstance(inst: Instance): string[] {
  const lines: string[] = [];

  const id = inst.InstanceId ?? 'unknown';
  const state = inst.State?.Name ?? 'unknown';
  const stateIcon =
    state === 'running' ? '🟢' : state === 'stopped' ? '🔴' : state === 'terminated' ? '⚫' : '🟡';

  const nameTag = inst.Tags?.find((t) => t.Key === 'Name')?.Value ?? '';
  lines.push(`${stateIcon} ${id}${nameTag ? ` (${nameTag})` : ''} — ${state.toUpperCase()}`);

  // Type & launch
  lines.push(`  Type:        ${inst.InstanceType ?? 'N/A'}`);
  lines.push(`  Launched:    ${inst.LaunchTime?.toISOString().replace('T', ' ').substring(0, 19) ?? 'N/A'}`);
  lines.push(`  Platform:    ${inst.Platform ?? inst.PlatformDetails ?? 'Linux/UNIX'}`);
  lines.push(`  Arch:        ${inst.Architecture ?? 'N/A'}`);

  // Network
  lines.push(`  Private IP:  ${inst.PrivateIpAddress ?? 'N/A'}`);
  if (inst.PublicIpAddress) {
    lines.push(`  Public IP:   ${inst.PublicIpAddress}  ⚠️  (publicly reachable)`);
  }
  if (inst.PublicDnsName) {
    lines.push(`  Public DNS:  ${inst.PublicDnsName}`);
  }

  // VPC / subnet
  lines.push(`  VPC:         ${inst.VpcId ?? 'N/A (EC2-Classic)'}`);
  lines.push(`  Subnet:      ${inst.SubnetId ?? 'N/A'}`);
  lines.push(`  AZ:          ${inst.Placement?.AvailabilityZone ?? 'N/A'}`);

  // Security groups
  const sgs = inst.SecurityGroups ?? [];
  if (sgs.length > 0) {
    lines.push(`  Sec Groups:  ${sgs.map((g) => `${g.GroupId} (${g.GroupName})`).join(', ')}`);
  }

  // IAM role
  if (inst.IamInstanceProfile) {
    const arn = inst.IamInstanceProfile.Arn ?? '';
    const roleName = arn.split('/').pop() ?? arn;
    lines.push(`  IAM Profile: ${roleName}  ${arn.includes('admin') || arn.includes('Admin') ? '⚠️  contains "admin"' : ''}`);
  }

  // Image
  lines.push(`  AMI:         ${inst.ImageId ?? 'N/A'}`);

  // Key pair
  if (inst.KeyName) lines.push(`  Key Pair:    ${inst.KeyName}`);

  // Network interfaces (additional IPs)
  const enis = inst.NetworkInterfaces ?? [];
  if (enis.length > 1) {
    lines.push(`  NICs:        ${enis.length} interfaces`);
    for (const eni of enis) {
      const pub = eni.Association?.PublicIp;
      if (pub) lines.push(`    └ ENI ${eni.NetworkInterfaceId}: public ${pub}`);
    }
  }

  // EBS volumes
  const vols = inst.BlockDeviceMappings ?? [];
  if (vols.length > 0) {
    lines.push(`  Volumes:     ${vols.map((v) => `${v.DeviceName}=${v.Ebs?.VolumeId}`).join(', ')}`);
  }

  // Tags
  const importantTags = (inst.Tags ?? []).filter(
    (t) => t.Key !== 'Name' && t.Key && t.Value
  );
  if (importantTags.length > 0) {
    lines.push(`  Tags:        ${importantTags.map((t) => `${t.Key}=${t.Value}`).join(' | ')}`);
  }

  return lines;
}

export async function handleDescribeInstances(
  config: EC2Config,
  args: DescribeInstancesArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createEC2Client(config, region);

  const awsFilters: Filter[] = (args.filters ?? []).map((f) => ({
    Name: f.name,
    Values: f.values,
  }));

  const resp = await client.send(
    new DescribeInstancesCommand({
      InstanceIds: args.instanceIds?.length ? args.instanceIds : undefined,
      Filters: awsFilters.length ? awsFilters : undefined,
      MaxResults: args.instanceIds?.length ? undefined : (args.maxResults ?? 100),
    })
  );

  const reservations = resp.Reservations ?? [];
  const instances = reservations.flatMap((r) => r.Instances ?? []);

  if (instances.length === 0) {
    return [
      `EC2 Instances`,
      `Region: ${region}`,
      '',
      'No instances found matching the specified criteria.',
    ].join('\n');
  }

  const lines: string[] = [];
  lines.push(`EC2 Instances (${instances.length} found)`);
  lines.push(`Region: ${region}`);
  lines.push('');

  // Summary
  const stateCounts: Record<string, number> = {};
  for (const inst of instances) {
    const s = inst.State?.Name ?? 'unknown';
    stateCounts[s] = (stateCounts[s] ?? 0) + 1;
  }
  lines.push(
    `Status: ${Object.entries(stateCounts)
      .map(([s, n]) => `${n} ${s}`)
      .join(', ')}`
  );

  const publicCount = instances.filter((i) => i.PublicIpAddress).length;
  if (publicCount > 0) {
    lines.push(`⚠️  ${publicCount} instance(s) have public IPs`);
  }
  lines.push('');

  for (const inst of instances) {
    lines.push(...formatInstance(inst));

    // Optionally fetch user-data
    if (args.includeUserData && inst.InstanceId && inst.State?.Name !== 'terminated') {
      try {
        const attrResp = await client.send(
          new DescribeInstanceAttributeCommand({
            InstanceId: inst.InstanceId,
            Attribute: 'userData',
          })
        );
        const encoded = attrResp.UserData?.Value;
        if (encoded) {
          const decoded = Buffer.from(encoded, 'base64').toString('utf-8');
          const preview = decoded.substring(0, 500);
          lines.push(
            `  UserData:    ${preview.length < decoded.length ? preview + '... (truncated)' : preview}`
          );
          // Flag suspicious patterns
          const suspicious = [
            'curl', 'wget', 'bash -i', 'nc ', 'netcat', '/dev/tcp',
            'base64 -d', 'chmod +x', 'python -c', 'eval(', 'reverse',
          ];
          const hits = suspicious.filter((s) => decoded.toLowerCase().includes(s));
          if (hits.length > 0) {
            lines.push(`  ⚠️  SUSPICIOUS UserData patterns: ${hits.join(', ')}`);
          }
        } else {
          lines.push(`  UserData:    (empty)`);
        }
      } catch {
        lines.push(`  UserData:    (unable to retrieve)`);
      }
    }

    lines.push('');
  }

  lines.push('──────────────────────────────────────────────');
  lines.push(
    'Tip: Use describe_security_groups with the SG IDs above to analyze network exposure.'
  );
  lines.push('Use get_instance_console_output to retrieve boot/system logs for forensics.');

  return lines.join('\n');
}
