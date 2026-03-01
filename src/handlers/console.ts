// SPDX-License-Identifier: Apache-2.0
import {
  GetConsoleOutputCommand,
  DescribeInstancesCommand,
} from '@aws-sdk/client-ec2';
import { EC2Config } from '../types.js';
import { createEC2Client } from '../utils/api.js';

export interface GetConsoleOutputArgs {
  instanceId: string;
  region?: string;
  latest?: boolean;
}

const SUSPICIOUS_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /kernel panic/i, label: 'KERNEL PANIC' },
  { pattern: /out of memory/i, label: 'OOM KILL' },
  { pattern: /segfault/i, label: 'SEGFAULT' },
  { pattern: /unauthorized/i, label: 'UNAUTHORIZED ACCESS' },
  { pattern: /permission denied/i, label: 'PERMISSION DENIED' },
  { pattern: /ssh.*accept/i, label: 'SSH CONNECTION' },
  { pattern: /failed password/i, label: 'AUTH FAILURE' },
  { pattern: /invalid user/i, label: 'INVALID USER LOGIN' },
  { pattern: /accepted password/i, label: 'SUCCESSFUL LOGIN' },
  { pattern: /accepted publickey/i, label: 'PUBLICKEY LOGIN' },
  { pattern: /cron.*root/i, label: 'ROOT CRON JOB' },
  { pattern: /useradd|adduser/i, label: 'USER CREATION' },
  { pattern: /passwd/i, label: 'PASSWORD CHANGE' },
  { pattern: /curl|wget/i, label: 'DOWNLOAD TOOL' },
  { pattern: /\/dev\/tcp|\/dev\/udp/i, label: 'REVERSE SHELL INDICATOR' },
  { pattern: /nc -[le]|ncat|netcat/i, label: 'NETCAT' },
  { pattern: /base64 -d|base64 --decode/i, label: 'BASE64 DECODE' },
  { pattern: /chmod \+x|chmod 777/i, label: 'PERMISSION CHANGE' },
  { pattern: /cryptominer|xmrig|minerd/i, label: 'CRYPTOMINER' },
  { pattern: /rootkit|backdoor/i, label: 'ROOTKIT/BACKDOOR' },
];

export async function handleGetConsoleOutput(
  config: EC2Config,
  args: GetConsoleOutputArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createEC2Client(config, region);

  const lines: string[] = [];
  lines.push(`EC2 Console Output`);
  lines.push(`Instance: ${args.instanceId}`);
  lines.push(`Region:   ${region}`);
  lines.push('');

  // Verify instance exists and get its state
  try {
    const descResp = await client.send(
      new DescribeInstancesCommand({ InstanceIds: [args.instanceId] })
    );
    const inst = descResp.Reservations?.[0]?.Instances?.[0];
    if (inst) {
      const nameTag = inst.Tags?.find((t) => t.Key === 'Name')?.Value ?? '';
      lines.push(`Name:     ${nameTag || '(no Name tag)'}`);
      lines.push(`State:    ${inst.State?.Name ?? 'unknown'}`);
      lines.push(`Type:     ${inst.InstanceType ?? 'unknown'}`);
      lines.push(`Launched: ${inst.LaunchTime?.toISOString().replace('T', ' ').substring(0, 19) ?? 'N/A'}`);
      lines.push('');
    }
  } catch {
    // non-critical, continue
  }

  const resp = await client.send(
    new GetConsoleOutputCommand({
      InstanceId: args.instanceId,
      Latest: args.latest ?? true,
    })
  );

  if (!resp.Output) {
    lines.push(
      'No console output available. This is normal for:',
      '  • Instances that were just launched (output appears after ~1 minute)',
      '  • Instances that have been running for a long time (output buffer rotated)',
      '  • Windows instances (console output behaves differently)',
      '',
      'Tip: Try again after 1-2 minutes, or use latest: false to get buffered output.'
    );
    return lines.join('\n');
  }

  const decoded = Buffer.from(resp.Output, 'base64').toString('utf-8');
  const outputLines = decoded.split('\n');

  // Scan for suspicious patterns
  const findings: { line: number; label: string; text: string }[] = [];
  outputLines.forEach((text, idx) => {
    for (const { pattern, label } of SUSPICIOUS_PATTERNS) {
      if (pattern.test(text)) {
        findings.push({ line: idx + 1, label, text: text.trim() });
        break;
      }
    }
  });

  if (findings.length > 0) {
    lines.push(`⚠️  SUSPICIOUS PATTERNS DETECTED (${findings.length})`);
    lines.push('');
    for (const f of findings) {
      lines.push(`  [Line ${f.line}] ${f.label}`);
      lines.push(`    ${f.text.substring(0, 200)}`);
    }
    lines.push('');
    lines.push('─────────────────────────────────────────────');
    lines.push('');
  } else {
    lines.push('✅ No suspicious patterns detected in console output.');
    lines.push('');
  }

  lines.push(`Console Output (${outputLines.length} lines, timestamp: ${resp.Timestamp?.toISOString() ?? 'unknown'})`);
  lines.push('─────────────────────────────────────────────');

  // Return last 200 lines (most relevant for forensics)
  const MAX_LINES = 200;
  const startIdx = Math.max(0, outputLines.length - MAX_LINES);
  if (startIdx > 0) {
    lines.push(`[... ${startIdx} earlier lines omitted, showing last ${MAX_LINES} ...]`);
  }
  lines.push(...outputLines.slice(startIdx));

  return lines.join('\n');
}
