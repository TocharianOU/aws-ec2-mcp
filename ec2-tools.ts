// SPDX-License-Identifier: Apache-2.0
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { EC2Config } from './src/types.js';
import { handleDescribeInstances } from './src/handlers/instances.js';
import { handleDescribeSecurityGroups } from './src/handlers/security-groups.js';
import { handleGetConsoleOutput } from './src/handlers/console.js';
import { checkTokenLimit } from './src/utils/token-limiter.js';

const DEFAULT_MAX_TOKENS = Number(process.env.MAX_TOKEN_CALL ?? 20000);

export function registerEC2Tools(server: McpServer, config: EC2Config) {
  // ── describe_instances ────────────────────────────────────────────────────
  server.tool(
    'describe_instances',
    'List and inspect EC2 instances with full detail: state, IPs, VPC/subnet, security groups, IAM profile, AMI, tags, and optional user-data forensics. Useful for identifying compromised hosts or mapping attack surface.',
    {
      region: z.string().optional().describe('AWS region (e.g. us-east-1). Defaults to configured region.'),
      instance_ids: z
        .array(z.string())
        .optional()
        .describe('Specific instance IDs to look up (e.g. ["i-0abc123", "i-0def456"]).'),
      filters: z
        .array(
          z.object({
            name: z.string().describe('Filter name, e.g. "instance-state-name", "tag:Name", "vpc-id"'),
            values: z.array(z.string()).describe('Filter values'),
          })
        )
        .optional()
        .describe(
          'EC2 filter list. Common: {name:"instance-state-name",values:["running"]} or {name:"tag:Environment",values:["prod"]}'
        ),
      max_results: z
        .number()
        .optional()
        .describe('Max instances to return (default: 100). Reduce if token limit exceeded.'),
      include_user_data: z
        .boolean()
        .optional()
        .describe(
          'Decode and include user-data script (base64). Automatically flags suspicious commands like curl/wget/reverse shells. Default: false.'
        ),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ region, instance_ids, filters, max_results, include_user_data, max_tokens, break_token_rule }) => {
      try {
        const result = await handleDescribeInstances(config, {
          region,
          instanceIds: instance_ids,
          filters,
          maxResults: max_results,
          includeUserData: include_user_data,
        });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );

  // ── describe_security_groups ──────────────────────────────────────────────
  server.tool(
    'describe_security_groups',
    'Analyze EC2 security group rules for dangerous internet exposure. Flags dangerous ports (SSH/RDP/DB) open to 0.0.0.0/0, all-traffic rules, and provides a risk level per group. Essential for network exposure analysis.',
    {
      region: z.string().optional().describe('AWS region. Defaults to configured region.'),
      group_ids: z
        .array(z.string())
        .optional()
        .describe('Specific security group IDs (e.g. ["sg-0abc123"]). Use IDs from describe_instances output.'),
      group_names: z.array(z.string()).optional().describe('Security group names (not reliable for non-default VPCs).'),
      vpc_id: z.string().optional().describe('Filter by VPC ID to get all SGs in a specific VPC.'),
      include_non_compliant_only: z
        .boolean()
        .optional()
        .describe('When true, only return HIGH/MEDIUM risk groups (default: false).'),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ region, group_ids, group_names, vpc_id, include_non_compliant_only, max_tokens, break_token_rule }) => {
      try {
        const result = await handleDescribeSecurityGroups(config, {
          region,
          groupIds: group_ids,
          groupNames: group_names,
          vpcId: vpc_id,
          includeNonCompliantOnly: include_non_compliant_only,
        });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );

  // ── get_instance_console_output ───────────────────────────────────────────
  server.tool(
    'get_instance_console_output',
    'Retrieve the EC2 instance console output (boot/kernel/system logs). Automatically scans for suspicious patterns: SSH logins, auth failures, user creation, download tools, reverse shell indicators, cryptominers, kernel panic, OOM kills. Critical for post-compromise forensics.',
    {
      instance_id: z.string().describe('EC2 instance ID (e.g. i-0abc123def456).'),
      region: z.string().optional().describe('AWS region. Defaults to configured region.'),
      latest: z
        .boolean()
        .optional()
        .describe(
          'Retrieve latest output (true) or buffered output (false). Default: true. Use false if instance just stopped.'
        ),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ instance_id, region, latest, max_tokens, break_token_rule }) => {
      try {
        const result = await handleGetConsoleOutput(config, {
          instanceId: instance_id,
          region,
          latest,
        });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );
}
