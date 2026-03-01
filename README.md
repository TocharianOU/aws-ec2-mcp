# aws-ec2-mcp

AWS EC2 MCP Server for incident response and security investigations.

## Tools

| Tool | Description |
|------|-------------|
| `describe_instances` | List instances with IPs, SGs, IAM, tags; optional user-data forensics |
| `describe_security_groups` | Analyze security group rules for dangerous internet exposure |
| `get_instance_console_output` | Retrieve boot logs; auto-scans for auth failures, reverse shells, cryptominers |

## Configuration

| Variable | Description |
|----------|-------------|
| `AWS_ACCESS_KEY_ID` | AWS access key |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key |
| `AWS_DEFAULT_REGION` | Default region (e.g. `us-east-1`) |
| `AWS_SESSION_TOKEN` | Optional session token |
| `MAX_TOKEN_CALL` | Token limit per call (default: 20000) |

## Usage

```bash
npx aws-ec2-mcp
```
