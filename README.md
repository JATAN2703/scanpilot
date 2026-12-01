# ScanPilot infra (Jatan's part)

Terraform for the ScanPilot control plane: VPC, S3, DynamoDB, the Jobs API and the
Step Functions pipeline. The four stages (SAST, triage, pentest, report) are Sam's,
see the sections below. `src/stage_stub.py` is the placeholder stage they replaced;
it still follows the stage contract and is kept for testing.

## What it creates
- **VPC**: public subnet with NAT, 2 private subnets in 2 AZs, route tables, free S3 and DynamoDB gateway endpoints, pentest security group (outbound 80/443 only)
- **S3**: `uploads/`, `findings/`, `reports/`
- **DynamoDB**: `jobs` (customer_id + job_id), `targets` (customer_id + host), `api-keys` (SHA-256 of the key)
- **Lambda**: `create_job`, `get_status`, `start_run` (S3 trigger), `stage_stub`, and `sast`, `triage`, `report` (Node.js), `pentest` (container image, in the private subnets)
- **EC2**: the demo pentest target, reachable only from the NAT gateway's IP
- **API Gateway (HTTP)**: `POST /jobs`, `GET /jobs`, `GET /jobs/{job_id}`
- **Step Functions**: run modes, status in DynamoDB at every step, retries with backoff, FAILED and PARTIAL paths
- **CloudWatch + SNS**: alarm on failed runs, email alert
- **Bootstrap** (kept between sessions): Terraform state bucket and the ECR repo for the pentest image

All services run as `LabRole`, since Learner Lab can't create IAM roles.

AWS Academy deactivates the account if more than 10 Lambdas run at once, with no throttling
first. Every function has a reserved concurrency cap (`local.concurrency` in `main.tf`) and the
caps add up to 9. Keep the total at 10 or less when adding a function, and don't load test.

## Deploy (Learner Lab, us-east-1)
1. Start the lab and paste the AWS Details credentials into `~/.aws/credentials`
2. `terraform -version` (needs 1.11 or newer)
3. Once only, in the S3 console (us-east-1, default settings), create two buckets:
   `scanpilot-tfstate-<account_id>` and `scanpilot-data-<account_id>`.
   Learner Lab blocks a read that Terraform's `aws_s3_bucket` resource needs, so the buckets are made by hand.
4. Once only: `cd bootstrap && terraform init && terraform apply`
5. `cd .. && terraform init -backend-config="bucket=scanpilot-tfstate-<account_id>"`
6. `cd sast && npm install && cd ../ai && npm install && cd ..` (Terraform zips these folders, so `adm-zip` has to be in them)
7. `.\pentest\push.ps1` builds the pentest image and pushes it to ECR (needs Docker running)
8. `terraform apply -var alert_email=<your email>`, then confirm the SNS email
9. `./demo.sh`, or `.\demo.ps1` on Windows. The demo target takes about a minute to boot after apply

## Demo runs
| Command | Ends |
|---|---|
| `./demo.sh` | DONE |
| `./demo.sh full triage` | FAILED after 3 retries |
| `./demo.sh full pentest` | PARTIAL |
| `./demo.sh full none evil.example.com` | PARTIAL (target not verified) |
| `./demo.sh sast_only` | DONE, no pentest |

## SAST stage (Sam's part)
The `Sast` step calls the `scanpilot-sast` Lambda (Node.js 22). It downloads the
uploaded `code.zip`, runs the course SAST scanner on every `.js/.mjs/.cjs/.ts` file
and writes `findings/<customer_id>/<job_id>/sast.json`. The counts are saved on the
job, so `GET /jobs/{job_id}` returns `sast_summary`.

- `sast/scanner.js`: the provided scanner from the course repo, unchanged
- `sast/scan.mjs`: reads the zip in memory (nothing is written to disk or run), skips
  `node_modules` and hidden folders, limits 1 MB per file and 20 MB total
- `sast/handler.mjs`: the Lambda. A bad or oversized zip fails with `UploadInvalid`,
  which the state machine does not retry
- `sample-app/`: test input with planted bugs and a few false positives

Local test, no AWS needed: `cd sast && npm install && npm test`

Windows demo (`demo.ps1` takes the same options as `demo.sh`):
| Command | Ends |
|---|---|
| `.\demo.ps1` | DONE, with the summaries, and opens the report |
| `.\demo.ps1 -Fail sast` | FAILED after 3 retries |
| `.\demo.ps1 -Mode sast_only` | DONE, no pentest |

If Windows blocks the script: `powershell -ExecutionPolicy Bypass -File .\demo.ps1`

## Triage stage (Sam's part)
The `Triage` step calls the `scanpilot-triage` Lambda (Node.js 22). It reads `sast.json`
and the code zip, sends the source files (up to 60 KB, files with findings first) and the
numbered findings to an LLM in one call, and writes `findings/<customer_id>/<job_id>/triage.json`.
`GET /jobs/{job_id}` returns `triage_summary`. The model does two things:

- **Judges the scanner's findings:** real or false positive, a reason, and a pentest check
  from the 6 in `tester.js`, only if that check tests the same flaw over HTTP
- **Finds what the regexes missed** (up to 10), e.g. a SQL injection built in a variable
  before the query call. These show in the report as "Found by AI review", and their
  pentest check can confirm them like any other finding

- The code checks everything the model says: verdicts and checks come from fixed lists,
  and an AI finding must point at a real line in a file it was sent and not repeat a
  scanner finding. A missing or broken answer becomes `unreviewed`, so no finding is lost
- If the model call fails, the pipeline goes on with every finding `unreviewed`
- Instructions go in the system prompt and the customer's code in the user message,
  marked as data only. `sample-app/app.js` has a prompt injection comment above the
  `eval` to test this

## Report stage (Sam's part)
The `Report` step calls the `scanpilot-report` Lambda. It reads the three stage outputs
(any can be missing: `sast_only` has no pentest, a failed pentest gives PARTIAL) and writes
`reports/<customer_id>/<job_id>/report.json` and `report.html`. `GET /jobs/{job_id}`
returns `report_summary` and a pre-signed link to the HTML.

- A real finding whose pentest check failed is marked "confirmed by pentest". A failed
  check that no finding explains becomes an issue of its own
- Order: confirmed, high, pentest-only, medium, low. False positives are listed with
  the model's reason, so a developer can disagree
- The template builds every table and number. The LLM only writes the summary and next
  steps, from the triaged findings (never the code). If it fails, plain fallback text is used
- Everything from findings or the model is HTML-escaped (the code is untrusted)
- `ai/report.mjs` (merge and sort), `ai/template.mjs` (HTML), `ai/report-handler.mjs`
- Preview without AWS: `cd ai && node test/preview.mjs`, then open `build/report-preview.html`

## Choosing the LLM (triage and report)
Pick the LLM with Terraform variables (all in `ai/model.mjs`):
- Bedrock (default): `-var llm_model=<bedrock model id>`, runs as LabRole, no key
- Any OpenAI-style API (DeepSeek, Groq, Gemini, OpenAI): store the key once with
  `aws ssm put-parameter --name /scanpilot/llm-key --type SecureString --value <key>`, then
  `-var llm_provider=openai -var llm_model=<model> -var llm_base_url=<url> -var llm_api_key_param=/scanpilot/llm-key`
- Provider-specific settings go in `-var llm_options=<json>`. Reasoning models can spend the whole
  token budget thinking, so for DeepSeek V4 turn it off: `{"thinking":{"type":"disabled"}}`
- `llm-deepseek.tfvars` has the full DeepSeek setup we deploy with: `-var-file=llm-deepseek.tfvars`

Local test, no AWS needed: `cd ai && npm install && npm test`.
Scoring the real model on `sample-app` against the answer key in `ai/test/expected.json`:
see the top of `ai/test/evaluate.mjs`.

## Pentest stage (Sam's part)
The `Pentest` step calls the `scanpilot-pentest` Lambda, which runs the pentest Docker image
(`pentest/Dockerfile`, on AWS's Lambda Node 22 base image) in the private subnets. Its
traffic leaves only through the NAT and the pentest security group (80/443 out).

1. Looks the target up in the `targets` table and refuses it unless it is `verified`
2. Runs the checks triage picked, plus `AUTH_MISSING` and `SECURITY_HEADERS` every time
   (they test the API's configuration, which no line of code points to). With no triage
   (`pentest_only`), all 6 run
3. Sends each check to the path the target registered for it, e.g. SQL injection to
   `/api/user`, since `tester.js` tests one URL per check
4. Writes `findings/<customer_id>/<job_id>/pentest.json`

Why a Lambda and not Fargate (the proposal): a scan is 6 checks and finishes in seconds,
and a Fargate task takes 30 to 60 seconds just to start. The Lambda gets the same isolation
(private subnet, security group, NAT). Fargate is the upgrade path for long-running tools.

- `pentest/handler.mjs`: the Lambda; `pentest/checks.mjs`: which checks run, and where
- `pentest/push.ps1`: build, push to ECR and print the scan-on-push results
- `server.js` is still in the image, so it also runs the original Express API:
  `docker run --rm -p 3000:3000 --entrypoint node scanpilot-pentest:v2 server.js`
- Demo target (`test-target.tf`): `test-target.js` on an EC2 instance, port 80, only
  reachable from the NAT gateway's IP. Registered as `test-target.scanpilot.local`

### SSRF guard
Customers choose the targets, so `pentest/guard.js` stops the scanner from being pointed
at our own infrastructure:

- Private, loopback and link-local addresses are refused, including the ECS task metadata
  endpoint `169.254.170.2` that hands out the task's credentials. Security groups don't
  filter link-local traffic, so this has to happen in the application
- The check runs in the DNS lookup the socket connects with, so a name that resolves to a
  private address is caught, and DNS rebinding can't swap the address after the check
- Redirects are returned, not followed, so a target can't bounce the scanner elsewhere
- Only `http` and `https`. A blocked target shows up as an `ERROR` result with the reason

- In AWS: `.\demo.ps1 -Target metadata-probe.scanpilot.local` scans a "verified" target that
  points at `169.254.170.2`. Every check comes back `ERROR ... private or internal address`

Local test: `cd pentest && npm install && npm test`

## Clean up
`terraform destroy` in this folder after every session (NAT costs money per hour).
Leave `bootstrap/` and the two buckets alone. Next session: fresh lab credentials, then `terraform apply` again.
