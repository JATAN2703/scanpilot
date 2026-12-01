# The two stages that use an LLM, built from one zip of ai/ with different handlers:
# triage labels the SAST findings and picks pentest checks, report builds the final report.
# Run "npm install" in ai/ before terraform apply, so adm-zip ends up in the zip.
data "archive_file" "ai" {
  type        = "zip"
  source_dir  = "${path.module}/ai"
  output_path = "${path.module}/build/ai.zip"
  excludes = [
    "test/triage-test.mjs", "test/report-test.mjs", "test/evaluate.mjs",
    "test/preview.mjs", "test/expected.json"
  ]
}

locals {
  ai_stages = {
    triage = "triage-handler.handler"
    report = "report-handler.handler"
  }
}

resource "aws_cloudwatch_log_group" "ai" {
  for_each          = local.ai_stages
  name              = "/aws/lambda/${local.name}-${each.key}"
  retention_in_days = 7
}

resource "aws_lambda_function" "ai" {
  for_each                       = local.ai_stages
  function_name                  = "${local.name}-${each.key}"
  role                           = local.lab_role
  runtime                        = "nodejs22.x"
  handler                        = each.value
  filename                       = data.archive_file.ai.output_path
  source_code_hash               = data.archive_file.ai.output_base64sha256
  timeout                        = 90 # the model call alone can take up to 60s
  memory_size                    = 512
  reserved_concurrent_executions = local.concurrency[each.key]

  environment {
    variables = {
      PROVIDER      = var.llm_provider
      MODEL_ID      = var.llm_model
      BASE_URL      = var.llm_base_url
      API_KEY_PARAM = var.llm_api_key_param
      MODEL_OPTIONS = var.llm_options
    }
  }

  depends_on = [aws_cloudwatch_log_group.ai]
}
