variable "region" {
  type    = string
  default = "us-east-1"
}

variable "project" {
  type    = string
  default = "scanpilot"
}

variable "demo_api_key" {
  description = "Demo customer API key. Only its SHA-256 hash is stored in DynamoDB."
  type        = string
  default     = "sp-demo-key-123"
  sensitive   = true
}

variable "enable_nat" {
  description = "The NAT gateway costs money per hour. Set false for sessions that don't need pentest egress."
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Email for failed-run alerts. Leave empty to skip the subscription."
  type        = string
  default     = ""
}

variable "pentest_image_tag" {
  description = "Tag of the pentest image in ECR, pushed with pentest/push.ps1"
  type        = string
  default     = "v2"
}

# LLM for the triage and report stages. See ai/model.mjs.
variable "llm_provider" {
  description = "bedrock, or openai for any API that uses the OpenAI chat format"
  type        = string
  default     = "bedrock"

  validation {
    condition     = contains(["bedrock", "openai"], var.llm_provider)
    error_message = "llm_provider must be bedrock or openai."
  }
}

variable "llm_model" {
  description = "Bedrock model ID, or the model name for the openai provider"
  type        = string
  default     = "amazon.nova-lite-v1:0" # to be confirmed in the Bedrock check
}

variable "llm_base_url" {
  description = "Only for the openai provider, e.g. https://api.groq.com/openai/v1"
  type        = string
  default     = ""
}

variable "llm_api_key_param" {
  description = "Only for the openai provider: name of the SSM SecureString that holds the API key"
  type        = string
  default     = ""
}

variable "llm_options" {
  description = "Only for the openai provider: JSON added to each request, e.g. {\"thinking\":{\"type\":\"disabled\"}} for DeepSeek"
  type        = string
  default     = "{}"

  validation {
    condition     = can(jsondecode(var.llm_options))
    error_message = "llm_options must be valid JSON."
  }
}
