# LLM settings for DeepSeek, used because Learner Lab roles can't call Bedrock.
#   terraform apply -var-file=llm-deepseek.tfvars
# The key itself is in SSM (see README, "Choosing the LLM"); this only names the parameter.
llm_provider      = "openai"
llm_model         = "deepseek-v4-flash"
llm_base_url      = "https://api.deepseek.com"
llm_api_key_param = "/scanpilot/llm-key"

# V4 models think before answering by default. For triage that tripled the time and
# didn't improve accuracy (see ai/test/evaluate.mjs), so it's turned off.
llm_options = "{\"thinking\":{\"type\":\"disabled\"}}"
