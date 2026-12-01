// The only file that talks to the LLM. Which model is used is set by env vars:
//   PROVIDER=bedrock  MODEL_ID=<bedrock model id>          (runs as LabRole, no key)
//   PROVIDER=openai   MODEL_ID=<model>  BASE_URL=<api url>  API_KEY_PARAM=<SSM parameter name>
// "openai" works with any API that uses the OpenAI chat format (OpenAI, Groq, Gemini, DeepSeek...).
// MODEL_OPTIONS is optional JSON added to that request, for provider-specific settings,
// e.g. {"thinking":{"type":"disabled"}} so a DeepSeek reasoning model answers directly.
import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';

const MAX_TOKENS = 4000;
const bedrock = new BedrockRuntimeClient({});
const ssm = new SSMClient({});
let apiKey; // kept between invocations of the same Lambda container

const askBedrock = async (system, prompt) => {
  const res = await bedrock.send(new ConverseCommand({
    modelId: process.env.MODEL_ID,
    system: [{ text: system }],
    messages: [{ role: 'user', content: [{ text: prompt }] }],
    inferenceConfig: { maxTokens: MAX_TOKENS, temperature: 0 }
  }));
  return res.output.message.content[0].text;
};

// the key lives in Parameter Store as a SecureString, never in the code or Terraform
const getApiKey = async () => {
  if (!apiKey) {
    const res = await ssm.send(new GetParameterCommand({
      Name: process.env.API_KEY_PARAM,
      WithDecryption: true
    }));
    apiKey = res.Parameter.Value;
  }
  return apiKey;
};

const askOpenAI = async (system, prompt) => {
  const headers = { 'Content-Type': 'application/json' };
  if (process.env.API_KEY_PARAM) headers.Authorization = `Bearer ${await getApiKey()}`;

  const res = await fetch(`${process.env.BASE_URL}/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: process.env.MODEL_ID,
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: prompt }
      ],
      max_tokens: MAX_TOKENS,
      temperature: 0,
      ...JSON.parse(process.env.MODEL_OPTIONS || '{}')
    }),
    signal: AbortSignal.timeout(60000)
  });
  if (!res.ok) {
    throw new Error(`model API returned ${res.status}: ${(await res.text()).slice(0, 300)}`);
  }
  const { message, finish_reason } = (await res.json()).choices[0];
  // a reasoning model can spend the whole budget thinking and return no answer
  if (!message.content && finish_reason === 'length') {
    throw new Error(`model used all ${MAX_TOKENS} tokens before answering (reasoning model? see MODEL_OPTIONS)`);
  }
  return message.content;
};

// system holds the instructions, prompt holds the data (which may be untrusted)
export const askModel = ({ system, prompt }) =>
  (process.env.PROVIDER || 'bedrock') === 'openai' ? askOpenAI(system, prompt) : askBedrock(system, prompt);
