/** Google AI Studio / Gemini Developer API. Server-side key headers only. */
import {ProviderError} from './openrouter.mjs';
import {httpError,responseFailure} from './http-error.mjs';
const API='https://generativelanguage.googleapis.com/v1beta';
const numeric=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0?v:null;
const failure=(code,message,usage)=>{const error=new ProviderError(code,message);if(usage)error.usage=usage;throw error;};
async function json(response,limit=8*1024*1024){let size=0;const chunks=[],reader=response.body?.getReader();if(!reader)failure('empty-response','Google returned an empty response.');try{for(;;){const {value,done}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)failure('response-limit','Google response exceeded the byte limit.');chunks.push(Buffer.from(value));}}finally{await reader.cancel().catch(()=>{});reader.releaseLock();}try{return JSON.parse(Buffer.concat(chunks));}catch{failure('invalid-response','Google returned invalid response data.');}}
export function createGemini({fetchImpl=fetch}={}){
 async function request(route,{apiKey,signal,body}){
  let response;try{response=await fetchImpl(API+route,{method:body?'POST':'GET',signal:signal??AbortSignal.timeout(15000),redirect:'error',headers:{'x-goog-api-key':apiKey,'content-type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});}catch(error){if(signal?.aborted)throw error;failure('network','Google could not be reached. No automatic retry was made.');}
  if(!response.ok)throw await httpError(response,'gemini');
  return json(response);
 }
 function buildPayload({model,messages,maxOutputTokens,tools}){
  const contents=messages.filter(m=>m.role!=='system').map(m=>({role:m.role==='assistant'?'model':'user',parts:[{text:m.content}]}));
  const result={model,systemInstruction:{parts:messages.filter(m=>m.role==='system').map(m=>({text:m.content}))},contents,generationConfig:{maxOutputTokens,...(!tools?.length?{responseMimeType:'application/json'}:{})}};
  if(tools?.length)result.tools=[{functionDeclarations:tools.map(t=>({name:t.name,description:t.description,parametersJsonSchema:t.parameters}))}];
  return result;
 }
 function prepareTurn({payload,history=[],tools,completionRequired=false,turnInstruction}){
  const {model,...initial}=payload;if(!/^gemini-[a-z0-9._-]{1,120}$/i.test(model))failure('model','Choose a valid Gemini model from the loaded catalogue.');
  const contents=[...initial.contents];let responses=null;for(const item of history){if(item.role==='tool'){if(!responses){responses={role:'user',parts:[]};contents.push(responses);}responses.parts.push({functionResponse:{...(item.toolCallId?{id:item.toolCallId}:{}),name:item.name,response:{result:item.result?.image?{status:'image attached'}:item.result}}});if(item.result?.image)responses.parts.push({inlineData:{mimeType:item.result.image.mimeType,data:item.result.image.data}});}else{responses=null;contents.push(item.role==='user'&&typeof item.content==='string'?{role:'user',parts:[{text:item.content}]}:item);}}
  return {...initial,contents,...(turnInstruction?{systemInstruction:{parts:[...(initial.systemInstruction?.parts??[]),{text:turnInstruction}]}}:{}),...(tools?{tools:[{functionDeclarations:tools.map(t=>({name:t.name,description:t.description,parametersJsonSchema:t.parameters}))}]}:{}),...(completionRequired?{toolConfig:{functionCallingConfig:{mode:'ANY',allowedFunctionNames:['submit_revision']}}}:{})};
 }
 async function turn({apiKey,payload,history=[],tools,completionRequired=false,turnInstruction,signal,prepared}){
  const {model}=payload;
  const result=await request(`/models/${model}:generateContent`,{apiKey,signal,body:prepared ?? prepareTurn({payload,history,tools,completionRequired,turnInstruction})});
  const cachedTokens=numeric(result.usageMetadata?.cachedContentTokenCount);
  const usage=result.usageMetadata?{promptTokens:numeric(result.usageMetadata.promptTokenCount),completionTokens:numeric(result.usageMetadata.totalTokenCount!=null&&result.usageMetadata.promptTokenCount!=null?Math.max(0,result.usageMetadata.totalTokenCount-result.usageMetadata.promptTokenCount):result.usageMetadata.candidatesTokenCount),costUsd:null,...(cachedTokens!=null?{cachedTokens}:{})}:null;
  const candidate=result.candidates?.[0];if(candidate?.finishReason!=='STOP'||!Array.isArray(candidate.content?.parts))throw responseFailure('gemini',candidate?.finishReason,usage);
  const assistant=candidate.content;if(JSON.stringify(assistant).includes(apiKey))failure('credential-output','Google response contained a credential and was discarded.',usage);
  const calls=assistant.parts.flatMap(part=>part.functionCall?[{id:part.functionCall.id,name:part.functionCall.name,args:part.functionCall.args}]:[]),text=assistant.parts.filter(p=>typeof p.text==='string'&&!p.thought).map(p=>p.text).join('');
  return {assistant,calls,text,usage};
 }
 return {id:'gemini',name:'Google AI Studio',destination:API,capabilities:{text:true,images:true,tools:true},buildPayload,prepareTurn,turn,
  async models({apiKey,signal}={}){if(typeof apiKey!=='string'||!apiKey)failure('key-required','Add a Google AI Studio key in Settings before loading its models.');const data=await request('/models?pageSize=200',{apiKey,signal});if(!Array.isArray(data.models))failure('catalogue','Google returned an invalid model catalogue.');return data.models.filter(m=>/^models\/gemini-[a-z0-9._-]{1,120}$/i.test(m.name)&&m.supportedGenerationMethods?.includes('generateContent')&&!/(?:embedding|tts|image|robotics|computer-use)/i.test(m.name)).map(m=>({id:m.name.slice(7),name:m.displayName??m.name.slice(7),contextLength:m.inputTokenLimit,maxCompletionTokens:m.outputTokenLimit,pricing:null,supportsTools:true,supportsImages:true,pricingStatus:'account-tier-required'}));},
  async generate(options){const reply=await turn(options);let proposal;try{proposal=JSON.parse(reply.text);}catch{failure('invalid-proposal','Google did not return a valid JSON revision. No automatic repair call was made.',reply.usage);}return{proposal,usage:reply.usage};},
 };
}
