/** OpenRouter wire adapter. Inject transport only in controlled tests, never from browser input. */
const API='https://openrouter.ai/api/v1';
import { ProviderError } from './provider-error.mjs';
import { httpError, responseFailure } from './http-error.mjs';
export { ProviderError } from './provider-error.mjs';
export const PROVIDER_TIMEOUT_MS=90000;
const fail=(code,message)=>{throw new ProviderError(code,message);};
async function boundedJson(response,limit){
 const chunks=[];let size=0;
 if(!response.body)fail('empty-response','The provider returned no response. Review status before trying again.');
 const reader=response.body.getReader();
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)fail('response-limit','The provider response exceeded the byte limit. No revision was submitted.');chunks.push(Buffer.from(value));}}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
 try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{fail('invalid-response','The provider returned invalid JSON. No automatic retry was made.');}
}
const number=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0?value:null;
export function createOpenRouter({fetchImpl=fetch}={}){
 async function request(route,options,limit){
  let response;
  try{response=await fetchImpl(API+route,{...options,redirect:'error'});}catch(error){if(options.signal?.aborted)throw error;fail('network','OpenRouter could not be reached. No automatic retry was made; upstream cost may be unknown.');}
  if(!response.ok)throw await httpError(response,'openrouter');
  return boundedJson(response,limit);
 }
 function prepareTurn({payload,history=[],tools,completionRequired=false,turnInstruction}){
   const extra=[];let images=[];const flush=()=>{if(images.length){extra.push({role:'user',content:[{type:'text',text:'Images returned by the preceding tools.'},...images]});images=[];}};for(const m of history){if(m.role==='tool'){if(m.result?.image){extra.push({role:'tool',tool_call_id:m.toolCallId,content:JSON.stringify({status:'image attached in next message'})});images.push({type:'image_url',image_url:{url:`data:${m.result.image.mimeType};base64,${m.result.image.data}`}});}else extra.push({role:'tool',tool_call_id:m.toolCallId,content:JSON.stringify(m.result)});}else{flush();extra.push(m);}}flush();
   return {...payload,messages:[...payload.messages,...(turnInstruction?[{role:'system',content:turnInstruction}]:[]),...extra],...(tools?{tools:tools.map(t=>({type:'function',function:t}))}:{}),...(completionRequired?{tool_choice:{type:'function',function:{name:'submit_revision'}}}:{})};
 }
 return {
  prepareTurn,
  id:'openrouter',name:'OpenRouter',destination:API+'/chat/completions',capabilities:{text:true,images:false},
  async models({signal}={}){
   const result=await request('/models',{signal:signal??AbortSignal.timeout(15000)},6*1024*1024);
   if(!Array.isArray(result.data))fail('catalogue','OpenRouter returned an invalid model catalogue. Try loading models again.');
   return result.data.filter(m=>/^[a-zA-Z0-9][\w./:-]{0,160}$/.test(m.id)&&m.architecture?.input_modalities?.includes('text')&&m.architecture?.output_modalities?.includes('text')&&m.supported_parameters?.includes('response_format')&&m.supported_parameters?.includes('max_tokens'))
    .slice(0,2000).map(m=>({id:m.id,name:typeof m.name==='string'?m.name.slice(0,200):m.id,contextLength:m.context_length,maxCompletionTokens:m.top_provider?.max_completion_tokens??null,pricing:m.pricing??{},supportsTools:m.supported_parameters.includes('tools'),supportsImages:m.architecture.input_modalities.includes('image')}));
  },
  async turn({apiKey,payload,history=[],tools,completionRequired=false,turnInstruction,signal,prepared}){
   const result=await request('/chat/completions',{method:'POST',signal,headers:{authorization:'Bearer '+apiKey,'content-type':'application/json'},body:JSON.stringify(prepared ?? prepareTurn({payload,history,tools,completionRequired,turnInstruction}))},8*1024*1024);
   const cachedTokens=number(result.usage?.prompt_tokens_details?.cached_tokens??result.usage?.cached_tokens);
   const usage=result.usage?{promptTokens:number(result.usage.prompt_tokens),completionTokens:number(result.usage.completion_tokens),costUsd:number(result.usage.cost),...(cachedTokens!=null?{cachedTokens}:{})}:null;
   const reject=(code,message)=>{const error=new ProviderError(code,message);error.usage=usage;throw error;};
   if(result.error)reject('provider-error','OpenRouter reported a generation error. Check its activity before retrying.');
   const choice=result.choices?.[0],message=choice?.message;if(!message||!['stop','tool_calls'].includes(choice.finish_reason))throw responseFailure('openrouter',choice?.finish_reason,usage);
   const assistant={role:'assistant',content:message.content??null,...(message.tool_calls?{tool_calls:message.tool_calls}:{}),...(message.reasoning_details?{reasoning_details:message.reasoning_details}:{})};
   if(JSON.stringify(assistant).includes(apiKey))reject('credential-output','The model returned a credential and its output was discarded.');
   let calls;try{calls=(message.tool_calls??[]).map(c=>({id:c.id,name:c.function.name,args:JSON.parse(c.function.arguments)}));}catch{reject('tool-format','The model returned invalid tool arguments.');}
   return {assistant,calls,text:typeof message.content==='string'?message.content:'',usage};
  },
  async generate({apiKey,payload,signal,prepared}){
   const result=await request('/chat/completions',{method:'POST',signal,headers:{authorization:'Bearer '+apiKey,'content-type':'application/json'},body:JSON.stringify(prepared ?? payload)},768*1024);
   const cachedTokens=number(result.usage?.prompt_tokens_details?.cached_tokens??result.usage?.cached_tokens);
   const usage=result.usage?{promptTokens:number(result.usage.prompt_tokens),completionTokens:number(result.usage.completion_tokens),costUsd:number(result.usage.cost),...(cachedTokens!=null?{cachedTokens}:{})}:null;
   const rejected=(code,message)=>{const error=new ProviderError(code,message);error.usage=usage;throw error;};
   // Never propagate provider error text, request IDs or arbitrary metadata into durable state.
   if(result.error)rejected('provider-error','OpenRouter reported a generation error. Check its activity before approving another attempt.');
   const choice=result.choices?.[0],content=choice?.message?.content;
   if(choice?.finish_reason!=='stop'||typeof content!=='string'||Buffer.byteLength(content)>512*1024)throw responseFailure('openrouter',choice?.finish_reason,usage);
   if(content.includes(apiKey))rejected('credential-echo','The response contained a credential and was discarded. Revoke that key before another request.');
   let proposal;try{proposal=JSON.parse(content);}catch{rejected('invalid-proposal','The model did not return a JSON proposal. No repair call or automatic retry was made.');}
   return {proposal,usage};
  }
 };
}
