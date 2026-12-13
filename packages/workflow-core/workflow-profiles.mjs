/** Request-scoped source analysis. No network, imported code execution or ranking verdict. */
let parseHtml = null;
try {
 ({ parse: parseHtml } = await import('parse5'));
} catch {
 parseHtml = null;
}
export const PROFILES=['ui','audit','seo','ai-search','seo-ai-search','architecture'];
export function selectProfile(explicit,brief=''){
 if(explicit!==undefined&&explicit!=='auto'){if(!PROFILES.includes(explicit))throw Error('Unsupported workflow profile');return explicit;}
 const seo=/\bSEO\b|search engine optim/i.test(brief),ai=/\b(?:AGO|AEO|GEO)\b|AI[- ]search|answer[- ]engine|generative engine/i.test(brief);
 if(/\bAI-assisted audit\b|\baudit findings\b/i.test(brief))return 'audit';
 return seo&&ai?'seo-ai-search':seo?'seo':ai?'ai-search':/\bgraphify\b|dependency graph|project architecture/i.test(brief)?'architecture':'ui';
}
export function focusInstructions(profile='ui'){
 if(profile==='audit')return `Role: AI-assisted audit reviewer and repair planner.

Use the local deterministic report as evidence to investigate, not as a verdict to repeat. Verify each selected finding against its cited source and the smallest amount of neighboring code needed. Respect the reported severity and proof level; prioritize supported critical/high findings, then medium/low. Separate confirmed source evidence from interpretation, uncertainty and likely false positives. Explain the impact briefly and propose a focused correction only when the cited source supports it. Keep unrelated layout, behavior, dependencies and files untouched. Never claim to have rerun a scanner, executed code or verified a fix. Return a concise proposal summary with the finding IDs/paths addressed and put unresolved or unsupported findings in uncertainties. The normal local validation and human review determine whether a proposed fix passes.`;
 if(profile==='seo')return `Role: technical SEO reviewer.

Use workflowAnalysis as a checklist of source-level signals, then inspect the affected HTML page and its actual route/content source before changing it. Prioritize crawlable page titles and descriptions, language, meaningful heading hierarchy, canonical and robots declarations, internal links, and accurate structured data. Treat an absent static HTML signal as unverified when the site renders pages through React/Next or another client/server route; identify the route source and avoid asserting a live crawl result. Make only changes supported by the brief and project facts. Never invent a production domain, company details, authors, dates, reviews, ranking gains, indexing status or schema claims. Preserve page meaning, navigation and behavior; leave visual redesign out unless explicitly requested. State what still needs a rendered or public-host check.`;
 if(profile==='ai-search')return `Role: answer-engine and AI-search content reviewer.

Inspect the relevant page and source content, not just metadata flags. Help a person or answer system identify the page topic, entities, direct answer, supporting details and trustworthy sources from visible, crawlable content. Improve clarity and attribution only when the project provides reliable facts; preserve authorship and dates as found. Use workflowAnalysis as limited source evidence, and treat missing static HTML findings as unverified for rendered routes. Do not keyword-stuff, mass-produce thin content, add fabricated FAQs/reviews, invent sources or claim AI citations, rankings, indexing or special markup requirements. Preserve useful content, links and behavior, and do not redesign the interface unless asked. Return the smallest evidence-backed content or metadata changes and name any facts the owner must supply.`;
 if(profile==='seo-ai-search')return `Role: technical SEO and AI-search reviewer.

First inspect workflowAnalysis for source-level gaps, then read the affected page plus its route and content source. Address crawlable titles/descriptions, language, heading hierarchy, canonical/robots declarations, internal links and truthful structured data; improve direct answers, entity clarity and source attribution where the page content supports it. Treat static-HTML absences as unverified on rendered routes and distinguish source inspection from live crawling. Preserve useful content and behavior. Do not invent domains, business facts, credentials, dates, reviews, schema claims, rankings, indexing or AI citations; avoid keyword stuffing, thin pages and fabricated FAQ content. Do not redesign the interface unless explicitly asked. Make only the smallest supported changes and state the rendered/public-host checks or owner facts still needed.`;
 if(profile==='architecture')return `Role: project mapper and change-impact analyst.

Start with workflowAnalysis, then query get_project_map for the specific route, component, dependency or impact question. Read only the relevant entry points and neighboring files needed to confirm the map. Explain relationships with exact paths and distinguish observed imports from unresolved imports, aliases inferred lexically, and guesses. This map covers the bounded snapshot; it is not a complete compiler, runtime, route or deployment graph. Do not infer code edits from a mapping request. If the brief explicitly requests an implementation, use the map to identify the smallest affected set, inspect those files, preserve behavior and describe the impact of the changes. State any missing project context that prevents a reliable conclusion.`;
 return `Role: interface designer and implementation partner.

Read the brief, project instructions/design rules, existing interface and named preserved behaviors before choosing an approach. Inspect the complete files you plan to change and the shared components/styles that control them. Use attached references only when their image bytes are actually available; treat them as visual direction, not permission to copy assets. Create a distinctive, coherent composition that fits the project's design system, with clear hierarchy, readable typography, responsive layouts, accessible contrast and focus, and complete interaction states. Preserve unrelated routes, content, navigation, state and behavior. Avoid generic card-grid redesigns, unnecessary dependencies and invented product claims. Propose only permitted files. Report actual edits and uncertainties; never claim a browser, build or behavior check ran unless it did.`;
}
export function summarizeWorkflowAnalysis(profile,analysis){
 if(!analysis)return undefined;
 if(profile==='architecture'){
  const indegree=new Map();for(const edge of analysis.edges??[])indegree.set(edge.target,(indegree.get(edge.target)??0)+1);
  return {profile,engine:analysis.engine,nodeCount:analysis.nodes?.length??0,edgeCount:analysis.edges?.length??0,unresolvedCount:analysis.unresolved?.length??0,topHubs:[...indegree.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,8).map(([path,imports])=>({path,imports})),unresolved:(analysis.unresolved??[]).slice(0,12),limits:analysis.limits};
 }
 const pages=analysis.pages??[],attention=pages.filter(page=>Object.values(page.checks??{}).some(value=>!['present','one-heading','absolute-url-present','json-present-unverified','no-html-noindex-detected'].includes(value)));
 return {profile,scope:analysis.scope,pageCount:pages.length,attentionCount:attention.length,attentionPages:attention.slice(0,20),omittedAttentionPages:Math.max(0,attention.length-20),ranking:analysis.ranking,aiVisibility:analysis.aiVisibility,limits:analysis.limits};
}
function escapeRegExp(value){return value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function isPathCitedInText(filePath,normalizedText){
 if(!filePath||!normalizedText)return false;
 const cleanPath=filePath.replaceAll('\\','/');
 const re=new RegExp(`(?:^|[\\s"'\\(\`\\[/])${escapeRegExp(cleanPath)}(?:$|[\\s"'\\)\`\\]:,.;!?/])`);
 return re.test(normalizedText);
}
export function focusSourceFiles(files,profile,brief){
 if(profile!=='audit')return files;
 const normalizedBrief=String(brief??'').replaceAll('\\','/');
 const cited=new Set(files.filter(file=>file.kind==='text'&&typeof file.content==='string'&&isPathCitedInText(file.path,normalizedBrief)).map(file=>file.path));
 return files.map(file=>{
  if(file.kind!=='text'||cited.has(file.path)||typeof file.content!=='string')return file;
  const {content,...metadata}=file;return metadata;
 });
}
export function analyzeSearch(files,profile){
 const pages=[];
 for(const file of files.filter(f=>f.kind==='text'&&f.path.endsWith('.html'))){
  if(!parseHtml){
   const html=file.content;
   const titlePresent=/<title\b[^>]*>[^<]+<\/title>/i.test(html);
   const descPresent=/<meta\b[^>]*\bname\s*=\s*["']description["'][^>]*\bcontent\s*=\s*["'][^"']+["']/i.test(html);
   const canonMatch=/<link\b[^>]*\brel\s*=\s*["'][^"']*\bcanonical\b[^"']*["'][^>]*\bhref\s*=\s*["']([^"']+)["']/i.exec(html);
   const langPresent=/<html\b[^>]*\blang\s*=\s*["'][^"']+["']/i.test(html);
   const h1Count=[...html.matchAll(/<h1\b[^>]*>[\s\S]*?<\/h1>/gi)].filter(m=>m[0].replace(/<[^>]+>/g,'').trim().length>0).length;
   const noindex=/<meta\b[^>]*\bname\s*=\s*["']robots["'][^>]*\bcontent\s*=\s*["'][^"']*\bnoindex\b/i.test(html);
   const ldBlocks=[...html.matchAll(/<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
   let structuredData=ldBlocks.length?'json-present-unverified':'missing';
   for(const block of ldBlocks)try{JSON.parse(block[1].trim());}catch{structuredData='invalid-json';}
   pages.push({path:file.path,checks:{title:titlePresent?'present':'missing',description:descPresent?'present':'missing',canonical:canonMatch?/^https?:\/\//.test(canonMatch[1])?'absolute-url-present':'review-relative-url':'missing',language:langPresent?'present':'missing',mainHeading:h1Count===1?'one-heading':'review-heading-structure',robots:noindex?'noindex-declared':'no-html-noindex-detected',structuredData}});
   continue;
  }
  const elements=[];function walk(node){if(node.tagName)elements.push(node);for(const n of node.childNodes??[])walk(n);}walk(parseHtml(file.content));
  const attrs=n=>Object.fromEntries((n.attrs??[]).map(a=>[a.name,a.value])),text=n=>(n.childNodes??[]).map(c=>c.value??text(c)).join('').trim();
  const metadata=elements.filter(n=>n.tagName==='meta').map(attrs),canonical=elements.filter(n=>n.tagName==='link').map(attrs).find(n=>n.rel?.split(/\s+/).includes('canonical'))?.href;
  const ld=elements.filter(n=>n.tagName==='script'&&attrs(n).type==='application/ld+json');let structuredData=ld.length?'json-present-unverified':'missing';for(const n of ld)try{JSON.parse(text(n));}catch{structuredData='invalid-json';}
  pages.push({path:file.path,checks:{title:elements.some(n=>n.tagName==='title'&&text(n))?'present':'missing',description:metadata.some(n=>n.name?.toLowerCase()==='description'&&n.content?.trim())?'present':'missing',canonical:canonical?/^https?:\/\//.test(canonical)?'absolute-url-present':'review-relative-url':'missing',language:elements.some(n=>n.tagName==='html'&&attrs(n).lang?.trim())?'present':'missing',mainHeading:elements.filter(n=>n.tagName==='h1'&&text(n)).length===1?'one-heading':'review-heading-structure',robots:metadata.some(n=>n.name?.toLowerCase()==='robots'&&/\bnoindex\b/i.test(n.content??''))?'noindex-declared':'no-html-noindex-detected',structuredData}});
 }
 return{version:1,profile,scope:'HTML source inspection only',pages,ranking:'not-measured',aiVisibility:'not-measured',manualChecks:['Verify crawl/index access and rendered main content on the actual host','Use accurate, useful content with clear sources, authorship and update dates where relevant','Match structured data to visible truthful content; do not invent FAQ, reviews or business claims','Measure actual search results separately; no placement or AI-citation guarantee'],limits:['Client-rendered routes need browser inspection','No robots.txt, sitemap, HTTP headers, search-console or crawler verification performed']};
}
export function buildProjectMap(files, projectMetadata = null){
 const known=new Set(files.map(f=>f.path)),edges=[],unresolved=[];
 const hasSrcRoot=[...known].some(p=>p.startsWith('src/'));
 const resolveAlias=(specifier)=>{
  if(specifier.startsWith('@/')){
   const rest=specifier.slice(2);
   return hasSrcRoot&&[...known].some(p=>p.startsWith('src/'+rest.split('/')[0]))?'src/'+rest:known.has(rest)||[...known].some(p=>p.startsWith(rest))?rest:'src/'+rest;
  }
  if(specifier.startsWith('~/')){
   const rest=specifier.slice(2);
   return hasSrcRoot?'src/'+rest:rest;
  }
  return null;
 };
 for(const file of files.filter(f=>f.kind==='text'&&/\.[cm]?[jt]sx?$/.test(f.path))){
  for(const match of file.content.matchAll(/(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s*)['"]([^'"]+)['"]/g)){
   const target=match[1];
   let base=null;
   if(target.startsWith('.')){
    const parts=file.path.split('/');parts.pop();let escaped=false;
    for(const part of target.split('/')){if(part==='..'){if(!parts.length){escaped=true;break;}parts.pop();}else if(part!=='.')parts.push(part);}
    if(escaped){unresolved.push({source:file.path,import:target.slice(0,200)});continue;}
    base=parts.join('/');
   }else{
    base=resolveAlias(target);
    if(!base)continue;
   }
   const found=[base,...['.ts','.tsx','.js','.jsx','.mjs','.css','.json','/index.ts','/index.tsx','/index.js'].map(e=>base+e)].find(p=>known.has(p));
   if(found){if(!edges.some(e=>e.source===file.path&&e.target===found))edges.push({source:file.path,target:found});}else unresolved.push({source:file.path,import:target.slice(0,200)});
  }
 }
 return{version:2,engine:'snapshot-import-map',nodes:[...known],edges,unresolved:unresolved.slice(0,300),...(projectMetadata?.detectedModules?{detectedModules:projectMetadata.detectedModules}:{}),limits:['Lexical relative and @/ / ~/ alias import map, not a complete compiler graph','External packages and files outside the snapshot are not resolved','Large-project selection uses includeDirs or auto-scoping']};
}

const ORIENTATION_STOPWORDS=new Set(['the','and','for','are','not','but','use','all','can','our','out','with','from','that','this','into','make','keep','working','existing','please','design','change','update','improve','responsive','page','pages','file','files']);
const ENTRY_FILE_RE=/^(?:index\.html|public\/index\.html|src\/(?:App|main|index)\.[cm]?[jt]sx?|app\/(?:layout|page)\.[cm]?[jt]sx?|(?:src\/|app\/|public\/)?(?:styles|globals|index)\.css)$/i;

/** Small, heuristic project orientation for multi-file runs; never a compiler or route verdict. */
export function summarizeProjectOrientation(files, projectMetadata = null, brief = '', mustPreserve = []) {
 const textFiles=(files??[]).filter(f=>f?.kind==='text'&&typeof f.content==='string');
 if(textFiles.length<8)return null;
 const graph=buildProjectMap(textFiles,projectMetadata), incoming=new Map(), outgoing=new Map();
 for(const edge of graph.edges){incoming.set(edge.target,(incoming.get(edge.target)??0)+1);outgoing.set(edge.source,(outgoing.get(edge.source)??0)+1);}
 const normalizedBrief=String(brief??'').replaceAll('\\','/');
 const tokenize=(text)=>[...new Set(String(text??'').toLowerCase().match(/[a-z0-9_-]{3,}/g)??[])].filter(w=>!ORIENTATION_STOPWORDS.has(w));
 const briefWords=tokenize(brief);
 const preserveWords=tokenize(Array.isArray(mustPreserve)?mustPreserve.join(' '):'');
 const relevance=(file)=>{
  const lower=file.path.toLowerCase();
  let score=isPathCitedInText(file.path,normalizedBrief)?10:0;
  for(const w of briefWords)if(lower.includes(w))score+=2;
  for(const w of preserveWords)if(lower.includes(w))score+=1;
  if(ENTRY_FILE_RE.test(file.path))score+=1;
  return score;
 };
 const likelyFiles=textFiles.map(f=>({path:f.path,imports:incoming.get(f.path)??0,importsFrom:outgoing.get(f.path)??0,relevance:relevance(f)}))
  .sort((a,b)=>b.relevance-a.relevance||b.imports-a.imports||a.path.localeCompare(b.path)).slice(0,8);
 const selected=new Set(likelyFiles.map(f=>f.path));
 const connections=graph.edges.filter(e=>selected.has(e.source)||selected.has(e.target)).slice(0,12);
 return {scope:'bounded project snapshot',textFileCount:textFiles.length,detectedModules:projectMetadata?.detectedModules??undefined,likelyFiles:likelyFiles.map(({relevance,...file})=>file),connections,limits:['File relevance is heuristic and lexical; import edges are approximate. Inspect source before editing.','Routes, dynamic imports, aliases, generated files, and external packages may be missing.']};
}
