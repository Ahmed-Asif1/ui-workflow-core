/** Product descriptions for existing scoped workflows, not another execution engine. */
import {PROFILES} from './workflow-profiles.mjs';
const groups=[
 {id:'interface',profile:'ui',profiles:['ui'],title:'Interface & behavior',icon:'website',summary:'Refine the layout, visual hierarchy and details while keeping the important interactions intact.',outputs:['Staged UI changes','Responsive layout','Keyboard and behavior review'],detail:'Your selected model uses the interface and preservation guidance. Build and browser evidence remain separate from design judgment.'},
 {id:'audit',profile:'audit',profiles:['audit'],title:'Audit findings & fixes',icon:'shield',summary:'Use deterministic scan findings as evidence, then ask AI to verify and prepare focused repairs.',outputs:['Locally measured findings','AI-reviewed priorities','Staged fixes for review'],detail:'The local audit does not require AI. AI assistance receives the selected findings and inspects relevant source before proposing repairs.'},
 {id:'search',profile:'seo-ai-search',profiles:['seo','ai-search','seo-ai-search'],title:'Search & useful content',icon:'search',summary:'Improve how the page describes itself to search engines and how clearly its content answers people.',outputs:['Page structure','Metadata and headings','AI-search guidance'],detail:'SEO, AEO and GEO in your brief select the relevant focus. Source findings identify missing declarations; they do not predict rankings, indexing or AI citations.'},
 {id:'architecture',profile:'architecture',profiles:['architecture'],title:'Project structure & impact',icon:'graph',summary:'Understand which selected files depend on each other before making a change.',outputs:['Scoped import map','Change impact','Optional Graphify analysis'],detail:'The model can read the bounded project map. Graphify is a separate local analysis on a copied snapshot; neither path grants access beyond the selected project scope.'},
];
for(const group of groups){if(!group.profiles.includes(group.profile))throw Error('Workflow default is outside its supported profiles');}
for(const group of groups)for(const profile of group.profiles)if(!PROFILES.includes(profile))throw Error('Workflow catalogue refers to an unavailable profile');
export const workflowCatalog=Object.freeze(groups.map(group=>Object.freeze(group)));
export const hubToolGroups=Object.freeze([
 {id:'references',title:'References & direction',icon:'palette',description:'Private reference selection, comparison boards and project palettes.',reach:'Selected images and guidance can enter the model request.'},
 {id:'assets',title:'Assets & typography',icon:'assets',description:'Retained-original image and font preparation with provenance.',reach:'Available in the hub; not an arbitrary model execution tool.'},
 {id:'verification',title:'Browser & performance',icon:'measure',description:'Local captures, trusted builds and measured performance helpers.',reach:'Studio runs its approved checks; broader audits are selected in the hub.'},
 {id:'motion',title:'Motion & presentations',icon:'motion',description:'Task-specific animation, media and presentation workflows.',reach:'Available as optional hub workflows; not a promised Studio generation mode.'},
]);
