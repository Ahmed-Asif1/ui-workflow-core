/** API v1 definitions for the local Studio boundary. Runtime validation lives in the service/core. */
export type {WorkflowToolName,McpWorkflowToolName,WorkflowProposalVersion,WorkflowRequestIdentity,WorkflowToolDefinition} from './workflow-tool-contract.mjs';
export type RunState='ready'|'running'|'cancelling'|'cancelled'|'waiting-external-response'|'awaiting-human-review'|'failed'|'invalidated'|'accepted'|'rejected';
export type CheckState='passed'|'failed'|'not-run'|'not-reviewed'|'invalidated';
export type JobState='queued'|'running'|'cancelling'|'completed'|'failed'|'cancelled';
export interface ReferenceSelection{selectionId:string;attach:boolean}
export interface RunSpecification{version:1;requestKey:string;adapter:'static-public-v1'|'react-vite-v1';workflowProfile?:'auto'|'ui'|'audit'|'seo'|'ai-search'|'seo-ai-search'|'architecture';project:string;brief:string;mustPreserve:string[];mode:'manual'|'mock';references:ReferenceSelection[];guidance:[];allowStaticCreate?:boolean;projectPolicy?:{editablePaths:string[];createPaths:string[];createRoots?:('src'|'app'|'pages'|'components'|'lib'|'hooks'|'styles'|'public')[];includeDirs?:string[];strictBudget?:boolean};limits?:{maxAttempts:number;packetBytes:number}}
export interface PreflightReport{adapter:RunSpecification['adapter'];files:number;assets:number;contextBytes:number;inputHash:string;sourceFingerprint:string;references:number;mode:'manual'|'mock';memoryVersion:number;preservedBehaviors:string[];omissions:{path:string;reason:string}[]}
export interface StageRecord{id:number;stage:'packet'|'proposal'|'review'|'export';attempt:number;status:'running'|'passed'|'failed'|'interrupted'|'invalidated';startedAt:number;finishedAt:number|null;error:string|null;inputHash:string}
export interface EvidenceReference{id:string;revisionId:string;kind:'browser'|'functional'|'design';outcome:'passed'|'failed';note:string;artifactId:string;valid:boolean}
export interface Finding{status:CheckState;revisionId:string|null;origin?:'operator-import'|'engine-contract-validation';reason?:string;note?:string;artifactId?:string}
export interface RevisionRecord{id:string;revisionId:string|null;status:RunState;mode:'manual'|'mock';project?:string;brief?:string;attempts:StageRecord[];checks:Record<'structural'|'browser'|'functional'|'design',Finding>;evidence:EvidenceReference[];requestPath:string|null;reviewDirectory:string|null;exportDirectory:string|null;error:string|null;acceptance:{decision:'accepted'|'rejected'|null;reason:string|null;valid:boolean}|null}
export interface ProjectMemory{project:string;version:number;content:string;sha256:string|null;path:string|null;createdAt?:number}
export interface LocalJob{id:string;idempotencyKey:string;kind:'start'|'resume';runId:string;runAvailable:boolean;runStatus:RunState|null;status:JobState;attempts:number;cancellationRequested:boolean;error:string|null;createdAt:number;updatedAt:number;history:{attempt:number;status:string;startedAt:number;finishedAt:number|null;error:string|null}[]}
export interface ProviderUsage{promptTokens:number|null;completionTokens:number|null;cachedTokens?:number|null;costUsd:number|null}
export interface ProviderAttempt{id:string;runId:string;providerId:string;model:string;status:'preparing'|'running'|'completed'|'failed'|'cancelled'|'timed-out'|'interrupted';usage:ProviderUsage|null;error:string|null;revisionId:string|null;checkpoint?:{hash:string;dispatchCount:number;bytes:number;at:number};lastValidDraft?:{proposalHash:string;sidecarHash?:string;path:string;at:number;attemptId?:string};continuedFrom?:string;continuedBy?:string;draftRecoveredAt?:number}
export interface ProviderPreview{requireZdr:boolean;consentId:string;runId:string;providerId:string;model:string;destination:string;payloadHash:string;payloadText:string;expiresAt:number;bytes:number;maxOutputTokens:number;maxCostUsd:number;estimatedCeilingUsd:number|null;note:string;continuationAttemptId?:string;checkpointHash?:string}
export type StudioCommand=
 |{kind:'preflight';spec:RunSpecification;memoryVersion?:number}
 |{kind:'start';operationId:string;spec:RunSpecification;memoryVersion?:number;expectedInputHash:string}
 |{kind:'resume';operationId:string;runId:string;responseText?:string}
 |{kind:'cancel-run';runId:string}
 |{kind:'cancel-job';jobId:string}
 |{kind:'decision';runId:string;revisionId:string;decision:'accepted'|'rejected';reason:string}
 |{kind:'save-memory';project:string;content:string;expectedVersion:number}
 |{kind:'evidence';runId:string;revisionId:string;check:'browser'|'functional'|'design';outcome:'passed'|'failed';note:string;reportText:string};
export type ApiResponse<T>={apiVersion:1}&T;
export interface ApiFailure{apiVersion:1;error:string;runId?:string;code?:'PREFLIGHT_CHANGED';canNormalizeSnapshot?:boolean;detectedRoot?:string;detectedKind?:string}
export type LiveActivityStatus='staged'|'writing'|'applied'|'checked';
export interface LiveActivityEntry{path:string;status:LiveActivityStatus;summary?:string;at:number}
export type LiveBatchStatus='active'|'published-ready'|'revoked'|'failed';
export interface LiveRunTelemetry{scopeId:string;paths:string[];batch:number;expiresAt:number;revoked?:boolean;state:'waiting'|'publishing'|'checking'|'passed'|'blocked'|'interrupted';applicationId?:string;batchStatus?:LiveBatchStatus;liveActivity?:LiveActivityEntry[];nextRunId?:string}
export interface RunInfo extends RevisionRecord{project:string;brief:string;mustPreserve:string[];live?:LiveRunTelemetry}
export interface WorkflowStageDefinition{id:'scope-intake'|'direction-design'|'draft-qa'|'diff-walkthrough'|'reviewed-apply';order:number;label:string;summary:string}
export interface SkillEntry{id:string;name:string;description:string;scope:'hub'|'project'|'custom';sourcePath:string;enabled:boolean;trigger:string}
export interface DesignGuideSummary{id:string;name:string;direction:string;category:string;typographyRatio:string;grid:string;motionCurve:string;colorAgnostic:boolean;summary:string;sourcePath:string}
export interface BillingBreakdownSummary{firstRequestEstimate:{status:'estimated'|'unavailable';costUsd:number|null;inputTokens:number|null;maxOutputTokens:number|null;reason:string};configuredRunCeiling:{maxCostUsd:number;maxOutputTokens:number;maxModelTurns:number;maxTotalTokens:number;billingMode:string};settledBilling:{status:string;costUsd:number|null;reportedCostUsd:number|null;promptTokens:number|null;completionTokens:number|null;cachedTokens?:number|null;dispatchCount:number;note:string}}
export type SetupModuleId='core'|'playwright'|'skills'|'media'|'figmasync'|'visualdiff'|'designsystemlock';
export interface SetupModuleInfo{id:SetupModuleId;label:string;required:boolean;defaultSelected:boolean;estimatedSizeMb:number;sizeHint:string;description:string;installed:boolean;status:string;details:Record<string,unknown>}
export interface SetupModulesStatus{apiVersion:1;hubRoot:string;modules:SetupModuleInfo[];tinyCoreByDefault:boolean;summary:{total:number;installedCount:number;optionalInstalledCount:number}}
export interface SetupModulesRequest{modules:SetupModuleId[];approved?:boolean;dryRun?:boolean}
export interface SetupModulesResult{apiVersion:1;ok:boolean;dryRun:boolean;selectedModules:SetupModuleId[];plan:{apiVersion:1;hubRoot:string;selectedModules:SetupModuleId[];steps:unknown[]};inspection:SetupModulesStatus;results:unknown[]}
export interface McpConnectResult{apiVersion:1;client:'cursor'|'antigravity'|'claude'|'codex';scope:'user'|'project';format:'json'|'toml';mode:'standalone'|'attach';serverName:string;configPath:string;existed:boolean;changed:boolean;dryRun:boolean;wrote:boolean;backupPath:string|null;entry:{type?:string;command:string;args:string[];env?:Record<string,string>};diff:string}
export interface ProjectRulesConfig{version:1;pinnedSkills:string[];mustPreserve:string[];designGuide:string|null;includeDirs:string[];routes?:string[];framework?:'auto'|'static-html'|'react-vite'|'nextjs-app'|'nextjs-pages';previewCommand?:string;ignoreChecks?:string[];ignoreRules?:{code?:string;file?:string;selector?:string;reason?:string}[];ignoreSelectors?:string[];maskSelectors?:string[];interactions?:string[]}
export interface ProjectRulesResponse{apiVersion:1;exists:boolean;wrote?:boolean;path:string;project:string;rules:ProjectRulesConfig|null;sha256:string|null}
export interface LiveDiffPreviewItem{path:string;operation:'create'|'replace'|'delete';added:number;removed:number;binary?:boolean;truncated?:boolean;lines:string[]}
export interface LiveToolEvent{id:string;at:number;source:'auto'|'mcp'|'studio';phase:'inspect'|'design'|'validate'|'check'|'submit'|'info';tool?:string;label:string;detail?:string;path?:string;status:'running'|'ok'|'warn'|'error';diffs?:LiveDiffPreviewItem[]}
export interface LiveDraftPreviewSummary{proposalHash:string;ready:boolean;source:'auto'|'mcp';filesChanged:number;added:number;removed:number;summary:string;updatedAt:number}
export interface WorkspaceSseEvent{apiVersion:1;runId:string;execution:'auto'|'mcp';stage:string;error:string|null;checks:Record<string,string>|null;batchStatus:LiveBatchStatus|null;liveActivity:LiveActivityEntry[];directEdit:LiveRunTelemetry|null;liveFeed?:LiveToolEvent[];draftPreview?:LiveDraftPreviewSummary|null;updatedAt:number}
export interface ProviderUsageEvent{phase:'reserved'|'settled'|'rejected';attemptId:string;runId:string;providerId:string;model:string;dispatchId:string;billingMode:string;usage?:ProviderUsage|null;at:number}
