// Types mirroring docs/API_DOCUMENTATION.md. Keep in sync with the backend contract.

export type Json = string | number | boolean | null | Json[] | { [k: string]: Json }
export type JsonObject = { [k: string]: Json }

export interface Paginated<T> {
  data: T[]
  meta?: { current_page: number; last_page: number; per_page: number; total: number }
}
export interface Single<T> {
  data: T
}

export type FileKind = 'upload' | 'result' | 'thumbnail' | 'preview'
export type FileFamily = 'image' | 'pdf' | 'office' | 'audio' | 'video' | 'text' | 'archive' | 'other'

export interface FileResource {
  uuid: string
  name: string
  kind: FileKind
  size: number
  mime: string
  format: string
  family: FileFamily
  extension_mismatch: boolean
  sha256: string
  scan_status: 'clean' | 'not_scanned' | 'infected' | 'error'
  parent_uuid: string | null
  job_uuid: string | null
  expires_at: string | null
  created_at: string
  preview_url?: string | null
  metadata?: JsonObject | null
  versions?: FileResource[]
  role?: string
}

export type JobStatusValue =
  | 'pending'
  | 'validating'
  | 'queued'
  | 'processing'
  | 'verifying'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'expired'

export const TERMINAL_STATUSES: JobStatusValue[] = ['completed', 'failed', 'cancelled', 'expired']

export interface JobStep {
  name: string
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | string
  message?: string | null
  started_at?: string | null
  finished_at?: string | null
}

export interface Job {
  uuid: string
  tool: string
  tool_name: string
  category: string
  status: JobStatusValue
  progress: number
  source: 'web' | 'api' | 'batch' | 'signature'
  batch_uuid: string | null
  params: JsonObject
  result: JsonObject | null
  warnings: string[]
  error: { code: string; message: string } | null
  inputs: FileResource[]
  outputs: FileResource[]
  steps: JobStep[]
  credits_charged: number
  duration_ms: number | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export interface Batch {
  uuid: string
  tool: string
  tool_name?: string
  status: string
  total_jobs: number
  completed_jobs: number
  failed_jobs: number
  progress: number
  jobs: Job[]
  created_at?: string
}

export type ParamType =
  | 'text'
  | 'textarea'
  | 'number'
  | 'select'
  | 'boolean'
  | 'color'
  | 'pages'
  | 'password'
  | 'list'
  | 'json'
  | 'permissions'
  | 'replacements'
  | 'gps'
  | 'file'

export interface ToolParam {
  key: string
  label?: string
  type: ParamType
  options?: (string | number)[]
  default?: Json
  required?: boolean
  min?: number
  max?: number
  step?: number
  help?: string
  secret?: boolean
  show_if?: Record<string, Json>
}

export type ToolUi =
  | 'generic'
  | 'metadata-viewer'
  | 'metadata-editor'
  | 'pdf-organizer'
  | 'pdf-editor'
  | 'pdf-redact'
  | 'pdf-sign'
  | 'pdf-form'
  | 'ai-chat'
  | 'image-crop'

export interface Tool {
  slug: string
  name: string
  category: string
  icon: string
  description: string
  accepts: string[]
  min_files: number
  max_files: number
  plan: string
  credits: number
  ui: ToolUi
  popular: boolean
  ai: boolean
  related: string[]
  authorisation_notice: boolean
  params: ToolParam[]
  enabled: boolean
  allowed: boolean
}

export interface Category {
  name: string
  icon: string
  description: string
}

export interface ToolsResponse {
  categories: Record<string, Category>
  tools: Tool[]
}

export interface PlanPrice {
  monthly?: number | null
  yearly?: number | null
}

export interface Plan {
  slug: string
  name: string
  description: string | null
  tier: number
  price_monthly: number | null
  price_yearly: number | null
  currency: string
  /** Assumed shape: `{ USD: { monthly, yearly }, NGN: { monthly, yearly } }` (major units). */
  prices?: Record<string, PlanPrice> | null
  limits: Record<string, Json>
  features: Json
}

export interface OrgRef {
  uuid: string
  name: string
  role: string
}

export interface User {
  uuid?: string
  id: number
  name: string
  email: string
  role: string
  email_verified: boolean
  two_factor_enabled: boolean
  locale: string | null
  timezone: string | null
  created_at: string
  plan: { slug: string; name: string; limits: Record<string, Json>; features: Json } | null
  subscription_status: string | null
  credits_balance: number
  current_organisation: OrgRef | null
  organisations: OrgRef[]
  is_admin: boolean
}

export interface DashboardData {
  usage: {
    jobs_today: number
    daily_limit: number | null
    credits_balance: number
    monthly_credits: number | null
    storage_bytes: number
    files_count: number
  }
  recent_jobs: Job[]
  recent_files: FileResource[]
  top_tools: { tool: string; count: number }[]
}

export interface UsageSeries {
  series: { date: string; jobs: number; credits: number }[]
  by_tool: { tool: string; count: number }[]
}

export interface Announcement {
  uuid?: string
  title: string
  body: string
  level: 'info' | 'warning' | 'critical' | 'success' | string
  active?: boolean
  starts_at?: string | null
  ends_at?: string | null
}

export interface MetadataProfile {
  uuid: string
  name: string
  type: 'edit' | 'sanitise'
  set_fields: Record<string, Json> | null
  remove_fields: string[] | null
  keep_fields: string[] | null
  removal_mode: string | null
  created_at?: string
}

export interface ApiKey {
  uuid: string
  name: string
  prefix?: string
  environment?: 'live' | 'test' | string
  last_used_at?: string | null
  created_at: string
  revoked_at?: string | null
}

export interface Webhook {
  uuid: string
  url: string
  events: string[]
  active?: boolean
  last_delivery_at?: string | null
  last_status?: number | string | null
  created_at: string
}

export interface Organisation {
  uuid: string
  name: string
  role: string
  members?: { user_id: number; name: string; email: string; role: string }[]
  invitations?: { uuid?: string; email: string; role: string; created_at?: string; expires_at?: string }[]
  members_count?: number
  created_at?: string
}

export interface Invoice {
  uuid: string
  number?: string
  amount: number
  currency: string
  status: string
  issued_at?: string
  created_at?: string
  description?: string
}

export interface Payment {
  uuid: string
  gateway: string
  amount: number
  currency: string
  status: string
  reference?: string
  description?: string
  created_at: string
}

export interface BillingData {
  plan: Plan | { slug: string; name: string } | null
  subscription: {
    status: string
    interval?: string
    current_period_end?: string | null
    cancel_at_period_end?: boolean
    scheduled_plan?: string | null
    scheduled_interval?: string | null
    gateway?: string
    currency?: string
  } | null
  credits_balance: number
  invoices: Invoice[]
  payments: Payment[]
  gateways: string[]
}

export interface Signer {
  uuid?: string
  name: string
  email: string
  order?: number
  status: string
  signed_at?: string | null
  declined_at?: string | null
  decline_reason?: string | null
  viewed_at?: string | null
}

export interface SignatureRequest {
  uuid: string
  title: string
  message?: string | null
  status: string
  sequential: boolean
  signers: Signer[]
  audit?: { event: string; actor?: string | null; ip?: string | null; details?: string | Record<string, unknown> | null; created_at: string }[]
  audit_trail?: { event: string; actor?: string | null; ip?: string | null; details?: string | Record<string, unknown> | null; created_at: string }[]
  file?: FileResource | null
  document?: FileResource | null
  current_document?: FileResource | null
  created_at: string
  completed_at?: string | null
}

export interface PublicSignView {
  title: string
  message?: string | null
  signer: { name: string; email: string; status?: string }
  document_url: string
  status: string
}

export interface SupportMessage {
  uuid?: string
  body: string
  author?: { name: string } | null
  author_name?: string
  is_staff?: boolean
  created_at: string
}

export interface SupportTicket {
  uuid: string
  subject: string
  category: string
  status: string
  priority?: string
  user?: { name: string; email: string }
  messages?: SupportMessage[]
  created_at: string
  updated_at?: string
}

export interface AppNotification {
  id: string
  type?: string
  data?: { title?: string; message?: string; body?: string; url?: string; [k: string]: Json | undefined }
  title?: string
  body?: string
  read_at: string | null
  created_at: string
}

export interface ApiErrorBody {
  message?: string
  code?: string
  errors?: Record<string, string[]>
}
