export declare const MAGIC: Uint8Array;
export declare const ZEP_VERSION: number;
export declare const HEADER_SIZE: number;
export declare const MAX_FRAME_PAYLOAD: number;
export declare const MAX_CONTENT_PARTS: number;
export declare const MAX_CAP_INDEX_ENTRIES: number;
export declare const MAX_DAG_STEPS: number;
export declare const SLAB_DESCRIPTOR_LEN: number;
export declare const APPROVAL_RESP_LEN: number;

export declare const Flags: Readonly<{
  E2EE: 0x01;
  COMPRESSED_ZSTD: 0x02;
  END_STREAM: 0x04;
  PRIORITY_HIGH: 0x08;
  BATCH_DAG: 0x10;
  SLAB: 0x20;
  CODEC_CANON: 0x40;
  TYPED_RESULT: 0x80;
}>;

export declare const Opcode: Readonly<{
  HELLO: 0x01;
  AUTH: 0x02;
  CAP_INDEX: 0x03;
  CAP_SCHEMA: 0x04;
  EXEC: 0x05;
  EXEC_DAG: 0x06;
  DATA: 0x07;
  RESULT: 0x08;
  CANCEL: 0x09;
  WINDOW_UPDATE: 0x0a;
  HEARTBEAT: 0x0b;
  RESUME: 0x0c;
  ERROR: 0x0d;
  CLOSE: 0x0e;
  PROGRESS: 0x0f;
  SUBSCRIBE: 0x10;
  EVENT: 0x11;
  APPROVAL_REQ: 0x12;
  APPROVAL_RESP: 0x13;
}>;

export declare const Lane: Readonly<{
  CONTROL: 0;
  INTERACTIVE: 1;
  TOOL_CALL: 2;
  BULK_STREAM: 3;
}>;

export declare const ErrorCode: Readonly<{
  INVALID_MAGIC: 1;
  UNSUPPORTED_VERSION: 2;
  INVALID_OPCODE: 3;
  INVALID_LANE: 4;
  BAD_CRC: 5;
  PAYLOAD_TOO_LARGE: 6;
  INVALID_STATE: 7;
  AUTH_DENIED: 8;
  SCHEMA_DRIFT: 9;
  CAP_NOT_FOUND: 10;
  EXEC_FAILED: 11;
  DECODE_ERROR: 12;
  FLOW_CONTROL_VIOLATION: 13;
  CRYPTO_ERROR: 14;
  REPLAY_DETECTED: 15;
  TOKEN_EXPIRED: 16;
  SCOPE_DENIED: 17;
  LEASE_EXPIRED: 18;
  JOB_NOT_FOUND: 19;
  APPROVAL_DENIED: 20;
  APPROVAL_REQUIRED: 21;
}>;

export declare const MediaType: Readonly<{
  UTF8_TEXT: 1;
  JSON: 2;
  IMAGE_PNG: 3;
  IMAGE_JPEG: 4;
  IMAGE_WEBP: 5;
  PDF: 6;
  AUDIO_WAV: 7;
  OCTET_STREAM: 8;
  ARROW_IPC: 9;
  MARKDOWN_SKILL: 10;
}>;

export declare class ZepWireError extends Error {
  readonly code: number;
  constructor(code: number, detail?: string);
}

export interface FrameHeader {
  version?: number;
  opcode: number;
  flags: number;
  lane: number;
  streamId: number;
  payloadLen: number;
  seq: bigint | number;
  epoch: number;
}

export interface CapIndexEntry {
  capId: number;
  name: string;
  tags: string;
  schemaBlake3: Uint8Array;
}

export interface CapIndexPayload {
  entries: CapIndexEntry[];
}

export interface CapSchemaResponse {
  capId: number;
  schemaBlake3: Uint8Array;
  schemaBytes: Uint8Array;
}

export interface ExecRequest {
  capId: number;
  schemaBlake3: Uint8Array;
  idempotencyKey: bigint;
  arg: Uint8Array;
}

export interface DagStep {
  capId: number;
  schemaBlake3: Uint8Array;
  arg: Uint8Array;
}

export interface ExecDagRequest {
  idempotencyKey: bigint;
  steps: DagStep[];
}

export interface ResultPayload {
  status: number;
  body: Uint8Array;
}

export interface ContentPart {
  mediaType: number;
  isSlab: boolean;
  data: Uint8Array;
}

export interface TypedResultPayload {
  status: number;
  parts: ContentPart[];
}

export interface ProgressPayload {
  streamId: number;
  completed: bigint;
  total: bigint;
  stage: string;
}

export interface SubscribePayload {
  subId: number;
  unsubscribe: boolean;
  uri: string;
}

export interface EventPayload {
  subId: number;
  revision: bigint;
  mediaType: number;
  uri: string;
  data: Uint8Array;
}

export interface ApprovalReqPayload {
  approvalId: bigint;
  capId: number;
  argsBlake3: Uint8Array;
  summary: string;
}

export interface ApprovalRespPayload {
  approvalId: bigint;
  approved: boolean;
  expiresAtUnix: bigint;
  approverPubkey: Uint8Array;
  signature: Uint8Array;
}

export declare function crc32c(bytes: Uint8Array): number;
export declare function encodeFrameHeader(h: FrameHeader): Uint8Array;
export declare function decodeFrameHeader(buf: Uint8Array, maxPayload?: number): Required<FrameHeader> & { seq: bigint };
export declare function encodeCapIndexCanon(payload: CapIndexPayload): Uint8Array;
export declare function decodeCapIndexCanon(buf: Uint8Array): CapIndexPayload;
export declare function encodeCapSchemaCanon(payload: CapSchemaResponse): Uint8Array;
export declare function decodeCapSchemaCanon(buf: Uint8Array): CapSchemaResponse;
export declare function encodeExecCanon(req: ExecRequest): Uint8Array;
export declare function decodeExecCanon(buf: Uint8Array): ExecRequest;
export declare function encodeExecDagCanon(req: ExecDagRequest): Uint8Array;
export declare function decodeExecDagCanon(buf: Uint8Array): ExecDagRequest;
export declare function encodeResultCanon(res: ResultPayload): Uint8Array;
export declare function decodeResultCanon(buf: Uint8Array): ResultPayload;
export declare function encodeTypedResultCanon(res: TypedResultPayload): Uint8Array;
export declare function decodeTypedResultCanon(buf: Uint8Array): TypedResultPayload;
export declare function encodeProgressCanon(p: ProgressPayload): Uint8Array;
export declare function decodeProgressCanon(buf: Uint8Array): ProgressPayload;
export declare function encodeSubscribeCanon(s: SubscribePayload): Uint8Array;
export declare function decodeSubscribeCanon(buf: Uint8Array): SubscribePayload;
export declare function encodeEventCanon(ev: EventPayload): Uint8Array;
export declare function decodeEventCanon(buf: Uint8Array): EventPayload;
export declare function encodeApprovalReqCanon(req: ApprovalReqPayload): Uint8Array;
export declare function decodeApprovalReqCanon(buf: Uint8Array): ApprovalReqPayload;
export declare function encodeApprovalRespCanon(resp: ApprovalRespPayload): Uint8Array;
export declare function decodeApprovalRespCanon(buf: Uint8Array): ApprovalRespPayload;
export interface ErrorPayload {
  code: number;
  message: string;
}

export interface WindowUpdatePayload {
  streamId: number;
  creditDelta: number;
}

export interface ResumePayload {
  jobId: bigint;
  byteOffset: bigint;
}

export interface SlabDescriptor {
  length: bigint;
  blake3: Uint8Array;
}

export declare function encodeErrorPayload(err: ErrorPayload): Uint8Array;
export declare function decodeErrorPayload(buf: Uint8Array): ErrorPayload;
export declare function encodeWindowUpdate(upd: WindowUpdatePayload): Uint8Array;
export declare function decodeWindowUpdate(buf: Uint8Array): WindowUpdatePayload;
export declare function encodeResumePayload(req: ResumePayload): Uint8Array;
export declare function decodeResumePayload(buf: Uint8Array): ResumePayload;
export declare function encodeSlabDescriptor(desc: SlabDescriptor): Uint8Array;
export declare function decodeSlabDescriptor(buf: Uint8Array): SlabDescriptor;
export declare function packBinaryFrame(header: Omit<FrameHeader, "payloadLen">, payload: Uint8Array): Uint8Array;
export declare function unpackBinaryFrame(buf: Uint8Array, maxPayload?: number): { header: Required<FrameHeader> & { seq: bigint }; payload: Uint8Array };
export declare function discoverWellKnown(baseUrl: string, timeoutMs?: number): Promise<Record<string, unknown>>;
export declare function exchangeToken(
  baseUrl: string,
  request: {
    grant_type: string;
    credential: string;
    subject_pubkey_hex: string;
    requested_caps: number[];
    requested_prefixes?: string[];
    ttl_secs?: number;
  },
  timeoutMs?: number
): Promise<{
  token_hex: string;
  expires_at_unix: number;
  root_authority_pubkey: string;
  noise_static_pubkey: string;
}>;
export declare function canonicalizeJson(raw: string | unknown): string;
export interface ZepToolDefinition<TArgs = unknown, TResult = unknown> {
  readonly capId: number;
  readonly name: string;
  readonly tags: string;
  readonly schemaJson: string;
  invoke(args: TArgs): TResult;
}
export declare function defineZepTool<TArgs = unknown, TResult = unknown>(spec: {
  capId: number;
  name: string;
  tags?: string;
  schema?: Record<string, unknown>;
  handler: (args: TArgs) => TResult;
}): ZepToolDefinition<TArgs, TResult>;
