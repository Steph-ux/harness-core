import type { EvidenceCheck } from "./types";
export const STAGES = [
  "scope-validation",
  "recon",
  "enumeration",
  "analysis",
  "validation",
  "evidence",
  "report",
] as const;
export type NodeState =
  | "PENDING"
  | "RUNNING"
  | "WAITING_APPROVAL"
  | "COMPLETED"
  | "FAILED"
  | "SKIPPED";
/** A mission is completed when its stages ran, closed when the operator ended it. */
export type MissionState = NodeState | "CLOSED";
export interface GraphNode {
  id: string;
  dependsOn: string[];
}
export interface Mission {
  id: string;
  scope: string;
  title: string;
  boundaries: string;
  state: MissionState;
  createdAt?: string;
  /** Present when the engagement was closed before its stages ran. */
  closed?: { reason: string; timestamp: string };
  nodes: {
    id: string;
    state: NodeState;
    dependsOn: string[];
    result: unknown;
    attempt: number;
  }[];
}
export interface FindingProposal {
  missionId: string;
  title: string;
  severity: "informational" | "low" | "medium" | "high" | "critical";
  description: string;
  limitations: string;
  evidence: string[];
  sources: string[];
  checks: (EvidenceCheck & {
    purpose: "reproduction" | "positive-control" | "negative-control";
  })[];
}
export interface SearchResult {
  id: string;
  kind: "mission" | "evidence" | "finding" | "source" | "knowledge";
  title: string;
  excerpt: string;
  reference: string;
  hash: string;
  missionId?: string;
}
export interface SourceSpec {
  id: string;
  scope: string;
  location: string;
  kind: "file" | "folder" | "url";
  enabled: boolean;
  maxFiles: number;
  maxBytes: number;
}
export interface SourceChunk {
  id: string;
  scope: string;
  sourceId: string;
  uri: string;
  title: string;
  text: string;
  hash: string;
  current: boolean;
  ordinal: number;
}

/** The kinds of things an engagement can learn about, and link. */
export const ENTITY_TYPES = [
  "domain",
  "host",
  "ip",
  "url",
  "org",
  "person",
  "account",
  "repo",
  "secret",
  "certificate",
  "service",
  "technology",
  "vulnerability",
  "other",
] as const;
export type EntityType = (typeof ENTITY_TYPES)[number];
export interface Entity {
  id: string;
  scope: string;
  type: EntityType;
  key: string;
  label: string;
  attributes: Record<string, unknown>;
  observationIds: string[];
  created: string;
  updated: string;
}
export interface Relation {
  id: string;
  scope: string;
  source: string;
  target: string;
  kind: string;
  attributes: Record<string, unknown>;
  observationIds: string[];
  created: string;
}
