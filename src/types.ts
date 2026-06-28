import { z } from "zod";

// ---------------------------------------------------------------------------
// Tool input schemas (Zod). Pass `.shape` to inputSchema, never the bare object.
// Every field is `.describe()`d so the model sees parameter docs.
// ---------------------------------------------------------------------------

// Only "npm" is implemented this iteration. The enum + provider lookup are the
// seam for future ecosystems (PyPI, crates, Go, ...). OSV already covers them.
export const EcosystemSchema = z
  .enum(["npm"])
  .default("npm")
  .describe("Package ecosystem. Only 'npm' is supported today; more coming.");

export const AnalyzeInputSchema = z.object({
  name: z.string().min(1).describe("Package name, e.g. 'express' or '@scope/pkg'."),
  range: z
    .string()
    .optional()
    .describe(
      "Optional semver range/spec to constrain the recommendation, e.g. '^4', '>=1.2.0 <2'. Omit for the newest safe version."
    ),
  ecosystem: EcosystemSchema,
});
export type AnalyzeInput = z.infer<typeof AnalyzeInputSchema>;

export const TyposquatInputSchema = z.object({
  name: z.string().min(1).describe("Package name to screen for typosquatting/slopsquatting."),
  ecosystem: EcosystemSchema,
});
export type TyposquatInput = z.infer<typeof TyposquatInputSchema>;

export const DepEntrySchema = z.object({
  name: z.string().min(1).describe("Package name."),
  range: z.string().optional().describe("Optional semver range/spec for this package."),
});
export type DepEntry = z.infer<typeof DepEntrySchema>;

export const VetInputSchema = z
  .object({
    dependencies: z
      .record(z.string(), z.string())
      .optional()
      .describe("A manifest dependencies map (e.g. package.json `dependencies`): { name: range }."),
    packages: z
      .array(DepEntrySchema)
      .optional()
      .describe("Alternative to `dependencies`: an explicit list of { name, range }."),
    ecosystem: EcosystemSchema,
  })
  .refine((v) => v.dependencies || v.packages, {
    message: "Provide either `dependencies` (a map) or `packages` (a list).",
  });
export type VetInput = z.infer<typeof VetInputSchema>;

// ---------------------------------------------------------------------------
// Shared domain types
// ---------------------------------------------------------------------------

export type Verdict = "allow" | "warn" | "block";
export type Severity = "unknown" | "low" | "moderate" | "high" | "critical";

/** A normalized vulnerability affecting some set of versions of one package. */
export interface VulnRange {
  /** "range" => semver range string; "versions" => explicit version set. */
  kind: "range" | "versions";
  range?: string;
  versions?: Set<string>;
  severity: Severity;
  /** Primary advisory id (GHSA/CVE/OSV). */
  id: string;
  /** All known aliases (GHSA/CVE/OSV ids) for dedupe across sources. */
  aliases: string[];
  source: "osv" | "native" | "both";
  summary?: string;
}

/** One published version, normalized across ecosystems. */
export interface VersionInfo {
  version: string;
  /** Publish time in epoch ms, or null if unknown. */
  publishedAt: number | null;
  deprecated: boolean;
  /** Lifecycle install scripts present on this version (name => script body). */
  installScripts: Record<string, string>;
}

/** Package metadata, normalized across ecosystems. */
export interface PackageMeta {
  name: string;
  versions: VersionInfo[];
  /** Dist-tags (npm) or channel pointers; at minimum `latest` when known. */
  distTags: Record<string, string>;
  maintainers: number;
  /** First-publish time in epoch ms, or null if unknown. */
  createdAt: number | null;
}

/** A dependency spec classified by kind (so we skip un-vettable sources). */
export interface ParsedDep {
  kind: "semver" | "tag" | "git" | "url" | "file" | "workspace" | "alias";
  /** Resolved package name to vet (differs from input for npm aliases). */
  name: string;
  /** Semver range to use for selection, when applicable. */
  range?: string;
  note?: string;
}

/** Version-scheme operations, injected into the pure selector. */
export interface VersionOps {
  isValid(v: string): boolean;
  satisfies(v: string, range: string, opts?: { includePrerelease?: boolean }): boolean;
  isPrerelease(v: string): boolean;
  /** Descending comparator: newest first. */
  rcompare(a: string, b: string): number;
}

/** The seam for adding ecosystems. One module per ecosystem implements this. */
export interface EcosystemProvider {
  id: "npm";
  /** OSV ecosystem string, e.g. "npm", "PyPI", "crates.io". */
  osvEcosystem: string;
  vops: VersionOps;
  /** Registry metadata; null when the package does not exist (404). */
  getMeta(name: string): Promise<PackageMeta | null>;
  /** Popularity signal (npm weekly downloads); null when unknown. */
  getPopularity(name: string): Promise<number | null>;
  /** Native advisory source (npm audit). May return [] for ecosystems without one. */
  nativeVulns(name: string, versions: string[]): Promise<VulnRange[]>;
  /** Classify a dependency spec string. */
  parseDepEntry(name: string, spec: string | undefined): ParsedDep;
  /** Bundled popular-package list for offline typosquat detection. */
  popularList(): Promise<{ set: Set<string>; weekly: Map<string, number> }>;
  /** Live "did you mean" / closest-real-package lookup. */
  searchClosest(name: string, size?: number): Promise<{ name: string; weekly: number | null }[]>;
}

// ---------------------------------------------------------------------------
// Result shapes returned to the agent
// ---------------------------------------------------------------------------

export interface TyposquatSignal {
  suspicious: boolean;
  level: "none" | "warn" | "block";
  nearest?: { name: string; distance: number; targetWeekly: number | null };
  reasons: string[];
}

export interface RiskReport {
  name: string;
  ecosystem: string;
  exists: boolean;
  /** Best version per analysis; may be a vulnerable one (for transparency) when nothing safe exists. */
  recommendedVersion: string | null;
  /** Same as recommendedVersion only when it is actually safe; null otherwise. */
  recommendedSafe: string | null;
  latest: string | null;
  verdict: Verdict;
  reasons: string[];
  signals: {
    typosquat: TyposquatSignal;
    vulns: { id: string; severity: Severity; source: string; summary?: string }[];
    ageDays: number | null;
    weeklyDownloads: number | null;
    maintainers: number;
    installScripts: string[];
    deprecated: boolean;
    /** Non-fatal degradations: e.g. a source was unreachable (fail-closed). */
    degraded: string[];
  };
}
