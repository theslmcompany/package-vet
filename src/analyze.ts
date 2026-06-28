import { getProvider } from "./ecosystems/index.js";
import { osvVulnRanges } from "./osv.js";
import { mergeVulnRanges, matchVuln } from "./vulns.js";
import { selectBestVersion } from "./select.js";
import { checkTyposquat } from "./typosquat.js";
import { combineVerdict, POLICY, type Finding } from "./policy.js";
import { SourceError } from "./http.js";
import type {
  DepEntry,
  EcosystemProvider,
  RiskReport,
  Severity,
  TyposquatSignal,
  Verdict,
  VulnRange,
} from "./types.js";

const DAY_MS = 86_400_000;

function emptySignals(): RiskReport["signals"] {
  return {
    typosquat: { suspicious: false, level: "none", reasons: [] },
    vulns: [],
    ageDays: null,
    weeklyDownloads: null,
    maintainers: 0,
    installScripts: [],
    deprecated: false,
    degraded: [],
  };
}

function nonRegistryReport(
  ecosystem: string,
  displayName: string,
  verdict: Verdict,
  note: string
): RiskReport {
  return {
    name: displayName,
    ecosystem,
    exists: true,
    recommendedVersion: null,
    recommendedSafe: null,
    latest: null,
    verdict,
    reasons: [note],
    signals: emptySignals(),
  };
}

/** Distinct vulns (by id) that affect a specific version. */
function vulnsForVersion(version: string, ranges: VulnRange[], provider: EcosystemProvider) {
  const seen = new Set<string>();
  const out: { id: string; severity: Severity; source: string; summary?: string }[] = [];
  for (const r of ranges) {
    if (!matchVuln(version, [r], provider.vops)) continue;
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    out.push({ id: r.id, severity: r.severity, source: r.source, summary: r.summary });
  }
  return out;
}

export async function analyzePackage(
  ecosystem: string,
  name: string,
  range?: string
): Promise<RiskReport> {
  const provider = getProvider(ecosystem);
  const parsed = provider.parseDepEntry(name, range);

  // Non-registry specs can't be supply-chain vetted.
  if (parsed.kind === "workspace") {
    return nonRegistryReport(ecosystem, name, "allow", `Local workspace dependency (${parsed.note}); not vetted.`);
  }
  if (parsed.kind === "file" || parsed.kind === "git" || parsed.kind === "url") {
    return nonRegistryReport(
      ecosystem,
      name,
      "warn",
      `Non-registry source (${parsed.note}); cannot vet supply chain. Review manually.`
    );
  }

  const targetName = parsed.name;
  let effectiveRange = parsed.range ?? "*";
  const aliasNote = parsed.kind === "alias" ? parsed.note : undefined;

  const meta = await provider.getMeta(targetName);

  // 404 — strongest slopsquat signal.
  if (!meta) {
    const popular = await provider.popularList();
    const typo = checkTyposquat(targetName, popular, null);
    const reasons = [`Package '${targetName}' does not exist in the ${ecosystem} registry (possible slopsquat).`];
    if (typo.nearest) reasons.push(`Did you mean '${typo.nearest.name}'?`);
    const signals = emptySignals();
    signals.typosquat = typo;
    return {
      name,
      ecosystem,
      exists: false,
      recommendedVersion: null,
      recommendedSafe: null,
      latest: null,
      verdict: "block",
      reasons,
      signals,
    };
  }

  // Resolve a dist-tag spec (e.g. "next") to a concrete version.
  const degraded: string[] = [];
  if (parsed.kind === "tag") {
    const resolved = meta.distTags[parsed.range ?? ""];
    if (resolved) {
      effectiveRange = resolved;
    } else {
      effectiveRange = "*";
      degraded.push(`Unknown dist-tag '${parsed.range}', considering all versions.`);
    }
  }

  // In-range versions (for the audit payload + selection).
  const inRangeVersions = meta.versions
    .filter((v) => provider.vops.satisfies(v.version, effectiveRange, { includePrerelease: true }))
    .map((v) => v.version);

  // Fetch popularity, popular list, and both vuln sources in parallel.
  const [popular, weekly, osvVulns, nativeVulns] = await Promise.all([
    provider.popularList(),
    provider.getPopularity(targetName),
    osvVulnRanges(provider.osvEcosystem, targetName).catch((err) => {
      degraded.push(`OSV unreachable (${err instanceof SourceError ? err.message : String(err)}).`);
      return null;
    }),
    provider.nativeVulns(targetName, inRangeVersions).catch((err) => {
      degraded.push(`npm audit unreachable (${err instanceof SourceError ? err.message : String(err)}).`);
      return null;
    }),
  ]);

  const securitySourceFailed = osvVulns === null || nativeVulns === null;
  const vulnRanges = mergeVulnRanges(osvVulns ?? [], nativeVulns ?? []);

  const select = selectBestVersion({
    versions: meta.versions,
    vulnRanges,
    range: effectiveRange,
    distTags: meta.distTags,
    vops: provider.vops,
  });
  degraded.push(...select.degraded);

  const now = Date.now();
  const ageDays = meta.createdAt == null ? null : (now - meta.createdAt) / DAY_MS;
  const recInfo = select.best ? meta.versions.find((v) => v.version === select.best) : undefined;
  const installScripts = recInfo ? Object.keys(recInfo.installScripts) : [];
  const recommendedDeprecated = select.recommendedDeprecated || Boolean(recInfo?.deprecated);

  const typo = checkTyposquat(targetName, popular, weekly);

  // ---- assemble findings (warn/block); verdict = worst -------------------
  const findings: Finding[] = [];
  const infoReasons: string[] = [];
  if (aliasNote) infoReasons.push(`Vetted aliased target '${targetName}' (${aliasNote}).`);

  if (typo.level === "block") findings.push({ verdict: "block", reason: typo.reasons[0] });
  else if (typo.level === "warn") findings.push({ verdict: "warn", reason: typo.reasons[0] });

  if (select.recommendedSafe) {
    if (select.hadVulnerableVersions) {
      infoReasons.push(`Older versions have known vulnerabilities; recommending safe version ${select.recommendedSafe}.`);
    }
  } else if (select.worstUnavoidableSeverity) {
    const sev = select.worstUnavoidableSeverity;
    const blocking = POLICY.BLOCKING_SEVERITIES.has(sev);
    findings.push({
      verdict: blocking ? "block" : "warn",
      reason: `Every version matching '${effectiveRange}' has a known vulnerability (worst severity: ${sev}).`,
    });
  } else if (select.onlyDeprecated) {
    findings.push({ verdict: "warn", reason: "Only deprecated versions are available for the requested range." });
  } else if (select.best === null) {
    findings.push({ verdict: "warn", reason: `No published version matches '${effectiveRange}'.` });
  }

  if (recommendedDeprecated && select.recommendedSafe) {
    findings.push({ verdict: "warn", reason: `Recommended version ${select.best} is deprecated.` });
  }
  if (installScripts.length) {
    findings.push({
      verdict: "warn",
      reason: `Recommended version ${select.best} runs install scripts (${installScripts.join(", ")}); review them.`,
    });
  }
  if (ageDays != null && ageDays < POLICY.NEW_PACKAGE_WARN_DAYS) {
    findings.push({ verdict: "warn", reason: `Package was first published ${Math.round(ageDays)} day(s) ago.` });
  }
  if (weekly != null && weekly < POLICY.MIN_WEEKLY_DOWNLOADS) {
    findings.push({ verdict: "warn", reason: `Low adoption: ${weekly} weekly downloads.` });
  }
  if (meta.maintainers === 0) {
    findings.push({ verdict: "warn", reason: "Package lists no maintainers." });
  }
  if (securitySourceFailed) {
    findings.push({ verdict: "warn", reason: "Could not verify vulnerabilities (a security source was unreachable)." });
  }

  const { verdict, reasons } = combineVerdict(findings);

  const signals: RiskReport["signals"] = {
    typosquat: typo,
    vulns: select.best ? vulnsForVersion(select.best, vulnRanges, provider) : [],
    ageDays: ageDays == null ? null : Math.round(ageDays),
    weeklyDownloads: weekly,
    maintainers: meta.maintainers,
    installScripts,
    deprecated: recommendedDeprecated,
    degraded,
  };

  return {
    name,
    ecosystem,
    exists: true,
    recommendedVersion: select.best,
    recommendedSafe: select.recommendedSafe,
    latest: select.latest,
    verdict,
    reasons: [...infoReasons, ...reasons],
    signals,
  };
}

function worstOf(a: Verdict, b: Verdict): Verdict {
  const rank: Record<Verdict, number> = { allow: 0, warn: 1, block: 2 };
  return rank[a] >= rank[b] ? a : b;
}

async function mapWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

export async function vetDependencies(input: {
  ecosystem: string;
  dependencies?: Record<string, string>;
  packages?: DepEntry[];
}): Promise<{ results: RiskReport[]; overall: Verdict }> {
  const entries: DepEntry[] = input.packages
    ? input.packages
    : Object.entries(input.dependencies ?? {}).map(([name, range]) => ({ name, range }));

  const results = await mapWithConcurrency(entries, 5, (e) =>
    analyzePackage(input.ecosystem, e.name, e.range)
  );
  const overall = results.reduce<Verdict>((acc, r) => worstOf(acc, r.verdict), "allow");
  return { results, overall };
}

/** Standalone typosquat screen with a light live fallback for unknown names. */
export async function screenTyposquat(ecosystem: string, name: string): Promise<TyposquatSignal> {
  const provider = getProvider(ecosystem);
  const [popular, weekly] = await Promise.all([provider.popularList(), provider.getPopularity(name)]);
  const offline = checkTyposquat(name, popular, weekly);
  if (offline.suspicious) return offline;

  // Live fallback: if the name is unknown/obscure, surface the closest real package.
  if (weekly == null) {
    const meta = await provider.getMeta(name);
    if (!meta && offline.nearest) {
      return {
        suspicious: true,
        level: "block",
        nearest: offline.nearest,
        reasons: [`'${name}' does not exist; closest popular package is '${offline.nearest.name}'.`],
      };
    }
  }
  return offline;
}
