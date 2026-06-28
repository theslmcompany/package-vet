import type { EcosystemProvider } from "../types.js";
import { npmProvider } from "./npm/provider.js";

// Registry of ecosystem providers. Add a module + entry here to support a new
// language; nothing else in the codebase needs to change.
const PROVIDERS: Record<string, EcosystemProvider> = {
  npm: npmProvider,
};

export function getProvider(ecosystem: string): EcosystemProvider {
  const provider = PROVIDERS[ecosystem];
  if (!provider) {
    const supported = Object.keys(PROVIDERS).join(", ");
    throw new Error(`Ecosystem '${ecosystem}' is not supported yet. Supported: ${supported}.`);
  }
  return provider;
}
