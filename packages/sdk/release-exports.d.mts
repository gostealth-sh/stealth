export function releaseExports(exports: Record<string, string>): Record<string, { types: string; import: string; default: string }>;
export function releaseSideEffects(sideEffects: string[]): string[];
