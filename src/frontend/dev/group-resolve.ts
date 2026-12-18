export function groupHasResolver(group: any): boolean {
  if (group?.interface === "dns") return true;
  const list = Array.isArray(group?.interface) ? group.interface : [group?.interface];
  return (
    !list.some((i: string) => ["block", "hosts", "blackhole"].includes(i)) &&
    group?.resolve?.tunnel !== false
  );
}

export function fallbackRefusal(
  group: any,
): { error: string; field: string; group: string } | null {
  if (group?.resolve?.fallback === false && !groupHasResolver(group)) {
    return {
      error: "resolve.fallback can be off only on a group with a group resolver",
      field: "resolve.fallback",
      group: group.id,
    };
  }
  return null;
}

export function keptFallback(group: any, existing: any): any {
  const { fallback, ...resolve } = group.resolve ?? {};
  if (!groupHasResolver(group)) return resolve;
  if (fallback !== undefined) return { ...resolve, fallback };
  if (existing?.resolve?.fallback === false) return { ...resolve, fallback: false };
  return resolve;
}
