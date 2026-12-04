/* The three-position switch over a group's own rules: all on, all off, or some of each. */

export type RulesEnableState = "on" | "off" | "mixed" | "none";

export function rulesEnableState(rules: readonly { enable: boolean }[]): RulesEnableState {
  if (!rules.length) return "none";
  let on = 0;
  for (const rule of rules) if (rule.enable) on++;
  if (on === 0) return "off";
  if (on === rules.length) return "on";
  return "mixed";
}

/* A click from the middle turns every rule on; from "on" it turns them all off. */
export function nextRulesEnable(state: RulesEnableState): boolean {
  return state !== "on";
}
