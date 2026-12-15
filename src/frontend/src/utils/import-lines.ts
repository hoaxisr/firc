import { deriveRule } from "./detect-rule-type";
import { parseV4, parseV6 } from "./device-validators";
import { VALIDATOP_MAP } from "./rule-validators";

export type ParsedLine = {
  text: string;
  rule: string;
  type: string | null;
  isValid: boolean;
  answer?: string;
};

export function hostsLine(line: string): { answer: string; names: string[] } | null {
  const [first = "", ...rest] = line.trim().split(/[ \t]+/);
  if (parseV4(first) === null && parseV6(first) === null) return null;
  const names = rest.join(" ").split("#")[0].split(" ").filter(Boolean);
  return names.length === 0 ? null : { answer: first, names };
}

export function parseImportLine(line: string, ruleType: string, hosts: boolean): ParsedLine[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) {
    return [{ text: line, rule: trimmed, type: null, isValid: false }];
  }

  const found = hostsLine(trimmed);
  if (found) {
    const type = ruleType === "auto" ? "domain" : ruleType;
    const validator = VALIDATOP_MAP[type];
    return found.names.map((name) => {
      const isValid = Boolean(validator?.(name));
      return {
        text: name,
        rule: name,
        type: isValid ? type : "INVALID",
        isValid,
        ...(hosts ? { answer: found.answer } : {}),
      };
    });
  }

  let type: string | null = null;
  let rule = trimmed;
  if (ruleType === "auto") {
    const derived = deriveRule(trimmed);
    if (derived) {
      type = derived.type;
      rule = derived.rule;
    }
  } else {
    const validator = VALIDATOP_MAP[ruleType];
    if (validator && validator(trimmed)) {
      type = ruleType;
    }
  }
  if (hosts) type = null;

  return [{ text: line, rule, type: type || "INVALID", isValid: !!type }];
}
