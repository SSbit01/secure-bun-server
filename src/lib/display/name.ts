import displayNameAttributes from "#shared/display.json";
import { regexDisallowedDisplayNameCharacters, regexSeparators } from "#src/lib/regex";

export function normalizeDisplayName(value: string): string {
  return value.replaceAll(regexDisallowedDisplayNameCharacters, "").replaceAll(regexSeparators, " ").trim();
}

export function isDisplayNameLengthValid(value: string): boolean {
  return value.length > displayNameAttributes.minLength && value.length < displayNameAttributes.maxLength;
}
