import displayNameAttributes from "#shared/display.json";

const regexGlobalDisallowedDisplayNameCharacters = new RegExp(displayNameAttributes.regexDisallowed, "gu");

export function normalizeDisplayName(value: string): string {
  return value.replaceAll(regexGlobalDisallowedDisplayNameCharacters, "").replaceAll(/\p{Z}+/gu, " ").trim();
}

export function isDisplayNameLengthValid(value: string): boolean {
  return value.length > displayNameAttributes.minLength && value.length < displayNameAttributes.maxLength;
}
