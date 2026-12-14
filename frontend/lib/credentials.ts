import type { LoginConfigInput } from "@/lib/types";

export function parseCustomHeaders(text: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name && value) headers[name] = value;
    }
  }
  return headers;
}

export function parseKeyValueLines(text: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name) values[name] = value;
    }
  }
  return values;
}

export type LoginFormFields = {
  enabled: boolean;
  loginUrl: string;
  method: "POST" | "GET";
  usernameField: string;
  passwordField: string;
  username: string;
  password: string;
  successUrl: string;
  successText: string;
  failureText: string;
  extraFieldsText: string;
};

export const emptyLoginForm: LoginFormFields = {
  enabled: false,
  loginUrl: "",
  method: "POST",
  usernameField: "username",
  passwordField: "password",
  username: "",
  password: "",
  successUrl: "",
  successText: "",
  failureText: "",
  extraFieldsText: "",
};

export function buildLoginConfig(input: LoginFormFields): LoginConfigInput | null {
  if (!input.enabled) return null;

  const loginUrl = input.loginUrl.trim();
  const usernameField = input.usernameField.trim() || "username";
  const passwordField = input.passwordField.trim() || "password";
  const username = input.username.trim();

  if (!loginUrl || !username || !input.password) return null;

  return {
    loginUrl,
    method: input.method,
    usernameField,
    passwordField,
    username,
    password: input.password,
    extraFields: parseKeyValueLines(input.extraFieldsText),
    successUrl: input.successUrl.trim() || null,
    successText: input.successText.trim() || null,
    failureText: input.failureText.trim() || null,
  };
}
