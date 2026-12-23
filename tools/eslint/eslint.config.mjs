import js from "@eslint/js";
import ts from "typescript-eslint";
import security from "./security.mjs";

export const configuredFiles = new Set();

const moduleSyntax = /\b(?:require\s*\(|module\.exports\b|exports\.)/;

const parser = {
  meta: ts.parser.meta,
  parseForESLint(text, options) {
    let result = ts.parser.parseForESLint(text, options);
    // Without imports or exports a .js file is a classic script: a page or another script may use its globals.
    if (/\.js$/i.test(options.filePath) && !moduleSyntax.test(text) &&
        !result.ast.body.some(node => /^(Import|Export)/.test(node.type))) {
      result = ts.parser.parseForESLint(text, { ...options, sourceType: "script" });
    }
    for (const comment of result.ast.comments) {
      // The suppression pass must see the original rules even on a disabled line.
      if (comment.type === "Block" && /^\s*(eslint|globals?|exported)(?:\s|$)/u.test(comment.value)) {
        configuredFiles.add(options.filePath);
        comment.value = "";
      } else if (comment.type === "Block" && /^\s*eslint-env(?:\s|$)/u.test(comment.value)) {
        // ESLint 10 reports this obsolete comment as a fatal error.
        comment.value = "";
      }
    }
    return result;
  },
};

const rules = { ...js.configs.recommended.rules };
delete rules["no-undef"];
delete rules["no-unused-vars"];
rules["@typescript-eslint/no-unused-vars"] = [
  "error",
  { ignoreRestSiblings: true, args: "none", caughtErrors: "none", vars: "local" },
];
for (const rule of ["no-eval", "no-implied-eval", "no-new-func", "repodoctor/sql-injection", "repodoctor/command-injection"]) rules[rule] = "error";
rules.complexity = ["error", 15]; // Not a problem in the report: it only counts for the score. The same number as in ruff.toml.

// Overloads and merged declarations are normal TypeScript.
export const typescript = {
  files: [path => /\.(?:[cm]?ts|tsx)$/i.test(path)],
  rules: { "no-redeclare": "off" },
};

export default {
  files: [path => /\.(?:[cm]?[jt]s|[jt]sx)$/i.test(path)],
  languageOptions: {
    parser,
    parserOptions: {
      project: false,
      projectService: false,
      tsconfigRootDir: import.meta.dirname,
      ecmaFeatures: { jsx: true },
    },
  },
  linterOptions: { reportUnusedDisableDirectives: "off" },
  plugins: { "@typescript-eslint": ts.plugin, repodoctor: security },
  rules,
};
