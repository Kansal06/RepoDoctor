import { readFileSync } from "node:fs";
import path from "node:path";

function location({ ruleId, line, column }) {
  return `${ruleId}:${line}:${column}`;
}

async function run() {
  const { root, files } = JSON.parse(readFileSync(0, "utf8"));
  if (root !== process.cwd() || !Array.isArray(files)) throw new Error();
  process.chdir(import.meta.dirname);
  const { ESLint } = await import("eslint");
  const { default: config, typescript, configuredFiles } = await import("./eslint.config.mjs");
  const options = {
    cwd: root,
    overrideConfigFile: true,
    overrideConfig: [config, typescript],
    globInputPaths: false,
    cache: false,
    fix: false,
    warnIgnored: false,
  };
  const eslint = new ESLint(options);
  const strict = new ESLint({ ...options, allowInlineConfig: false });
  const report = { eslint: ESLint.version, files: [], rules: {} };
  const enabled = m => Object.hasOwn(config.rules, m.ruleId);
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

  for (const name of files) {
    const filePath = path.resolve(root, name);
    if (path.isAbsolute(name) || name.split("/").includes("..") ||
        path.relative(root, filePath).split(path.sep).join("/") !== name) throw new Error();
    let text;
    try {
      text = decoder.decode(readFileSync(filePath));
    } catch {
      continue;
    }
    let result, suppressed, needsStrict;
    try {
      // lintFiles deletes an existing .eslintcache even with caching disabled.
      [result] = await eslint.lintText(text, { filePath });
      suppressed = result?.suppressedMessages.filter(enabled);
      needsStrict = configuredFiles.has(filePath);
      if (needsStrict) [result] = await strict.lintText(text, { filePath });
    } catch {
      continue; // one file that crashes a rule must not cost the others
    }
    if (!result || result.filePath !== filePath) continue;
    // Without a position the parser itself gave up, for example on deep nesting. Flow is not JavaScript.
    if (result.messages.some(m => m.fatal && (!m.line || /@flow\b/.test(text.slice(0, 1000))))) continue;
    if (needsStrict) {
      const disabled = new Set(suppressed.map(location));
      result.messages = result.messages.filter(m => !disabled.has(location(m)));
    }
    if (result.messages.some(m => !m.ruleId && m.message.startsWith("File ignored"))) continue;
    const metadata = (needsStrict ? strict : eslint).getRulesMetaForResults([result]);
    const messages = [];
    for (const m of result.messages) {
      const fatal = m.fatal === true;
      if (!fatal && !enabled(m)) continue;
      const rule = fatal ? "syntax" : m.ruleId;
      if (fatal) {
        report.rules.syntax = { title: "Syntax error", url: null };
      } else {
        const { description, url } = metadata[rule].docs;
        report.rules[rule] = { title: description, url };
      }
      messages.push({
        rule, line: m.line, column: fatal ? m.column + 1 : m.column,
        endLine: m.endLine ?? m.line, message: m.message, fatal,
      });
    }
    report.files.push({ path: name, messages, suppressed: suppressed.filter(m => m.ruleId !== "complexity").length });
  }
  process.stdout.write(JSON.stringify(report).replace(/[^\x20-\x7e]/g,
    c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")));
}

run().catch(() => { process.exitCode = 1; });
