// Text that is put together and then used as SQL or as a command. ESLint has no rules of its own for this.
// shortcut: follows a value only to the variable it comes from, not through functions; a data flow tool can do more.

const SQL = /^\s*(?:select\b[\s\S]*\bfrom|insert\s+into|update\b[\s\S]*\bset|delete\s+from|(?:drop|alter|create)\s+table)\b/i;
const DATABASE = new Set(["query", "execute", "raw", "run", "all", "get", "exec", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe"]);

function variable(context, node) {
  for (let scope = context.sourceCode.getScope(node); scope; scope = scope.upper) {
    const found = scope.set.get(node.name);
    if (found) return found.defs.length === 1 ? found.defs[0] : null;
  }
  return null;
}

/** The fixed pieces and the other pieces of a text. Each variable counts once, so x = x + x cannot go on forever. */
function pieces(context, node, found = { fixed: "", open: 0, seen: new Set() }) {
  let from = node;
  if (node?.type === "Identifier") {
    const def = variable(context, node);
    if (def?.type === "Variable" && def.node.id.type === "Identifier" && def.node.init) {
      if (found.seen.has(def.node)) return found;
      found.seen.add(def.node);
      from = def.node.init;
    }
  }
  if (from?.type === "BinaryExpression" && from.operator === "+") {
    pieces(context, from.left, found);
    pieces(context, from.right, found);
  } else if (from?.type === "TemplateLiteral") {
    from.quasis.forEach((part, i) => {
      found.fixed += part.value.cooked ?? "";
      if (i < from.expressions.length) pieces(context, from.expressions[i], found);
    });
  } else if (from?.type === "Literal") {
    found.fixed += from.value;
  } else if (!/["'`]\s*\?\s*,?\s*["'`]/.test(context.sourceCode.getText(from))) {
    found.open++; // a list of "?" is the right way to pass many values
    found.fixed += " ";
  }
  return found;
}

function fromChildProcess(context, node) {
  if (node.type !== "Identifier") return isRequire(node);
  const def = variable(context, node);
  if (def?.type === "ImportBinding") return /^(?:node:)?child_process$/.test(def.parent.source?.value);
  return def?.type === "Variable" && isRequire(def.node.init);
}

function isRequire(node) {
  return node?.type === "CallExpression" && node.callee.name === "require" && /^(?:node:)?child_process$/.test(node.arguments[0]?.value);
}

function rule(description, url, message, matches) {
  return {
    meta: { type: "problem", schema: [], docs: { description, url }, messages: { found: message } },
    create: context => ({
      CallExpression(node) {
        if (node.arguments.length && matches(context, node.callee, node.arguments[0])) context.report({ node, messageId: "found" });
      },
    }),
  };
}

export default {
  rules: {
    "sql-injection": rule(
      "SQL put together from text", "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
      "This SQL is put together from text and values.",
      (context, callee, text) => {
        if (callee.type !== "MemberExpression" || !DATABASE.has(callee.property.name)) return false;
        const { fixed, open } = pieces(context, text);
        return open > 0 && SQL.test(fixed) && !/^\s*[A-Z][a-z]/.test(fixed); // "Select a user from" is English
      }),
    "command-injection": rule(
      "Command put together from text", "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
      "This command is put together from text and values, and a shell runs it.",
      (context, callee, text) => {
        const name = callee.type === "MemberExpression" ? callee.property.name : callee.name;
        if (name !== "exec" && name !== "execSync") return false;
        if (!fromChildProcess(context, callee.type === "MemberExpression" ? callee.object : callee)) return false;
        const { fixed, open } = pieces(context, text);
        return open > 0 && fixed.trim() !== "";
      }),
  },
};
