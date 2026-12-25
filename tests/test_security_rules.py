"""Security mistakes in Python, JavaScript and Java: what is found, and the right way of doing the same, which is not."""

import pytest

from repodoctor import rules
from repodoctor.checks import EslintCheck, PmdCheck, RuffCheck

pytestmark = pytest.mark.real

PYTHON_BAD = """import hashlib
import pickle
import subprocess

import requests
import yaml


def run(db, name, data):
    db.execute(f"SELECT * FROM users WHERE name = '{name}'")
    subprocess.run("ping " + name, shell=True)
    eval(name)
    pickle.loads(data)
    yaml.load(data, Loader=yaml.Loader)
    requests.get(name, verify=False, timeout=5)
    requests.get(name)
    return hashlib.md5(data)
"""
PYTHON_GOOD = """import ast
import hashlib
import os
import subprocess

import requests
import yaml


def run(db, name, data):
    assert name
    db.execute("SELECT * FROM users WHERE name = ?", (name,))
    subprocess.run(["ping", name])
    os.system("cls")
    ast.literal_eval(name)
    yaml.safe_load(data)
    requests.get(name, timeout=5)
    return hashlib.sha256(data)
"""
JS_BAD = """import { exec } from "node:child_process";
import * as cp from "child_process";
export function run(db, name, table) {
  db.query("SELECT * FROM users WHERE name = '" + name + "'");
  db.query(`DELETE FROM users WHERE id = ${name}`);
  const sql = "INSERT INTO t VALUES (" + name + ")";
  db.run(sql);
  exec("ping " + name);
  cp.execSync(`ping ${name}`);
  eval(name);
  return new Function(name)(table);
}
"""
JS_GOOD = """import { exec, execFile } from "node:child_process";
const TABLE = "users";
export function run(db, name, ids) {
  db.query("SELECT * FROM users WHERE name = ?", [name]);
  db.query(`SELECT * FROM ${TABLE} WHERE id = $1`, [name]);
  db.query(`SELECT * FROM users WHERE id IN (${ids.map(() => "?").join(", ")})`, ids);
  db.query("SELECT * " + "FROM users");
  list.get("Select a user from " + name);
  exec("git status");
  execFile("ping", [name]);
  /a+/.exec("ping " + name);
  return JSON.parse(name);
}
"""
JAVA_BAD = """import java.sql.*;
class Bad {
    void run(Statement s, Connection c, String name) throws Exception {
        s.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        String sql = "DELETE FROM users WHERE id = " + name;
        c.prepareStatement(sql).execute();
        Runtime.getRuntime().exec("ping " + name);
    }
}
"""
JAVA_GOOD = """import java.sql.*;
class Good {
    static final String TABLE = "users";
    void run(Connection c, String name) throws Exception {
        PreparedStatement p = c.prepareStatement("SELECT * FROM " + TABLE + " WHERE name = ?");
        p.setString(1, name);
        p.execute();
        new ProcessBuilder("ping", name).start();
        System.out.println("select a user from " + name);
    }
}
"""


def found(report):
    assert {c["reason_code"] for c in report.checks} == {None}
    return sorted((f.path, f.start_line, f.rule_id.partition(":")[2]) for f in report.findings if rules.security(f.rule_id))


def test_python(scan):
    report = scan({"app.py": PYTHON_BAD, "good.py": PYTHON_GOOD, "tests/test_app.py": PYTHON_BAD}, [RuffCheck])
    assert found(report) == [("app.py", line, rule) for line, rule in [
        (10, "S608"), (11, "S602"), (12, "S307"), (13, "S301"), (14, "S506"), (15, "S501"), (16, "S113"), (17, "S324")]]
    assert {f.severity for f in report.findings if f.start_line < 16} == {"medium"}


def test_javascript(scan, tools):
    if not EslintCheck(tools).probe().version:
        pytest.skip("ESLint is not installed.")
    report = scan({"app.js": JS_BAD, "good.ts": JS_GOOD, "app.test.js": JS_BAD}, [EslintCheck])
    sql, command = "repodoctor/sql-injection", "repodoctor/command-injection"
    assert found(report) == [("app.js", line, rule) for line, rule in [
        (4, sql), (5, sql), (7, sql), (8, command), (9, command), (10, "no-eval"), (11, "no-new-func")]]


def test_variables_made_of_themselves_do_not_block_the_check(scan, tools):
    if not EslintCheck(tools).probe().version:
        pytest.skip("ESLint is not installed.")
    chain = "".join(f"const v{i + 1} = v{i} + v{i};\n" for i in range(60))
    report = scan({
        "self.js": "export function f(db) { const x = x + x; db.query(x); }\n",
        "pair.js": "export function f(db) { const a = b + b, b = a + a; db.query(a); }\n",
        "chain.js": f'export function f(db, name) {{\nconst v0 = "SELECT * FROM t WHERE a = " + name;\n{chain}db.query(v60);\n}}\n',
        "twice.js": 'const T = "users";\nexport const f = db => db.query(`SELECT * FROM ${T} JOIN b ON ${T}.id = b.id`);\n',
    }, [EslintCheck], seconds=30)
    assert [c["analysed"] for c in report.checks] == [4]
    assert found(report) == [("chain.js", 63, "repodoctor/sql-injection")]


def test_java(scan, tools):
    if not tools.java or not tools.pmd:
        pytest.skip("The Java check is not installed.")
    report = scan({"Bad.java": JAVA_BAD, "Good.java": JAVA_GOOD, "src/test/java/Bad.java": JAVA_BAD}, [PmdCheck])
    assert found(report) == [("Bad.java", 4, "SqlInjection"), ("Bad.java", 6, "SqlInjection"), ("Bad.java", 7, "CommandInjection")]
