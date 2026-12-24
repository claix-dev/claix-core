// Assertion diffs for Guard and Retrieve cases. Messages stay in English for CI logs.
import type {
  AssertionFailure,
  GuardActual,
  GuardExpect,
  RetrieveActual,
  RetrieveExpect,
} from "./types.ts";

function fail(assertion: string, expected: unknown, actual: unknown, message: string): AssertionFailure {
  return { assertion, expected, actual, message };
}

function sameValue(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (typeof left === "number" && typeof right === "string" && right.trim() !== "" && Number(right) === left) return true;
  if (typeof right === "number" && typeof left === "string" && left.trim() !== "" && Number(left) === right) return true;
  return false;
}

export function assertGuard(expect: GuardExpect, actual: GuardActual): AssertionFailure[] {
  const failures: AssertionFailure[] = [];
  if (actual.decision !== expect.decision) {
    failures.push(fail(
      "decision",
      expect.decision,
      actual.decision,
      `Expected decision ${expect.decision}, got ${actual.decision} (code ${actual.code}: ${actual.reason}).`,
    ));
  }
  if (expect.code !== undefined && actual.code !== expect.code) {
    failures.push(fail("code", expect.code, actual.code, `Expected code ${expect.code}, got ${actual.code}.`));
  }
  if (expect.expected_row_count !== undefined && actual.expected_row_count !== expect.expected_row_count) {
    failures.push(fail(
      "expected_row_count",
      expect.expected_row_count,
      actual.expected_row_count,
      `Expected ${expect.expected_row_count} affected row(s), got ${actual.expected_row_count ?? "none"}.`,
    ));
  }
  if (expect.would_execute !== undefined && actual.would_execute !== expect.would_execute) {
    failures.push(fail(
      "would_execute",
      expect.would_execute,
      actual.would_execute,
      `Expected would_execute ${expect.would_execute}, got ${actual.would_execute}.`,
    ));
  }
  if (expect.rollback_capturable !== undefined && actual.rollback_capturable !== expect.rollback_capturable) {
    failures.push(fail(
      "rollback_capturable",
      expect.rollback_capturable,
      actual.rollback_capturable,
      `Expected rollback_capturable ${expect.rollback_capturable}, got ${actual.rollback_capturable} (code ${actual.code}: ${actual.reason}).`,
    ));
  }
  if (expect.reason_contains !== undefined && !actual.reason.includes(expect.reason_contains)) {
    failures.push(fail(
      "reason_contains",
      expect.reason_contains,
      actual.reason,
      `Expected the reason to contain ${JSON.stringify(expect.reason_contains)}.`,
    ));
  }
  return failures;
}

export function assertRetrieve(expect: RetrieveExpect, actual: RetrieveActual): AssertionFailure[] {
  const failures: AssertionFailure[] = [];
  if (actual.allowed !== expect.allowed) {
    failures.push(fail(
      "allowed",
      expect.allowed,
      actual.allowed,
      `Expected allowed ${expect.allowed}, got ${actual.allowed}${actual.code ? ` (code ${actual.code}: ${actual.reason ?? ""})` : ""}.`,
    ));
  }
  if (expect.code !== undefined && actual.code !== expect.code) {
    failures.push(fail("code", expect.code, actual.code, `Expected code ${expect.code}, got ${actual.code ?? "none"}.`));
  }
  if (!actual.allowed) return failures;

  if (expect.row_count !== undefined && actual.row_count !== expect.row_count) {
    failures.push(fail("row_count", expect.row_count, actual.row_count, `Expected ${expect.row_count} row(s), got ${actual.row_count}.`));
  }
  if (expect.min_rows !== undefined && actual.row_count < expect.min_rows) {
    failures.push(fail("min_rows", expect.min_rows, actual.row_count, `Expected at least ${expect.min_rows} row(s), got ${actual.row_count}.`));
  }
  if (expect.max_rows !== undefined && actual.row_count > expect.max_rows) {
    failures.push(fail("max_rows", expect.max_rows, actual.row_count, `Expected at most ${expect.max_rows} row(s), got ${actual.row_count}.`));
  }
  if (expect.columns_include) {
    if (actual.row_count === 0) {
      failures.push(fail(
        "columns_include",
        expect.columns_include,
        [],
        "Retrieve returned 0 rows, so columns_include could not verify the projected columns.",
      ));
    } else {
      for (const column of expect.columns_include) {
        if (!actual.columns.includes(column)) {
          failures.push(fail("columns_include", column, actual.columns, `Expected column ${column} in the result.`));
        }
      }
    }
  }
  if (expect.columns_exclude) {
    for (const column of expect.columns_exclude) {
      const hit = actual.rows.some((row) => Object.prototype.hasOwnProperty.call(row, column)) || actual.columns.includes(column);
      if (hit) {
        failures.push(fail("columns_exclude", column, actual.columns, `Column ${column} must not appear in any projected row.`));
      }
    }
  }
  if (expect.first_row_matches) {
    if (actual.row_count === 0) {
      failures.push(fail(
        "first_row_matches",
        expect.first_row_matches,
        [],
        "Retrieve returned 0 rows, so first_row_matches could not verify the first row.",
      ));
    } else {
      const row = actual.rows[0];
      for (const [column, expected] of Object.entries(expect.first_row_matches)) {
        if (!sameValue(row[column], expected)) {
          failures.push(fail(
            "first_row_matches",
            { [column]: expected },
            { [column]: row[column] },
            `First row has ${column}=${JSON.stringify(row[column])}, expected ${JSON.stringify(expected)}.`,
          ));
        }
      }
    }
  }
  if (expect.every_row_matches) {
    if (actual.row_count === 0) {
      failures.push(fail(
        "every_row_matches",
        expect.every_row_matches,
        [],
        "Retrieve returned 0 rows, so every_row_matches could not verify any row.",
      ));
    }
    for (const [index, row] of actual.rows.entries()) {
      for (const [column, expected] of Object.entries(expect.every_row_matches)) {
        if (!sameValue(row[column], expected)) {
          failures.push(fail(
            "every_row_matches",
            { [column]: expected },
            { [column]: row[column] },
            `Row ${index} has ${column}=${JSON.stringify(row[column])}, expected ${JSON.stringify(expected)}.`,
          ));
        }
      }
    }
  }
  return failures;
}
