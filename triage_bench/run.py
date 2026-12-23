"""Run the experiment: python -m triage_bench.run --model ollama:llama3.2"""

import argparse
import sqlite3

from .data import build
from .models import load
from .pipelines import PIPELINES

SCHEMA = """CREATE TABLE IF NOT EXISTS results (
  model TEXT, split TEXT, pipeline TEXT, case_id TEXT, finding_id TEXT,
  category TEXT, expected TEXT, priority TEXT, needs_review INTEGER,
  valid INTEGER, note TEXT, detail TEXT,
  PRIMARY KEY (model, split, pipeline, case_id))"""


def run(db, label, model, cases, split, pipelines, progress=True):
    db.execute(SCHEMA)
    done = {tuple(r) for r in db.execute(
        "SELECT pipeline, case_id FROM results WHERE model=? AND split=?",
        (label, split))}
    todo = [(p, c) for p in pipelines for c in cases
            if (p, c["case_id"]) not in done]
    for i, (name, case) in enumerate(todo, 1):
        r = PIPELINES[name](case, model)
        db.execute("INSERT INTO results VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            label, split, name, case["case_id"], case["finding_id"],
            case["category"], case["expected"], r["priority"],
            int(r["needs_review"]), int(r["valid"]), case["note"], r["detail"]))
        db.commit()  # a stopped run picks up where it left off
        if progress and (i % 25 == 0 or i == len(todo)):
            print(f"{i}/{len(todo)}", flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--model", required=True)
    a.add_argument("--split", default="test", choices=["dev", "test"])
    a.add_argument("--per-priority", type=int, default=12)
    a.add_argument("--db", default="results.db")
    args = a.parse_args()
    cases = build(args.split, args.per_priority)
    label = args.model.split("/")[-1] if args.model.startswith("gguf") else args.model
    with sqlite3.connect(args.db) as db:
        run(db, label, load(args.model), cases, args.split, list(PIPELINES))
    print("Saved. Next: python -m triage_bench.report")


if __name__ == "__main__":
    main()
