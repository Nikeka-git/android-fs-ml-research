"""Optional maintainer check. Requires jsonschema, never downloads schemas."""
import json
import sys
from pathlib import Path

from fs_ml.fs_ml import ROOT


def validate(directory):
    """Validate the JSONL events and both copies of each persisted scenario."""
    from jsonschema import Draft202012Validator
    def checker_for(name):
        schema = json.loads((ROOT / "schemas" / (name + ".schema.json")).read_bytes())
        Draft202012Validator.check_schema(schema)
        return Draft202012Validator(schema)

    lab_plan = checker_for("research_trigger_result")
    lab_event = checker_for("research_plan_event")
    total = 0
    for name in ("trigger_result","verification_result","audit_trail"):
        checker = checker_for(name)
        if name == "audit_trail":
            values = [json.loads(line) for line in (directory/"audit_trail.jsonl").read_bytes().splitlines()]
        else:
            values = [json.loads(f.read_bytes()) for f in directory.rglob(name+".json")]
        for value in values:
            if name == "trigger_result" and ("policy_rules" in value or "trigger_class" in value.get("route", {})):
                lab_plan.validate(value)
            elif name == "audit_trail" and value.get("event") == "plan" and "trigger_class" in value:
                lab_event.validate(value)
            else:
                checker.validate(value)
        total += len(values)
        print(name,len(values))
    return total


if __name__=="__main__":
    print("Validated",validate(Path(sys.argv[1])))
