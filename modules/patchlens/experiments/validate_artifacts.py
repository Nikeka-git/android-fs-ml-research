"""Optional maintainer check. Requires jsonschema, never downloads schemas."""
import json
import sys
from pathlib import Path

from fs_ml.fs_ml import ROOT


def validate(directory):
    """Validate the JSONL events and both copies of each persisted scenario."""
    from jsonschema import Draft202012Validator
    total = 0
    for name in ("trigger_result","verification_result","audit_trail"):
        schema = json.loads((ROOT/"schemas"/(name+".schema.json")).read_bytes())
        Draft202012Validator.check_schema(schema)
        checker = Draft202012Validator(schema)
        if name == "audit_trail":
            values = [json.loads(line) for line in (directory/"audit_trail.jsonl").read_bytes().splitlines()]
        else:
            values = [json.loads(f.read_bytes()) for f in directory.rglob(name+".json")]
        for value in values:
            checker.validate(value)
        total += len(values)
        print(name,len(values))
    return total


if __name__=="__main__":
    print("Validated",validate(Path(sys.argv[1])))
