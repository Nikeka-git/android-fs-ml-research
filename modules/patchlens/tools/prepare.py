"""Build disposable reference files without fetching ASB or LLM weights."""
import json
from experiments.enrich_real import build
from experiments.train import train
from fs_ml.fs_ml import ROOT


def prepare(*, model_dir=None):
    """Only write the documented generated paths, never the full historical snapshot."""
    data = ROOT / "data"
    fields = data / "asb-fields.json"
    facts = json.loads(fields.read_bytes())
    subset = {k: [[r["date"], r["component"]]] for k, r in facts.items()}
    path = ROOT / "build/public-index.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(subset), encoding="utf-8")
    bundle = build(path, fields, data)
    metrics = train() if model_dir is None else train(
        out=model_dir / "fs.json", metrics=model_dir / "ml_metrics.json"
    )
    print(f"Local subset {len(bundle['asb'])}, synthetic holdout {metrics['test_size']}")


if __name__ == "__main__":
    prepare()
