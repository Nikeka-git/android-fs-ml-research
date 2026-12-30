"""Join a local ASB snapshot to vetted metadata. No network, guessing or device I/O."""
import argparse
import json
import re
from pathlib import Path

from asb_audit.core import parse_asb, read_file, parse_json, FS, _unique
from fs_ml.fs_ml import ROOT, context


def validate(notes, keys):
    """Check optional citations, manual tags and the v3 context contract."""
    if not isinstance(notes,dict) or set(notes)-set(keys):
        raise ValueError("Неизвестная CVE в аннотациях.")
    for cid,n in notes.items():
        if not isinstance(n,dict) or set(n)-{"context","source","filesystems"}:
            raise ValueError("Проверьте поля аннотации.")
        context(n.get("context",{}))
        tags=n.get("filesystems",[])
        if not isinstance(tags,list) or any(t not in FS for t in tags) or len(tags)!=len(set(tags)):
            raise ValueError("Проверьте метки ФС.")
        if not isinstance(n.get("source"),str) or not re.fullmatch(
            r"https://(?:source\.android\.com|nvd\.nist\.gov|android\.googlesource\.com)/[^\s]+", n["source"]
        ):
            raise ValueError(f"{cid} — нужен источник ASB, AOSP или NVD.")


def build(asb, fields, out, count=60, annotations=None):
    """Sample deterministically, retain the evidence trail and leave absent tags empty."""
    if not 50<=count<=100:
        raise ValueError("Размер выборки от 50 до 100.")
    db=parse_asb(read_file(asb))
    facts=parse_json(read_file(fields))
    ids=[]
    for k,o in facts.items():
        if k not in db:
            continue
        if not isinstance(o,dict) or not all(isinstance(o.get(a),str) for a in
            ("date","component","severity","type","subcomponent","source")):
            raise ValueError("Неполная строка ASB.")
        if not any(d.isoformat()==o["date"] and c==o["component"] for d,c in db[k]):
            raise ValueError(f"{k} — дата или компонент не совпали с ASB.")
        ids.append(k)
    ids.sort(key=lambda k:(facts[k]["component"]=="System",facts[k]["date"],k))
    ids=ids[:count]
    if len(ids)!=count:
        raise ValueError("Недостаточно пар с проверенными метаданными.")
    notes=json.loads(read_file(annotations),object_pairs_hook=_unique) if annotations else {}
    validate(notes,ids)
    selected,meta,links,refs={},{},{},{}
    for k in ids:
        o=facts[k]
        selected[k]=[[o["date"],o["component"]]]
        part=o["subcomponent"]
        description=" / ".join(x for x in (o["component"],part,o["type"],o["severity"]) if x)
        n=notes.get(k,{})
        hint=[part] if re.fullmatch(r"[\w -]{1,96}",part) else []
        meta[k]={"description":description,"path_hints":hint,"kernel_branch":"unknown",
                 "cwe_class_guess":"unknown",**n.get("context",{})}
        context(meta[k])
        labels=[t for t in FS if t.lower()==part.strip().lower() or t in n.get("filesystems",[])]
        if labels:
            links[k]=labels
        refs[k]={"bulletin":o["source"],"manual_source":n.get("source")}
    bundle={"asb":selected,"context":meta}
    if links:
        bundle["fs_map"]=links
    out.mkdir(parents=True,exist_ok=True)
    for name,value in {"asb.real":selected,"context.real":meta,"fs-map.real":links,
                       "sources.real":refs,"bundle.real":bundle}.items():
        (out/(name+".json")).write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding="utf8")
    return bundle


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--asb",type=Path,default=ROOT/"data/asb.json")
    ap.add_argument("--fields",type=Path,default=ROOT/"data/asb-fields.json")
    ap.add_argument("--out",type=Path,default=ROOT/"data")
    ap.add_argument("--count",type=int,default=60)
    ap.add_argument("--annotations",type=Path)
    args=ap.parse_args()
    try:
        data=build(**vars(args))
        print("CVE",len(data["asb"]),"FS",len(data.get("fs_map",{})))
    except (OSError,ValueError) as exc:
        ap.error(str(exc))
