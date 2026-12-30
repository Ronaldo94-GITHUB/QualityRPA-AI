"""Read a trusted, bounded CI evidence bundle; report only, never deploy."""
import argparse
from dataclasses import asdict
import json
import sys
from pathlib import Path

from app.quality_operational_readiness import evaluate,MAX_LOG_BYTES

MAX_BUNDLE_BYTES=MAX_LOG_BYTES*2+1024*1024


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError("duplicate key")
        result[k]=v
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle",type=Path)
    args=parser.parse_args()
    try:
        with args.bundle.open("rb") as stream:
            data=stream.read(MAX_BUNDLE_BYTES+1)
        if len(data)>MAX_BUNDLE_BYTES:
            raise ValueError("bundle too large")
        supplied=json.loads(data.decode("utf-8"),object_pairs_hook=_unique)
        if type(supplied) is not dict or set(supplied)!={"expected_sha","observed_sha","run","jobs","identity_log","external_evidence"}:
            raise ValueError("invalid bundle")
        report=evaluate(**supplied)
        print(json.dumps(asdict(report),sort_keys=True,indent=2))
        return 0 if report.status=="HUMAN_REVIEW_REQUIRED" else 2
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
        print(json.dumps({"status":"BLOCKED","staging_deployment":"BLOCKED",
                          "production_promotion":"BLOCKED","blockers":["BUNDLE_INVALID"]}))
        return 2


if __name__=="__main__":
    sys.exit(main())
