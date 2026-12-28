"""Offline operator CLI for isolated synthetic identities (never production)."""
import argparse
from getpass import getpass
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.identity import IdentityStore, configured_path, initialize, ROLES, IdentityError


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("init")
    for action in ("provision","reset","disable"):
        cmd=sub.add_parser(action)
        cmd.add_argument("tenant")
        cmd.add_argument("user")
        if action=="provision":
            cmd.add_argument("role",choices=tuple(ROLES))
    args=parser.parse_args()
    if os.environ.get("QUALITYRPA_IDENTITY_MODE")!="pilot":
        parser.error("Set QUALITYRPA_IDENTITY_MODE=pilot, with a separate synthetic database")
    if args.action in {"provision","reset"} and not sys.stdin.isatty():
        parser.error("Interactive terminal required for secrets")
    try:
        path=configured_path()
        if args.action=="init":
            initialize(path)
            print("IDENTITY_DB_INITIALIZED")
            return
        store=IdentityStore(path)
        if args.action=="disable":
            store.disable(args.tenant,args.user)
            print("IDENTITY_DISABLED")
            return
        password=getpass("Unique pilot passphrase: ")
        if password!=getpass("Confirm passphrase: "):
            parser.error("Passphrases differ")
        codes=(store.provision(args.tenant,args.user,args.role,password) if args.action=="provision"
               else store.reset(args.tenant,args.user,password))
        print("One-time login codes. Hand off individually via a secure channel; do not log them.")
        print("\n".join(codes))
    except (IdentityError,OSError,ValueError):
        parser.exit(1,"Identity operation denied or unavailable. No credentials displayed.\n")


if __name__=="__main__":
    main()
