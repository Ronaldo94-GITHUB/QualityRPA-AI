"""Offline RBAC operator, synthetic MFA identities only."""
import argparse
from getpass import getpass
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.identity import IdentityError,configured_path
from app.identity_mfa import create_master_file,load_master
from app.identity_rbac import RBACStore,initialize_rbac
from app.rbac_policy import MODULES,RBAC_ROLES
from scripts.mfa_operator import show_enrolment


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("create-key")
    sub.add_parser("init")
    for action in ("provision","scope","activate","recover","disable"):
        cmd=sub.add_parser(action)
        cmd.add_argument("tenant")
        cmd.add_argument("user")
        if action in {"provision","scope"}:
            cmd.add_argument("role",choices=tuple(RBAC_ROLES))
            cmd.add_argument("--module",action="append",choices=tuple(MODULES),default=[])
    args=parser.parse_args()
    if os.environ.get("QUALITYRPA_IDENTITY_MODE")!="rbac_pilot":
        parser.error("Use explicit rbac_pilot mode with a new isolated synthetic database and key")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("Interactive input/output required")
    try:
        if args.action=="create-key":
            create_master_file()
            print("RBAC_KEY_CREATED")
            return
        path=configured_path()
        master=load_master()
        if args.action=="init":
            initialize_rbac(path,master)
            print("RBAC_DB_INITIALIZED")
            return
        store=RBACStore(path,master)
        if args.action=="scope":
            store.set_scope(args.tenant,args.user,args.role,args.module)
            print("RBAC_SCOPE_REPLACED_SESSIONS_REVOKED")
            return
        if args.action=="disable":
            store.disable(args.tenant,args.user)
            print("IDENTITY_DISABLED")
            return
        password=getpass("Pilot passphrase: ")
        if args.action=="provision":
            if password!=getpass("Confirm passphrase: "):
                parser.error("Passphrases differ")
            show_enrolment(store.provision(args.tenant,args.user,args.role,password,args.module))
        elif args.action=="activate":
            store.activate(args.tenant,args.user,password,getpass("Authenticator code: "))
            print("MFA_ACTIVATED")
        else:
            show_enrolment(store.recover(args.tenant,args.user,password,getpass("Saved recovery code: ")))
    except (IdentityError,OSError,ValueError,UnicodeError):
        parser.exit(1,"RBAC operation denied or unavailable. No credentials displayed.\n")


if __name__=="__main__":
    main()
