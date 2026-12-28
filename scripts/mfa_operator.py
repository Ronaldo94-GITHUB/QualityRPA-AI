"""Offline operator for synthetic TOTP identities; never production."""
import argparse
from getpass import getpass
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.identity import ROLES, IdentityError, configured_path
from app.identity_mfa import create_master_file, load_master, initialize_mfa, MFAStore


def show_enrolment(enrolment):
    print("Manual authenticator setup: time-based, SHA-1, 6 digits, 30 seconds.")
    print("Transfer the seed privately to the operator/user's authenticator. Never log/screenshot.")
    print(enrolment.manual_seed)
    print("Store these one-use offline recovery codes separately from the password and device.")
    print("\n".join(enrolment.recovery_codes))
    print("Enrollment pending. Run activate and wait for the following TOTP before login.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action",required=True)
    sub.add_parser("create-key")
    sub.add_parser("init")
    for action in ("provision","activate","recover","disable"):
        cmd = sub.add_parser(action)
        cmd.add_argument("tenant")
        cmd.add_argument("user")
        if action == "provision":
            cmd.add_argument("role", choices=tuple(ROLES))
    args = parser.parse_args()
    if os.environ.get("QUALITYRPA_IDENTITY_MODE") != "mfa_pilot":
        parser.error("Use explicit mfa_pilot mode and separate synthetic storage")
    if args.action in {"provision","activate","recover"} and (not sys.stdin.isatty() or not sys.stdout.isatty()):
        parser.error("Interactive input and output required; never redirect credentials")
    try:
        if args.action == "create-key":
            create_master_file()
            print("MFA_KEY_CREATED")
            return
        path = configured_path()
        master = load_master()
        if args.action == "init":
            initialize_mfa(path,master)
            print("MFA_DB_INITIALIZED")
            return
        store = MFAStore(path,master)
        if args.action == "disable":
            store.disable(args.tenant,args.user)
            print("IDENTITY_DISABLED")
            return
        password = getpass("Pilot passphrase: ")
        if args.action == "provision":
            if password != getpass("Confirm passphrase: "):
                parser.error("Passphrases differ")
            show_enrolment(store.provision(args.tenant,args.user,args.role,password))
        elif args.action == "activate":
            store.activate(args.tenant,args.user,password,getpass("Authenticator code: "))
            print("MFA_ACTIVATED")
        else:
            show_enrolment(store.recover(args.tenant,args.user,password,getpass("Saved recovery code: ")))
    except (IdentityError,OSError,ValueError,UnicodeError):
        parser.exit(1,"MFA operation denied or unavailable. No credentials displayed.\n")


if __name__ == "__main__":
    main()
