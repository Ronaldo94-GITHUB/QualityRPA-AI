"""Permit the in-process HTTP test hostname; not set in a normal server run."""
import os

os.environ["QUALITYRPA_ALLOWED_HOSTS"] = "localhost,127.0.0.1,testserver"
