import os

# Settings require a password; provide a throwaway one for tests only.
os.environ.setdefault("POSTGRES_PASSWORD", "test-only-password")

# A running Acme launcher writes revokrag-push-delta/realtarget/.acme-shim.env.
# Keep the suite independent of it: tests that need Acme set their own values.
os.environ.setdefault("REVOKRAG_ACME_ENV_FILE", os.path.join(os.path.dirname(__file__), "_no_acme_registration.env"))
