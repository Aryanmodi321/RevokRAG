import os

# Settings require a password; provide a throwaway one for tests only.
os.environ.setdefault("POSTGRES_PASSWORD", "test-only-password")
