"""CLI entrypoint for the scoped StarsBoxPvp live deployment."""
from .live_deploy_ops import main

if __name__ == "__main__":
    raise SystemExit(main())
