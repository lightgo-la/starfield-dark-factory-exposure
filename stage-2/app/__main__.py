"""Start the service: bind PORT, replay the journal in DATA_DIR, serve."""
import os

from .server import Server
from .service import Service, data_dir, log


def main() -> None:
    """Run until killed."""
    port = int(os.environ.get("PORT", "8080"))
    service = Service(data_dir())
    server = Server(("0.0.0.0", port), service)      # connections queue while the journal replays
    service.start()
    log(f"exposure stage 1 listening on {port}, journal in {service.journal.path}")
    server.serve_forever()


if __name__ == "__main__":
    main()
