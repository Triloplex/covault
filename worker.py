import os
import signal
import time
from boot import create_app

running = True

def _stop(*_args):
    global running
    running = False

def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    app = create_app()
    db = app.extensions["db_querier"]
    worker_id = f"outbox-{os.getpid()}"

    while running:
        batch = db.claim_outbox_batch(worker_id=worker_id, limit=50, lease_seconds=60)
        if not batch:
            time.sleep(0.5)
            continue
        for ev in batch:
            try:
                # TODO: dispatch ev["event_type"] (email / Redis Pub/Sub chat fan-out)
                db.mark_outbox_completed(ev["id"])
            except Exception as exc:
                db.mark_outbox_dead_letter(ev["id"], str(exc))

if __name__ == "__main__":
    main()