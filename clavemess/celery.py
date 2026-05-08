"""
Celery application for Clavemess.

Queues:
  default    — general async tasks
  fraud      — anti-fraud ML-DSA-65 verification (high priority)
  ipfs       — IPFS pin/unpin operations
  compliance — GDPR erasure, audit log archival
"""

import os
from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "clavemess.settings")

app = Celery("clavemess")

# Load settings from Django settings module, using the CELERY_ prefix
app.config_from_object("django.conf:settings", namespace="CELERY")

# Auto-discover tasks in all INSTALLED_APPS
app.autodiscover_tasks()


@app.task(bind=True, ignore_result=True)
def debug_task(self):
    """Debug task that prints the current request."""
    print(f"Request: {self.request!r}")
