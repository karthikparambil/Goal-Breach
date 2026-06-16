"""
Gunicorn production configuration for Goal'Breach CTF Platform.
Run: gunicorn -c gunicorn.conf.py app:app
"""
import multiprocessing
import os

# ── Workers ───────────────────────────────────────────────────────────────────
# Formula: 2 × CPU cores + 1  (good default for I/O-bound Flask apps)
workers = int(os.environ.get('GUNICORN_WORKERS', multiprocessing.cpu_count() * 2 + 1))
worker_class = 'sync'          # Use 'gevent' if you install gevent (async I/O)
threads = int(os.environ.get('GUNICORN_THREADS', 2))

# ── Network ───────────────────────────────────────────────────────────────────
bind = os.environ.get('GUNICORN_BIND', '0.0.0.0:5000')
backlog = 2048

# ── Timeouts ──────────────────────────────────────────────────────────────────
timeout = 30           # Kill workers that take longer than 30s
keepalive = 5          # Keep-alive connections (seconds)
graceful_timeout = 30  # Time for workers to finish in-flight requests on restart

# ── Logging ───────────────────────────────────────────────────────────────────
accesslog = '-'        # stdout
errorlog  = '-'        # stderr
loglevel  = os.environ.get('LOG_LEVEL', 'info')
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s %(D)sus'

# ── Process naming ────────────────────────────────────────────────────────────
proc_name = 'goalbreach-ctf'

# ── Security ──────────────────────────────────────────────────────────────────
limit_request_line   = 4096
limit_request_fields = 100
