"""Run from root with python -m tests.benchmark_desktop or see PERFORMANCE_TEST_REPORT."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_000_isolation_bootstrap
import time
import os
import psutil
from concurrent.futures import ThreadPoolExecutor
from test_administration import AdminFixture
from test_device_management import flow
from test_event_store import make_event
from app.database.console import Console
from app.security.device_management import NetworkMetadataStore
from app.ui.database_panel import DatabasePanel
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QTimer

os.environ["QT_QPA_PLATFORM"]="offscreen"


def measure(name, fn):
    start = time.perf_counter()
    result = fn()
    print(name,round((time.perf_counter()-start)*1000,2),"ms")
    return result


def run(f):
    app = QApplication.instance() or QApplication([])
    proc = psutil.Process()
    initial = proc.memory_info().rss
    s,a = f.service,f.actor
    c = Console(f.identity,a)

    def insert(n):
        return s.manager.store.save_event(make_event(str(n),"2025-01-01T00:00:00+00:00"))

    ids = measure("100 inserts",lambda:[insert(n) for n in range(100)])
    measure("10 alerts",lambda:[c.ops.create_alert(a,k,"Test","high") for k in ids[:10]])
    measure("search",lambda:c.read("Events",{"search":"attack"}))
    measure("page 2",lambda:c.read("Events",offset=50))
    with ThreadPoolExecutor(4) as pool:
        measure("20 mixed",lambda:list(pool.map(lambda n: insert(n+100) if n%2 else c.read("Events"),range(20))))
    net = NetworkMetadataStore(f.path,f.identity,queue_limit=500,batch_size=100)
    net.start_session(a,"synthetic")
    def batch():
        for n in range(500):
            assert net.enqueue_flow(flow(str(n)))
        net.stop_session(a,flow_count=500)
        assert net.dropped_flow_count == 0
    measure("500 flows incl drain",batch)
    copy = measure("backup",lambda:s.backup(a))
    print("copy bytes",copy.size_bytes)
    measure("verify",lambda:s.verify(a,copy.backup_id))
    s.configure(a,{"security_events":1})
    measure("preview",lambda:s.preview(a))
    p = DatabasePanel(s.manager.store,f.identity,a)
    samples = []
    timer = QTimer()
    timer.timeout.connect(lambda:samples.append(time.perf_counter()))
    timer.start(5)
    def refresh():
        p.reset()
        while p.job:
            app.processEvents()
            time.sleep(.001)
        assert p.rows
    measure("panel overview",refresh)
    timer.stop()
    print("5ms timer ticks",len(samples))
    measure("panel shutdown",p.shutdown)
    print("RSS delta MiB",round((proc.memory_info().rss-initial)/1048576,2))


if __name__ == "__main__":
    fixture = AdminFixture()
    try:
        fixture.setUp()
        run(fixture)
    finally:
        fixture.doCleanups()
