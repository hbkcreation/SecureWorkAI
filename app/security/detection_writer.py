"""One bounded writer per authenticated dashboard. Persist before sending email."""
import logging
import queue
import threading
from app.security.remediation import AlertInfo

LOG = logging.getLogger(__name__)


class DetectionWriter:
    def __init__(self, operations, notifier, capacity=1024):
        if capacity < 1:
            raise ValueError("Positive capacity required")
        self.operations, self.notifier = operations, notifier
        self.pending = queue.Queue(capacity)
        self.dropped = 0
        self.worker = threading.Thread(target=self._run, name="rule-alert-writer", daemon=True)
        self.worker.start()

    def submit(self, detection):
        try:
            self.pending.put_nowait(detection)
        except queue.Full:
            self.dropped += 1
            LOG.error("Rule alert storage queue full (%s)", detection.severity)

    def _run(self):
        while (d := self.pending.get()) is not None:
            title = d.rule.replace("_"," ").title() + " detected"
            info = AlertInfo(d.rule,d.severity,title,d.detail,d.source_ip,d.target_ip,d.timestamp)
            try:
                alert = self.operations.create_rule_alert(d.rule,d.severity,title,d.detail,
                                                         d.source_ip,d.target_ip,d.timestamp)
                if alert is None:
                    continue
            except Exception as exc:
                self.dropped += 1
                LOG.error("Rule storage failed (%s)", type(exc).__name__)
                alert = None
            try:
                if not self.notifier.notify(info) and alert:
                    self.operations.record_rule_email_delivery(info,"skipped",0)
            except Exception as exc:
                LOG.error("Rule notification failed (%s)",type(exc).__name__)

    def close(self):
        if self.worker.is_alive():
            self.pending.put(None)
            self.worker.join()
