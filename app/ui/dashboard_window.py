"""SecureWork AI dashboard: sidebar navigation, live KPIs, charts and detection panels."""
import logging

import time

from PySide6.QtCore import QObject, QPropertyAnimation, QRunnable, Qt, Signal, Slot, QThreadPool, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFrame, QGraphicsOpacityEffect, QGridLayout, QHBoxLayout, QLabel,
    QLineEdit, QMainWindow, QPushButton, QListWidget, QListWidgetItem, QScrollArea, QStackedWidget,
    QVBoxLayout, QWidget, QMessageBox,
)
from app.ml.predict import DEFAULT_MODEL_PATH
from app.security.flow_aggregator import LiveFlowAggregator
from app.ml.session_anomaly import BASELINE, SessionAnomaly
from app.security.ids_service import FeatureCompatibilityError, IDSService
from app.security.event_store import DEFAULT_EVENT_DB_PATH, SecurityEventStore
from app.security.network_monitor import NetworkInterface, NetworkMonitor
from app.security.packet_pipeline import PacketPipeline
from app.security.rule_ids import ProtocolCounter, RuleBasedIDS
from app.ml.live_synthetic import LiveMLAnalyzer, MODEL_PATH as DEFAULT_SYNTHETIC_MODEL_PATH
from app.security.alert_email import (EmailConfig, EmailNotifier, load_config as load_email_config,
                                      save_config as save_email_config, valid_email)
from app.security.app_monitor import check_running, running_exe_names
from app.security.remediation import AlertInfo
from app.security.verification import VerificationState, is_fully_verified, run_checks
from app.ui.alert_dialog import AlertDialog
from app.ui.websites_panel import WebsitesPanel
from app.security.website_filter import (WebsiteFilterController, SystemProxy,
                                         BACKUP_PATH as DEFAULT_PROXY_BACKUP_PATH,
                                         CONFIG_PATH as DEFAULT_WEBSITE_CONFIG_PATH)
from app.ui.workspace_window import WorkspacePanel
from app.ui import theme
from app.ui.database_panel import DatabasePanel
from app.ui.protocol_chart import ProtocolPieChart
from app.ui.widgets import Avatar, KpiCard, LogoMark, Sparkline, Toggle, card, make_chip, set_chip
from app.security.usb_checker import USBAdapterChecker, USBAdapterStatus, STATUS_APPROVED
from app.security.device_management import DeviceManagementService, NetworkMetadataStore
from app.security.security_operations import SecurityOperationsService

logger = logging.getLogger(__name__)


class _USBCheckSignals(QObject):
    finished = Signal(object)


class _USBCheckWorker(QRunnable):
    def __init__(self, checker: USBAdapterChecker) -> None:
        super().__init__()
        self.checker = checker
        self.signals = _USBCheckSignals()

    @Slot()
    def run(self) -> None:
        try:
            result = self.checker.check()
        except Exception as exc:
            logger.exception("Unexpected USB adapter status check failure")
            result = USBAdapterStatus(
                status="unknown",
                detected=False,
                approved=False,
                reason=f"Unable to check the USB Wi-Fi adapter: {exc}",
                error=str(exc),
            )
        self._emit_finished(result)

    def _emit_finished(self, result: USBAdapterStatus) -> None:
        try:
            self.signals.finished.emit(result)
        except RuntimeError:
            # The dashboard may close while this best-effort status check runs.
            logger.debug("Discarding USB status result after dashboard teardown")


class _ActionSignals(QObject):
    finished = Signal(object, object)


class _ActionWorker(QRunnable):
    def __init__(self, action) -> None:
        super().__init__()
        self.action = action
        self.signals = _ActionSignals()

    @Slot()
    def run(self) -> None:
        try:
            self._emit_finished(self.action(), None)
        except Exception as exc:
            self._emit_finished(None, exc)

    def _emit_finished(self, result, error) -> None:
        try:
            self.signals.finished.emit(result, error)
        except RuntimeError:
            # The dashboard may close while a non-destructive worker completes.
            logger.debug("Discarding background action result after dashboard teardown")


NAV_ACCESS = ("dashboard.view", "network_metadata.view", "events.view", "workspace.manage",
              "website_filter.manage", "alerts.view", "usb_policy.manage", "events.view")


class DashboardWindow(QMainWindow):
    def __init__(
        self,
        on_logout,
        usb_checker: USBAdapterChecker | None = None,
        network_monitor: NetworkMonitor | None = None,
        username: str = "",
        identity_service=None,
        identity_session=None,
        database_path=DEFAULT_EVENT_DB_PATH,
        workspace_config_path=None,
        website_config_path=None,
        email_config_path=None,
        ids_model_path=DEFAULT_MODEL_PATH,
        synthetic_model_path=DEFAULT_SYNTHETIC_MODEL_PATH,
        proxy_backup_path=DEFAULT_PROXY_BACKUP_PATH,
    ) -> None:
        super().__init__()
        self._on_logout = on_logout
        self.identity_service = identity_service
        self.identity_session = identity_session
        self.database_path = database_path
        self.device_service = DeviceManagementService(database_path, identity_service) if identity_service is not None else None
        self.network_metadata_store = NetworkMetadataStore(database_path, identity_service) if identity_service is not None else None
        self.security_operations = (SecurityOperationsService(database_path, identity_service)
                                    if identity_service is not None else None)
        self._observed_usb_device_id = None
        self._monitoring_session_id = None
        self._monitor_packet_start = 0
        self.workspace_config_path = workspace_config_path
        self.website_config_path = website_config_path or DEFAULT_WEBSITE_CONFIG_PATH
        self.proxy_backup_path = proxy_backup_path
        self._usb_checker = usb_checker or USBAdapterChecker()
        self.network_monitor = network_monitor or NetworkMonitor(usb_checker=self._usb_checker)
        self.ids_service = IDSService(ids_model_path, event_store=SecurityEventStore(database_path))
        from pathlib import Path
        self._offline_paths = (Path(ids_model_path), Path(synthetic_model_path))
        self._offline_job = None
        self.ml_analyzer = LiveMLAnalyzer(synthetic_model_path)
        self.live_ml = SessionAnomaly()
        self._live_permission_check = 0.0
        self._live_allowed = False
        self._offline_chip = ("Offline ML", "")
        self.flow_aggregator = LiveFlowAggregator(on_flow_completed=self._on_flow_completed)
        self.rule_ids = RuleBasedIDS()
        self.protocol_counter = ProtocolCounter()
        self.ml_analyzer.batch = True
        self.packet_pipeline = PacketPipeline(
            [self.flow_aggregator.process_packet, self.rule_ids.process_packet, self.protocol_counter.add],
            after_batch=self.ml_analyzer.flush,
        )
        self.packet_pipeline.start()
        self._packet_callback = self.packet_pipeline.submit  # capture thread only enqueues
        self.network_monitor.add_packet_callback(self._packet_callback)
        self._logged_rule_alerts = 0
        self.email_config_path = email_config_path
        self.email_config = load_email_config(email_config_path) if email_config_path else load_email_config()
        self.email_notifier = EmailNotifier(lambda: self.email_config, on_delivery=self._record_email_delivery)
        if self.email_notifier.configured:
            self.email_notifier.status = f"Email alerts: set up for {self.email_config.recipient}"
        self.writer = None
        if self.security_operations and self.identity_session and self._require_permission("network.capture.manage"):
            from app.security.detection_writer import DetectionWriter
            self.writer = DetectionWriter(self.security_operations, self.email_notifier)
            self.rule_ids.on_alert = self.writer.submit
        self.alert_history: list[AlertInfo] = []
        self._alert_seen: dict = {}
        self._alert_dialogs: list = []
        self._rule_alerts_raised = 0
        self._ml_attacks_seen = 0
        self._full_verification = False
        self._app_monitor_busy = False
        self._banner_info = None
        self._last_dialog = -1e9
        self._history_dirty = False
        self._usb_worker: _USBCheckWorker | None = None
        self._ids_model_worker: _ActionWorker | None = None
        self._action_workers: set[_ActionWorker] = set()
        self._event_history_worker: _ActionWorker | None = None
        self._device_summary_worker: _ActionWorker | None = None
        self._metadata_refresh_worker: _ActionWorker | None = None
        self._persisted_events = ()
        self._latest_usb_status: USBAdapterStatus | None = None
        self._active_action_worker: _ActionWorker | None = None
        self._active_action_success = None
        self._network_action_busy = False
        self._logout_pending = False
        self._close_pending = False
        self._thread_pool = QThreadPool.globalInstance()
        self.setWindowTitle("SecureWork AI | Dashboard")
        self.setMinimumSize(990, 660)
        self.resize(1320, 850)
        self._health_job = None
        self._build_ui(username)
        if self._nav_buttons[4].isEnabled() or (self.identity_session and self.websites_panel.controller.want_enabled):
            self.websites_panel.apply_saved_state()
        self._refresh_health()
        theme.signals.changed.connect(self._on_theme_changed)

        self._app_monitor_timer = QTimer(self)
        self._app_monitor_timer.timeout.connect(self._app_monitor_tick)
        self._network_timer = QTimer(self)
        self._network_timer.timeout.connect(self._refresh_network_snapshot)
        self._network_timer.start(400)
        self._load_ids_model()
        if self.identity_service is None or (self.identity_session and self._require_permission("events.view")):
            self._load_recent_events()
        self._refresh_device_summary()
        self._device_summary_timer = QTimer(self)
        self._device_summary_timer.setInterval(30_000)
        self._device_summary_timer.timeout.connect(self._refresh_device_summary)
        self._device_summary_timer.start()
        self._metadata_timer = QTimer(self)
        self._metadata_timer.setInterval(15_000)
        self._metadata_timer.timeout.connect(self._refresh_network_metadata)
        self._metadata_timer.start()
        self._refresh_network_metadata()
        self._refresh_system_status()
        self.refresh_usb_status()
        self.refresh_network_interfaces()

    # ------------------------------------------------------------------ UI
    def _build_ui(self, username: str) -> None:
        root = QWidget()
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # ---- sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(232)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(16, 22, 16, 18)
        sb.setSpacing(6)
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_row.addWidget(LogoMark(34))
        brand_col = QVBoxLayout()
        brand_col.setSpacing(0)
        brand = QLabel("SecureWork AI")
        brand.setObjectName("brand")
        tag = QLabel("Protected workspace")
        tag.setObjectName("muted")
        brand_col.addWidget(brand)
        brand_col.addWidget(tag)
        brand_row.addLayout(brand_col, 1)
        sb.addLayout(brand_row)
        sb.addSpacing(22)
        self._nav_buttons: list[QPushButton] = []
        for index, label in enumerate(["Overview", "Network", "Detection", "Apps", "Websites", "Alerts", "System", "Database"]):
            btn = QPushButton(label)
            btn.setObjectName("navButton")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=index: self._show_page(i))
            sb.addWidget(btn)
            self._nav_buttons.append(btn)
        sb.addStretch(1)
        footer = QLabel("Alerts are signals to look into, not proof that something is wrong.")
        footer.setObjectName("muted")
        footer.setWordWrap(True)
        sb.addWidget(footer)
        logout = QPushButton("Sign out")
        logout.setObjectName("secondaryButton")
        logout.setCursor(Qt.PointingHandCursor)
        logout.clicked.connect(self._request_logout)
        sb.addWidget(logout)
        outer.addWidget(sidebar)

        # ---- main column: top bar + pages
        main = QVBoxLayout()
        main.setContentsMargins(26, 20, 26, 20)
        main.setSpacing(16)
        top = QHBoxLayout()
        self.page_title = QLabel("Overview")
        self.page_title.setObjectName("pageTitle")
        top.addWidget(self.page_title)
        top.addStretch(1)
        self.chip_capture = make_chip("Capture: stopped")
        self.chip_rules = make_chip("Rule IDS: idle")
        self.chip_ml = make_chip("Offline ML")
        for chip in (self.chip_capture, self.chip_rules, self.chip_ml):
            top.addWidget(chip)
        top.addSpacing(8)
        self.theme_toggle = Toggle(theme.mode() == "dark")
        self.theme_toggle.setToolTip("Switch between light and dark mode")
        self.theme_toggle.toggled.connect(lambda on: theme.apply("dark" if on else "light"))
        mode_label = QLabel("Dark mode")
        mode_label.setObjectName("muted")
        top.addWidget(mode_label)
        top.addWidget(self.theme_toggle)
        top.addSpacing(10)
        who = QVBoxLayout()
        who.setSpacing(0)
        name_label = QLabel(username or "Signed in")
        name_label.setStyleSheet("font-weight:600;")
        role_label = QLabel("Session active" if self.identity_session else "Limited access")
        self.theme_toggle.setAccessibleName("Dark mode")
        role_label.setObjectName("muted")
        who.addWidget(name_label, alignment=Qt.AlignRight)
        who.addWidget(role_label, alignment=Qt.AlignRight)
        top.addLayout(who)
        top.addWidget(Avatar(username))
        main.addLayout(top)
        main.addWidget(self._build_alert_banner())

        self.pages = QStackedWidget()
        self.pages.addWidget(self._scroll(self._page_overview()))
        self.pages.addWidget(self._scroll(self._page_network()))
        self.pages.addWidget(self._scroll(self._page_detection()))
        from app.security.workspace_apps import WorkspaceSession, DEFAULT_CONFIG
        session = WorkspaceSession(self.identity_service,self.identity_session,
                                   self.workspace_config_path or DEFAULT_CONFIG) if self.identity_service else None
        self.workspace_panel = WorkspacePanel(
            config_path=self.workspace_config_path,
            can_manage=lambda: self._require_permission("users.manage"), session=session)
        self.workspace_panel.changed.connect(self._on_allowlist_changed)
        self.workspace_panel.monitor_toggle.toggled.connect(self._toggle_app_monitor)
        self.pages.addWidget(self.workspace_panel)
        website_controller = WebsiteFilterController(
            config_path=self.website_config_path,
            system_proxy=SystemProxy(backup_path=self.proxy_backup_path),
        )
        self.websites_panel = WebsitesPanel(
            controller=website_controller,
            can_manage=lambda: self._require_permission("website_filter.manage"))
        self.websites_panel.tampered.connect(lambda: self.raise_alert(AlertInfo(
            "WEBSITE_FILTER", "medium", "Website filter setting was changed",
            "The Windows proxy setting was changed and has been switched back.", "system", "proxy")))
        self.pages.addWidget(self.websites_panel)
        self.pages.addWidget(self._scroll(self._page_alerts()))
        self.pages.addWidget(self._scroll(self._page_system()))
        self.database_panel = DatabasePanel(self.ids_service.event_store,
                                            self.identity_service, self.identity_session)
        self.database_panel.email_requested.connect(lambda: self._show_page(5))
        self.pages.addWidget(self.database_panel)
        main.addWidget(self.pages, 1)
        outer.addLayout(main, 1)
        self.setCentralWidget(root)
        if self.identity_service:
            grants = {"dashboard.view"}
            if self.identity_session:
                try:
                    grants = self.database_panel.console.permissions()
                except Exception:
                    logger.warning("Could not read navigation permissions")
            for i, button in enumerate(self._nav_buttons):
                enabled = NAV_ACCESS[i] in grants
                button.setEnabled(enabled)
                button.setShortcut(f"Alt+{i+1}")
                button.setToolTip(f"Alt+{i+1}" if enabled else "Unavailable for this account")
            self.health_refresh.setEnabled({"database.health.view", "alerts.view", "events.view"} <= grants)
        self._show_page(0)

    @staticmethod
    def _scroll(content: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setWidget(content)
        return area

    def _on_theme_changed(self, _mode: str) -> None:
        self.signal_feed.clear()  # re-colour the feed for the new theme on the next refresh
        self._refresh_overview()

    def _require_permission(self, permission: str) -> bool:
        """Enforce identity permissions at dashboard operation entry points.

        Legacy-source users can view the dashboard during transition, but privileged
        actions require a database-backed identity session.
        """
        if self.identity_session is None:
            return self.identity_service is None or permission == "dashboard.view"
        try:
            self.identity_service.require_permission(self.identity_session, permission)
            return True
        except Exception:
            logger.warning("Dashboard operation denied by identity policy")
            return False

    def _show_page(self, index: int) -> None:
        names = ["Overview", "Network", "Detection", "Apps", "Websites", "Alerts", "System", "Database"]
        permissions = NAV_ACCESS
        if not 0 <= index < len(names) or not self._require_permission(permissions[index]):
            return
        self.pages.setCurrentIndex(index)
        self.page_title.setText(names[index])
        if index == 2 and not self._offline_job and not self.offline_run.isEnabled():
            self._offline_status()
        if index == 5:
            self._refresh_persisted_alerts()
        if index == 7:
            self.database_panel.reset()
        for i, btn in enumerate(self._nav_buttons):
            btn.setChecked(i == index)
        if hasattr(self, "_network_timer"):
            self._history_dirty = True
            self._refresh_network_snapshot()  # fill the page we just opened right away
        page = self.pages.currentWidget()
        effect = QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", self)
        anim.setDuration(260)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.finished.connect(lambda: page.setGraphicsEffect(None))
        anim.start(QPropertyAnimation.DeleteWhenStopped)

    def _page_overview(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)
        row = QHBoxLayout()
        row.setSpacing(14)
        self.kpi_packets = KpiCard("Packets captured", "accent")
        self.kpi_flows = KpiCard("Flows completed", "ok")
        self.kpi_rules = KpiCard("Rule alerts", "warn")
        self.kpi_ml = KpiCard("Live ML", "muted")
        for k in (self.kpi_packets, self.kpi_flows, self.kpi_rules, self.kpi_ml):
            row.addWidget(k)
        lay.addLayout(row)

        health, health_layout = card("Security and database snapshot")
        self.health_summary = QLabel("Restricted to authorized database accounts")
        self.health_summary.setWordWrap(True)
        self.health_refresh = QPushButton("Refresh snapshot")
        self.health_refresh.clicked.connect(self._refresh_health)
        self.health_refresh.setEnabled(False)
        self.loss_summary = QLabel()
        health_layout.addWidget(self.health_summary)
        health_layout.addWidget(self.loss_summary)
        health_layout.addWidget(self.health_refresh, 0, Qt.AlignLeft)
        lay.addWidget(health)
        inventory_card, inventory_layout = card("Device inventory")
        self.device_summary_label = QLabel("Device inventory is loading.")
        self.device_summary_label.setObjectName("muted")
        self.device_summary_label.setWordWrap(True)
        inventory_layout.addWidget(self.device_summary_label)
        self.device_activity_list = QListWidget()
        self.device_activity_list.setMaximumHeight(110)
        self.device_activity_list.addItem("No recorded device activity.")
        inventory_layout.addWidget(self.device_activity_list)
        lay.addWidget(inventory_card)

        mid = QHBoxLayout()
        mid.setSpacing(14)
        c1, l1 = card("Live packets by protocol")
        self.protocol_chart = ProtocolPieChart()
        l1.addWidget(self.protocol_chart, 1)
        c2, l2 = card("Traffic rate")
        self.rate_chart = Sparkline()
        l2.addWidget(self.rate_chart, 1)
        mid.addWidget(c1, 1)
        mid.addWidget(c2, 1)
        lay.addLayout(mid)

        c3, l3 = card("Latest live alerts in this session")
        self.signal_feed = QListWidget()
        self.signal_feed.setMinimumHeight(190)
        self.signal_feed.addItem("Nothing to report yet. Start monitoring and alerts will show up here.")
        l3.addWidget(self.signal_feed)
        lay.addWidget(c3)
        lay.addStretch(1)
        return page

    def _page_network(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)
        network_card, nl = card("Network monitoring")
        self.network_status_label = QLabel("Status: STOPPED")
        self.network_status_label.setObjectName("statusValue")
        self.network_interface_combo = QComboBox()
        self.network_interface_combo.setMinimumContentsLength(32)
        self.network_interface_label = QLabel("Interface: None selected")
        self.network_interface_label.setObjectName("muted")
        self.network_packet_count_label = QLabel("Packets: 0")
        self.network_flow_count_label = QLabel("Flows: 0")
        self.network_metadata_label = QLabel("Database metadata: idle")
        self.network_metadata_label.setObjectName("muted")
        self.adapter_trust_label = QLabel()
        self.adapter_trust_label.setTextFormat(Qt.PlainText)
        self.adapter_trust_label.setWordWrap(True)
        self.trust_adapter_button = QPushButton("Trust adapter...")
        self.trust_adapter_button.setObjectName("secondaryButton")
        self.trust_adapter_button.clicked.connect(self._review_adapter)
        self.trust_adapter_button.hide()
        self._review_target = None
        self._can_trust_adapter = bool(self.identity_session and self.device_service
                                       and self._require_permission("devices.status.manage"))
        self.network_error_label = QLabel(" ")
        self.network_error_label.setObjectName("message")
        self.network_error_label.setWordWrap(True)
        buttons = QHBoxLayout()
        self.start_monitoring_button = QPushButton("Start Monitoring")
        self.stop_monitoring_button = QPushButton("Stop Monitoring")
        self.refresh_interfaces_button = QPushButton("Refresh Interface")
        self.refresh_interfaces_button.setObjectName("secondaryButton")
        self.start_monitoring_button.clicked.connect(self.start_network_monitoring)
        self.stop_monitoring_button.clicked.connect(self.stop_network_monitoring)
        self.refresh_interfaces_button.clicked.connect(self.refresh_network_interfaces)
        for b in (self.start_monitoring_button, self.stop_monitoring_button, self.refresh_interfaces_button):
            buttons.addWidget(b)
        for w in (self.network_status_label, self.network_interface_combo, self.network_interface_label,
                  self.network_packet_count_label, self.network_flow_count_label, self.network_metadata_label,
                  self.network_error_label):
            nl.addWidget(w)
        trust_row = QHBoxLayout()
        trust_row.addWidget(self.adapter_trust_label, 1)
        trust_row.addWidget(self.trust_adapter_button)
        nl.addLayout(trust_row)
        self.network_metadata_list = QListWidget()
        self.network_metadata_list.setMaximumHeight(150)
        self.network_metadata_list.addItem("No persisted flow metadata.")
        nl.addWidget(QLabel("Recent persisted network metadata and monitoring sessions"))
        nl.addWidget(self.network_metadata_list)
        nl.addLayout(buttons)
        lay.addWidget(network_card)
        lay.addStretch(1)
        return page

    def _page_detection(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)

        # Rule-based IDS
        rule_card, rl = card("Rule-based live IDS")
        self.rule_ids_status_label = QLabel("Rule-based IDS: waiting for monitoring to start")
        self.rule_ids_status_label.setObjectName("statusValue")
        note = QLabel("Detects port scans, SYN floods and abnormal packet rates from live packet metadata.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        self.rule_ids_log = QListWidget()
        self.rule_ids_log.setMaximumHeight(130)
        self.rule_ids_log.addItem("No rule-based alerts.")
        self.rule_ids_pause_button = QPushButton("Pause rule-based IDS")
        self.rule_ids_pause_button.setCheckable(True)
        self.rule_ids_pause_button.setObjectName("secondaryButton")
        self.rule_ids_pause_button.toggled.connect(self._toggle_rule_ids_pause)
        for w in (self.rule_ids_status_label, note, self.rule_ids_log, self.rule_ids_pause_button):
            rl.addWidget(w)
        lay.addWidget(rule_card)

        live, box = card("Live ML - Local Outlier Factor")
        self.live_status = QLabel()
        self.live_status.setObjectName("statusValue")
        self.live_summary = QLabel()
        self.live_help = QLabel()
        self.live_rows = QLabel()
        self.live_rows.setObjectName("muted")
        self.live_button = QPushButton("Start live ML")
        self.live_button.clicked.connect(self._toggle_live_ml)
        for label in (self.live_status, self.live_summary, self.live_help, self.live_rows):
            label.setWordWrap(True)
            box.addWidget(label)
        box.addWidget(self.live_button)
        lay.addWidget(live)

        review, layout = card("ML analysis (Random Forest) - offline")
        self.ml_status_label = QLabel()
        self.ml_status_label.setObjectName("statusValue")
        self.ml_status_label.setWordWrap(True)
        self.offline_choice = QComboBox()
        self.offline_choice.setAccessibleName("Offline model")
        self.offline_choice.addItems(["UNSW-NB15 / 42 features", "Synthetic profiles / 12 features"])
        self.offline_result = QLabel()
        self.offline_result.setWordWrap(True)
        self.offline_run = QPushButton("Run offline ML analysis")
        self.offline_run.setToolTip("Evaluate the selected model and predict the first test row.")
        self.offline_run.clicked.connect(self._run_offline)
        self.offline_choice.currentIndexChanged.connect(self._offline_status)
        for widget in (self.offline_choice, self.ml_status_label, self.offline_result, self.offline_run):
            layout.addWidget(widget)
        self._offline_status()
        lay.addWidget(review)

        ids_card, il = card("UNSW-NB15 compatibility")
        contract = self.ids_service.compatibility
        if not contract.live_prediction_enabled:
            blocked = len(contract.blocked_feature_names)
            total = len(contract.required_features)
            reason = QLabel(
                f"UNSW-NB15 stays offline. {blocked} of {total} inputs lack a verified live mapping. "
                "Offline results do not score network traffic or create live alerts."
            )
            reason.setWordWrap(True)
            layout.addWidget(reason)
        self.ids_model_status_label = QLabel("Model: Checking saved artifact...")
        self.ids_model_status_label.setObjectName("statusValue")
        self.ids_inference_status_label = QLabel("Live IDS inference unavailable: feature compatibility incomplete.")
        self.ids_inference_status_label.setObjectName("muted")
        self.ids_inference_status_label.setWordWrap(True)
        self.ids_monitoring_status_label = QLabel("Monitoring: STOPPED")
        self.ids_flow_count_label = QLabel("Completed flows checked: 0")
        self.ids_detection_count_label = QLabel("Attack signals: unavailable (inference disabled)")
        self.ids_latest_event_label = QLabel("Latest event: none; no compatible live predictions")
        self.ids_latest_event_label.setWordWrap(True)
        self.ids_event_log = QListWidget()
        self.ids_event_log.setMaximumHeight(110)
        self.ids_event_log.addItem("No prediction events; live inference is unavailable.")
        ib = QHBoxLayout()
        self.start_ids_button = QPushButton("Start UNSW analysis")
        self.stop_ids_button = QPushButton("Stop UNSW analysis")
        self.stop_ids_button.setObjectName("secondaryButton")
        self.start_ids_button.setEnabled(False)
        self.stop_ids_button.setEnabled(False)
        self.start_ids_button.setToolTip("Disabled until all UNSW-NB15 model features have verified live semantics. "
                                         "Use Run offline ML analysis for test data.")
        self.start_ids_button.clicked.connect(self.start_ids_analysis)
        self.stop_ids_button.clicked.connect(self.stop_ids_analysis)
        ib.addWidget(self.start_ids_button)
        ib.addWidget(self.stop_ids_button)
        for w in (self.ids_model_status_label, self.ids_inference_status_label, self.ids_monitoring_status_label,
                  self.ids_flow_count_label, self.ids_detection_count_label, self.ids_latest_event_label,
                  self.ids_event_log):
            il.addWidget(w)
        il.addLayout(ib)
        lay.addWidget(ids_card)
        ids_card.setVisible(contract.live_prediction_enabled)
        self._refresh_live_ml()
        lay.addStretch(1)
        return page

    def _page_system(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)
        system_card, sl = card("System status")
        self.system_status_label = QLabel("Not verified")
        self.system_status_label.setObjectName("statusValue")
        self.system_status_details_label = QLabel()
        self.system_status_details_label.setObjectName("muted")
        self.system_status_details_label.setWordWrap(True)
        sl.addWidget(self.system_status_label)
        sl.addWidget(self.system_status_details_label)
        lay.addWidget(system_card)

        usb_card, ul = card("USB Wi-Fi adapter")
        self.usb_status_label = QLabel("Status: CHECKING")
        self.usb_status_label.setObjectName("statusValue")
        self.usb_details_label = QLabel("Windows adapter information is being checked.")
        self.usb_details_label.setObjectName("muted")
        self.usb_details_label.setWordWrap(True)
        self.usb_refresh_button = QPushButton("Refresh")
        self.usb_refresh_button.setObjectName("secondaryButton")
        self.usb_refresh_button.clicked.connect(self.refresh_usb_status)
        for w in (self.usb_status_label, self.usb_details_label):
            ul.addWidget(w)
        ul.addWidget(self.usb_refresh_button, alignment=Qt.AlignLeft)
        lay.addWidget(usb_card)

        verify_card, vl = card("Full verification")
        vnote = QLabel("Runs a checklist of the protections this workspace relies on. \"Fully verified\" means every "
                       "check passes right now; it is not a guarantee that the device is secure.")
        vnote.setObjectName("muted")
        vnote.setWordWrap(True)
        self.verify_button = QPushButton("Run full verification")
        self.verify_button.clicked.connect(self.run_full_verification)
        self.verify_list = QListWidget()
        self.verify_list.setMinimumHeight(210)
        vl.addWidget(vnote)
        vl.addWidget(self.verify_button, alignment=Qt.AlignLeft)
        vl.addWidget(self.verify_list)
        lay.addWidget(verify_card)
        lay.addStretch(1)
        return page

    # ----------------------------------------------------------- alert mode
    def _build_alert_banner(self) -> QFrame:
        self.alert_banner = QFrame()
        self.alert_banner.setObjectName("alertBanner")
        row = QHBoxLayout(self.alert_banner)
        row.setContentsMargins(16, 10, 12, 10)
        tag = QLabel("ALERT MODE")
        tag.setStyleSheet("font-size: 12px; font-weight: 800;")
        self.alert_banner_text = QLabel("")
        self.alert_banner_text.setWordWrap(True)
        self.alert_banner_steps = QPushButton("What to do")
        self.alert_banner_steps.setObjectName("alertButton")
        self.alert_banner_steps.clicked.connect(self._open_banner_dialog)
        dismiss = QPushButton("Dismiss")
        dismiss.setObjectName("alertGhost")
        dismiss.clicked.connect(self._dismiss_banner)
        row.addWidget(tag)
        row.addWidget(self.alert_banner_text, 1)
        row.addWidget(self.alert_banner_steps)
        row.addWidget(dismiss)
        self.alert_banner.hide()
        self._banner_info = None
        return self.alert_banner

    def raise_alert(self, info: AlertInfo, force: bool = False) -> None:
        """Show alert mode on screen and email the user (rate limited; duplicates are suppressed)."""
        key = (info.kind, info.source, info.target, info.origin)
        now = time.monotonic()
        cooldown = 300.0 if info.origin == "ml" else 60.0  # the experimental model repeats itself; keep it quiet
        if not force and now - self._alert_seen.get(key, -1e9) < cooldown:
            return
        if len(self._alert_seen) >= 4096:
            self._alert_seen.pop(next(iter(self._alert_seen)))
        self._alert_seen[key] = now
        self.alert_history.append(info)
        del self.alert_history[:-500]  # keep memory bounded during an attack
        self._history_dirty = True
        self._banner_info = info
        self.alert_banner_text.setText(f"{info.title}  ·  {info.detail}")
        self.alert_banner.show()
        self.setWindowTitle("⚠ ALERT | SecureWork AI")
        wants_popup = (info.origin == "rule" and info.severity in ("high", "critical")) or info.kind == "TEST"
        if wants_popup and self.popups_enabled.isChecked():
            self._open_alert_dialog(info)  # ML alerts show the banner only (experimental, can be wrong)
        QApplication.beep()
        QApplication.alert(self, 0)
        if not (self.writer and info.origin == "rule" and info.kind in {"PORT_SCAN","SYN_FLOOD","HIGH_RATE"}):
            self.email_notifier.notify(info, force=force)
        logger.warning("Alert raised (%s)", info.severity)

    def _record_email_delivery(self, alert, status: str, attempts: int, diagnostic: str | None) -> None:
        if self.security_operations is None:
            return
        self.security_operations.record_rule_email_delivery(alert, status, attempts, diagnostic)

    def _refresh_persisted_alerts(self) -> None:
        if self.security_operations is None or self.identity_session is None or not hasattr(self, "persisted_alerts_list"):
            return
        if self._summary_job:
            return
        ops, actor = self.security_operations, self.identity_session
        self._summary_job = _ActionWorker(lambda: (ops.event_statistics(actor), ops.alert_statistics(actor),
                                                   ops.list_alerts(actor, limit=20)))
        self._summary_job.signals.finished.connect(self._summary_ready)
        self._thread_pool.start(self._summary_job)

    def _summary_ready(self, data, error):
        self._summary_job = None
        if error:
            self.persisted_alerts_list.clear()
            self.persisted_alerts_label.setText("History unavailable. Check access or storage.")
            return
        try:
            events, alerts, rows = data
            self.persisted_alerts_list.clear()
            for item in rows:
                self.persisted_alerts_list.addItem(
                    f"{item['created_at_utc']}  {item['severity'].upper()}  {item['status']}  "
                    f"{item['source_type']}:{item['rule_id'] or 'event'}  {item['title']}  "
                    f"email:{item['notification_status'] or 'not recorded'}"
                )
            active = sum(alerts[k] for k in ("new", "acknowledged", "investigation"))
            self.persisted_alerts_label.setText(
                f"Events {events['total']} {events['severity']} | Active {active} | Critical {alerts['critical']} | "
                f"Acknowledged {alerts['acknowledged']} | Resolved {alerts['resolved']}")
        except Exception:
            self.persisted_alerts_label.setText("Persisted alert history is unavailable for this account or database.")

    def _open_alert_dialog(self, info: AlertInfo) -> None:
        """At most ONE alert window exists. If it is already open, only count the new alert."""
        self._alert_dialogs = [d for d in self._alert_dialogs if d.isVisible()]
        if self._alert_dialogs:
            self._alert_dialogs[0].add_more()
            return
        dialog = AlertDialog(info, self)
        self._alert_dialogs.append(dialog)
        dialog.show()

    def _open_banner_dialog(self) -> None:
        if self._banner_info is not None:
            self._open_alert_dialog(self._banner_info)

    def _dismiss_banner(self) -> None:
        self.alert_banner.hide()
        self.setWindowTitle("SecureWork AI | Dashboard")

    def _render_alert_history(self) -> None:
        self._history_dirty = False
        rows = [f"{time.strftime('%H:%M:%S', time.localtime(a.timestamp))}  {a.severity.upper():<9} {a.title}"
                for a in reversed(self.alert_history[-50:])] or ["No alerts yet."]
        self.alert_history_list.clear()
        self.alert_history_list.addItems(rows)

    def _raise_new_alerts(self) -> None:
        """Turn new detections into alerts, grouped per kind so a flood of events is ONE alert, not hundreds."""
        titles = {"PORT_SCAN": "Port scan detected", "SYN_FLOOD": "SYN flood detected (possible DoS attack)",
                  "HIGH_RATE": "Unusually high traffic rate"}
        groups: dict[str, list] = {}
        for a in self.rule_ids.alerts_since(self._rule_alerts_raised):
            groups.setdefault(a.rule, []).append(a)
        self._rule_alerts_raised = self.rule_ids.alert_count
        for rule, items in groups.items():
            first = items[0]
            many = len({i.source_ip for i in items}) > 1
            detail = first.detail if len(items) == 1 else f"{len(items)} detections ({first.detail}, ...)"
            self.raise_alert(AlertInfo(rule, max((i.severity for i in items), key=("low", "medium", "high", "critical").index),
                                       titles.get(rule, rule), detail, "multiple sources" if many else first.source_ip,
                                       first.target_ip, first.timestamp))
        ml = self.ml_analyzer
        new = ml.attack_flows - self._ml_attacks_seen
        self._ml_attacks_seen = ml.attack_flows
        if new > 0:
            ml_titles = {"port_scan": "Port scan flagged by ML", "dos_flood": "Traffic flood flagged by ML",
                         "data_exfiltration": "Large outgoing transfer flagged by ML"}
            by_label: dict[str, list] = {}
            for e in [e for e in list(ml.events) if e.label != "normal"][-new:]:
                by_label.setdefault(e.label, []).append(e)
            for label, items in by_label.items():
                sev = "high" if label in ("dos_flood", "data_exfiltration") else "medium"
                many = len({i.source_ip for i in items}) > 1
                best = max(i.probability for i in items)
                self.raise_alert(AlertInfo(label.upper(), sev, ml_titles.get(label, label),
                                           f"{len(items)} flow(s) flagged, up to {best:.0%} confidence (experimental model)",
                                           "multiple sources" if many else items[0].source_ip,
                                           f"{items[0].destination_ip}:{items[0].destination_port}", origin="ml"))

    # ------------------------------------------------------------ alerts tab
    def _page_alerts(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)
        if self.security_operations is not None and self.identity_session is not None:
            self.persisted_alerts_label = QLabel("Open Alerts to load the latest statistics.")
            self.persisted_alerts_label.setWordWrap(True)
            lay.addWidget(self.persisted_alerts_label)
            self.persisted_alerts_list = QListWidget()
            lay.addWidget(self.persisted_alerts_list)
            self._summary_job = None
        email_card, el = card("Email alerts (optional)")
        note = QLabel("Optional. When an attack is detected, SecureWork AI can email you what happened and how to fix it. "
                      "It sends through YOUR OWN email account (the one you enter below), so you always know which "
                      "address it comes from. Gmail and Yahoo need an app password, not your normal password. "
                      "The password is never saved to disk.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        el.addWidget(note)
        form = QGridLayout()
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)
        cfg = self.email_config
        self.minimum_severity = QComboBox()
        self.minimum_severity.addItems(["low","medium","high","critical"])
        self.minimum_severity.setCurrentText(cfg.minimum_severity)
        self.email_provider = QComboBox()
        for name in self.EMAIL_PROVIDERS:
            self.email_provider.addItem(name)
        self.email_to = QLineEdit(cfg.recipient)
        self.email_to.setPlaceholderText("where alerts should arrive, e.g. you@gmail.com")
        self.email_user = QLineEdit(cfg.username)
        self.email_user.setPlaceholderText("the account that sends them (leave empty to use the address above)")
        self.email_pass = QLineEdit()
        self.email_pass.setEchoMode(QLineEdit.Password)
        self.email_pass.setPlaceholderText("app password (kept in memory only)")
        for r, (label, widget) in enumerate([("Email provider", self.email_provider), ("Send alerts to", self.email_to),
                                             ("Send from (login)", self.email_user), ("Password", self.email_pass), ("Minimum severity", self.minimum_severity)]):
            form.addWidget(QLabel(label), r, 0)
            form.addWidget(widget, r, 1)
        el.addLayout(form)
        self.email_advanced = QWidget()
        adv = QGridLayout(self.email_advanced)
        adv.setContentsMargins(0, 0, 0, 0)
        adv.setHorizontalSpacing(10)
        adv.setVerticalSpacing(8)
        self.email_host = QLineEdit(cfg.smtp_host)
        self.email_host.setPlaceholderText("smtp.yourprovider.com")
        self.email_port = QLineEdit(str(cfg.smtp_port))
        self.email_ssl = QCheckBox("Use SSL (usually port 465) instead of STARTTLS (port 587)")
        self.email_ssl.setChecked(cfg.use_ssl)
        adv.addWidget(QLabel("SMTP server"), 0, 0)
        adv.addWidget(self.email_host, 0, 1)
        adv.addWidget(QLabel("Port"), 1, 0)
        adv.addWidget(self.email_port, 1, 1)
        adv.addWidget(self.email_ssl, 2, 1)
        el.addWidget(self.email_advanced)
        self.email_provider.currentIndexChanged.connect(self._apply_email_provider)
        self.email_provider.setCurrentIndex(self._provider_index_for(cfg))
        self._apply_email_provider()
        row = QHBoxLayout()
        self.email_save_button = QPushButton("Save")
        self.email_test_button = QPushButton("Send test email")
        self.email_test_button.setObjectName("secondaryButton")
        self.email_clear_button = QPushButton("Turn email alerts off")
        self.email_clear_button.setObjectName("secondaryButton")
        self.email_save_button.clicked.connect(self.save_email_settings)
        self.email_test_button.clicked.connect(self.send_test_email)
        self.email_clear_button.clicked.connect(self.clear_email_settings)
        for b in (self.email_save_button, self.email_test_button, self.email_clear_button):
            row.addWidget(b)
        row.addStretch(1)
        el.addLayout(row)
        self.email_summary_label = QLabel()
        self.email_summary_label.setStyleSheet("font-weight: 600;")
        self.email_summary_label.setWordWrap(True)
        self._update_email_summary()
        self.email_status_label = QLabel(self.email_notifier.status)
        self.email_status_label.setObjectName("muted")
        self.email_status_label.setWordWrap(True)
        el.addWidget(self.email_summary_label)
        el.addWidget(self.email_status_label)
        if self.identity_service:
            email_card.setVisible(bool(self.identity_session and self._require_permission("notifications.manage")))
        lay.addWidget(email_card)

        prev_card, pl = card("Alert screen")
        self.popups_enabled = QCheckBox("Show a pop-up window for serious alerts (the red banner is always shown)")
        self.popups_enabled.setChecked(True)
        pn = QLabel("See what alert mode looks like. This sends nothing and detects nothing.")
        pn.setObjectName("muted")
        self.alert_preview_button = QPushButton("Preview alert screen")
        self.alert_preview_button.setObjectName("secondaryButton")
        self.alert_preview_button.clicked.connect(lambda: self.raise_alert(
            AlertInfo("TEST", "high", "Test alert", "This is only a preview.", "test", "test"), force=True))
        pl.addWidget(self.popups_enabled)
        pl.addWidget(pn)
        pl.addWidget(self.alert_preview_button, alignment=Qt.AlignLeft)
        lay.addWidget(prev_card)

        hist_card, hl = card("Alert history")
        self.alert_history_list = QListWidget()
        self.alert_history_list.setMinimumHeight(180)
        self.alert_history_list.addItem("No alerts yet.")
        hl.addWidget(self.alert_history_list)
        lay.addWidget(hist_card)
        lay.addStretch(1)
        return page

    EMAIL_PROVIDERS = {
        "Gmail": ("smtp.gmail.com", 587, False),
        "Outlook / Hotmail": ("smtp-mail.outlook.com", 587, False),
        "Yahoo": ("smtp.mail.yahoo.com", 465, True),
        "Other (enter server details)": ("", 587, False),
    }

    def _provider_index_for(self, cfg: EmailConfig) -> int:
        for i, (host, _port, _ssl) in enumerate(self.EMAIL_PROVIDERS.values()):
            if host and cfg.smtp_host.lower() == host:
                return i
        return len(self.EMAIL_PROVIDERS) - 1

    def _apply_email_provider(self) -> None:
        host, port, ssl_on = list(self.EMAIL_PROVIDERS.values())[self.email_provider.currentIndex()]
        other = not host
        self.email_advanced.setVisible(other)
        if not other:
            self.email_host.setText(host)
            self.email_port.setText(str(port))
            self.email_ssl.setChecked(ssl_on)

    def _update_email_summary(self) -> None:
        cfg = self.email_config
        if self.email_notifier.configured:
            sender = cfg.username if valid_email(cfg.username) else cfg.recipient
            self.email_summary_label.setText(f"Alerts will be sent from {sender} to {cfg.recipient}.")
        else:
            self.email_summary_label.setText("Email alerts are off. Alerts still appear on screen.")

    def _save_notification_config(self, cfg):
        if self.security_operations:
            from app.security.alert_email import CONFIG_PATH
            self.security_operations.save_notification_settings(self.identity_session, cfg, self.email_config_path or CONFIG_PATH)
        else:
            save_email_config(cfg)

    def clear_email_settings(self) -> None:
        if not self._require_permission("email_alerts.manage"):
            return
        try:
            self._save_notification_config(EmailConfig())
        except Exception:
            self.email_status_label.setText("Cannot turn email off. Check permissions and storage.")
            return
        self.email_config = EmailConfig()
        for w in (self.email_to, self.email_user, self.email_pass):
            w.clear()
        self.email_notifier.set_password("")
        self.email_notifier.status = "Email alerts: off"
        self.email_status_label.setText("Email alerts are off.")
        self._update_email_summary()

    def save_email_settings(self) -> bool:
        if not self._require_permission("email_alerts.manage"):
            return False
        to, host = self.email_to.text().strip(), self.email_host.text().strip()
        try:
            port = int(self.email_port.text().strip())
        except ValueError:
            port = 0
        if not valid_email(to):
            self.email_status_label.setText("Please enter a valid email address to send alerts to.")
            return False
        if not host or not 0 < port < 65536:
            self.email_status_label.setText("Please enter the SMTP server and a valid port.")
            return False
        cfg = EmailConfig(to, host, port, self.email_user.text().strip(), self.email_ssl.isChecked(), self.minimum_severity.currentText())
        try:
            self._save_notification_config(cfg)
        except Exception:
            self.email_status_label.setText("Cannot save. Check permissions and storage.")
            return False
        if cfg != self.email_config:
            self.email_notifier.set_password("")
        self.email_config = cfg
        if self.email_pass.text():
            self.email_notifier.set_password(self.email_pass.text())
            self.email_pass.clear()
        self.email_notifier.status = "Email alerts: set up"
        self.email_status_label.setText("Saved.")
        self._update_email_summary()
        return True

    def send_test_email(self) -> None:
        if not self.save_email_settings():
            return
        ok = self.email_notifier.notify(AlertInfo("TEST", "low", "Test email", "Your SecureWork AI email alerts work.",
                                                  "test"), force=True)
        self.email_status_label.setText("Sending test email..." if ok else "Email is not set up yet.")

    # ------------------------------------------------------- app monitoring
    def _toggle_app_monitor(self, on: bool) -> None:
        if not self._require_permission("workspace.manage"):
            self.workspace_panel.monitor_toggle.blockSignals(True)
            self.workspace_panel.monitor_toggle.setChecked(False)
            self.workspace_panel.monitor_toggle.blockSignals(False)
            return
        self.workspace_panel.monitor_note.setText(
            "Alerts only. For Windows launch blocking, configure the staff PC through SecureWork Team." if on
            else "Off. When on, you get an alert if an app that is not allowed is running.")
        if on:
            self._app_monitor_timer.start(15000)
            self._app_monitor_tick()
        else:
            self._app_monitor_timer.stop()
        self._refresh_verification()

    def _app_monitor_tick(self) -> None:
        if self._app_monitor_busy or not self.workspace_panel.monitor_toggle.isChecked():
            return
        self._app_monitor_busy = True
        worker = _ActionWorker(running_exe_names)
        self._action_workers.add(worker)
        worker.signals.finished.connect(lambda result, error, w=worker: self._app_monitor_done(w, result, error))
        self._thread_pool.start(worker)

    def _app_monitor_done(self, worker, result, error) -> None:
        self._action_workers.discard(worker)
        self._app_monitor_busy = False
        if error is not None or not self.workspace_panel.monitor_toggle.isChecked():
            return
        panel = self.workspace_panel
        for alert in check_running(panel.all_apps, panel.approved, result):
            self.raise_alert(alert)

    def _on_allowlist_changed(self) -> None:
        if not self._require_permission("workspace.manage"):
            return
        self._refresh_verification()

    # ---------------------------------------------------- full verification
    def _verification_state(self) -> VerificationState:
        usb = self._latest_usb_status
        return VerificationState(
            usb_adapter_approved=bool(usb is not None and usb.status == STATUS_APPROVED and usb.approved),
            capture_active=self.network_monitor.is_active(),
            rule_ids_active=self.rule_ids.active,
            ml_active=self.live_ml.snapshot().phase == "Scoring",
            allowed_apps=len(self.workspace_panel.approved),
            app_monitor_on=self.workspace_panel.monitor_toggle.isChecked(),
        )

    def run_full_verification(self) -> None:
        self._full_verification = True
        self._refresh_system_status()
        self._refresh_verification()

    def _refresh_verification(self) -> None:
        if not getattr(self, "_full_verification", False):
            return
        checks = run_checks(self._verification_state())
        rows = [("✓  " if c.ok else "✗  ") + c.name + ("" if c.ok else f"  —  {c.fix}") for c in checks]
        existing = [self.verify_list.item(i).text() for i in range(self.verify_list.count())]
        if rows != existing:
            self.verify_list.clear()
            for c, text in zip(checks, rows):
                item = QListWidgetItem(text)
                item.setForeground(QColor(theme.c("ok" if c.ok else "bad")))
                self.verify_list.addItem(item)
        self._refresh_system_status()

    # ------------------------------------------------------------- ML control
    def _set_offline_chip(self, text, style):
        self._offline_chip = (text, style)
        if not self.live_ml.snapshot().running:
            set_chip(self.chip_ml, text, style)

    def _live_authorized(self):
        if not (self.identity_service and self.identity_session and self._monitoring_session_id
                and self.network_monitor.is_active() and not self.network_monitor.override_active):
            return False
        try:
            return all(self.identity_service.has_permission(self.identity_session, key)
                       for key in ("ids.manage", "network.capture.manage"))
        except Exception:
            return False

    def _toggle_live_ml(self):
        if self.live_ml.snapshot().running:
            self.live_ml.stop()
        elif not self._network_action_busy and self._live_authorized():
            self.live_ml.start()
        self._live_permission_check = 0.0
        self._refresh_live_ml()

    def _refresh_live_ml(self):
        active = self.network_monitor.is_active()
        now = time.monotonic()
        if not active or not self._monitoring_session_id:
            self._live_allowed = False
        elif now >= self._live_permission_check:
            self._live_allowed = self._live_authorized()
            self._live_permission_check = now + 5
        state = self.live_ml.snapshot()
        if state.running and not self._live_allowed:
            self.live_ml.stop()
            state = self.live_ml.snapshot()
        self.live_button.setEnabled(not self._network_action_busy and self._live_allowed)
        self.live_button.setText("Stop live ML" if state.running else "Start live ML")
        self.live_status.setText(f"{state.phase}    Baseline {state.learned}/{BASELINE} flows")
        self.live_summary.setText(f"Scored {state.scored:,}     Unusual {state.unusual:,}     Skipped {state.skipped:,}")
        rows = list(state.recent)
        if state.last_review and state.last_review not in rows:
            rows.append("Last unusual flow   " + state.last_review)
        self.live_rows.setText("\n".join(rows))
        self.live_rows.setVisible(bool(state.recent))
        if not active:
            note = "Start approved network monitoring to learn a new baseline automatically."
        elif not self._live_allowed:
            note = "Requires an approved capture session and IDS management access."
        elif state.phase == "Learning":
            note = ("Waiting for more varied traffic to fit a baseline." if state.learned == BASELINE else
                    "Use normal network traffic. Flows finish after 30 seconds of inactivity when another packet arrives.")
        elif state.phase == "Fitting":
            note = "Training the local model on this session's flow metadata."
        elif state.phase == "Scoring":
            note = (f"Scores above {state.threshold:.3f} are unusual for this session. "
                    "Review them alongside rule alerts. Scores are not attack probabilities.")
        elif state.phase == "Error":
            note = "Live model failed. Check the application log and restart live ML."
        else:
            note = "Start live ML to learn a fresh baseline for this session."
        self.live_help.setText(note)
        if state.running or active:
            set_chip(self.chip_ml, f"Live ML: {state.phase.lower()}", "ok" if state.running else "")
        else:
            set_chip(self.chip_ml, *self._offline_chip)
        self.kpi_ml.set(state.phase if active else "Disabled",
                        f"{state.scored:,} scored / {state.unusual:,} unusual" if state.scored
                        else f"{state.learned}/{BASELINE} baseline flows" if active else "Starts with approved monitoring")

    def _offline_status(self):
        from app.ml.review import PARTITIONS
        if self._offline_job:
            return
        index = self.offline_choice.currentIndex()
        path = self._offline_paths[index]
        required = [path]
        if index == 0:
            required.extend(path.parent.parent / "dataset" / name for name in PARTITIONS)
        missing = [file.name for file in required if not file.is_file()]
        try:
            allowed = bool(self.identity_session and self.identity_service and
                           self.identity_service.has_permission(self.identity_session, "ids.manage"))
        except Exception:
            allowed = False
        self.offline_run.setEnabled(allowed and not missing)
        if not allowed:
            self.ml_status_label.setText("IDS management permission required")
            self.offline_result.clear()
            self._set_offline_chip("Offline ML unavailable", "")
        elif missing:
            self.ml_status_label.setText("Offline files missing")
            self.offline_result.setText("Required files in the app's models and dataset folders: " + ", ".join(missing))
            self._set_offline_chip("Offline ML unavailable", "")
        else:
            self.ml_status_label.setText("Ready for offline analysis")
            self.offline_result.setText(
                "Check the saved model and evaluate the UNSW-NB15 test set. The first prediction appears here."
                if index == 0 else
                "Evaluate generated profiles. Accuracy on synthetic test rows does not measure real traffic detection."
            )
            self._set_offline_chip("Offline ML ready", "ok")

    def _run_offline(self):
        if self._offline_job or not self.offline_run.isEnabled():
            return
        from app.ml.review import authorized_evaluation
        index = self.offline_choice.currentIndex()
        path = self._offline_paths[index]
        identity, actor = self.identity_service, self.identity_session
        self.offline_run.setEnabled(False)
        self.offline_choice.setEnabled(False)
        self.ml_status_label.setText("Checking files and evaluating test rows...")
        self.offline_result.clear()
        self._set_offline_chip("Offline ML running", "ok")
        self._offline_job = _ActionWorker(lambda: authorized_evaluation(
            identity, actor, path, path.parent.parent/"dataset", bool(index)))
        self._offline_job.signals.finished.connect(self._offline_ready)
        self._thread_pool.start(self._offline_job)

    @Slot(object, object)
    def _offline_ready(self, row, error):
        self._offline_job = None
        self.offline_choice.setEnabled(True)
        self._offline_status()
        if error or not self.offline_run.isEnabled():
            if self.offline_run.isEnabled():
                self.ml_status_label.setText("Offline evaluation failed")
                self.offline_result.setText("Check the model and dataset checksums, access and storage.")
                self._set_offline_chip("Offline ML failed", "")
            return
        score = "unavailable" if row["confidence"] is None else f"{row['confidence']:.2%}"
        self.ml_status_label.setText("Offline analysis complete")
        self._set_offline_chip("Offline ML complete", "ok")
        self.offline_result.setText(
            f"Offline only   {row['test']:,} test rows   Accuracy {row['accuracy']:.2%}   "
            f"F1 {row['f1']:.3f}   False positive rate {row['fpr']:.2%}\n"
            f"Row 0   {row['classification']}   Predicted class probability {score}   "
            f"Training overlap {row['overlap']:,}. Offline test results only.")

    # --------------------------------------------------------- overview feed
    def _refresh_health(self):
        if self._health_job or not self.health_refresh.isEnabled():
            return
        console = self.database_panel.console
        actor = self.identity_session

        def snapshot():
            stats = console.ops.alert_statistics(actor)
            active = sum(stats[k] for k in ("new", "acknowledged", "investigation"))
            events = console.ops.event_statistics(actor)["total"]
            health = {r["metric"]: r["value"] for r in console.read("Health")}
            backup = health.get("latest_verified_backup_utc") or "none verified"
            return (f"Events {events}    Active alerts {active}    Critical {stats['critical']}    "
                    f"Database {health['integrity']}    FK violations {health['foreign_key_violations']}\n"
                    f"Last verified backup (UTC)  {backup}")

        self.health_refresh.setEnabled(False)
        self.health_summary.setText("Checking database and managed backups...")
        self._health_job = _ActionWorker(snapshot)
        self._health_job.signals.finished.connect(self._health_ready)
        self._thread_pool.start(self._health_job)

    @Slot(object, object)
    def _health_ready(self, value, error):
        self._health_job = None
        self.health_refresh.setEnabled(True)
        self.health_summary.setText("Snapshot unavailable. Check access and storage." if error else value)

    def _refresh_overview(self) -> None:
        packets, flows = self.network_monitor.packet_count, self.network_monitor.flow_count
        now = time.monotonic()
        last_t, last_p = getattr(self, "_rate_last", (now, packets))
        if now - last_t >= 1.0:
            self.rate_chart.push(max(0, packets - last_p) / (now - last_t))
            self._rate_last = (now, packets)
        elif not hasattr(self, "_rate_last"):
            self._rate_last = (now, packets)
        set_chip_visible = self.pages.currentIndex() == 0
        if set_chip_visible:
            rule_alerts = self.rule_ids.alerts_since(max(self.rule_ids.alert_count - 8, 0))
            dropped = self.packet_pipeline.dropped
            self.kpi_packets.set(packets, f"{dropped:,} skipped under heavy load" if dropped else "since you started monitoring")
            self.kpi_flows.set(flows, f"{self.flow_aggregator.completed_flow_count:,} completed")
            self.kpi_rules.set(self.rule_ids.alert_count, "port scan · SYN flood · rate")

            flows_lost = self.network_metadata_store.dropped_flow_count if self.network_metadata_store else 0
            self.loss_summary.setText(f"Skipped packets {dropped}    Dropped flows {flows_lost}    "
                                      f"Rule storage drops {self.writer.dropped if self.writer else 0}    "
                                      f"Rule evictions {self.rule_ids.evictions}    Time rejects {self.rule_ids.invalid_times}")
            self.protocol_chart.set_counts(self.protocol_counter.snapshot())
            signals = [(a.timestamp, a.severity.upper(), f"{a.rule}  {a.source_ip} → {a.target_ip}  {a.detail}") for a in rule_alerts]
            signals += [(0.0, "ML", f"{e.label} ({e.probability:.0%})  {e.source_ip} → {e.destination_ip}:{e.destination_port}")
                        for e in list(self.ml_analyzer.events)[-30:] if e.label != "normal"]
            signals.sort(key=lambda s: s[0])
            rendered = [f"{sev:<9} {text}" for _t, sev, text in signals[-8:]][::-1] or [
                "Nothing to report yet. Start monitoring and alerts will show up here."]
            existing = [self.signal_feed.item(i).text() for i in range(self.signal_feed.count())]
            if rendered != existing:
                self.signal_feed.clear()
                for line in rendered:
                    item = QListWidgetItem(line)
                    role = {"CRITICAL": "bad", "HIGH": "bad", "MEDIUM": "warn", "ML": "accent"}.get(
                        line.split()[0] if line.split() else "", "muted")
                    item.setForeground(QColor(theme.c(role)))
                    self.signal_feed.addItem(item)
        set_chip(self.chip_capture, "Capture: running" if self.network_monitor.is_active() else "Capture: stopped",
                 "ok" if self.network_monitor.is_active() else "")
        set_chip(self.chip_rules, "Rule IDS: active" if self.rule_ids.active else "Rule IDS: idle",
                 "ok" if self.rule_ids.active else "")

    def _on_flow_completed(self, flow) -> None:
        # Synthetic experiments are offline only.
        self.live_ml.submit(flow)
        self.ids_service.inspect_completed_flow(flow)
        if self.network_metadata_store is not None and self._monitoring_session_id is not None:
            if not self.network_metadata_store.enqueue_flow(flow):
                logger.error("Network metadata flow could not be queued; dropped=%d error=%s",
                             self.network_metadata_store.dropped_flow_count,
                             self.network_metadata_store.last_error or "queue_full")

    def _load_ids_model(self) -> None:
        self._ids_model_worker = _ActionWorker(self.ids_service.load_model)
        self._ids_model_worker.signals.finished.connect(self._ids_model_loaded)
        self._thread_pool.start(self._ids_model_worker)

    @Slot(object, object)
    def _ids_model_loaded(self, result, error) -> None:
        self._ids_model_worker = None
        if error is not None:
            logger.error("IDS model status check failed: %s", error)
        self._refresh_ids_snapshot()
    def _load_recent_events(self) -> None:
        """Load persisted event history without blocking the UI."""
        self._event_history_worker = _ActionWorker(
            lambda: self.ids_service.load_recent_events(limit=100)
        )
        self._event_history_worker.signals.finished.connect(
            self._recent_events_loaded
        )
        self._thread_pool.start(self._event_history_worker)

    @Slot(object, object)
    def _recent_events_loaded(self, result, error) -> None:
        self._event_history_worker = None

        if error is not None:
            logger.error("Failed to load dashboard event history: %s", error)
            self._persisted_events = ()
        else:
            self._persisted_events = tuple(result or ())

        self._refresh_ids_snapshot()
    def refresh_usb_status(self) -> None:
        """Refresh once on demand without blocking the dashboard event loop."""
        self._latest_usb_status = None
        self._review_target = None
        self.trust_adapter_button.hide()
        self.adapter_trust_label.clear()
        self.usb_refresh_button.setEnabled(False)
        self.usb_status_label.setText("Status: CHECKING")
        self.usb_details_label.setText("Windows adapter information is being checked.")
        self._refresh_system_status()
        worker = _USBCheckWorker(self._usb_checker)
        worker.signals.finished.connect(self._display_usb_status)
        self._usb_worker = worker
        self._thread_pool.start(worker)

    @Slot(object)
    def _display_usb_status(self, result: USBAdapterStatus) -> None:
        self._latest_usb_status = result
        self.usb_refresh_button.setEnabled(True)
        self.usb_status_label.setText(f"Status: {result.status.replace('_', ' ').upper()}")

        details = []
        if result.adapter_name:
            details.append(f"Adapter: {result.adapter_name}")
        if result.interface_name:
            details.append(f"Interface: {result.interface_name}")
        if result.reason:
            details.append(result.reason)
        self.usb_details_label.setText("\n".join(details) or "No adapter details available.")
        if result.status == STATUS_APPROVED:
            self.usb_status_label.setStyleSheet("color: #16794b;")
        elif result.status == "unknown":
            self.usb_status_label.setStyleSheet("color: #9a6700;")
        else:
            self.usb_status_label.setStyleSheet("color: #b42318;")
        self._refresh_system_status()
        if (not result.detected and result.status == "not_detected" and self._observed_usb_device_id is not None
                and self.device_service is not None and self.identity_session is not None):
            prior_id = self._observed_usb_device_id
            if self.identity_service.has_permission(self.identity_session, "devices.register"):
                worker = _ActionWorker(lambda: self.device_service.set_connection(
                    self.identity_session, prior_id, False))
                worker.signals.finished.connect(self._device_disconnected)
                self._thread_pool.start(worker)
        if result.detected and result.device_id and self.device_service is not None and self.identity_session is not None:
            try:
                can_register = self.identity_service.has_permission(self.identity_session, "devices.register")
            except Exception:
                can_register = False
            if can_register:
                identifiers = {"windows_pnp": result.device_id}
                if result.interface_guid:
                    identifiers["interface_guid"] = result.interface_guid
                if result.mac_address:
                    identifiers["mac_address"] = result.mac_address
                def register():
                    key = self.device_service.register_device(
                        self.identity_session, identifiers, classification="network_adapter",
                        display_name=result.adapter_name, connected=True)
                    row = self.device_service.lookup_device(self.identity_session, identifiers) if result.approved else None
                    return result, key, row

                worker = _ActionWorker(register)
                worker.signals.finished.connect(self._device_observed)
                self._thread_pool.start(worker)

    @Slot(object, object)
    def _device_observed(self, result, error) -> None:
        if error is not None:
            logger.warning("Observed device could not be recorded in inventory: %s", type(error).__name__)
            self.adapter_trust_label.setText("Inventory unavailable. Refresh the USB adapter in System.")
            return
        observed, key, row = result
        if observed is not self._latest_usb_status:
            return
        self._observed_usb_device_id = key
        self._refresh_device_summary()
        if not row or row["device_id"] != key:
            return
        trust, restriction = row["trust_status"], row["restriction_status"]
        self.adapter_trust_label.setText(f"Device {key}   |   {observed.adapter_name}   |   {trust}, {restriction}")
        if (trust, restriction) != ("trusted", "unrestricted") and restriction != "blocked" and self._can_trust_adapter:
            self._review_target = (key, observed)
            self.trust_adapter_button.show()

    def _review_adapter(self) -> None:
        if (self._network_action_busy or self.network_monitor.is_active() or not self._review_target
                or not self._require_permission("devices.status.manage")):
            return
        key, observed = self._review_target
        selected = self.network_interface_combo.currentData()
        if not isinstance(selected, NetworkInterface) or not selected.approved or not observed.device_id:
            self.network_error_label.setText("Select the approved USB adapter and refresh the interface.")
            return
        prompt = QMessageBox(self)
        prompt.setWindowTitle("Trust USB Wi-Fi adapter")
        prompt.setIcon(QMessageBox.Question)
        prompt.setTextFormat(Qt.PlainText)
        prompt.setText(f"Trust {selected.display_name} for monitoring?\nDevice {key} - {observed.adapter_name}")
        prompt.setInformativeText("This saves trusted and unrestricted for this device in SecureWork AI. "
                                  "Device policies still apply. Monitoring stays stopped.")
        prompt.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        prompt.setDefaultButton(QMessageBox.No)
        if prompt.exec() != QMessageBox.Yes or self._review_target != (key, observed):
            return

        def save():
            self.network_monitor.verify_trust_target(selected, observed.device_id)
            self.device_service.trust_connected_adapter(self.identity_session, key, observed.device_id)
            return key, observed

        self._run_network_action(save, self._adapter_trusted)

    def _adapter_trusted(self, target) -> None:
        if self._review_target != target:
            return
        key, observed = target
        self._review_target = None
        self.trust_adapter_button.hide()
        self.network_error_label.clear()
        self.adapter_trust_label.setText(f"Device {key}   |   {observed.adapter_name}   |   trusted, unrestricted")
        self._refresh_device_summary()

    @Slot(object, object)
    def _device_disconnected(self, _result, error) -> None:
        if error is not None:
            logger.warning("Device disconnection could not be recorded: %s", type(error).__name__)
        else:
            self._refresh_device_summary()

    def _refresh_device_summary(self) -> None:
        if self.device_service is None:
            self.device_summary_label.setText("Device inventory is available after database-backed authentication.")
            return
        if self.identity_session is None:
            self.device_summary_label.setText("Legacy account mode: protected device inventory is unavailable.")
            return
        if self._device_summary_worker is not None:
            return
        try:
            allowed = self.identity_service.has_permission(self.identity_session, "devices.view")
        except Exception:
            allowed = False
        if not allowed:
            self.device_summary_label.setText("Your account cannot view device inventory.")
            return
        self._device_summary_worker = _ActionWorker(lambda: {
            "counts": self.device_service.summary(self.identity_session),
            "activity": self.device_service.recent_activity(self.identity_session),
        })
        self._device_summary_worker.signals.finished.connect(self._device_summary_loaded)
        self._thread_pool.start(self._device_summary_worker)

    @Slot(object, object)
    def _device_summary_loaded(self, result, error) -> None:
        self._device_summary_worker = None
        if error is not None:
            self.device_summary_label.setText("Device inventory is unavailable; check local database status.")
            logger.warning("Device inventory summary unavailable: %s", type(error).__name__)
            return
        counts = result["counts"]
        self.device_summary_label.setText(
            f"Devices: {counts['total']} | connected: {counts['connected']} | trusted: {counts['trusted']} | "
            f"restricted: {counts['restricted']}. Policy labels describe application decisions; Windows-level "
            "device blocking is not implemented."
        )
        self.device_activity_list.clear()
        for entry in result["activity"]:
            name = entry["display_name"] or entry["classification"] or "Device"
            self.device_activity_list.addItem(f"{entry['occurred_at_utc']} | {entry['activity_type']} | {name}")
        if not result["activity"]:
            self.device_activity_list.addItem("No recorded device activity.")

    def _refresh_network_metadata(self) -> None:
        if self.network_metadata_store is None or self.identity_session is None:
            return
        if self._metadata_refresh_worker is not None:
            return
        try:
            if not self.identity_service.has_permission(self.identity_session, "network_metadata.view"):
                self.network_metadata_list.clear()
                self.network_metadata_list.addItem("Your account cannot view network metadata.")
                return
        except Exception:
            return
        self._metadata_refresh_worker = _ActionWorker(lambda: (
            self.network_metadata_store.recent_flows(self.identity_session, limit=8),
            self.network_metadata_store.recent_sessions(self.identity_session, limit=5),
        ))
        self._metadata_refresh_worker.signals.finished.connect(self._network_metadata_loaded)
        self._thread_pool.start(self._metadata_refresh_worker)

    @Slot(object, object)
    def _network_metadata_loaded(self, result, error) -> None:
        self._metadata_refresh_worker = None
        self.network_metadata_list.clear()
        if error is not None:
            self.network_metadata_list.addItem("Network metadata storage is unavailable.")
            logger.warning("Network metadata view unavailable: %s", type(error).__name__)
            return
        flows, sessions = result
        for row in flows:
            self.network_metadata_list.addItem(
                f"Flow {row['protocol']} {row['source_ip']}:{row['source_port'] or '-'} -> "
                f"{row['destination_ip']}:{row['destination_port'] or '-'} | "
                f"{row['packet_count']} packets, {row['byte_count']} bytes"
            )
        for row in sessions:
            self.network_metadata_list.addItem(
                f"Session {row['status']} | {row['interface_label'] or 'interface'} | "
                f"{row['started_at_utc']} | dropped {row['dropped_flow_count']} flows"
            )
        if not flows and not sessions:
            self.network_metadata_list.addItem("No persisted network metadata yet.")

    def _refresh_system_status(self) -> None:
        """Render the limited checks currently available without overstating assurance."""
        usb_status = self._latest_usb_status
        if usb_status is None:
            status = "Not verified"
            details = "USB adapter verification is pending; overall system verification is not implemented."
        elif usb_status.status != STATUS_APPROVED or not usb_status.approved:
            status = "Not verified"
            details = "USB adapter verification did not succeed; overall system verification is not implemented."
            if usb_status.reason:
                details = f"{details} {usb_status.reason}"
        elif self.network_monitor.is_active():
            status = "Partially verified"
            details = (
                "The approved USB adapter and network monitoring are active; "
                "overall system verification is not implemented."
            )
        else:
            status = "Partially verified"
            details = "The USB adapter is approved; overall system verification is not implemented."

        color = "#9a6700"
        if getattr(self, "_full_verification", False) and status == "Partially verified":
            checks = run_checks(self._verification_state())
            if is_fully_verified(checks):
                status, color = "Fully verified", theme.c("ok")
                details = (f"All {len(checks)} workspace checks pass right now. This describes the state of "
                           "SecureWork AI's protections; it does not guarantee the device is secure.")
            else:
                missing = ", ".join(c.name for c in checks if not c.ok)
                details = f"Not fully verified yet. Still needed: {missing}."
        self.system_status_label.setText(status)
        self.system_status_label.setStyleSheet(f"color: {color};")
        self.system_status_details_label.setText(details)

    def refresh_network_interfaces(self) -> None:
        self.refresh_interfaces_button.setEnabled(False)
        self._run_network_action(self.network_monitor.discover_interfaces, self._interfaces_loaded)

    def _interfaces_loaded(self, interfaces: list[NetworkInterface]) -> None:
        self.network_interface_combo.clear()
        approved_index: int | None = None
        if not interfaces:
            self.network_interface_combo.addItem("No network interfaces discovered", None)
        else:
            for index, interface in enumerate(interfaces):
                approval = "APPROVED" if interface.approved else "not approved"
                description = f" | {interface.description}" if interface.description else ""
                self.network_interface_combo.addItem(
                    f"{interface.display_name}{description} [{approval}]",
                    interface,
                )
                if interface.approved and approved_index is None:
                    approved_index = index
        override = getattr(getattr(self, "network_monitor", None), "override_active", False) is True
        if approved_index is None and override and interfaces:
            # Local policy explicitly allows testing on a non-approved interface: prefer a Wi-Fi/Ethernet NIC.
            preferred = next((i for i, it in enumerate(interfaces)
                              if any(k in (it.display_name + (it.description or "")).casefold()
                                     for k in ("wi-fi", "wireless", "ethernet")) and "virtual" not in (it.description or "").casefold()), 0)
            self.network_interface_combo.setCurrentIndex(preferred)
            self.network_error_label.setText(
                "Policy override is ON (allow_unapproved_interface_monitoring): monitoring may use a NON-approved "
                "interface. For testing only."
            )
            self.start_monitoring_button.setEnabled(True)
            self.refresh_interfaces_button.setEnabled(True)
            return
        if approved_index is not None:
            # Scapy may list WAN Miniports before the approved USB adapter.
            # This is only a UI default; start_capture verifies approval again.
            self.network_interface_combo.setCurrentIndex(approved_index)
            self.network_error_label.setText(self.network_monitor.selection_error or " ")
        else:
            # Do not leave QComboBox's implicit first-item selection pointing at
            # an unapproved interface when the USB adapter has no safe match.
            self.network_interface_combo.insertItem(
                0,
                "No approved USB Wi-Fi interface available",
                None,
            )
            self.network_interface_combo.setCurrentIndex(0)
            self.network_error_label.setText(
                self.network_monitor.selection_error
                or "No approved USB Wi-Fi interface could be matched for monitoring."
            )
        self.start_monitoring_button.setEnabled(approved_index is not None)
        self.refresh_interfaces_button.setEnabled(True)

    def start_network_monitoring(self) -> None:
        if not self._require_permission("network.capture.manage"):
            self.network_error_label.setText("Your account is not authorized to start network monitoring.")
            return
        selected = self.network_interface_combo.currentData()
        override = getattr(getattr(self, "network_monitor", None), "override_active", False) is True
        if not isinstance(selected, NetworkInterface) or (not selected.approved and not override):
            self.network_error_label.setText(
                "Select an approved USB Wi-Fi interface before starting monitoring."
            )
            self.start_monitoring_button.setEnabled(False)
            return
        self.start_monitoring_button.setEnabled(False)
        self.stop_monitoring_button.setEnabled(False)
        self._run_network_action(
            lambda: self._start_capture(selected if isinstance(selected, NetworkInterface) else ""),
            self._capture_started,
        )

    def _start_capture(self, selected: NetworkInterface | str) -> NetworkInterface:
        self.live_ml.stop()
        self.flow_aggregator.reset()
        self.ids_service.reset_session()
        self._monitor_packet_start = self.network_monitor.packet_count
        if self.network_metadata_store is not None and self.identity_session is not None:
            interface = selected if isinstance(selected, NetworkInterface) else None
            observed = self._usb_checker.check()
            if (not interface or not interface.approved or not observed.approved or not observed.device_id
                    or self.network_monitor.override_active):
                raise PermissionError("An approved adapter without a test override is required.")
            self._observed_usb_device_id = self.device_service.authorize_capture(
                self.identity_session, observed.device_id)
            label = interface.display_name if interface else str(selected)
            self._monitoring_session_id = self.network_metadata_store.start_session(
                self.identity_session, label, interface.interface_id if interface else None,
                self._observed_usb_device_id)
        try:
            return self.network_monitor.start_capture(selected)
        except Exception as exc:
            if self.network_metadata_store is not None and self._monitoring_session_id:
                self.network_metadata_store.stop_session(self.identity_session, reason="capture_start_failed",
                                                         failed=True, error_code=type(exc).__name__)
                self._monitoring_session_id = None
            raise

    def _capture_started(self, _interface: NetworkInterface) -> None:
        self._live_permission_check = 0.0
        if self._live_authorized():
            self.live_ml.start()
        self.network_error_label.setText(" ")
        self._refresh_network_metadata()

    def stop_network_monitoring(self) -> None:
        if self._network_action_busy:
            return
        self.start_monitoring_button.setEnabled(False)
        self.stop_monitoring_button.setEnabled(False)
        self._run_network_action(self._stop_capture_and_finalize)

    def _stop_capture_and_finalize(self) -> tuple:
        self.live_ml.stop()
        self.ids_service.stop_analysis()
        stop_error = None
        try:
            self.network_monitor.stop_capture()
        except Exception as exc:
            stop_error = exc
        flows = self.flow_aggregator.finalize_all("monitor_stop_failed" if stop_error else "monitor_stopped")
        if self.network_metadata_store is not None and self._monitoring_session_id:
            try:
                self.network_metadata_store.stop_session(
                    self.identity_session, reason="monitor_stop_failed" if stop_error else "monitor_stopped",
                    failed=stop_error is not None,
                    error_code=type(stop_error).__name__ if stop_error else None,
                    packet_count=max(0, self.network_monitor.packet_count - self._monitor_packet_start),
                    flow_count=self.flow_aggregator.completed_flow_count,
                )
            finally:
                self._monitoring_session_id = None
        if stop_error is not None:
            raise stop_error
        return flows

    def start_ids_analysis(self) -> None:
        if not self._require_permission("ids.manage"):
            self.network_error_label.setText("Your account is not authorized to start intrusion detection analysis.")
            return
        if not self.network_monitor.is_active():
            self.network_error_label.setText("Start network monitoring before IDS analysis.")
            return
        try:
            self.ids_service.start_analysis()
        except FeatureCompatibilityError as exc:
            self.ids_inference_status_label.setText(str(exc))
        self._refresh_ids_snapshot()

    def stop_ids_analysis(self) -> None:
        self.ids_service.stop_analysis()
        self._refresh_ids_snapshot()

    def _run_network_action(self, action, on_success=None) -> None:
        if self._network_action_busy:
            return
        self._network_action_busy = True
        self.trust_adapter_button.setEnabled(False)
        worker = _ActionWorker(action)
        self._action_workers.add(worker)
        self._active_action_worker = worker
        self._active_action_success = on_success
        worker.signals.finished.connect(self._network_action_finished)
        self._thread_pool.start(worker)

    @Slot(object, object)
    def _network_action_finished(self, result, error) -> None:
        worker = self._active_action_worker
        self._action_workers.discard(worker)
        self._active_action_worker = None
        self._network_action_busy = False
        if error is not None:
            logger.error("Network monitoring action failed: %s", error)
            self.network_error_label.setText(str(error))
        elif self._active_action_success is not None:
            self._active_action_success(result)
        self._active_action_success = None

        self._refresh_network_snapshot()
        self._refresh_network_metadata()
        if self._logout_pending:
            self._continue_logout()
        elif self._close_pending:
            self._continue_close()

    def _refresh_network_snapshot(self) -> None:
        status = self.network_monitor.status
        self.network_status_label.setText(f"Status: {status}")
        self.network_packet_count_label.setText(f"Packets: {self.network_monitor.packet_count}")
        self.network_flow_count_label.setText(f"Flows: {self.network_monitor.flow_count}")
        if self.network_metadata_store is not None:
            session_id = self._monitoring_session_id[:8] if self._monitoring_session_id else "none"
            storage = "degraded" if self.network_metadata_store.last_error else "ready"
            self.network_metadata_label.setText(
                f"Metadata session: {session_id} | dropped flows: "
                f"{self.network_metadata_store.dropped_flow_count} | storage: {storage}"
            )
        if self.network_metadata_store is not None:
            session_id = self._monitoring_session_id[:8] if self._monitoring_session_id else "none"
            storage = "degraded" if self.network_metadata_store.last_error else "ready"
            self.network_metadata_label.setText(
                f"Metadata session: {session_id} | dropped flows: "
                f"{self.network_metadata_store.dropped_flow_count} | storage: {storage}"
            )
        selected = self.network_monitor.selected_interface
        if selected is not None:
            self.network_interface_label.setText(f"Interface: {selected.display_name}")
        elif self.network_interface_combo.currentData() is not None:
            selected_item = self.network_interface_combo.currentData()
            if isinstance(selected_item, NetworkInterface):
                self.network_interface_label.setText(f"Interface: {selected_item.display_name}")
        if status == "ERROR" and self.network_monitor.last_error:
            self.network_error_label.setText(self.network_monitor.last_error)
        active = self.network_monitor.is_active()
        selected_item = self.network_interface_combo.currentData()
        override = getattr(getattr(self, "network_monitor", None), "override_active", False) is True
        can_start = isinstance(selected_item, NetworkInterface) and (selected_item.approved or override)
        if status != "ERROR" and not active and not can_start and not self._network_action_busy:
            self.network_error_label.setText(
                self.network_monitor.selection_error
                or "Start Monitoring is disabled: select a network interface that matches the approved USB "
                   "Wi-Fi adapter in config/device_policy.json."
            )
        if not self._network_action_busy:
            self.trust_adapter_button.setEnabled(not active and can_start and not override)
            self.start_monitoring_button.setEnabled(not active and can_start)
            self.stop_monitoring_button.setEnabled(active)
            self.refresh_interfaces_button.setEnabled(not active)
        self._refresh_system_status()
        if self.pages.currentIndex() == 2:  # Detection page only: skip list rebuilds when not visible
            self._refresh_ids_snapshot()
        self._refresh_live_ml()
        self._refresh_rule_ids(active)
        if self.writer and self.writer.dropped:
            self.network_error_label.setText(f"Rule alerts missing from storage: {self.writer.dropped}")
        self._raise_new_alerts()
        self._refresh_overview()
        self._refresh_verification()
        if self._history_dirty and self.pages.currentIndex() == 5:
            self._render_alert_history()
        if self.email_notifier.status != getattr(self, "_last_email_status", None):
            self._last_email_status = self.email_notifier.status
            self.email_status_label.setText(self.email_notifier.status)

    def _toggle_rule_ids_pause(self, paused: bool) -> None:
        if not self._require_permission("network.capture.manage"):
            return
        self._rule_ids_paused = paused
        self.rule_ids_pause_button.setText("Resume rule-based IDS" if paused else "Pause rule-based IDS")

    def _refresh_rule_ids(self, capture_active: bool) -> None:
        paused = getattr(self, "_rule_ids_paused", False)
        if paused:
            capture_active = False
        if capture_active and not self.rule_ids.active:
            self.protocol_counter.reset()
            self.rule_ids.start()
        elif not capture_active and self.rule_ids.active:
            self.rule_ids.stop()
        total = self.rule_ids.alert_count
        for alert in self.rule_ids.alerts_since(self._logged_rule_alerts):
            logging.getLogger(__name__).warning(
                "Rule IDS %s (%s) %s -> %s: %s", alert.rule, alert.severity, alert.source_ip, alert.target_ip, alert.detail
            )
        self._logged_rule_alerts = total
        if self.pages.currentIndex() != 2:
            return  # nothing visible to update
        state = "ACTIVE" if self.rule_ids.active else "STOPPED"
        self.rule_ids_status_label.setText(
            f"Rule-based IDS: {state} | packets checked: {self.rule_ids.packets_checked} | alerts: {total}"
        )
        recent = self.rule_ids.alerts_since(max(total - 5, 0))
        rendered = [
            f"{a.severity.upper()} | {a.rule} | {a.source_ip} -> {a.target_ip} | {a.detail}" for a in recent
        ] or ["No rule-based alerts."]
        existing = [self.rule_ids_log.item(i).text() for i in range(self.rule_ids_log.count())]
        if rendered != existing:
            self.rule_ids_log.clear()
            self.rule_ids_log.addItems(rendered)

    def _refresh_ids_snapshot(self) -> None:
        status = self.ids_service.model_status

        if status == "LOADED":
            model_text = "Model: loaded (live inference gated)"
        elif status == "MISSING":
            model_text = "Model: unavailable (artifact missing)"
        elif status == "ERROR":
            model_text = "Model: unavailable (load or schema error)"
        else:
            model_text = f"Model: {status.lower()}"

        self.ids_model_status_label.setText(model_text)

        if not self.ids_service.inference_enabled:
            if status == "LOADED":
                self.ids_inference_status_label.setText(
                    "Live IDS inference unavailable: feature compatibility incomplete."
                )
            else:
                self.ids_inference_status_label.setText(
                    self.ids_service.status_message
                )
        else:
            self.ids_inference_status_label.setText(
                "Live IDS inference ready; start it while monitoring is active."
            )

        self.ids_monitoring_status_label.setText(
            f"Monitoring: {'RUNNING' if self.network_monitor.is_active() else 'STOPPED'}"
        )
        self.ids_flow_count_label.setText(
            f"Completed flows checked: {self.ids_service.flows_checked}"
        )

        if self.ids_service.inference_enabled:
            self.ids_detection_count_label.setText(
                f"Suspicious prediction signals: {self.ids_service.detections}"
            )
        else:
            self.ids_detection_count_label.setText(
                "Attack signals: unavailable (inference disabled)"
            )

        # Merge persisted history with current-session events.
        # The same event may exist in both sources.
        persisted = getattr(self, "_persisted_events", ())
        current = self.ids_service.events
        combined = {}

        for item in tuple(persisted) + tuple(current):
            key = (item.timestamp, item.flow_id)
            combined[key] = item

        events = sorted(
            combined.values(),
            key=lambda item: item.timestamp,
        )
        event = events[-1] if events else None

        if event is None:
            self.ids_latest_event_label.setText(
                "Latest event: none; no saved prediction events."
            )
            rendered = ["No saved prediction events yet."]
        else:
            probability = (
                f" | attack probability {event.attack_probability:.3f}"
                if event.attack_probability is not None
                else ""
            )
            self.ids_latest_event_label.setText(
                f"Latest event: {event.severity} / {event.prediction}"
                f"{probability} - "
                f"{event.source_ip}:{event.source_port} to "
                f"{event.destination_ip}:{event.destination_port}"
            )

            rendered = [
                f"{item.timestamp} | {item.severity} | "
                f"{item.prediction} | "
                f"{item.source_ip}:{item.source_port} to "
                f"{item.destination_ip}:{item.destination_port}"
                for item in events[-5:]
            ]

        existing = [
            self.ids_event_log.item(index).text()
            for index in range(self.ids_event_log.count())
        ]

        if rendered != existing:
            self.ids_event_log.clear()
            self.ids_event_log.addItems(rendered)

        capture_active = self.network_monitor.is_active()
        self.start_ids_button.setEnabled(
            self.ids_service.inference_enabled and capture_active
        )
        self.stop_ids_button.setEnabled(
            self.ids_service.analysis_active
        )
    def _request_logout(self) -> None:
        self._logout_pending = True
        self._continue_logout()

    def _continue_logout(self) -> None:
        if self._network_action_busy:
            return
        if self.network_monitor.is_active():
            self.stop_network_monitoring()
            return
        self._logout_pending = False
        self._on_logout()

    def _continue_close(self) -> None:
        if self._network_action_busy:
            return
        if self.network_monitor.is_active():
            self.stop_network_monitoring()
            return
        self._close_pending = False
        self.close()

    def closeEvent(self, event) -> None:
        if self._network_action_busy or self.network_monitor.is_active():
            event.ignore()
            self._close_pending = True
            if not self._network_action_busy:
                self._continue_close()
            return
        for timer in self.findChildren(QTimer):
            timer.stop()
        self.ids_service.stop_analysis()
        self.live_ml.stop()
        self.flow_aggregator.finalize_all("dashboard_closed")
        self.network_monitor.remove_packet_callback(self._packet_callback)
        self.packet_pipeline.stop()
        if self.writer:
            self.writer.close()
        self.email_notifier.close()
        try:
            self.workspace_panel.shutdown()
        except Exception:
            logger.warning("Workspace audit close failed")
        self.database_panel.shutdown()
        self.websites_panel.controller.shutdown()  # put the user's internet settings back
        event.accept()
