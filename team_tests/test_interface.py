import os
import sys
from pathlib import Path

from test_team import lab as lab

sys.path.append(str(Path(".venv/Lib/site-packages").resolve()))


def test_gui(lab):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication

    from team.gui import Window

    _app = QApplication.instance() or QApplication([])
    db, pw, dev, c, a = lab
    w = Window(Path("nonexistent-profile"))
    w.render(c("state", access=a))
    assert "sessions" in w.tables and "history" in w.tables
    assert w.tables["sessions"][0].item(0, 2).text() == "Online"
    w.reset("end")
    c("create", id="worker", role="employee", password=pw, access=a)
    b = c("login", user="worker", password=pw)["access"]
    w.render(c("state", access=b))
    assert list(w.tables) == ["workspace"]
    w.reset("end")
    assert not w.data and not w.tables
    w.close()
