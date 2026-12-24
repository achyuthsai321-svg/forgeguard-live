from agent.forgeguard_agent.fim import FileIntegrityMonitor


def test_first_scan_creates_baseline_without_alert(tmp_path):
     watched = tmp_path / "watched"
     watched.write_text("initial")
     monitor = FileIntegrityMonitor(tmp_path / "baseline.json", [watched], "host")
     assert monitor.scan() == []
     assert (tmp_path / "baseline.json").exists()
def test_modification_generates_real_change_event(tmp_path):
     watched = tmp_path / "watched"
     watched.write_text("initial")
     monitor = FileIntegrityMonitor(tmp_path / "baseline.json", [watched], "host")
     monitor.scan()
     watched.write_text("changed")
     events = monitor.scan()
     assert len(events) == 1
     assert events[0]["fields"]["change"] == "modified"
     assert events[0]["fields"]["old_sha256"] != events[0]["fields"]["new_sha256"]
def test_deletion_generates_event_and_persists_state(tmp_path):
     watched = tmp_path / "watched"
     watched.write_text("initial")
     baseline = tmp_path / "baseline.json"
     FileIntegrityMonitor(baseline, [watched], "host").scan()
     watched.unlink()
     events = FileIntegrityMonitor(baseline, [watched], "host").scan()
     assert events[0]["fields"]["change"] == "deleted"
