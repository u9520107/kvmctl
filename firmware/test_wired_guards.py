"""Source guards for the direct UART-to-native-USB HID path."""
from pathlib import Path


root = Path(__file__).parent
transport = (root / "main/transport.c").read_text()
admin = (root / "main/usb_admin.c").read_text()
client = (root.parent / "client/src/transport.rs").read_text()
hid = (root / "hid_bench/hid_bench.c").read_text()


def block(source: str, name: str) -> str:
    start = source.index(name + "(")
    brace = source.index("{", start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


receive = block(transport, "transport_wired_receive")
service = block(transport, "service_bench_locked")
wired_open = block(transport, "transport_wired_open_for_client")
disconnect = block(transport, "disconnect_wired_locked")
reap = block(transport, "reap_wired_slots_locked")
assert "transport_wired_open_for_client" in transport
assert "transport_wired_close_for_client" in transport
assert "wired_last_activity_ms" in transport
assert "WIRED_WATCHDOG_MS" in transport
assert "wired_watchdog_locked(now" in service
assert "event.sequence != slot->control_sequence" in receive
assert "event.sequence != slot->input_sequence" in receive
assert "slot->motion_sequence" in receive
assert "slot->wired = false" in disconnect
assert "!slot->wired_session" in reap
assert "!atomic_load(&slot->close_requested)" in reap
assert "hid_bench_cleanup_complete" in reap
assert "xEventGroupClearBits(slot->events, BIT_CLOSED)" in wired_open

assert "ADMIN_WIRED_OPEN" in admin
assert "ADMIN_WIRED_CLOSE" in admin
assert "WIRED_FRAME_MAGIC" in admin
assert "WIRED_MAX_PAYLOAD" in admin
assert "wired_checksum" in admin
assert "transport_wired_receive(s_request, len)" in admin
assert "write_wired_frame(wired_response" in admin

arm = transport.split("case KVMCTL_HID_BENCH_ARM:", 1)[1].split("case KVMCTL_HID_LIVE_INPUT_DISARM:", 1)[0]
assert arm.index("atomic_load(&s_peers[slot].application_authorized)") < arm.index("hid_bench_wake_if_suspended()")
assert "!s_peers[slot].wired || hid_bench_wake_if_suspended()" in arm
assert "live ? !live_motion : s_peers[slot].wired && !s_live_report_pending" in transport
assert "s_wake_requested = tud_remote_wakeup()" in block(hid, "hid_bench_wake_if_suspended")
assert "if (!tud_hid_ready()) return true;" in block(hid, "hid_bench_service")

assert "pub(crate) fn run_wired_session" in client
assert "WiredReader" in client
assert "wired_open" in client
assert "wired_close" in client
assert "input_fail_closed" in client

# Firmware can drop the last report's credit when a disarm races USB completion.
assert "s_live_report_pending = false;" in block(transport, "bench_disarm_locked")
live = block(client, "fn run_wired_session_inner")
disarm_ack = live.split("if disarm.is_some_and(|(sent, _)| sent == sequence) {", 1)[1].split("}", 1)[0]
assert all(f"{pending} = None;" in disarm_ack for pending in ("disarm", "report", "arm"))
assert "if disarm.is_none() && (arm.is_some() || remote) {" in live

print("direct wired framing, sequencing, watchdog, and cleanup guards passed")
