"""Source guards for the direct UART-to-native-USB HID path."""
from pathlib import Path


root = Path(__file__).parent
transport = (root / "main/transport.c").read_text()
admin = (root / "main/usb_admin.c").read_text()
client = (root.parent / "client/src/transport.rs").read_text()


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
assert "transport_wired_open_for_client" in transport
assert "transport_wired_close_for_client" in transport
assert "wired_last_activity_ms" in transport
assert "WIRED_WATCHDOG_MS" in transport
assert "wired_watchdog_locked(now" in service
assert "event.sequence != slot->control_sequence" in receive
assert "event.sequence != slot->input_sequence" in receive
assert "slot->motion_sequence" in receive
assert "hid_bench_cleanup_complete" in block(transport, "reap_wired_slots_locked")

assert "ADMIN_WIRED_OPEN" in admin
assert "ADMIN_WIRED_CLOSE" in admin
assert "WIRED_FRAME_MAGIC" in admin
assert "WIRED_MAX_PAYLOAD" in admin
assert "wired_checksum" in admin
assert "transport_wired_receive(s_request, len)" in admin
assert "write_wired_frame(wired_response" in admin

assert "pub(crate) fn run_wired_session" in client
assert "WiredReader" in client
assert "wired_open" in client
assert "wired_close" in client
assert "input_fail_closed" in client

print("direct wired framing, sequencing, watchdog, and cleanup guards passed")
