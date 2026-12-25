"""mDNS wire format, interface selection and socket lifecycle."""
import socket
import struct
from unittest.mock import MagicMock, Mock

import pytest

from openpilot.sunnyconf.daemon import discovery


def test_name_roundtrip():
  for n in ("comma4._sunnyconf._tcp.local.", "_services._dns-sd._udp.local.", "comma4.local."):
    decoded, _ = discovery._decode_name(discovery._encode_name(n), 0)
    assert decoded == n


def test_answer_packet():
  r = discovery._StdlibResponder(8765, {"schema_version": "1", "device_id": "abc"}, "comma4")
  r._interface = (2, "192.0.2.1")
  pkt = r._answer_packet()
  assert struct.unpack("!H", pkt[2:4])[0] == 0x8400          # QR=1, AA=1 response
  assert struct.unpack("!H", pkt[6:8])[0] == 5               # PTR + SRV + TXT + two A records
  name, _ = discovery._decode_name(pkt, 12)
  assert name == "_sunnyconf._tcp.local."


def test_services_enum_packet():
  r = discovery._StdlibResponder(8765, {}, "comma4")
  pkt = r._services_enum_packet()
  name, _ = discovery._decode_name(pkt, 12)
  assert name == "_services._dns-sd._udp.local."


def test_query_parsing_triggers_match():
  r = discovery._StdlibResponder(8765, {}, "comma4")
  r._interface = (2, "192.0.2.1")
  # a PTR query for our service type
  q = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + discovery._encode_name("_sunnyconf._tcp.local.") + struct.pack("!HH", 12, 1)
  sent = []
  r._send = lambda pkt: sent.append(pkt)
  r._handle_query(q)
  assert len(sent) == 1 and struct.unpack("!H", sent[0][6:8])[0] == 5


def test_comma_alias_answers_address_query(monkeypatch):
  responder = discovery._StdlibResponder(8765, {}, "comma4-12345678")
  responder._interface = (2, "172.20.10.10")
  replies = []
  monkeypatch.setattr(responder, "_send", replies.append)
  query = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
  query += discovery._encode_name("Comma.Local.") + struct.pack("!HH", 1, 1)
  responder._handle_query(query)

  (reply,) = replies
  address = socket.inet_aton("172.20.10.10")
  for host in ("comma4-12345678.local.", "comma.local."):
    record = discovery._encode_name(host) + struct.pack("!HHIH", 1, 0x8001, 120, len(address)) + address
    assert record in reply


@pytest.mark.parametrize("primary, expected", [("192.0.2.1", (2, "192.0.2.1")), (None, (3, "192.0.2.2"))])
def test_wifi_before_default_route(monkeypatch, primary, expected):
  monkeypatch.setattr(discovery, "_iface_ip", {"wlan0": primary, "wlan1": "192.0.2.2"}.get)
  monkeypatch.setattr(socket, "if_nametoindex", {"wlan0": 2, "wlan1": 3}.get)
  monkeypatch.setattr(socket, "socket", Mock(side_effect=AssertionError("unexpected route lookup")))
  assert discovery._local_interface() == expected


def test_default_route_or_wait(monkeypatch):
  monkeypatch.setattr(discovery, "_iface_ip", lambda name: None)
  sock = MagicMock()
  monkeypatch.setattr(socket, "socket", Mock(return_value=sock))
  route = sock.__enter__.return_value
  route.getsockname.return_value = ("192.0.2.3", 1234)
  assert discovery._local_interface() == (0, "192.0.2.3")
  route.connect.side_effect = OSError
  assert discovery._local_interface() is None


@pytest.mark.parametrize("new", [(2, "192.0.2.2"), (3, "192.0.2.1")])
def test_rejoin_on_address_or_interface_change(monkeypatch, new):
  monkeypatch.setattr(discovery, "cloudlog", Mock())
  responder = discovery._StdlibResponder(8765, {}, "comma4")
  old = (2, "192.0.2.1")
  monkeypatch.setattr(discovery, "_local_interface", Mock(side_effect=[old, new, new]))
  monkeypatch.setattr(discovery.time, "monotonic", Mock(side_effect=[0, 0, 3, 3, 3]))
  first, second = MagicMock(), MagicMock()
  for sock in (first, second):
    sock.__enter__.return_value = sock
  first.recvfrom.side_effect = TimeoutError
  second.recvfrom.side_effect = lambda size: (responder._stop.set() or b"", None)
  monkeypatch.setattr(socket, "socket", Mock(side_effect=[first, second]))
  responder._run()
  for sock, (_, ip) in ((first, old), (second, new)):
    addr = socket.inet_aton(ip)
    sock.bind.assert_called_once_with(("", 5353))
    sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + addr)
    sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, addr)
    assert sock.sendto.call_args.args[0].endswith(addr)
    sock.__exit__.assert_called_once()


@pytest.mark.parametrize("failure", ["bind", "sendto"])
def test_socket_error_closes_before_retry(monkeypatch, failure):
  monkeypatch.setattr(discovery, "cloudlog", Mock())
  responder = discovery._StdlibResponder(8765, {}, "comma4")
  monkeypatch.setattr(discovery, "_local_interface", lambda: (2, "192.0.2.1"))
  sock = MagicMock()
  sock.__enter__.return_value = sock
  getattr(sock, failure).side_effect = OSError
  monkeypatch.setattr(socket, "socket", Mock(return_value=sock))

  def stop_at_retry(delay):
    sock.__exit__.assert_called_once()
    assert delay > 0
    responder._stop.set()

  monkeypatch.setattr(responder._stop, "wait", stop_at_retry)
  responder._run()
  assert responder._sock is None
