import pytest
import struct
from LightPacket.BaseLayer import BaseLayer
from LightPacket.EthernetII import Ethernet, EthernetParser
from LightPacket.ipv4 import IPv4, IPv4Parser
from LightPacket.ipv6 import IPv6, IPv6Parser
from LightPacket.tcp import TCP, TCPParser
from LightPacket.udp import UDP, UDPParser
from LightPacket.ppp import PPP, PPPParser, PPP2b, PPP2bParser
from LightPacket.Layers.register import registry, bind_layer, bind_layers


class CustomLayer(BaseLayer):
    def __init__(self, data=b"custom_payload"):
        super().__init__()
        self.data = data

    def build(self) -> bytes:
        return self.data + self.get_payload_bytes()

    def __repr__(self):
        return f"<CustomLayer data={self.data!r}>"


class CustomParser:
    @staticmethod
    def load_as_custom_layer(raw_packet, verbose=False, **kwargs):
        data = raw_packet[0] if isinstance(raw_packet, list) else raw_packet
        return CustomLayer(data=data)


@pytest.fixture(autouse=True)
def clean_registry():
    yield
    registry.clear()


def test_scapy_style_bind_layer_ethernet():
    bind_layer(Ethernet, CustomParser.load_as_custom_layer, ethertype=0x9999)

    # 1. Packet building auto-assigns ethertype
    eth = Ethernet(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / CustomLayer(b"hello")
    built = eth.build()
    assert len(built) >= 14 + 5
    assert struct.unpack(">H", built[12:14])[0] == 0x9999

    # 2. Parsing dispatches to custom parser
    parsed = EthernetParser.load_as_ethernet_layer([built])
    assert parsed.ethertype == 0x9999
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"hello"


def test_bind_layers_alias():
    # bind_layers as alias to bind_layer
    bind_layers(Ethernet, CustomParser.load_as_custom_layer, ethertype=0x8888)

    pkt = Ethernet(ethertype=0x8888) / CustomLayer(b"test")
    parsed = EthernetParser.load_as_ethernet_layer([pkt.build()])
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"test"


def test_scapy_style_bind_layer_ipv4():
    bind_layer(IPv4, CustomParser.load_as_custom_layer, proto=222)

    ip = IPv4(src="192.168.1.1", dst="192.168.1.2") / CustomLayer(b"ipv4_custom")
    built = ip.build()
    assert ip.proto == 222

    parsed = IPv4Parser.load_as_ip_layer([built])
    assert parsed.proto == 222
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"ipv4_custom"


def test_scapy_style_bind_layer_ipv6():
    bind_layer(IPv6, CustomParser.load_as_custom_layer, next_header=223)

    ip = IPv6(src="fe80::1", dst="fe80::2") / CustomLayer(b"ipv6_custom")
    built = ip.build()
    assert ip.next_header == 223

    parsed = IPv6Parser.load_as_ip_layer([built])
    assert parsed.next_header == 223
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"ipv6_custom"


def test_scapy_style_bind_layer_udp():
    bind_layer(UDP, CustomParser.load_as_custom_layer, dport=7777)

    udp_pkt = UDP(sport=12345, dport=7777) / CustomLayer(b"udp_data")
    built = udp_pkt.build()

    parsed = UDPParser.load_as_udp_layer([built])
    assert parsed.dport == 7777
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"udp_data"


def test_scapy_style_bind_layer_tcp():
    bind_layer(TCP, CustomParser.load_as_custom_layer, dport=9999)

    tcp_pkt = TCP(sport=54321, dport=9999) / CustomLayer(b"tcp_data")
    built = tcp_pkt.build()

    parsed = TCPParser.load_as_tcp_layer([built])
    assert parsed.dport == 9999
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"tcp_data"


def test_scapy_style_bind_layer_ppp():
    bind_layer(PPP, CustomParser.load_as_custom_layer, proto=0x8021)

    ppp_pkt = PPP(address=0xFF, control=0x03, proto=0x8021) / CustomLayer(b"ppp_custom")
    built = ppp_pkt.build()

    parsed = PPPParser.load_as_ppp_layer([built])
    assert parsed.proto == 0x8021
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"ppp_custom"


def test_scapy_style_bind_layer_ppp2b():
    bind_layer(PPP2b, CustomParser.load_as_custom_layer, proto=0x8021)

    ppp2b_pkt = PPP2b(proto=0x8021) / CustomLayer(b"ppp2b_custom")
    built = ppp2b_pkt.build()

    parsed = PPP2bParser.load_as_ppp2b_layer([built])
    assert parsed.proto == 0x8021
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"ppp2b_custom"


def test_legacy_bind_layer():
    # Legacy signature: bind_layer(layer_name, parser, binding_type, binding_value, unique_field=None)
    bind_layer("LEGACY", CustomParser.load_as_custom_layer, "ethertype", 0x7777)

    lookup = registry.get_parser("ethertype", 0x7777)
    assert lookup is not None
    assert lookup["name"] == "LEGACY"

    pkt = Ethernet(ethertype=0x7777) / CustomLayer(b"legacy_test")
    parsed = EthernetParser.load_as_ethernet_layer([pkt.build()])
    assert isinstance(parsed.payload, CustomLayer)


def test_class_passed_with_load_as_method():
    # Passing the Parser class directly
    bind_layer(Ethernet, CustomParser, ethertype=0x5555)

    pkt = Ethernet(ethertype=0x5555) / CustomLayer(b"class_ref")
    parsed = EthernetParser.load_as_ethernet_layer([pkt.build()])
    assert isinstance(parsed.payload, CustomLayer)
    assert parsed.payload.data == b"class_ref"

def test_unregister():
    bind_layer(Ethernet, CustomLayer, ethertype=0x1234)
    assert registry.get_parser(Ethernet, ethertype=0x1234) is not None
    registry.unregister("ethertype", 0x1234)
    assert registry.get_parser(Ethernet, ethertype=0x1234) is None

