from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR
from src.packet_parser import parse_packet



def test_parse_ethernet_and_ip():
	packet = Ether(src = "AA:BB:CC:DD:EE:FF", dst = "11:22:33:44:55:66") / IP(src = "192.168.1.10", dst = "192.168.1.20")
	result = parse_packet(packet)

	assert result["source_mac"] == "aa:bb:cc:dd:ee:ff"
	assert result["destination_mac"] == "11:22:33:44:55:66"
	assert result["source_ip"] == "192.168.1.10"
	assert result["destination_ip"] == "192.168.1.20"



def test_parse_tcp_packet():
	packet = Ether() / IP(src = "192.168.1.10", dst = "192.168.1.20") / TCP(sport = 5000, dport = 80, flags = "S")

	result = parse_packet(packet)

	assert "TCP" in result["protocols"]
	assert result["source_port"] == 5000
	assert result["destination_port"] == 80
	assert result["tcp_flags"] == "S"



def test_parse_udp_packet():
	packet = Ether() / IP() / UDP(sport = 12345, dport = 53)
	result = parse_packet(packet)

	assert "UDP" in result["protocols"]
	assert result["source_port"] == 12345
	assert result["destination_port"] == 53



def test_parse_dns_packet():
	packet = Ether() / IP() / UDP(dport = 53) / DNS(rd = 1, qd = DNSQR(qname = "example.com"))
	result = parse_packet(packet)

	assert "DNS" in result["protocols"]
	assert result["dns_query"] == "example.com"



def test_parse_packet_without_ip():
	packet = Ether()
	result = parse_packet(packet)

	assert result["source_ip"] is None
	assert result["destination_ip"] is None
	assert result["source_port"] is None
	assert result["destination_port"] is None