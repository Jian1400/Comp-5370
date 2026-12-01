from scapy.all import Ether, IP, TCP, UDP, wrpcap
from src.analyzer import analyze_capture



def test_analyze_capture(tmp_path):
	packets = [Ether() / IP() / TCP(sport = 5000, dport = 80), Ether() / IP() / UDP(sport = 5001, dport = 53), Ether() / IP() / TCP(sport = 5002, dport = 443)]

	capture_path = tmp_path / "test_capture.pcap"
	wrpcap(str(capture_path), packets)
	results = analyze_capture(str(capture_path))

	assert results["total_packets"] == 3
	assert results["protocol_counts"]["Ethernet"] == 3
	assert results["protocol_counts"]["IPv4"] == 3
	assert results["protocol_counts"]["TCP"] == 2
	assert results["protocol_counts"]["UDP"] == 1




def test_analyze_empty_capture(tmp_path):
	capture_path = tmp_path / "empty.pcap"
	wrpcap(str(capture_path), [])
	results = analyze_capture(str(capture_path))

	assert results["total_packets"] == 0
	assert results["protocol_counts"] == {}
	assert results["packet_information"] == []